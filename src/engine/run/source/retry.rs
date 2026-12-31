//! Try to prove small files again, then check the fallback readings.
use super::{ContentId, MountIdentity, RETRY_BYTES, SourceReader, SourceScan, observe_at};
use crate::engine::{
    run::{ScanCtx, ScanWork, Scanned, Stop, log_key_cache, packs::ScanPacking, scan_worker_count},
    walk::open_plainly,
};
use crate::utils::{
    hash::{ReadObservation, hash_read, open_plain_at},
    stat::{Observed, RACY_MARGIN, Signature},
};
use anyhow::{Context, Result, ensure};
use futures::{StreamExt, stream};
use rustix::fs::{AtFlags, statat};
use std::{
    fs::File,
    io::Read,
    os::fd::{AsFd, OwnedFd},
    path::PathBuf,
    sync::{Arc, PoisonError, atomic::Ordering},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

const MIN_RETRY_BUDGET: u64 = 1 << 30;
// Independent limits leave room for torn files even in a tree of fresh files.
const LIST_ENTRIES: usize = 16_384;
const LIST_PATH_BYTES: usize = 4 << 20;

#[derive(Default)]
struct Entries {
    files: Vec<Retry>,
    path_bytes: usize,
}

impl Entries {
    fn push(&mut self, file: Retry) {
        let bytes = file.path.capacity() + file.tag.as_ref().map_or(0, |tag| tag.prefix.capacity());
        if self.files.len() >= LIST_ENTRIES || bytes > LIST_PATH_BYTES - self.path_bytes {
            return;
        }
        self.path_bytes += bytes;
        self.files.push(file);
    }
}

#[derive(Default)]
pub(in crate::engine::run) struct RetryList {
    torn: Entries,
    racy: Entries,
}

impl RetryList {
    pub(super) fn push(&mut self, file: Retry) {
        let entries = if file.torn {
            &mut self.torn
        } else {
            &mut self.racy
        };
        entries.push(file);
    }
}

pub(super) struct Retry {
    pub(super) path: PathBuf,
    pub(super) parent: MountIdentity,
    pub(super) mount: MountIdentity,
    pub(super) tag: Option<Tag>,
    pub(super) born: Option<SystemTime>,
    pub(super) observed: Observed,
    pub(super) hash: ContentId,
    pub(super) torn: bool,
    pub(super) size: u64,
    pub(super) changed: bool,
}

pub(super) struct Tag {
    pub(super) prefix: Vec<u8>,
}

impl Retry {
    fn directory(&self) -> Option<OwnedFd> {
        let directory = open_plainly(self.path.parent()?, false).ok()?;
        self.parent.is_that_of(&directory).then_some(directory)
    }

    fn open(&self, scan: &SourceScan) -> Option<(OwnedFd, File, ReadObservation)> {
        let directory = self.directory()?;
        observe_at(&self.path, &directory).ok()?;
        let file = open_plain_at(directory.as_fd(), self.path.file_name()?).ok()??;
        let observation = ReadObservation::before(&file).ok()?;
        let current = MountIdentity::of(&file).ok()?;
        if scan.is_key_cache(&observation.observed)
            || !self.mount.same_mount(current)
            || (self.tag.is_some()
                && (current != self.mount
                    || file.metadata().ok().and_then(|meta| meta.created().ok()) != self.born))
        {
            return None;
        }
        Some((directory, file, observation))
    }

    fn unavailable(mut self) -> Self {
        self.changed |= self.tag.is_some();
        self
    }

    fn note_change(&mut self, now: Observed) {
        self.changed |= !self.observed.signature.matches(&now.signature)
            || !self.observed.matches_listed_attributes(&now);
    }

    fn needs_check(&self) -> bool {
        self.torn || self.changed
    }

    fn prefix_cost(&self) -> Option<u64> {
        (self.needs_check() && self.tag.is_none()).then_some(self.size)
    }

    fn fallback(&self) -> Fallback {
        if self.tag.is_some() {
            return Fallback::Torn;
        }
        let Some((directory, name)) = self.directory().zip(self.path.file_name()) else {
            return Fallback::Torn;
        };
        // Take birth time and the signature from the same opened file. A
        // stat-only look also works for names that cannot be opened for reading.
        let metadata = self.born.and_then(|_| {
            open_plain_at(directory.as_fd(), name)
                .ok()??
                .metadata()
                .ok()
        });
        let (now, born) = if let Some(meta) = metadata {
            (Observed::of(&meta).signature, meta.created().ok())
        } else {
            match statat(directory.as_fd(), name, AtFlags::SYMLINK_NOFOLLOW) {
                Ok(stat) => (Observed::of_stat(&stat).signature, None),
                Err(rustix::io::Errno::NOENT) if !self.torn => return Fallback::Clean,
                Err(_) => return Fallback::Torn,
            }
        };
        if same_inode(&self.observed.signature, self.born, &now, born) {
            if now.size >= self.size {
                return Fallback::Prefix;
            }
        } else if !self.torn {
            return Fallback::Clean;
        }
        Fallback::Torn
    }

    fn matches_prefix(&self, scan: &SourceScan) -> bool {
        let Some((_, file, observation)) = self.open(scan) else {
            return false;
        };
        let now = observation.observed.signature;
        let born = self.born.and_then(|_| file.metadata().ok()?.created().ok());
        if !same_inode(&self.observed.signature, self.born, &now, born) || now.size < self.size {
            return false;
        }
        // A rewrite A -> B -> A between the readings can escape this check.
        // Hash exactly the saved extent. Appends may continue during the check.
        let reader = SourceReader {
            input: (&file).take(self.size),
            stop: &scan.stop,
            credit: None,
            #[cfg(test)]
            midread: None,
        };
        hash_read(reader, &scan.naming_key).is_ok_and(|read| read == (self.hash, self.size))
            && file.metadata().is_ok_and(|meta| meta.len() >= self.size)
    }
}

fn same_inode(
    first: &Signature,
    first_born: Option<SystemTime>,
    now: &Signature,
    now_born: Option<SystemTime>,
) -> bool {
    (first.dev, first.ino) == (now.dev, now.ino)
        && !matches!(first_born.zip(now_born), Some((first, now)) if now > first)
}

enum Fallback {
    Clean,
    Torn,
    Prefix,
}

struct Prepared {
    file: Retry,
    // Charge the EOF probe as well, even if the file goes away before the read.
    limit: u64,
    ctime: i64,
}

impl Prepared {
    fn charge(&self) -> u64 {
        self.limit.max(self.file.size + 1)
    }
}

enum Outcome {
    Proven(Scanned, u64),
    Again(Retry),
    Keep(Retry),
    KeyCache(PathBuf),
}

enum Preparation {
    Ready(Prepared),
    Keep(Retry),
}

#[derive(Default)]
pub(in crate::engine::run) struct RetryScan {
    pub(in crate::engine::run) attempted: bool,
    pub(in crate::engine::run) linked: bool,
    pub(in crate::engine::run) excluded_keys: usize,
}

impl SourceScan {
    #[cfg_attr(not(test), allow(clippy::unused_self))]
    fn retry_clock(&self, observation: &ReadObservation) -> SystemTime {
        #[cfg(test)]
        if let Some(clock) = self.retry_clock {
            return clock;
        }
        observation.clock()
    }

    pub(in crate::engine::run) async fn reread(
        self: &Arc<Self>,
        files: &Arc<ScanWork>,
        ctx: &ScanCtx<'_>,
        first_bytes: u128,
    ) -> Result<RetryScan> {
        let Some(list) = &self.retries else {
            return Ok(RetryScan::default());
        };
        let RetryList { torn, racy } =
            std::mem::take(&mut *list.lock().unwrap_or_else(PoisonError::into_inner));
        let mut pending = torn.files;
        pending.extend(racy.files);
        if pending.is_empty() {
            return Ok(RetryScan::default());
        }
        let mut scan = RetryScan {
            attempted: true,
            ..RetryScan::default()
        };
        // A floor lets small scans retry everything. The share lets large scans
        // retry proportionally more without adding more than a quarter in I/O.
        let mut budget = MIN_RETRY_BUDGET.max(u64::try_from(first_bytes / 4).unwrap_or(u64::MAX));
        #[cfg(test)]
        if let Ok(Some(limit)) =
            super::super::packs::testing::HOOKS.try_with(|hooks| hooks.retry_bytes)
        {
            budget = limit;
        }
        let workers = scan_worker_count();
        let mut fallback = Vec::new();
        for round in 0..2 {
            let (ready, kept) = self.prepare(std::mem::take(&mut pending), workers).await?;
            fallback.extend(kept);
            let ready = select(ready, &mut budget, round == 0, &mut fallback);
            if ready.is_empty() {
                break;
            }
            let newest = ready
                .iter()
                .map(|entry| entry.ctime)
                .max()
                .unwrap_or_default();
            let wait = ctime_wait(newest, SystemTime::now());
            if let Some(meter) = ctx.meter {
                meter.reading_again(ready.len() as u64);
            }
            #[cfg(test)]
            if let Ok(Some(hook)) =
                super::super::packs::testing::HOOKS.try_with(|hooks| hooks.retry_round.clone())
            {
                hook(ready.len(), wait, &self.stop);
            }
            let result = async {
                wait_to_reread(wait, &self.stop).await?;
                self.read_round(ready, files, workers, ctx.skipped_files_log, &mut scan)
                    .await
            }
            .await;
            if let Some(meter) = ctx.meter {
                meter.reading_again(0);
            }
            let (again, kept) = result?;
            pending = again;
            fallback.extend(kept);
            if pending.is_empty() || budget == 0 {
                break;
            }
        }
        fallback.extend(pending);
        self.finish_fallbacks(fallback, files, budget, workers)
            .await?;
        Ok(scan)
    }

    async fn prepare(
        self: &Arc<Self>,
        pending: Vec<Retry>,
        workers: usize,
    ) -> Result<(Vec<Prepared>, Vec<Retry>)> {
        let mut jobs = stream::iter(pending)
            .map(|mut file| {
                let scan = self.clone();
                tokio::task::spawn_blocking(move || {
                    if file.size.max(file.observed.signature.size) > RETRY_BYTES {
                        return Preparation::Keep(file);
                    }
                    let Some((_, _, observation)) = file.open(&scan) else {
                        return Preparation::Keep(file.unavailable());
                    };
                    let stat = observation.observed.signature;
                    if future_ctime(stat.ctime_ns, scan.retry_clock(&observation)) {
                        return Preparation::Keep(file);
                    }
                    file.note_change(observation.observed);
                    if stat.size > RETRY_BYTES {
                        return Preparation::Keep(file);
                    }
                    Preparation::Ready(Prepared {
                        file,
                        limit: stat.size + 1,
                        ctime: stat.ctime_ns,
                    })
                })
            })
            .buffered(workers);
        let (mut ready, mut kept) = (Vec::new(), Vec::new());
        while let Some(job) = jobs.next().await {
            match job? {
                Preparation::Ready(file) => ready.push(file),
                Preparation::Keep(file) => kept.push(file),
            }
        }
        Ok((ready, kept))
    }

    fn retry_file(
        &self,
        entry: Prepared,
        files: &ScanWork,
        packing: &ScanPacking,
    ) -> Result<Outcome> {
        let Prepared {
            mut file, limit, ..
        } = entry;
        let Some((directory, mut opened, observation)) = file.open(self) else {
            return Ok(Outcome::Keep(file.unavailable()));
        };
        let before = observation.observed;
        let clock = self.retry_clock(&observation);
        if future_ctime(before.signature.ctime_ns, clock) {
            return Ok(Outcome::Keep(file));
        }
        file.note_change(before);
        if before.signature.size >= limit {
            return Ok(Outcome::Again(file));
        }
        let mut prefix = Vec::new();
        if let Some(tag) = &file.tag {
            prefix.resize(tag.prefix.len(), 0);
            if prefix.len() as u64 > before.signature.size
                || opened.read_exact(&mut prefix).is_err()
                || prefix != tag.prefix
            {
                return Ok(Outcome::Keep(file.unavailable()));
            }
        }
        let mut read = match self.read_attempt(
            &file.path,
            &directory,
            &opened,
            observation,
            &prefix,
            Some(packing),
            limit,
            None,
        )? {
            Ok(Some(read)) => read,
            Ok(None) => return Ok(Outcome::KeyCache(file.path)),
            Err(_) => return Ok(Outcome::Keep(file.unavailable())),
        };
        if file.directory().is_none() {
            file.changed = true;
            return Ok(Outcome::Keep(file));
        }
        file.changed |= read.torn;
        if read.torn || ctime_is_recent(read.observed.signature.ctime_ns, clock) {
            return Ok(Outcome::Again(file));
        }

        read.racy = read.observed.signature.has_saturated_time();
        let mut scanned = self.scanned(file.path, Some(packing), read)?;
        scanned.cache_tag = file.tag.is_some();
        scanned.attrs.stage(Some(files), |value| {
            packing.store_attribute(value, &self.stop)
        })?;
        Ok(Outcome::Proven(scanned, file.size))
    }

    async fn read_round(
        self: &Arc<Self>,
        ready: Vec<Prepared>,
        files: &Arc<ScanWork>,
        workers: usize,
        log: Option<&std::path::Path>,
        scan: &mut RetryScan,
    ) -> Result<(Vec<Retry>, Vec<Retry>)> {
        let packing = self.packing.as_ref().context("Missing scan packing")?;
        let mut jobs = stream::iter(ready)
            .map(|entry| {
                let scan = self.clone();
                let files = files.clone();
                packing.read(move |packing| scan.retry_file(entry, &files, packing))
            })
            .buffer_unordered(workers);
        let mut pending = Vec::new();
        let mut batch = Vec::new();
        let mut kept = Vec::new();
        let mut first_error = Ok(());
        while let Some(reply) = jobs.next().await {
            let result = match reply {
                Ok(Outcome::Proven(scanned, before)) => {
                    scan.linked |= scanned.file.observed.signature.nlink > 1;
                    if let Some(meter) = &self.meter {
                        meter.replace_scan_bytes(before, scanned.read_bytes.unwrap_or_default());
                    }
                    batch.push(scanned);
                    if batch.len() >= crate::db::sqlite::SCAN_BATCH {
                        let result = files.replace(&batch);
                        batch.clear();
                        result
                    } else {
                        Ok(())
                    }
                }
                Ok(Outcome::KeyCache(path)) => {
                    scan.excluded_keys += 1;
                    let result = log_key_cache(log, &path).await;
                    result.and_then(|()| files.remove(&[path]))
                }
                Ok(Outcome::Again(file)) => {
                    pending.push(file);
                    Ok(())
                }
                Ok(Outcome::Keep(file)) => {
                    kept.push(file);
                    Ok(())
                }
                Err(error) => Err(error),
            };
            if result.is_err() {
                self.stop.store(true, Ordering::Relaxed);
            }
            first_error = first_error.and(result);
        }
        first_error?;
        files.replace(&batch)?;
        ensure!(
            !self.stop.load(Ordering::Relaxed),
            "The run stopped while reading changed files again"
        );
        Ok((pending, kept))
    }

    async fn finish_fallbacks(
        self: &Arc<Self>,
        fallback: Vec<Retry>,
        files: &ScanWork,
        mut budget: u64,
        workers: usize,
    ) -> Result<()> {
        let mut looks = stream::iter(fallback.into_iter().filter(Retry::needs_check))
            .map(|file| tokio::task::spawn_blocking(move || (file.fallback(), file)))
            .buffer_unordered(workers);
        let (mut clean, mut torn, mut prefixes) = (Vec::new(), Vec::new(), Vec::new());
        while let Some(look) = looks.next().await {
            let (state, file) = look?;
            match state {
                Fallback::Clean => clean.push(file.path),
                Fallback::Torn => torn.push(file.path),
                Fallback::Prefix => prefixes.push(file),
            }
        }

        prefixes.sort_unstable_by_key(|file| file.size);
        let mut fits = 0;
        for file in &prefixes {
            let Some(remaining) = budget.checked_sub(file.size) else {
                break;
            };
            budget = remaining;
            fits += 1;
        }
        torn.extend(prefixes.drain(fits..).map(|file| file.path));
        let mut jobs = stream::iter(prefixes)
            .map(|file| {
                let scan = self.clone();
                tokio::task::spawn_blocking(move || {
                    let matched = file.matches_prefix(&scan);
                    let clean = match file.fallback() {
                        Fallback::Clean => true,
                        Fallback::Torn => false,
                        Fallback::Prefix => matched,
                    };
                    (clean, file.path)
                })
            })
            .buffer_unordered(workers);
        while let Some(job) = jobs.next().await {
            let (matches, path) = job?;
            if matches {
                clean.push(path);
            } else {
                torn.push(path);
            }
        }
        ensure!(
            !self.stop.load(Ordering::Relaxed),
            "The run stopped while checking earlier readings"
        );
        files.set_torn(&clean, false)?;
        files.set_torn(&torn, true)
    }
}

fn select(
    mut ready: Vec<Prepared>,
    budget: &mut u64,
    first: bool,
    kept: &mut Vec<Retry>,
) -> Vec<Prepared> {
    let mut selected = Vec::new();
    let mut reserve = 0_u64;
    ready.sort_unstable_by_key(|entry| (!entry.file.needs_check(), entry.charge()));
    let recent = ready.split_off(ready.partition_point(|entry| entry.file.needs_check()));
    let mut prefixes = kept
        .iter()
        .filter_map(Retry::prefix_cost)
        .collect::<Vec<_>>();
    prefixes.sort_unstable();
    let mut prefixes = prefixes.into_iter().peekable();
    let mut prefix_reserve = 0;

    // The charge also bounds the extent of the fallbacks a full reread can
    // replace, since their chunks may be left unreferenced. Leave enough
    // for smaller prefixes before spending on a larger full reread.
    for entry in ready {
        let charge = entry.charge();
        while let Some(size) = prefixes.next_if(|&size| size <= charge) {
            if size <= *budget - prefix_reserve {
                prefix_reserve += size;
            }
        }
        let prefix = entry.file.prefix_cost();
        if charge <= *budget - prefix_reserve {
            *budget -= charge;
            if first {
                reserve = reserve.saturating_add(charge);
            }
            selected.push(entry);
        } else {
            kept.push(entry.file);
        }
        if let Some(size) = prefix
            && size <= *budget - prefix_reserve
        {
            prefix_reserve += size;
        }
    }
    // Before spending on merely recent files, leave room for unresolved
    // prefixes as well as a second full attempt for the changed files.
    let mut available = budget.saturating_sub(reserve.saturating_add(prefix_reserve));
    for size in prefixes {
        if size > available {
            break;
        }
        available -= size;
    }
    for entry in recent {
        let charge = entry.charge();
        if charge > available {
            break;
        }
        available -= charge;
        *budget -= charge;
        selected.push(entry);
    }
    selected
}

fn future_ctime(ctime: i64, now: SystemTime) -> bool {
    let changed = UNIX_EPOCH + Duration::from_nanos(u64::try_from(ctime).unwrap_or_default());
    changed
        .duration_since(now)
        .is_ok_and(|ahead| ahead > RACY_MARGIN)
}

fn ctime_is_recent(ctime: i64, now: SystemTime) -> bool {
    !ctime_wait(ctime, now).is_zero()
}

fn ctime_wait(ctime: i64, now: SystemTime) -> Duration {
    let ctime = Duration::from_nanos(u64::try_from(ctime).unwrap_or_default());
    let old_enough = UNIX_EPOCH + ctime + RACY_MARGIN + Duration::from_nanos(1);
    old_enough
        .duration_since(now)
        .unwrap_or_default()
        .min(RACY_MARGIN)
}

async fn wait_to_reread(wait: Duration, stop: &Stop) -> Result<()> {
    let until = tokio::time::Instant::now() + wait;
    loop {
        ensure!(
            !stop.load(Ordering::Relaxed),
            "The run stopped while waiting to read changed files again"
        );
        let remaining = until.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return Ok(());
        }
        tokio::time::sleep(remaining.min(Duration::from_millis(10))).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::testing::TempRoot;

    #[test]
    fn only_a_later_known_birth_time_distinguishes_matching_inode_numbers() {
        let first = Signature {
            dev: 1,
            ino: 2,
            ..Default::default()
        };
        let earlier = Some(UNIX_EPOCH);
        let later = Some(UNIX_EPOCH + Duration::from_secs(1));
        for (first_born, now_born) in [
            (None, None),
            (None, later),
            (earlier, None),
            (earlier, earlier),
            (later, earlier),
        ] {
            assert!(same_inode(&first, first_born, &first, now_born));
            for now in [Signature { ino: 3, ..first }, Signature { dev: 3, ..first }] {
                assert!(!same_inode(&first, first_born, &now, now_born));
            }
        }
        assert!(!same_inode(&first, earlier, &first, later));
    }

    #[test]
    fn retry_entries_bound_the_count_and_allocated_path_bytes() -> Result<()> {
        let temp = TempRoot::new()?;
        let directory = open_plainly(temp.path(), false)?;
        let parent = MountIdentity::of(&directory)?;
        let path = temp.path().join("source");
        let mount = MountIdentity::of(&File::create(&path)?)?;
        let retry = |path, torn| Retry {
            parent,
            mount,
            path,
            tag: None,
            born: None,
            observed: Observed::default(),
            hash: ContentId::named("file"),
            torn,
            size: RETRY_BYTES,
            changed: false,
        };
        let mut list = RetryList::default();
        for _ in 0..LIST_ENTRIES * 2 {
            list.push(retry(path.clone(), false));
        }
        assert_eq!(list.racy.files.len(), LIST_ENTRIES);
        let long = PathBuf::from("x".repeat(1024));
        for _ in 0..LIST_ENTRIES {
            list.push(retry(long.clone(), true));
        }
        assert_eq!(list.torn.files.len(), LIST_PATH_BYTES / 1024);
        assert_eq!(list.torn.path_bytes, LIST_PATH_BYTES);
        Ok(())
    }

    #[tokio::test]
    async fn a_stopped_scan_wakes_during_a_retry_wait() -> Result<()> {
        let stop = Stop::default();
        let interrupted = stop.clone();
        let side = async move {
            tokio::time::sleep(Duration::from_millis(20)).await;
            interrupted.store(true, Ordering::Relaxed);
        };
        let (result, ()) = tokio::time::timeout(Duration::from_secs(1), async {
            tokio::join!(wait_to_reread(Duration::from_secs(30), &stop), side)
        })
        .await?;
        assert!(result.is_err());
        Ok(())
    }
}
