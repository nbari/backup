//! Fill output files in pack order, keeping only a bounded number open.

use super::{
    ContentOutcome, Context, MetadataReplacement, RestoreReport, Stage, Staged, check_content,
    copy_extents, discarded,
    existing::{Met, met},
    packs, place_of,
    plan::{FileState, PLAN_FILE, Plan},
    restore_content, unavailable,
};
use crate::{
    db::sqlite::{Destination, RestoreEntry},
    engine::{
        recover::{MAX_READER_ADVANCES, ReaderScratchFailure, read_head, stage_reader_image},
        scratch::ScratchDirectory,
    },
    storage::{
        BlobStore, SinkFailed,
        spool::{Scratch, ScratchFileError},
    },
};
use anyhow::{Context as _, Result};
use std::{
    collections::{HashSet, VecDeque},
    fs::File,
    os::unix::fs::FileExt,
    sync::Arc,
};

#[cfg(test)]
tokio::task_local! {
    pub(super) static STAGE_WATCH: Arc<std::sync::Mutex<Vec<(u64, u8)>>>;
}

#[cfg(test)]
tokio::task_local! {
    pub(super) static OUTPUT_FAILURE_ON_BUILD: ();
}

#[cfg(test)]
tokio::task_local! {
    pub(super) static LIST_WATCH: Arc<std::sync::atomic::AtomicUsize>;
}

/// Each open stage holds its file and the directories needed to publish it.
pub(super) const STAGED_FILE_BUDGET: usize = 16;

pub(super) async fn restore_files(
    context: &Context<'_>,
    mut files: Vec<RestoreEntry>,
    directory: &mut ScratchDirectory,
    scratch: &Scratch,
    report: &mut RestoreReport,
) -> Result<()> {
    if files.is_empty() {
        return Ok(());
    }
    // Keep the original selection in place, with the names of each hard-link
    // set together within its content group.
    files.sort_unstable_by(|a, b| {
        (a.hash, a.link_group, &a.path).cmp(&(b.hash, b.link_group, &b.path))
    });
    let mut groups = std::collections::HashMap::new();
    for entry in &files {
        if let Some(group) = entry.link_group {
            let current = (
                entry.hash,
                super::metadata::link_metadata(entry, context.output.flags.system),
            );
            if *groups.entry(group).or_insert(current) != current {
                context.notices.note(&entry.path, super::metadata::SPLIT);
            }
        }
    }
    directory.create_database_file(PLAN_FILE)?;
    let plan = {
        let catalog = context
            .catalog
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Arc::new(Plan::open(&catalog, directory.path())?)
    };
    context.output.register_plan(&plan);
    let mut index = 0;
    for names in files.chunk_by(|a, b| a.hash == b.hash) {
        if let Some(entry) = names.first() {
            match met(context, names).await {
                Met::Fetch => plan.add(i64::try_from(index)?, entry.hash)?,
                Met::Told(outcome) => merge(report, outcome),
            }
        }
        index += names.len();
    }
    plan.build(context.sources.iter().map(|source| source.id))?;
    #[cfg(test)]
    if OUTPUT_FAILURE_ON_BUILD.try_with(|()| ()).is_ok() {
        plan.file_error(0, "cannot write it: test output failure")?;
    }
    let mut execution = Execution {
        context,
        files: &files,
        plan,
        open: FileCache::default(),
        next_image: 0,
    };
    execution.run(directory, scratch, report).await
}

fn merge(report: &mut RestoreReport, outcome: ContentOutcome) {
    report.restored += outcome.restored;
    report.already += outcome.already;
    report.checked += outcome.checked;
    report.linked += outcome.linked;
    report.apart += outcome.apart;
    report.bytes += outcome.bytes;
    report.not_owned.extend(outcome.not_owned);
    report.wider.extend(outcome.wider);
    report.existing.extend(outcome.existing);
    report.failed.extend(outcome.failed);
    report.files_with_accepted_loss |= outcome.accepted_loss;
    report.unrecorded += usize::from(outcome.unrecorded);
}

struct Execution<'a, 'b> {
    context: &'a Context<'b>,
    files: &'a [RestoreEntry],
    plan: Arc<Plan>,
    open: FileCache,
    next_image: usize,
}

#[derive(Default)]
struct FileCache(VecDeque<(i64, Staged)>);

impl FileCache {
    fn take(&mut self, id: i64) -> Option<Staged> {
        let at = self.0.iter().position(|(file, _)| *file == id)?;
        self.0.remove(at).map(|(_, staged)| staged)
    }

    fn make_room(&mut self, held: usize) {
        if self.0.len() + held >= STAGED_FILE_BUDGET
            && let Some((_, oldest)) = self.0.pop_front()
        {
            oldest.park();
        }
    }

    fn put(&mut self, id: i64, staged: Staged) {
        self.0.push_back((id, staged));
    }
}

impl Execution<'_, '_> {
    async fn run(
        &mut self,
        directory: &mut ScratchDirectory,
        scratch: &Scratch,
        report: &mut RestoreReport,
    ) -> Result<()> {
        let plan = self.plan.clone();
        let mut reads = packs::Reads::new(self.context, &plan, scratch);
        let result = self.read(&plan, &mut reads, report).await;
        directory.reader_still_running = !reads.stop().await;
        result
    }

    async fn read(
        &mut self,
        plan: &Plan,
        reads: &mut packs::Reads<'_, '_>,
        report: &mut RestoreReport,
    ) -> Result<()> {
        loop {
            self.publish_ready(report).await?;
            reads.sync_down()?;
            while let Some(pack) = plan.peek_pack()? {
                #[cfg(test)]
                super::stop::before_pack().await;
                plan.take_pack(&pack)?;
                let next = plan.peek_pack()?;
                let mut output = Stages {
                    context: self.context,
                    files: self.files,
                    plan,
                    open: &mut self.open,
                };
                reads
                    .read_pack(&pack, next.as_ref(), |chunk, bytes, unrecorded| {
                        output.write(chunk, bytes, unrecorded, report)
                    })
                    .await?;
                self.publish_ready(report).await?;
                reads.sync_down()?;
            }
            if plan.retry_lost_seeds()? {
                continue;
            }
            let needs_content = !self.context.fixed_publication
                && plan.pending()?.is_some()
                && plan.has_pending_content()?;
            if needs_content && self.refresh_local(plan, report.version).await? {
                continue;
            }
            if needs_content && self.rebase(reads, report.version).await? {
                continue;
            }
            break;
        }
        let staging_failure = self.context.advance.lock().await.failure.clone();
        while let Some(file) = self.plan.pending()? {
            let id = file.id;
            self.fail(file, staging_failure.as_deref(), report).await?;
            self.plan.forget(id)?;
        }
        Ok(())
    }

    async fn refresh_local(&self, plan: &Plan, version: i64) -> Result<bool> {
        let mut advance = self.context.advance.lock().await;
        if advance.used >= MAX_READER_ADVANCES {
            return Ok(false);
        }
        let current = self
            .context
            .catalog
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .destinations()?;
        plan.bindings(&source_bindings(self.context, &current))?;
        if let Some(true) = plan.refresh(version)? {
            advance.used += 1;
            return Ok(true);
        }
        Ok(false)
    }

    async fn rebase(&mut self, reads: &mut packs::Reads<'_, '_>, version: i64) -> Result<bool> {
        // A staging failure is remembered for every file whose bytes are still missing.
        while let Ok(Some(replacement)) =
            replacement(self.context, self.next_image, ReadFor::Body).await
        {
            self.next_image += 1;
            reads.stop().await;
            self.plan.bindings(&replacement.bindings)?;
            self.context.keys.clear();
            let added = self.plan.rebase(&replacement.image.catalog, version)?;
            *self
                .context
                .catalog
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) =
                replacement.image.catalog.clone();
            if added {
                return Ok(true);
            }
        }
        Ok(false)
    }

    async fn publish_ready(&mut self, report: &mut RestoreReport) -> Result<()> {
        while let Some(file) = self.plan.ready()? {
            let id = file.id;
            if self.publish(file, report).await? {
                self.plan.forget(id)?;
            }
        }
        Ok(())
    }

    async fn publish(&mut self, file: FileState, report: &mut RestoreReport) -> Result<bool> {
        let paths = content(self.files, file.id)?;
        let hash = &paths.first().context("missing content")?.hash;
        let mut output = Stages {
            context: self.context,
            files: self.files,
            plan: &self.plan,
            open: &mut self.open,
        };
        let Some((staged, from)) = output.open(&file, paths, report, true)? else {
            return Ok(false);
        };
        self.plan.take_seed(file.id)?;
        let (handle, key, hash_to_check, size) = (
            staged.file(),
            self.context.naming_key.clone(),
            *hash,
            file.size,
        );
        let checked =
            tokio::task::spawn_blocking(move || check_content(&handle, size, &hash_to_check, &key))
                .await?;
        let paths = paths.get(from..).context("missing staged file path")?;
        if paths.len() > 1 {
            // Leave a slot for a twin while the verified file is still open.
            self.open.make_room(1);
        }
        let outcome = match checked {
            Ok(true) => {
                restore_content(
                    self.context,
                    hash,
                    paths,
                    staged,
                    size,
                    file.unrecorded,
                    (self.plan.clone(), file.id),
                )
                .await
            }
            result => {
                let reason = result.err().map_or_else(
                    || "what is in the packs is not the content on record".to_owned(),
                    |err| format!("{err:#}"),
                );
                let reason = discarded(staged, reason).await;
                unavailable(self.context, paths, &reason, false).await
            }
        };
        merge(report, outcome);
        Ok(true)
    }

    async fn fail(
        &mut self,
        file: FileState,
        staging_failure: Option<&str>,
        report: &mut RestoreReport,
    ) -> Result<()> {
        let paths = content(self.files, file.id)?;
        let (reason, accepted_loss) = if let Some(error) = file.error {
            (error, false)
        } else {
            let (missing, accepted_loss) = self.plan.missing(file.id)?;
            let reason = match staging_failure {
                Some(failure) => format!("{missing}; {failure}"),
                None => missing,
            };
            (reason, accepted_loss)
        };
        let reason = if let Some(staged) = self.open.take(file.id) {
            self.plan.take_seed(file.id)?;
            discarded(staged, reason).await
        } else if let Err(err) =
            discard_closed(self.context, paths, file.parked.as_ref(), file.path_index)
        {
            format!("{reason} (and the temporary file could not be removed: {err:#})")
        } else {
            reason
        };
        let pending = paths
            .get(file.path_index.unwrap_or(0)..)
            .context("missing staged file path")?;
        merge(
            report,
            unavailable(self.context, pending, &reason, accepted_loss).await,
        );
        Ok(())
    }
}

/// File bodies and indirect values share one budget and reuse staged images.
#[derive(Default)]
pub(super) struct Advance {
    used: u8,
    tried: HashSet<(u64, [u8; 32])>,
    images: Vec<Arc<MetadataReplacement>>,
    exhausted: [bool; 2],
    failure: Option<String>,
}

#[derive(Clone, Copy)]
pub(super) enum ReadFor {
    Body,
    Attribute,
}

pub(super) async fn replacement(
    context: &Context<'_>,
    index: usize,
    purpose: ReadFor,
) -> Result<Option<Arc<MetadataReplacement>>> {
    let mut advance = context.advance.lock().await;
    if let Some(image) = advance.images.get(index) {
        return Ok(Some(image.clone()));
    }
    if let Some(reason) = &advance.failure {
        return Err(anyhow::anyhow!("{reason}"));
    }
    let [body, attribute] = advance.exhausted;
    let exhausted = match purpose {
        ReadFor::Body => body,
        ReadFor::Attribute => attribute,
    };
    if context.fixed_publication || exhausted || advance.used >= MAX_READER_ADVANCES {
        return Ok(None);
    }
    let image = match stage_newer(context, &mut advance).await {
        Ok(image) => image,
        Err(err) => {
            let reason = format!("cannot use a newer catalog: {err:#}");
            advance.failure = Some(reason.clone());
            return Err(anyhow::anyhow!(reason));
        }
    };
    if let Some(image) = &image {
        advance.images.push(image.clone());
    } else {
        // File planning may run after an earlier attribute lookup and may
        // see a head published in the meantime.
        let [body, attribute] = &mut advance.exhausted;
        match purpose {
            ReadFor::Body => *body = true,
            ReadFor::Attribute => *attribute = true,
        }
    }
    Ok(image)
}

async fn stage_newer(
    context: &Context<'_>,
    advance: &mut Advance,
) -> Result<Option<Arc<MetadataReplacement>>> {
    let keys = &context.identity;
    let mut candidates = Vec::new();
    for source in context.sources {
        #[cfg(test)]
        let _ =
            LIST_WATCH.try_with(|watch| watch.fetch_add(1, std::sync::atomic::Ordering::Relaxed));
        match source.store.highest().await {
            Ok(Some(head)) if head.get() > context.reader_generation => {
                let ident = context
                    .source_destinations
                    .iter()
                    .find(|dest| dest.id == source.id)
                    .and_then(|dest| dest.ident);
                if let Some(ident) = ident {
                    match read_head(&source.store, keys, ident, head).await {
                        Ok((head, _)) => candidates.push((head, source)),
                        Err(err) => tracing::debug!(destination = %source.name, error = %err,
                            "cannot authenticate newer restore catalog"),
                    }
                }
            }
            Ok(_) => {}
            Err(err) => tracing::debug!(destination = %source.name, error = %err,
                "cannot list newer restore catalog"),
        }
    }
    candidates.sort_by_key(|(head, _)| std::cmp::Reverse(head.generation));
    for (head, source) in candidates {
        let identity = (head.generation.get(), head.image_commitment);
        if advance.tried.contains(&identity) {
            continue;
        }
        let found = stage_reader_image(
            &source.store,
            keys,
            &context.private_key,
            &context.temp_dir,
            context.version,
            head,
            crate::db::sqlite::CATALOG_FORMAT,
        )
        .await;
        match found {
            Ok(image) => {
                advance.tried.insert(identity);
                advance.used += 1;
                #[cfg(test)]
                let _ = STAGE_WATCH.try_with(|watch| {
                    watch
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .push((identity.0, advance.used));
                });
                let bindings = source_bindings(context, &image.catalog.destinations()?);
                if !bindings.is_empty() {
                    return Ok(Some(Arc::new(MetadataReplacement {
                        image,
                        bindings,
                        keys: packs::PackKeys::new(x25519_dalek::PublicKey::from(
                            &context.private_key,
                        )),
                    })));
                }
                if advance.used >= MAX_READER_ADVANCES {
                    break;
                }
            }
            Err(err)
                if err.is::<ReaderScratchFailure>()
                    || err.is::<SinkFailed>()
                    || local_scratch_error(&err) =>
            {
                return Err(err);
            }
            Err(err) => {
                tracing::debug!(destination = %source.name, error = %err, "cannot stage newer restore catalog");
            }
        }
    }
    Ok(None)
}

pub(super) fn local_scratch_error(err: &anyhow::Error) -> bool {
    err.chain().any(|cause| {
        use rusqlite::ErrorCode::{CannotOpen, DiskFull, SystemIoFailure};
        matches!(cause.downcast_ref::<rusqlite::Error>(),
            Some(rusqlite::Error::SqliteFailure(error, _))
                if matches!(error.code, CannotOpen | DiskFull | SystemIoFailure))
            || matches!(
                cause.downcast_ref::<std::io::Error>().and_then(std::io::Error::get_ref),
                Some(inner) if inner.is::<ScratchFileError>()
            )
    })
}

fn source_bindings(context: &Context<'_>, current: &[Destination]) -> Vec<(i64, i64)> {
    let mut seen = HashSet::new();
    current
        .iter()
        .filter_map(|dest| {
            let old = context.source_destinations.iter().find(|old| {
                old.kind == dest.kind
                    && match old.ident {
                        Some(ident) => dest.ident == Some(ident),
                        None => old.id == dest.id && old.target == dest.target,
                    }
            })?;
            (context.sources.iter().any(|source| source.id == old.id) && seen.insert(old.id))
                .then_some((dest.id, old.id))
        })
        .collect()
}

impl Drop for Execution<'_, '_> {
    fn drop(&mut self) {
        // Stopped by a test as a kill would: the files put aside stay.
        #[cfg(test)]
        if self.context.output.killed() {
            return;
        }
        // Cleanup also runs when a plan read fails or the restore is cancelled.
        let mut cursor = -1;
        while let Ok(Some(file)) = self.plan.parked(cursor) {
            cursor = file.id;
            if self.open.take(file.id).is_some() {
                continue;
            }
            if let Ok(paths) = content(self.files, file.id)
                && let Err(err) =
                    discard_closed(self.context, paths, file.parked.as_ref(), file.path_index)
                && let Some(entry) = file.path_index.and_then(|index| paths.get(index))
            {
                self.context
                    .output
                    .note_left_behind(&entry.path, format!("{err:#}"));
            }
        }
    }
}

fn discard_closed(
    context: &Context<'_>,
    paths: &[RestoreEntry],
    parked: Option<&super::output::Parked>,
    index: Option<usize>,
) -> Result<()> {
    if let Some(parked) = parked {
        let entry = index
            .and_then(|index| paths.get(index))
            .context("missing staged file path")?;
        context
            .output
            .discard_parked(&place_of(context, &entry.path)?, parked)?;
    }
    Ok(())
}

struct Stages<'a, 'b> {
    context: &'a Context<'b>,
    files: &'a [RestoreEntry],
    plan: &'a Plan,
    open: &'a mut FileCache,
}

impl Stages<'_, '_> {
    fn write(
        &mut self,
        chunk: i64,
        bytes: &[u8],
        unrecorded: bool,
        report: &mut RestoreReport,
    ) -> Result<()> {
        let mut cursor = (-1, -1);
        let hole = bytes.iter().all(|byte| *byte == 0);
        while let Some(occurrence) = self.plan.occurrence(chunk, cursor)? {
            let file = occurrence.file;
            cursor = (file, occurrence.seq);
            let result = self.write_one(file, occurrence.offset, bytes, hole, report);
            match result {
                Ok(true) => {
                    self.plan.wrote(&occurrence, unrecorded, hole)?;
                    if let Some(progress) = self.context.progress {
                        progress.advance(0, bytes.len() as u64);
                    }
                }
                Ok(false) => {}
                Err(err) => self
                    .plan
                    .file_error(file, &format!("cannot write it: {err:#}"))?,
            }
        }
        Ok(())
    }

    fn write_one(
        &mut self,
        id: i64,
        offset: u64,
        bytes: &[u8],
        hole: bool,
        report: &mut RestoreReport,
    ) -> Result<bool> {
        let staged = if let Some(staged) = self.open.take(id) {
            staged
        } else {
            let file = self.plan.file(id)?;
            let paths = content(self.files, file.id)?;
            let Some((staged, _)) = self.open(&file, paths, report, false)? else {
                return Ok(false);
            };
            staged
        };
        if !hole && let Err(err) = staged.file().write_all_at(bytes, offset) {
            return self.retry_write(id, staged, (offset, bytes), &err, report);
        }
        self.open.put(id, staged);
        Ok(true)
    }

    // A write failure at one path need not prevent a twin on another volume
    // from using the chunks already fetched.
    fn retry_write(
        &mut self,
        id: i64,
        staged: Staged,
        (offset, bytes): (u64, &[u8]),
        error: &std::io::Error,
        report: &mut RestoreReport,
    ) -> Result<bool> {
        let file = self.plan.file(id)?;
        let paths = content(self.files, id)?;
        let index = file.path_index.context("missing staged file path")?;
        let entry = paths.get(index).context("missing staged file path")?;
        let original = staged.file();
        self.open.make_room(1);
        let next = self.create(&file, paths, index + 1, report, |to| {
            copy_extents(self.plan, id, &original, to)?;
            to.write_all_at(bytes, offset)?;
            Ok(())
        });
        drop(original);
        let parked = staged.parked();
        let reason = match staged.discard() {
            Ok(()) => format!("cannot write it: {error}"),
            Err(left) => format!("cannot write it: {error} (and {left:#})"),
        };
        report.failed.push((entry.path.clone(), reason));
        self.plan.release_identities(&parked)?;
        let Some((staged, _)) = next? else {
            return Ok(false);
        };
        self.open.put(id, staged);
        Ok(true)
    }

    fn open(
        &mut self,
        file: &FileState,
        paths: &[RestoreEntry],
        report: &mut RestoreReport,
        finalizing: bool,
    ) -> Result<Option<(Staged, usize)>> {
        let cached = self.open.take(file.id);
        if let Some(parked) = &file.parked {
            let index = file.path_index.context("missing staged file path")?;
            let entry = paths.get(index).context("missing staged file path")?;
            self.open.make_room(0);
            let staged = place_of(self.context, &entry.path).and_then(|names| {
                if cached.is_some() {
                    if finalizing {
                        self.context.output.check_parked_place(&names, parked)?;
                    }
                    Ok(None)
                } else {
                    self.context.output.reopen(&names, parked).map(Some)
                }
            });
            return match staged {
                Ok(reopened) => Ok(cached.or(reopened).map(|staged| (staged, index))),
                Err(err) => {
                    let cleanup = if let Some(staged) = cached {
                        staged.discard()
                    } else {
                        discard_closed(self.context, paths, Some(parked), Some(index))
                    };
                    let mut reason = format!("cannot reopen its staged file: {err:#}");
                    if let Err(left) = cleanup {
                        use std::fmt::Write as _;
                        let _ = write!(
                            reason,
                            " (and the temporary file could not be removed: {left:#})"
                        );
                    }
                    report.failed.push((entry.path.clone(), reason));
                    self.plan.release_identities(parked)?;
                    if index + 1 < paths.len() {
                        self.plan.lost_seed(file.id, index + 1)?;
                    } else {
                        self.plan.skip(file.id, paths.len())?;
                    }
                    Ok(None)
                }
            };
        }
        self.open.make_room(0);
        self.create(
            file,
            paths,
            file.path_index.unwrap_or(0),
            report,
            |_| Ok(()),
        )
    }

    fn create(
        &self,
        file: &FileState,
        paths: &[RestoreEntry],
        start: usize,
        report: &mut RestoreReport,
        mut initialize: impl FnMut(&File) -> Result<()>,
    ) -> Result<Option<(Staged, usize)>> {
        for (index, RestoreEntry { path, .. }) in paths.iter().enumerate().skip(start) {
            let stage = place_of(self.context, path)
                .and_then(|names| self.context.output.stage_parkable(&names));
            match stage {
                Ok(Stage::At(staged)) => {
                    let handle = staged.file();
                    let initialized = handle
                        .set_len(file.size)
                        .context("cannot set its length")
                        .and_then(|()| initialize(&handle));
                    if let Err(err) = initialized {
                        report.failed.push((path.clone(), format!("{err:#}")));
                        continue;
                    }
                    let parked = staged.parked();
                    self.plan.seed(file.id, index, &parked)?;
                    self.context.output.staged_in_plan(&parked);
                    return Ok(Some((staged, index)));
                }
                Ok(Stage::Exists) => report.existing.push(path.clone()),
                Err(err) => report.failed.push((path.clone(), format!("{err:#}"))),
            }
        }
        self.plan.skip(file.id, paths.len())?;
        Ok(None)
    }
}

fn content(files: &[RestoreEntry], id: i64) -> Result<&[RestoreEntry]> {
    let files = files
        .get(usize::try_from(id)?..)
        .context("unknown file in restore plan")?;
    let first = files.first().context("missing content")?;
    let end = files.partition_point(|file| file.hash == first.hash);
    files.get(..end).context("missing content group")
}
