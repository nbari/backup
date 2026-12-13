//! Fill output files in pack order, keeping only a bounded number open.

use super::{
    ContentOutcome, Context, RestoreReport, Stage, Staged, check_content, copy_extents, discarded,
    packs, place_of,
    plan::{FileState, PLAN_FILE, Plan},
    restore_content, unavailable,
};
use crate::{
    db::sqlite::{RestoreEntry, SqliteCatalog},
    storage::spool::{FALLBACK_PREFIX, Scratch},
    utils::format::escaped_path,
};
use anyhow::{Context as _, Result, ensure};
use rustix::{
    fd::OwnedFd,
    fs::{AtFlags, Dir, FileType, Mode, OFlags, fstat, open, openat, statat, unlinkat},
};
use std::{
    collections::VecDeque,
    ffi::{CStr, OsStr},
    fs::{self, File, Permissions},
    io,
    os::unix::{
        ffi::OsStrExt,
        fs::{FileExt, PermissionsExt},
    },
    path::{Path, PathBuf},
    sync::Arc,
};

/// Each open stage holds its file and the directories needed to publish it.
pub(super) const STAGED_FILE_BUDGET: usize = 16;

/// The prefix of a restore's private work directory.
pub(in crate::engine) const SCRATCH_PREFIX: &str = ".backup-restore-";

pub(in crate::engine) fn is_scratch_name(name: &[u8]) -> bool {
    name.strip_prefix(SCRATCH_PREFIX.as_bytes())
        .is_some_and(|suffix| !suffix.is_empty())
}

pub(super) fn existing_scratch(base: &Path, mut warn: impl FnMut(String)) -> Vec<PathBuf> {
    let mut paths = Vec::new();
    let mut listing_error = |err: io::Error| {
        warn(format!(
            "Cannot list existing restore scratch in {}: {err}",
            escaped_path(base)
        ));
    };
    match fs::read_dir(base) {
        Ok(entries) => {
            for entry in entries {
                match entry {
                    Ok(entry) if is_scratch_name(entry.file_name().as_encoded_bytes()) => {
                        paths.push(entry.path());
                    }
                    Ok(_) => {}
                    Err(err) => listing_error(err),
                }
            }
        }
        Err(err) => listing_error(err),
    }
    paths.sort_unstable();
    paths
}

pub(super) struct ScratchDirectory {
    path: PathBuf,
    base: OwnedFd,
    directory: OwnedFd,
    plan_file: Option<OwnedFd>,
    pub(super) reader_still_running: bool,
}

impl ScratchDirectory {
    pub(super) fn path(&self) -> &Path {
        &self.path
    }

    fn create_plan_file(&mut self) -> Result<()> {
        self.check_name()?;
        let flags = OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC;
        self.plan_file = Some(openat(
            &self.directory,
            PLAN_FILE,
            flags,
            Mode::RUSR | Mode::WUSR,
        )?);
        Ok(())
    }

    fn make_plan(&mut self, catalog: &SqliteCatalog) -> Result<Plan> {
        self.create_plan_file()?;
        Plan::open(catalog, self.path())
    }

    fn check_name(&self) -> Result<&OsStr> {
        let name = self.path.file_name().context("scratch name is missing")?;
        let held = fstat(&self.directory)?;
        let named = statat(&self.base, name, AtFlags::SYMLINK_NOFOLLOW)
            .context("scratch name could not be checked")?;
        ensure!(
            (held.st_dev, held.st_ino) == (named.st_dev, named.st_ino),
            "scratch name no longer names the directory made by this restore"
        );
        Ok(name)
    }

    fn check_new(&self) -> Result<()> {
        self.check_name()?;
        let stat = fstat(&self.directory)?;
        ensure!(
            stat.st_uid == rustix::process::geteuid().as_raw()
                && !Mode::from_raw_mode(stat.st_mode).intersects(Mode::RWXG | Mode::RWXO),
            "new scratch directory is not private"
        );
        // A writer of the base can substitute another empty private
        // directory between creation and opening. Reject an occupied one.
        for entry in Dir::read_from(&self.directory)? {
            ensure!(
                matches!(entry?.file_name().to_bytes(), b"." | b".."),
                "new scratch directory is already occupied"
            );
        }
        Ok(())
    }

    pub(super) fn close(&self) -> Result<()> {
        ensure!(
            !self.reader_still_running,
            "a prefetch reader is still running"
        );
        self.check_name()?;
        let mut entries = Dir::read_from(&self.directory)?;
        // Check every entry before removing any, so unexpected files are left in place.
        for entry in &mut entries {
            let entry = entry?;
            let name = entry.file_name();
            if matches!(name.to_bytes(), b"." | b"..") {
                continue;
            }
            self.check_file(name)?;
        }
        entries.rewind();
        for entry in entries {
            let entry = entry?;
            let name = entry.file_name();
            if matches!(name.to_bytes(), b"." | b"..") {
                continue;
            }
            self.check_file(name)?;
            unlinkat(&self.directory, name, AtFlags::empty())?;
        }
        // Someone who can write to the base can substitute an empty directory at
        // this name between the final check and the removal.
        let name = self.check_name()?;
        unlinkat(&self.base, name, AtFlags::REMOVEDIR)?;
        Ok(())
    }

    fn check_file(&self, name: &CStr) -> Result<()> {
        let stat = statat(&self.directory, name, AtFlags::SYMLINK_NOFOLLOW)?;
        ensure!(
            FileType::from_raw_mode(stat.st_mode) == FileType::RegularFile
                && self.is_scratch_file(name.to_bytes(), &stat)?,
            "unexpected entry in restore scratch: {}",
            escaped_path(Path::new(OsStr::from_bytes(name.to_bytes())))
        );
        Ok(())
    }

    fn is_scratch_file(&self, name: &[u8], stat: &rustix::fs::Stat) -> Result<bool> {
        if name.starts_with(FALLBACK_PREFIX.as_bytes()) {
            return Ok(true);
        }
        let Some(plan_file) = &self.plan_file else {
            return Ok(false);
        };
        Ok(match name.strip_prefix(PLAN_FILE.as_bytes()) {
            Some(b"") => {
                let held = fstat(plan_file)?;
                (held.st_dev, held.st_ino) == (stat.st_dev, stat.st_ino)
            }
            Some(b"-journal" | b"-wal" | b"-shm") => true,
            _ => false,
        })
    }
}

pub(super) fn scratch(base: &Path) -> Result<(ScratchDirectory, Scratch)> {
    prepare_scratch(base, |path| Scratch::ready(path))
}

fn prepare_scratch(
    base: &Path,
    probe: impl FnOnce(&Path) -> io::Result<Scratch>,
) -> Result<(ScratchDirectory, Scratch)> {
    let prepare = || -> Result<_> {
        let flags = OFlags::DIRECTORY | OFlags::CLOEXEC;
        let parent = open(
            base,
            flags | crate::engine::walk::search_only(),
            Mode::empty(),
        )?;
        let path = tempfile::Builder::new()
            .prefix(SCRATCH_PREFIX)
            .permissions(Permissions::from_mode(0o700))
            .disable_cleanup(true)
            .tempdir_in(base)?
            .keep();
        let name = path.file_name().context("scratch name is missing")?;
        let directory = openat(
            &parent,
            name,
            flags | OFlags::RDONLY | OFlags::NOFOLLOW,
            Mode::empty(),
        )
        .with_context(|| format!("restore scratch left in place at {}", escaped_path(&path)))?;
        let directory = ScratchDirectory {
            path,
            base: parent,
            directory,
            plan_file: None,
            reader_still_running: false,
        };
        directory.check_new().with_context(|| {
            format!(
                "restore scratch left in place at {}",
                escaped_path(directory.path())
            )
        })?;
        match probe(directory.path()) {
            Ok(scratch) => Ok((directory, scratch)),
            Err(err) => match directory.close() {
                Ok(()) => Err(err.into()),
                Err(cleanup) => Err(anyhow::Error::from(err).context(format!(
                    "cannot remove restore scratch {}: {cleanup:#}",
                    escaped_path(directory.path())
                ))),
            },
        }
    };
    prepare().with_context(|| format!("cannot prepare restore scratch in {}", escaped_path(base)))
}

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
    let plan = Arc::new(directory.make_plan(&context.catalog)?);
    context.output.register_plan(&plan);
    let mut index = 0;
    for names in files.chunk_by(|a, b| a.hash == b.hash) {
        if let Some(entry) = names.first() {
            if names.iter().any(|name| {
                matches!(
                    place_of(context, &name.path).and_then(|names| context.output.is_taken(&names)),
                    Ok(false)
                )
            }) {
                plan.add(i64::try_from(index)?, entry.hash)?;
            } else {
                merge(
                    report,
                    unavailable(context, names, "no file could take this content").await,
                );
            }
        }
        index += names.len();
    }
    plan.build()?;
    let mut execution = Execution {
        context,
        files: &files,
        plan,
        open: FileCache::default(),
    };
    execution.run(directory, scratch, report).await
}

fn merge(report: &mut RestoreReport, outcome: ContentOutcome) {
    report.restored += outcome.restored;
    report.linked += outcome.linked;
    report.bytes += outcome.bytes;
    report.not_owned.extend(outcome.not_owned);
    report.wider.extend(outcome.wider);
    report.existing.extend(outcome.existing);
    report.failed.extend(outcome.failed);
    report.unrecorded += usize::from(outcome.unrecorded);
}

struct Execution<'a, 'b> {
    context: &'a Context<'b>,
    files: &'a [RestoreEntry],
    plan: Arc<Plan>,
    open: FileCache,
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
            let mut next = plan.next_pack()?;
            while let Some(pack) = next {
                next = plan.next_pack()?;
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
            }
            if !plan.retry_lost_seeds()? {
                break;
            }
        }
        while let Some(file) = self.plan.pending()? {
            let id = file.id;
            self.fail(file, report).await?;
            self.plan.forget(id)?;
        }
        Ok(())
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
                unavailable(self.context, paths, &reason).await
            }
        };
        merge(report, outcome);
        Ok(true)
    }

    async fn fail(&mut self, file: FileState, report: &mut RestoreReport) -> Result<()> {
        let paths = content(self.files, file.id)?;
        let reason = if let Some(error) = file.error {
            error
        } else {
            self.plan.missing(file.id)?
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
        merge(report, unavailable(self.context, pending, &reason).await);
        Ok(())
    }
}

impl Drop for Execution<'_, '_> {
    fn drop(&mut self) {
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
                Ok(true) => self.plan.wrote(&occurrence, unrecorded, hole)?,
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scratch_is_private_and_existing_entries_are_left_alone() -> Result<()> {
        let base = tempfile::tempdir()?;
        let (stale, _) = scratch(base.path())?;
        let stale = stale.path().to_path_buf();
        fs::write(stale.join("plan.sqlite"), b"stale")?;
        let foreign = base.path().join(format!("{SCRATCH_PREFIX}foreign"));
        fs::write(&foreign, b"other data")?;
        let (live, _) = scratch(base.path())?;
        fs::create_dir(base.path().join(SCRATCH_PREFIX))?;

        let mut paths = vec![foreign.clone(), live.path().to_path_buf(), stale.clone()];
        paths.sort_unstable();
        assert_eq!(existing_scratch(base.path(), |_| {}), paths);
        let (mut next, _) = scratch(base.path())?;
        assert_eq!(
            fs::metadata(next.path())?.permissions().mode() & 0o777,
            0o700
        );
        let next_path = next.path().to_path_buf();
        next.create_plan_file()?;
        for name in [
            "plan.sqlite-journal",
            "plan.sqlite-wal",
            "plan.sqlite-shm",
            ".backup-spool.left",
        ] {
            fs::write(next_path.join(name), b"data")?;
        }
        next.close()?;
        assert!(!next_path.exists());
        assert_eq!(fs::read(stale.join("plan.sqlite"))?, b"stale");
        assert_eq!(fs::read(foreign)?, b"other data");
        assert!(live.path().is_dir());
        Ok(())
    }

    #[test]
    fn unexpected_scratch_entries_are_left_in_place() -> Result<()> {
        let base = tempfile::tempdir()?;
        let (mut directory, _) = scratch(base.path())?;
        directory.create_plan_file()?;
        let plan = directory.path().join("plan.sqlite");
        fs::write(&plan, b"plan")?;
        let target = base.path().join("target");
        fs::write(&target, b"other data")?;
        let link = directory.path().join(format!("{FALLBACK_PREFIX}link"));
        std::os::unix::fs::symlink(&target, &link)?;
        assert!(directory.close().is_err());
        assert_eq!(fs::read_link(link)?, target);
        assert_eq!(fs::read(target)?, b"other data");
        assert_eq!(fs::read(plan)?, b"plan");
        Ok(())
    }

    #[test]
    fn a_probe_runs_inside_private_scratch_and_failure_cleans_it_up() -> Result<()> {
        let base = tempfile::tempdir()?;
        let mut probed = None;
        let result = prepare_scratch(base.path(), |path| {
            probed = Some(path.to_path_buf());
            Scratch::ready(path)?;
            Err(io::Error::other("probe failed"))
        });
        let path = probed.context("scratch was never probed")?;
        assert_eq!(path.parent(), Some(base.path()));
        assert!(
            path.file_name()
                .is_some_and(|name| is_scratch_name(name.as_encoded_bytes()))
        );
        assert!(result.is_err_and(|err| format!("{err:#}").contains("probe failed")));
        assert_eq!(fs::read_dir(base.path())?.count(), 0);
        Ok(())
    }

    #[test]
    fn a_plan_that_blocked_creation_is_left_in_place() -> Result<()> {
        let base = tempfile::tempdir()?;
        let (mut directory, _) = scratch(base.path())?;
        let path = directory.path().join(PLAN_FILE);
        fs::write(&path, b"foreign plan")?;
        assert!(directory.create_plan_file().is_err());
        assert!(directory.close().is_err());
        assert_eq!(fs::read(path)?, b"foreign plan");
        Ok(())
    }

    #[test]
    fn a_replacement_for_the_plan_is_left_in_place() -> Result<()> {
        let base = tempfile::tempdir()?;
        let (mut directory, _) = scratch(base.path())?;
        directory.create_plan_file()?;
        let path = directory.path().join(PLAN_FILE);
        fs::remove_file(&path)?;
        fs::write(&path, b"replacement")?;
        assert!(directory.close().is_err());
        assert_eq!(fs::read(path)?, b"replacement");
        Ok(())
    }
}
