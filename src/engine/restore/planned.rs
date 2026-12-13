//! Fill output files in pack order, keeping only a bounded number open.

use super::{
    ContentOutcome, Context, RestoreReport, Stage, Staged, check_content, copy_extents, discarded,
    packs, place_of,
    plan::{FileState, Plan},
    restore_content, unavailable,
};
use crate::{db::sqlite::RestoreEntry, storage::spool::Scratch, utils::format::escaped_path};
use anyhow::{Context as _, Result, ensure};
use rustix::{
    fd::OwnedFd,
    fs::{FlockOperation, Mode, OFlags, flock, fstat, open, openat},
    io::Errno,
};
use std::{
    collections::VecDeque,
    fs::{self, DirBuilder, File, Permissions},
    os::unix::fs::{DirBuilderExt, FileExt, PermissionsExt},
    path::{Path, PathBuf},
    sync::Arc,
};

/// Each open stage holds its file and the directories needed to publish it.
pub(super) const STAGED_FILE_BUDGET: usize = 16;

/// The name of the directory that holds restore work at its temporary base.
pub(super) const SCRATCH_ROOT: &str = ".backup-restore";

/// Where restore keeps its private work directories at this temporary base.
pub(in crate::engine) fn scratch_root(base: &Path) -> PathBuf {
    base.join(SCRATCH_ROOT)
}

const WORK_PREFIX: &str = "work-";
const WORK_SUFFIX_LEN: usize = 16;
const OPEN_DIRECTORY: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);

pub(super) struct WorkDirectory {
    directory: tempfile::TempDir,
    _lock: OwnedFd,
}

impl WorkDirectory {
    pub fn path(&self) -> &Path {
        self.directory.path()
    }

    pub fn close(self) -> std::io::Result<()> {
        self.directory.close()
    }
}

pub(super) fn prepare_scratch(
    base: &Path,
    needed: bool,
) -> Result<Option<(WorkDirectory, Scratch)>> {
    let root = scratch_root(base);
    prepare_at(&root, needed)
        .with_context(|| format!("cannot prepare restore scratch in {}", escaped_path(&root)))
}

fn prepare_at(root: &Path, needed: bool) -> Result<Option<(WorkDirectory, Scratch)>> {
    if needed {
        match DirBuilder::new().mode(0o700).create(root) {
            Ok(()) => {}
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(err) => return Err(err.into()),
        }
    }
    let parent = match open(root, OPEN_DIRECTORY, Mode::empty()) {
        Ok(parent) => parent,
        Err(Errno::NOENT) if !needed => return Ok(None),
        Err(err) => return Err(err.into()),
    };
    let stat = fstat(&parent)?;
    ensure!(
        stat.st_uid == rustix::process::geteuid().as_raw()
            && !Mode::from_raw_mode(stat.st_mode).intersects(Mode::RWXG | Mode::RWXO),
        "the scratch directory must be private to its owner"
    );

    // A new directory is locked before another restore can look for stale work.
    flock(&parent, FlockOperation::LockExclusive)?;
    sweep(root, &parent)?;
    if !needed {
        return Ok(None);
    }

    let directory = tempfile::Builder::new()
        .prefix(WORK_PREFIX)
        .rand_bytes(WORK_SUFFIX_LEN)
        .permissions(Permissions::from_mode(0o700))
        .tempdir_in(root)?;
    let lock = open(directory.path(), OPEN_DIRECTORY, Mode::empty())?;
    flock(&lock, FlockOperation::LockExclusive)?;
    let scratch = Scratch::ready(directory.path())?;
    Ok(Some((
        WorkDirectory {
            directory,
            _lock: lock,
        },
        scratch,
    )))
}

fn sweep(root: &Path, parent: &OwnedFd) -> Result<()> {
    for entry in fs::read_dir(root)? {
        let entry = entry?;
        if !entry
            .file_name()
            .as_encoded_bytes()
            .strip_prefix(WORK_PREFIX.as_bytes())
            .is_some_and(|suffix| {
                suffix.len() == WORK_SUFFIX_LEN && suffix.iter().all(u8::is_ascii_alphanumeric)
            })
        {
            continue;
        }
        let child = match openat(parent, entry.file_name(), OPEN_DIRECTORY, Mode::empty()) {
            Ok(child) => child,
            Err(Errno::NOENT | Errno::NOTDIR | Errno::LOOP) => continue,
            Err(err) => return Err(err.into()),
        };
        match flock(&child, FlockOperation::NonBlockingLockExclusive) {
            Ok(()) => {
                let path = entry.path();
                if let Err(err) = fs::remove_dir_all(&path)
                    && err.kind() != std::io::ErrorKind::NotFound
                {
                    return Err(err).with_context(|| {
                        format!(
                            "cannot remove stale restore scratch {}",
                            escaped_path(&path)
                        )
                    });
                }
            }
            Err(Errno::WOULDBLOCK) => {}
            Err(err) => return Err(err.into()),
        }
    }
    Ok(())
}

#[cfg(test)]
pub(super) fn scratch(base: &Path) -> Result<(WorkDirectory, Scratch)> {
    prepare_scratch(base, true)?.context("no restore scratch was created")
}

pub(super) async fn restore_files(
    context: &Context<'_>,
    mut files: Vec<RestoreEntry>,
    directory: &Path,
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
    let plan = Arc::new(Plan::new(&context.catalog, directory)?);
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
    execution.run(scratch, report).await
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
    async fn run(&mut self, scratch: &Scratch, report: &mut RestoreReport) -> Result<()> {
        let plan = self.plan.clone();
        let mut reads = packs::Reads::new(self.context, &plan, scratch);
        loop {
            self.publish_ready(report).await?;
            let mut next = plan.next_pack()?;
            while let Some(pack) = next {
                next = plan.next_pack()?;
                let mut output = Stages {
                    context: self.context,
                    files: self.files,
                    plan: &plan,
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
    fn the_next_restore_sweeps_only_unlocked_scratch() -> Result<()> {
        let base = tempfile::tempdir()?;
        let (stale, _) = scratch(base.path())?;
        let (held, _) = scratch(base.path())?;
        let WorkDirectory {
            directory,
            _lock: lock,
        } = stale;
        let stale_path = directory.keep();
        drop(lock);
        fs::write(stale_path.join("plan.sqlite"), b"stale")?;
        fs::write(held.path().join("plan.sqlite"), b"held")?;

        let (next, _) = scratch(base.path())?;
        assert!(!stale_path.exists());
        assert_eq!(fs::read(held.path().join("plan.sqlite"))?, b"held");
        next.close()?;
        held.close()?;
        assert_eq!(fs::read_dir(base.path().join(SCRATCH_ROOT))?.count(), 0);
        Ok(())
    }
}
