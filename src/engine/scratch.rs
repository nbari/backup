//! Private directories for the databases and spools of a command.

use crate::{
    db::sqlite::{PackWork, SqliteCatalog},
    storage::spool::Scratch,
    utils::format::escaped_path,
};
use anyhow::{Context, Result, ensure};
use rustix::{
    fd::OwnedFd,
    fs::{AtFlags, Dir, FileType, Mode, OFlags, fstat, mkdirat, open, openat, statat, unlinkat},
    io::Errno,
};
use std::{
    ffi::{CStr, CString, OsStr},
    fs, io,
    os::unix::{ffi::OsStrExt, fs::MetadataExt},
    path::{Path, PathBuf},
    sync::{Mutex, PoisonError},
};

/// The prefix of a private work directory.
pub(super) const SCRATCH_PREFIX: &str = ".backup-scratch-";
pub(super) const PRUNE_JOURNAL_PREFIX: &str = ".backup-scratch-prune-";

pub(super) fn is_scratch_name(name: &[u8]) -> bool {
    name.strip_prefix(SCRATCH_PREFIX.as_bytes())
        .is_some_and(|suffix| !suffix.is_empty())
}

fn is_prune_journal(name: &[u8]) -> bool {
    name.strip_prefix(PRUNE_JOURNAL_PREFIX.as_bytes())
        .and_then(|name| std::str::from_utf8(name).ok())
        .is_some_and(|name| super::create::check_name(name).is_ok())
}

/// The directories in `base` whose names have the scratch prefix: what
/// looks like the scratch of a backup command (stopped, or still at work).
/// A file or a link of such a name is no scratch (scratch is always a
/// directory) and is not counted; the entry's own type is used, so a link
/// is not followed. What cannot be listed or told is given to `warn`.
pub(super) fn existing_scratch(base: &Path, mut warn: impl FnMut(String)) -> Vec<PathBuf> {
    let mut paths = Vec::new();
    let mut listing_error = |err: io::Error| {
        warn(format!(
            "Cannot list existing scratch in {}: {err}",
            escaped_path(base)
        ));
    };
    match fs::read_dir(base) {
        Ok(entries) => {
            for entry in entries {
                match entry {
                    Ok(entry) if is_scratch_name(entry.file_name().as_encoded_bytes()) => {
                        match entry.file_type() {
                            Ok(kind) if kind.is_dir() => paths.push(entry.path()),
                            Ok(_) => {}
                            Err(err) => listing_error(err),
                        }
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

/// Only the configuration directory reserves canary journal names.
/// An explicit temporary base can be another spelling of that directory.
pub(super) fn temporary_directories(
    config: &Path,
    base: &Path,
    warn: impl FnMut(String),
) -> Vec<PathBuf> {
    let mut paths = existing_scratch(base, warn);
    if base == config
        || matches!((fs::metadata(base), fs::metadata(config)), (Ok(a), Ok(b))
            if (a.dev(), a.ino()) == (b.dev(), b.ino()))
    {
        paths.retain(|path| {
            !path
                .file_name()
                .is_some_and(|name| is_prune_journal(name.as_bytes()))
        });
    }
    paths
}

pub(crate) const ROLLBACK_PREFIX: &str = ".backup-scratch-rollback-";

pub(crate) fn rollback_remnants(base: &Path, warn: impl FnMut(String)) -> Option<String> {
    let mut paths = existing_scratch(base, warn);
    paths.retain(|p| {
        p.file_name()
            .is_some_and(|n| n.as_bytes().starts_with(ROLLBACK_PREFIX.as_bytes()))
    });
    left_behind(&paths)
}

pub(super) fn existing_warnings(config: &Path, base: &Path) -> Vec<String> {
    let mut warnings = Vec::new();
    let paths = temporary_directories(config, base, |warning| warnings.push(warning));
    warnings.extend(left_behind(&paths));
    warnings
}

/// What a command tells, once, of the directories `paths` that it found in
/// its temporary base with the scratch prefix: they look like the scratch
/// of a backup command, and what to do with them. A command never removes
/// them itself, as one that is still running may be using its own.
#[must_use]
pub(crate) fn left_behind(paths: &[PathBuf]) -> Option<String> {
    if paths.is_empty() {
        return None;
    }
    let mut told = format!(
        "Found {} temporary director{} like those of a backup command; this command goes on \
         without them. Only the name tells them, and one may belong to a backup command still at \
         work: remove one once you know it is a backup command's scratch and no `backup` \
         command is running:",
        paths.len(),
        if paths.len() == 1 {
            "y that looks"
        } else {
            "ies that look"
        }
    );
    for path in paths {
        told.push_str("\n  ");
        told.push_str(&escaped_path(path));
    }
    Some(told)
}

pub(super) struct ScratchDirectory {
    path: PathBuf,
    base: OwnedFd,
    directory: OwnedFd,
    databases: Vec<(&'static str, OwnedFd)>,
    pub(super) reader_still_running: bool,
    pub(super) remove_on_drop: bool,
}

impl ScratchDirectory {
    pub(super) fn path(&self) -> &Path {
        &self.path
    }

    pub(super) fn create_database_file(&mut self, name: &'static str) -> Result<()> {
        self.check_name()?;
        let flags = OFlags::RDWR | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC;
        let file = openat(&self.directory, name, flags, Mode::RUSR | Mode::WUSR)?;
        self.databases.push((name, file));
        Ok(())
    }

    pub(super) fn database_file(&self) -> Result<fs::File> {
        self.check_name()?;
        let [(name, file)] = self.databases.as_slice() else {
            anyhow::bail!("expected one scratch database");
        };
        self.check_file(CString::new(*name)?.as_c_str())?;
        Ok(file.try_clone()?.into())
    }

    pub(super) fn identity(&self) -> Result<(u64, u64)> {
        Ok(crate::engine::walk::directory_identity(&fstat(
            &self.directory,
        )?))
    }

    /// Unlink the database and tell whether its last name is gone.
    pub(super) fn unlink_database_file(&mut self, name: &str) -> Result<bool> {
        self.check_name()?;
        self.check_entries(&mut Dir::read_from(&self.directory)?)?;
        self.check_file(CString::new(name)?.as_c_str())?;
        unlinkat(&self.directory, name, AtFlags::empty())?;
        let index = self
            .databases
            .iter()
            .position(|(database, _)| *database == name)
            .context("scratch database is missing")?;
        let (_, file) = self.databases.swap_remove(index);
        Ok(fstat(&file)?.st_nlink == 0)
    }

    /// An open database can keep a hidden name until its last descriptor closes.
    pub(super) fn try_remove_unlinked(&self, last_name_gone: bool) -> Result<bool> {
        let name = self.check_name()?;
        match unlinkat(&self.base, name, AtFlags::REMOVEDIR) {
            Ok(()) => Ok(true),
            Err(Errno::NOTEMPTY | Errno::EXIST) => Ok(false),
            Err(Errno::BUSY) if !last_name_gone => Ok(false),
            Err(err) => Err(err.into()),
        }
    }

    fn check_name(&self) -> Result<&OsStr> {
        let name = self.path.file_name().context("scratch name is missing")?;
        let held = fstat(&self.directory)?;
        let named = statat(&self.base, name, AtFlags::SYMLINK_NOFOLLOW)
            .context("scratch name could not be checked")?;
        ensure!(
            (held.st_dev, held.st_ino) == (named.st_dev, named.st_ino),
            "scratch name no longer names the directory made by this command"
        );
        Ok(name)
    }

    fn check_new(&self) -> Result<()> {
        self.check_name()?;
        let stat = fstat(&self.directory)?;
        ensure!(
            stat.st_uid == rustix::process::geteuid().as_raw()
                && Mode::from_raw_mode(stat.st_mode) & (Mode::RWXU | Mode::RWXG | Mode::RWXO)
                    == Mode::RWXU,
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

    /// Sync removal of this scratch name when it was inside the restore output.
    pub(super) fn sync_parent(&self) -> Result<()> {
        let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC;
        let result = match openat(&self.base, ".", flags, Mode::empty()) {
            Ok(parent) => crate::utils::durability::sync_directory(parent),
            Err(Errno::ACCESS | Errno::PERM) => Ok(()),
            Err(err) => Err(err),
        };
        result.with_context(|| {
            let parent = self.path.parent().unwrap_or(&self.path);
            format!("Cannot sync directory {}", escaped_path(parent))
        })
    }

    pub(super) fn close(&self) -> Result<()> {
        ensure!(
            !self.reader_still_running,
            "a prefetch reader is still running"
        );
        self.check_name()?;
        let mut entries = Dir::read_from(&self.directory)?;
        // Check every entry before removing any, so unexpected files are left in place.
        self.check_entries(&mut entries)?;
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

    fn check_entries(&self, entries: &mut Dir) -> Result<()> {
        for entry in entries {
            let entry = entry?;
            let name = entry.file_name();
            if !matches!(name.to_bytes(), b"." | b"..") {
                self.check_file(name)?;
            }
        }
        Ok(())
    }

    fn check_file(&self, name: &CStr) -> Result<()> {
        let stat = statat(&self.directory, name, AtFlags::SYMLINK_NOFOLLOW)?;
        ensure!(
            FileType::from_raw_mode(stat.st_mode) == FileType::RegularFile
                && self.is_scratch_file(name.to_bytes(), &stat)?,
            "unexpected entry in scratch: {}",
            escaped_path(Path::new(OsStr::from_bytes(name.to_bytes())))
        );
        Ok(())
    }

    fn is_scratch_file(&self, name: &[u8], stat: &rustix::fs::Stat) -> Result<bool> {
        let Some((_, file)) = self
            .databases
            .iter()
            .find(|(database, _)| name == database.as_bytes())
        else {
            return Ok(false);
        };
        let held = fstat(file)?;
        Ok((held.st_dev, held.st_ino) == (stat.st_dev, stat.st_ino))
    }
}

impl Drop for ScratchDirectory {
    fn drop(&mut self) {
        if self.remove_on_drop
            && let Err(err) = self.close()
        {
            tracing::warn!(error = %err, "cannot remove restore scratch");
        }
    }
}

pub(super) fn scratch(base: &Path) -> Result<(ScratchDirectory, Scratch)> {
    prepare_scratch(base, None, |path| Scratch::ready(path))
}

impl super::ownership::ReaderBase {
    pub(super) fn scratch(&self) -> Result<(ScratchDirectory, Scratch)> {
        prepare_scratch(&self.path, self.external.as_ref(), |path| {
            Scratch::ready(path)
        })
    }
}

/// A preview or check has only self-cleaning scratch files, no held database.
pub(crate) struct Temporary(pub(super) ScratchDirectory);

impl Temporary {
    pub(crate) fn path(&self) -> &Path {
        self.0.path()
    }
}

impl Drop for Temporary {
    fn drop(&mut self) {
        if let Err(err) = self.0.close() {
            tracing::warn!(error = %err, "cannot remove reader scratch");
        }
    }
}

fn prepare_scratch(
    base: &Path,
    checked: Option<&OwnedFd>,
    probe: impl FnOnce(&Path) -> io::Result<Scratch>,
) -> Result<(ScratchDirectory, Scratch)> {
    let prepare = || -> Result<_> {
        let flags = OFlags::DIRECTORY | OFlags::CLOEXEC;
        let parent = match checked {
            Some(parent) => parent.try_clone()?,
            None => open(
                base,
                flags | crate::engine::walk::search_only(),
                Mode::empty(),
            )?,
        };
        let name = format!("{SCRATCH_PREFIX}{:032x}", rand::random::<u128>());
        mkdirat(&parent, &name, Mode::RWXU).map_err(io::Error::from)?;
        let path = base.join(&name);
        let directory = openat(
            &parent,
            &name,
            flags | OFlags::RDONLY | OFlags::NOFOLLOW,
            Mode::empty(),
        )
        .with_context(|| format!("scratch left in place at {}", escaped_path(&path)))?;
        let directory = ScratchDirectory {
            path,
            base: parent,
            directory,
            databases: Vec::new(),
            reader_still_running: false,
            remove_on_drop: false,
        };
        directory.check_new().with_context(|| {
            format!(
                "scratch left in place at {}",
                escaped_path(directory.path())
            )
        })?;
        match probe(directory.path()) {
            Ok(scratch) => Ok((directory, scratch)),
            Err(err) => match directory.close() {
                Ok(()) => Err(err.into()),
                Err(cleanup) => Err(anyhow::Error::from(err).context(format!(
                    "cannot remove scratch {}: {cleanup:#}",
                    escaped_path(directory.path())
                ))),
            },
        }
    };
    prepare()
        .with_context(|| format!("cannot prepare scratch in {}", escaped_path(base)))
        .map_err(|err| crate::db::space::temporary(err, base))
}

const PACK_PLAN_FILE: &str = "packs.sqlite";

/// Open the work database only once a run has something to plan.
pub(super) struct PackPlan {
    base: PathBuf,
    catalog: SqliteCatalog,
    open: Mutex<Option<(PackWork, ScratchDirectory)>>,
}

impl PackPlan {
    pub(super) fn new(scratch: &Scratch, catalog: &SqliteCatalog) -> Self {
        Self {
            base: scratch.directory().to_path_buf(),
            catalog: catalog.clone(),
            open: Mutex::default(),
        }
    }

    pub(super) fn with<T>(&self, op: impl FnOnce(&PackWork) -> Result<T>) -> Result<T> {
        self.with_work(op)
            .map_err(|err| crate::db::space::temporary(err, &self.base))
    }

    fn with_work<T>(&self, op: impl FnOnce(&PackWork) -> Result<T>) -> Result<T> {
        let mut open = self.open.lock().unwrap_or_else(PoisonError::into_inner);
        if open.is_none() {
            let (mut directory, _) = scratch(&self.base)?;
            let result = (|| {
                directory.create_database_file(PACK_PLAN_FILE)?;
                self.catalog
                    .pack_work(&directory.path().canonicalize()?.join(PACK_PLAN_FILE))
            })();
            match result {
                Ok(work) => *open = Some((work, directory)),
                Err(err) => {
                    return Err(match close_work(&directory) {
                        Some(warning) => err.context(warning),
                        None => err,
                    });
                }
            }
        }
        op(&open.as_ref().context("pack plan is missing")?.0)
    }

    pub(super) fn if_open<T>(&self, op: impl FnOnce(&PackWork) -> Result<T>) -> Result<Option<T>> {
        let open = self.open.lock().unwrap_or_else(PoisonError::into_inner);
        open.as_ref()
            .map(|(work, _)| op(work))
            .transpose()
            .map_err(|err| crate::db::space::temporary(err, &self.base))
    }

    pub(super) fn finish(&self) -> Option<String> {
        let (work, directory) = self
            .open
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()?;
        drop(work);
        close_work(&directory)
    }
}

impl Drop for PackPlan {
    fn drop(&mut self) {
        if let Some(warning) = self.finish() {
            tracing::warn!("{warning}");
        }
    }
}

pub(super) fn close_work(directory: &ScratchDirectory) -> Option<String> {
    directory.close().err().map(|err| {
        format!(
            "Cannot remove scratch {}: {err:#}",
            escaped_path(directory.path()),
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    const PLAN_FILE: &str = "plan.sqlite";

    #[test]
    fn pack_plan_is_lazy_and_closes_only_its_own_directory() -> Result<()> {
        let base = tempfile::tempdir()?;
        let catalog = SqliteCatalog::initialize(&base.path().join("backup.db"))?;
        let temporary = base.path().join("temporary");
        fs::create_dir(&temporary)?;
        let stale = temporary.join(format!("{SCRATCH_PREFIX}stale"));
        fs::create_dir(&stale)?;
        let plan = PackPlan::new(&Scratch::new(&temporary), &catalog);
        assert!(plan.if_open(|_| Ok(()))?.is_none());
        assert!(plan.finish().is_none());
        assert_eq!(
            existing_scratch(&temporary, |_| {}).as_slice(),
            std::slice::from_ref(&stale)
        );

        plan.with(|_| Ok(()))?;
        let paths = existing_scratch(&temporary, |_| {});
        let live = paths
            .iter()
            .find(|path| **path != stale)
            .context("no live pack plan")?;
        assert!(live.join(PACK_PLAN_FILE).is_file());
        assert_eq!(existing_scratch(base.path(), |_| {}), Vec::<PathBuf>::new());
        plan.with(|_| Ok(()))?;
        assert_eq!(existing_scratch(&temporary, |_| {}), paths);

        assert!(plan.finish().is_none());
        assert_eq!(existing_scratch(&temporary, |_| {}), [stale]);
        Ok(())
    }

    /// Scratch left by stopped commands is told once, whatever how much of
    /// it there is: each directory named (escaped), with what to do.
    #[test]
    fn scratch_left_behind_is_told_once_with_what_to_do() -> Result<()> {
        use std::os::unix::ffi::OsStrExt;

        let base = tempfile::tempdir()?;
        assert_eq!(
            existing_warnings(base.path(), base.path()),
            Vec::<String>::new()
        );
        let odd = base
            .path()
            .join(std::ffi::OsStr::from_bytes(b".backup-scratch-z\nline"));
        // Not a journal: a backup name cannot contain a hyphen.
        let plain = base
            .path()
            .join(format!("{SCRATCH_PREFIX}prune-not-a-journal"));
        fs::create_dir(&odd)?;
        fs::create_dir(&plain)?;
        // A regular file and a link with the prefix are no scratch: neither
        // counted nor named.
        let regular = base.path().join(format!("{SCRATCH_PREFIX}regular"));
        fs::write(&regular, b"x")?;
        let link = base.path().join(format!("{SCRATCH_PREFIX}link"));
        std::os::unix::fs::symlink(&plain, &link)?;
        let warnings = existing_warnings(base.path(), base.path());
        let [told] = warnings.as_slice() else {
            anyhow::bail!("told {warnings:?}");
        };
        assert!(
            told.starts_with(
                "Found 2 temporary directories that look like those of a backup command"
            ),
            "{told}"
        );
        assert!(
            !told.contains("regular") && !told.contains("link"),
            "{told}"
        );
        assert!(told.contains("still at work"), "{told}");
        assert!(
            told.contains(
                "remove one once you know it is a backup command's scratch and no `backup` \
                 command is running:"
            ),
            "{told}"
        );
        assert!(told.contains("goes on without them"));
        // In the order of their names' bytes.
        assert!(told.contains(&format!(":\n  {}\n", escaped_path(&plain))));
        assert!(
            told.ends_with(&format!("\n  {}", escaped_path(&odd))),
            "{told}"
        );
        // A control character in a name is spelled, not printed (a byte
        // that is not UTF-8 would be too, but macOS refuses such a name).
        assert!(told.contains("z\\x0Aline"), "{told}");
        assert!(odd.is_dir() && plain.is_dir());
        Ok(())
    }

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

        let mut paths = vec![live.path().to_path_buf(), stale.clone()];
        paths.sort_unstable();
        assert_eq!(existing_scratch(base.path(), |_| {}), paths);
        let (mut next, _) = scratch(base.path())?;
        assert_eq!(
            fs::metadata(next.path())?.permissions().mode() & 0o777,
            0o700
        );
        let next_path = next.path().to_path_buf();
        next.create_database_file(PLAN_FILE)?;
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
        directory.create_database_file(PLAN_FILE)?;
        let plan = directory.path().join("plan.sqlite");
        fs::write(&plan, b"plan")?;
        let target = base.path().join("target");
        fs::write(&target, b"other data")?;
        let link = directory.path().join("plan.sqlite-wal");
        std::os::unix::fs::symlink(&target, &link)?;
        assert!(directory.close().is_err());
        assert_eq!(fs::read_link(link)?, target);
        assert_eq!(fs::read(target)?, b"other data");
        assert_eq!(fs::read(plan)?, b"plan");
        Ok(())
    }

    #[test]
    fn a_foreign_entry_before_the_database_unlink_is_refused() -> Result<()> {
        let base = tempfile::tempdir()?;
        let (mut directory, _) = scratch(base.path())?;
        directory.create_database_file(PLAN_FILE)?;
        let hidden = directory.path().join(".nfs000000000001");
        fs::write(&hidden, b"foreign")?;
        let err = directory
            .unlink_database_file(PLAN_FILE)
            .err()
            .context("unlinked the database")?;
        assert!(err.to_string().contains("unexpected entry in scratch"));
        assert_eq!(fs::read(&hidden)?, b"foreign");
        assert!(directory.path().join(PLAN_FILE).is_file());
        fs::remove_file(hidden)?;
        directory.close()?;
        Ok(())
    }

    #[test]
    fn a_probe_runs_inside_private_scratch_and_failure_cleans_it_up() -> Result<()> {
        let base = tempfile::tempdir()?;
        let mut probed = None;
        let result = prepare_scratch(base.path(), None, |path| {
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
        assert!(directory.create_database_file(PLAN_FILE).is_err());
        assert!(directory.close().is_err());
        assert_eq!(fs::read(path)?, b"foreign plan");
        Ok(())
    }

    #[test]
    fn a_replacement_for_the_plan_is_left_in_place() -> Result<()> {
        let base = tempfile::tempdir()?;
        let (mut directory, _) = scratch(base.path())?;
        directory.create_database_file(PLAN_FILE)?;
        let path = directory.path().join(PLAN_FILE);
        fs::remove_file(&path)?;
        fs::write(&path, b"replacement")?;
        assert!(directory.close().is_err());
        assert_eq!(fs::read(path)?, b"replacement");
        Ok(())
    }
}
