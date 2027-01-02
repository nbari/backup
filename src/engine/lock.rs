//! The lock that keeps two writers off one backup.
//!
//! Every command that writes to a backup's catalog or destinations (`run`,
//! `verify --repair`, `edit`, `new`) holds an exclusive advisory lock (`flock`)
//! on `<name>.lock` in the config directory for as long as it works. Two runs at
//! once would each create a version and interleave their updates to the file
//! history, so both versions could end up wrong; an `edit` in the middle of a run
//! would have it scan the old sources and store them in the new destinations.
//!
//! The lock belongs to the open file, not to its name: the kernel releases it
//! when the holder exits, however it dies, so a crashed run never leaves a
//! backup locked. (The descriptor is close-on-exec. A process that forks without
//! running another program keeps a copy of it, and the lock of a holder that was
//! killed is then held until that copy is closed too; `backup` starts no such
//! process.) The file itself stays in place and is never deleted; removing
//! it while a run holds it would let a second run lock a new file of the same
//! name. It holds the process id of the last holder, which is only used to name
//! the holder in the message a second process gets.
//!
//! Commands that only read the catalog (`show`, `view`, `verify` without
//! `--repair`, an `edit` that changes nothing) take a separate shared lock
//! while their catalog connections are open.

use crate::utils::format::escaped_path;
use anyhow::{Context, Result, anyhow};
use rustix::{
    fd::OwnedFd,
    fs::{AtFlags, Mode, OFlags, openat, statat},
    io::Errno,
};
use std::{
    fmt,
    fs::{File, OpenOptions, TryLockError},
    io::{Read, Seek, SeekFrom, Write},
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
    time::Duration,
};

/// How often a process that waits for the lock looks again.
pub(crate) const WAIT_INTERVAL: Duration = Duration::from_millis(250);

/// The path of a backup's lock file.
#[must_use]
pub fn lock_path(config_dir: &Path, name: &str) -> PathBuf {
    config_dir.join(format!("{name}.lock"))
}

/// Another process holds the backup's lock.
///
/// A distinct type so the command line can tell "already running" from a failure
/// and exit with its own status (see `cli::exit`).
#[derive(Debug)]
pub struct CatalogBusy {
    name: String,
    /// The process that holds the lock, when the lock file names one.
    holder: Option<u32>,
}

impl CatalogBusy {
    /// The process id the lock file names as the holder, if any.
    #[must_use]
    pub const fn holder(&self) -> Option<u32> {
        self.holder
    }
}

impl fmt::Display for CatalogBusy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "Backup \"{}\" is in use by another backup command. Wait for it to finish, then \
             rerun your command. With --wait, `run`, `verify --repair` and `prune` wait \
             themselves. Nothing was changed.",
            self.name
        )?;
        if let Some(holder) = self.holder {
            write!(f, " Lock holder: process {holder}.")?;
        }
        Ok(())
    }
}

impl std::error::Error for CatalogBusy {}

/// An exclusive lock on one backup, held until it is dropped.
#[derive(Debug)]
pub struct CatalogLock {
    path: PathBuf,
    file: File,
    /// Only the exceptional rollback path keeps the reader gate for the command.
    pub(crate) rollback_gate: std::sync::OnceLock<std::sync::Arc<HeldLock>>,
    /// The buckets the command holding the lock has probed.
    pub(crate) create_proofs: crate::storage::s3::CreateProofs,
    /// The S3 configuration a prune was given: what it publishes goes with
    /// the same key as its deletes, and never with the everyday one.
    pub(crate) s3_admin: std::sync::OnceLock<PathBuf>,
    /// How this command tells that a connection is lost while it writes:
    /// the publication opens stores of its own and tells it the same way.
    pub(crate) outage_warning: std::sync::OnceLock<Option<crate::storage::s3::OutageWarning>>,
    /// The process that took the lock.
    owner: u32,
}

impl Drop for CatalogLock {
    fn drop(&mut self) {
        // Closing the file would release the lock as well, but only once every
        // descriptor of it is closed, and a child process that is being started
        // at this moment holds a copy until it runs its program. Unlocking does
        // not depend on that: the lock is free when this returns.
        //
        // Only the process that took the lock gives it up. In a forked copy of
        // that process this value is a copy too, and dropping it there must not
        // unlock what the parent still holds.
        if std::process::id() == self.owner {
            let _ = self.file.unlock();
        }
    }
}

impl CatalogLock {
    /// Take the lock of the existing backup `name`.
    ///
    /// When another process holds it, the call fails at once with [`CatalogBusy`],
    /// or, with `wait`, calls `on_wait` once and then looks again four times a
    /// second until the lock is free. Dropping the future stops the wait.
    ///
    /// A name that is neither a backup nor locked is refused without making a
    /// lock file for it. One that `new` is creating right now is locked, and is
    /// busy like any other; whether it has become a backup is decided once the
    /// lock is held.
    ///
    /// # Errors
    /// Returns an error if there is no backup of that name, [`CatalogBusy`] if the
    /// lock is held and `wait` is not set, or an error if the lock file cannot be
    /// opened, locked or written.
    pub async fn acquire(
        config_dir: &Path,
        name: &str,
        wait: bool,
        on_wait: impl FnOnce(&CatalogBusy),
    ) -> Result<Self> {
        // Resolved once: every attempt is for the same backup, wherever the
        // working directory goes while this waits.
        let config_dir = &std::path::absolute(config_dir)?;
        let mut on_wait = Some(on_wait);

        loop {
            match Self::try_acquire_existing(config_dir, name) {
                Err(err) if wait && err.is::<CatalogBusy>() => {
                    if let Some(on_wait) = on_wait.take() {
                        on_wait(&err.downcast::<CatalogBusy>()?);
                    }
                    tokio::time::sleep(WAIT_INTERVAL).await;
                }
                result => return result,
            }
        }
    }

    /// Take the lock of the existing backup `name` if it is free, without
    /// waiting. See [`CatalogLock::acquire`] for what counts as existing.
    ///
    /// # Errors
    /// Returns an error if there is no backup of that name, [`CatalogBusy`] if the
    /// lock is held, or an error if the lock file cannot be opened, locked or
    /// written.
    pub fn try_acquire_existing(config_dir: &Path, name: &str) -> Result<Self> {
        let config_dir = &std::path::absolute(config_dir)?;
        let catalog = config_dir.join(format!("{name}.db"));
        let missing = || anyhow!("No backup named \"{name}\" found. Create a new backup first.");

        let directory = super::ownership::writer(config_dir, name)?;
        if !catalog.try_exists()? && !lock_path(config_dir, name).try_exists()? {
            return Err(missing());
        }

        let lock = Self::take(&directory, config_dir, name)?;
        // Nobody else is at work on the name now: it is a backup or it is not.
        if catalog.exists() {
            Ok(lock)
        } else {
            Err(missing())
        }
    }

    /// Take the lock of backup `name` if it is free, without waiting. The backup
    /// does not have to exist yet: `new` locks the name before it creates it.
    ///
    /// # Errors
    /// Returns [`CatalogBusy`] if the lock is held, or an error if the lock file
    /// cannot be opened, locked or written.
    pub fn try_acquire(config_dir: &Path, name: &str) -> Result<Self> {
        let config_dir = std::path::absolute(config_dir)?;
        let directory = super::ownership::writer(&config_dir, name)?;
        Self::take(&directory, &config_dir, name)
    }

    fn take(directory: &OwnedFd, config_dir: &Path, name: &str) -> Result<Self> {
        use std::os::unix::fs::MetadataExt;

        let path = lock_path(config_dir, name);
        let cannot_lock = || format!("Cannot lock {}", escaped_path(&path));
        let uid = rustix::process::geteuid().as_raw();
        let entry = format!("{name}.lock");
        let catalog = format!("{name}.db");
        let flags = OFlags::RDWR | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
        let mut file = loop {
            let create =
                match check_lock_identity(directory, Path::new(&entry), Path::new(&catalog)) {
                    Ok(()) => OFlags::empty(),
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                        OFlags::CREATE | OFlags::EXCL
                    }
                    Err(err) => return Err(err).with_context(cannot_lock),
                };
            match openat(directory, &entry, flags | create, Mode::RUSR | Mode::WUSR) {
                Ok(file) => break File::from(file),
                Err(Errno::EXIST) if create.contains(OFlags::EXCL) => {}
                Err(err) => {
                    if matches!(err, Errno::ACCESS | Errno::PERM)
                        && let Ok(stat) = statat(directory, &entry, AtFlags::SYMLINK_NOFOLLOW)
                    {
                        super::ownership::check_owner(&path, stat.st_uid, uid)?;
                    }
                    return Err(err).with_context(cannot_lock);
                }
            }
        };
        let metadata = file.metadata()?;
        super::ownership::check_owner(&path, metadata.uid(), uid)?;
        anyhow::ensure!(
            metadata.is_file() && metadata.nlink() == 1,
            "{}: the lock must be a regular file of your own with no other links",
            cannot_lock()
        );

        match file.try_lock() {
            Ok(()) => {}
            Err(TryLockError::WouldBlock) => {
                return Err(CatalogBusy {
                    name: name.to_string(),
                    holder: recorded_holder(&mut file),
                }
                .into());
            }
            Err(TryLockError::Error(err)) => return Err(err).with_context(cannot_lock),
        }

        record_holder(&mut file).with_context(cannot_lock)?;

        Ok(Self {
            path,
            file,
            owner: std::process::id(),
            rollback_gate: std::sync::OnceLock::new(),
            create_proofs: crate::storage::s3::CreateProofs::default(),
            s3_admin: std::sync::OnceLock::new(),
            outage_warning: std::sync::OnceLock::new(),
        })
    }

    /// Open for reading under this writer, sharing its existing gate after live rollback.
    pub(crate) fn read_catalog(&self) -> Result<crate::db::sqlite::SqliteCatalog> {
        let db = self.path.with_extension("db");
        crate::db::sqlite::SqliteCatalog::read_with_gate(&db, self.rollback_gate.get().cloned())
    }

    /// Check that this is the lock of backup `name` in `config_dir`, as that
    /// directory resolves now: work on one backup must not go ahead under the lock
    /// of another, which a relative directory would allow once the working
    /// directory has changed.
    ///
    /// # Errors
    /// Returns an error if the lock was taken for another backup.
    pub fn ensure_covers(&self, config_dir: &Path, name: &str) -> Result<()> {
        if self.path == std::path::absolute(lock_path(config_dir, name))? {
            return Ok(());
        }

        Err(anyhow!(
            "The lock held is {}, not the lock of backup \"{name}\"",
            escaped_path(&self.path)
        ))
    }
}

/// Look before opening for write: even a descriptor rejected immediately
/// afterwards would have opened the catalog or its rollback journal for write.
fn check_lock_identity(directory: &OwnedFd, lock: &Path, catalog: &Path) -> std::io::Result<()> {
    let metadata = |entry: &Path| statat(directory, entry, AtFlags::SYMLINK_NOFOLLOW);
    let lock = metadata(lock)?;
    let mut journal = catalog.as_os_str().to_owned();
    journal.push("-journal");
    for entry in [catalog, Path::new(&journal)] {
        match metadata(entry) {
            Ok(stat) if (stat.st_dev, stat.st_ino) == (lock.st_dev, lock.st_ino) => {
                return Err(std::io::Error::other(format!(
                    "The lock is another name for {}",
                    escaped_path(entry)
                )));
            }
            Ok(_) | Err(Errno::NOENT) => {}
            Err(err) => return Err(err.into()),
        }
    }
    Ok(())
}

/// A locked file, until it is dropped. It is unlocked then, not only closed,
/// and by the process that took the lock alone, as a [`CatalogLock`] is and for
/// the same reasons.
#[derive(Debug)]
pub(crate) struct HeldLock {
    file: File,
    /// The process that took the lock.
    owner: u32,
}

impl HeldLock {
    /// Of a file that this process has just locked.
    pub(crate) fn of(file: File) -> Self {
        Self {
            file,
            owner: std::process::id(),
        }
    }
}

#[cfg(test)]
impl rustix::fd::AsFd for HeldLock {
    fn as_fd(&self) -> rustix::fd::BorrowedFd<'_> {
        self.file.as_fd()
    }
}

impl Drop for HeldLock {
    fn drop(&mut self) {
        if std::process::id() == self.owner {
            let _ = self.file.unlock();
        }
    }
}

/// The independent lock held by readers, and exclusively during rollback.
pub(crate) fn reader_lock(db: &Path, exclusive: bool) -> Result<HeldLock> {
    if exclusive {
        let parent = db
            .parent()
            .filter(|path| !path.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let flags = super::walk::search_only() | OFlags::DIRECTORY | OFlags::CLOEXEC;
        let directory = rustix::fs::open(parent, flags, Mode::empty())?;
        return exclusive_reader_lock(&directory, db);
    }
    let path = db.with_extension("read");
    let file = open_reader_lock(db, &path, None)?;
    lock_reader_file(db, &path, file, false)
}

pub(crate) fn exclusive_reader_lock(directory: &OwnedFd, db: &Path) -> Result<HeldLock> {
    let path = db.with_extension("read");
    let file = open_reader_lock(db, &path, Some(directory))?;
    lock_reader_file(db, &path, file, true)
}

/// When a catalog is already being read as immutable, its directory may
/// prevent opening the lock file. An opened file must still be locked.
pub(crate) fn unchanging_reader_lock(db: &Path) -> Result<Option<HeldLock>> {
    let path = db.with_extension("read");
    let Ok(file) = open_reader_lock(db, &path, None) else {
        return Ok(None);
    };
    lock_reader_file(db, &path, file, false).map(Some)
}

fn lock_reader_file(db: &Path, path: &Path, file: File, exclusive: bool) -> Result<HeldLock> {
    use rustix::fs::{FlockOperation, flock};
    let operation = if exclusive {
        FlockOperation::NonBlockingLockExclusive
    } else {
        FlockOperation::NonBlockingLockShared
    };
    match flock(&file, operation) {
        Ok(()) => Ok(HeldLock::of(file)),
        Err(rustix::io::Errno::WOULDBLOCK) => Err(CatalogBusy {
            name: db
                .file_stem()
                .map_or_else(String::new, |name| escaped_path(Path::new(name))),
            holder: None,
        }
        .into()),
        Err(err) => Err(err).with_context(|| format!("Cannot lock {}", escaped_path(path))),
    }
}

/// Open or establish the permanent file before the catalog is installed.
pub(crate) fn prepare_reader_lock(db: &Path, staged: &Path) -> Result<()> {
    open_reader_lock(staged, &db.with_extension("read"), None)?;
    Ok(())
}

/// A reader opens the file to read, which is all `flock` asks for. A
/// writer rolling back a journal opens it to write as well where it may: a filesystem that keeps
/// `flock` as a byte-range lock (NFS) gives an exclusive one only to a
/// descriptor that can write.
fn open_reader_lock(db: &Path, path: &Path, exclusive: Option<&OwnedFd>) -> Result<File> {
    use std::io::ErrorKind;
    let flags = OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
    let open = || -> std::io::Result<File> {
        if let Some(directory) = exclusive {
            let entry = path.file_name().ok_or(ErrorKind::InvalidInput)?;
            let catalog = db.file_name().ok_or(ErrorKind::InvalidInput)?;
            check_lock_identity(directory, Path::new(entry), Path::new(catalog))?;
            let open = |access| openat(directory, entry, access | flags, Mode::empty());
            return Ok(File::from(match open(OFlags::RDWR) {
                Err(Errno::ACCESS | Errno::PERM | Errno::ROFS) => open(OFlags::RDONLY)?,
                result => result?,
            }));
        }
        OpenOptions::new()
            .read(true)
            .custom_flags(flags.bits().cast_signed())
            .open(path)
    };
    let file = match open() {
        Err(err) if err.kind() == ErrorKind::NotFound => {
            let metadata = rustix::fs::stat(db)?;
            match create_reader_lock(path, &metadata) {
                Ok(()) => open(),
                Err(err) if err.kind() == ErrorKind::AlreadyExists => open(),
                Err(err) => Err(err),
            }
        }
        result => result,
    }
    .map_err(|err| {
        if err.kind() == ErrorKind::PermissionDenied
            && let Ok(lock) = rustix::fs::lstat(path)
            && rustix::fs::FileType::from_raw_mode(lock.st_mode)
                == rustix::fs::FileType::RegularFile
            && let Ok(catalog) = rustix::fs::stat(db)
        {
            let advice = crate::utils::stat::owner_advice(path, lock.st_uid, Some(catalog.st_uid));
            return anyhow!("Cannot open reader lock: {err}. {advice}");
        }
        anyhow::Error::from(err).context(format!("Cannot open reader lock {}", escaped_path(path)))
    })?;
    anyhow::ensure!(
        file.metadata()?.is_file(),
        "Reader lock {} is not a file",
        escaped_path(path)
    );
    Ok(file)
}

pub(super) const READER_STAGE: &str = ".backup-reader-";

fn create_reader_lock(path: &Path, catalog: &rustix::fs::Stat) -> std::io::Result<()> {
    let staged = stage_reader_lock(path, catalog)?;
    staged.persist_noclobber(path).map_err(|err| err.error)?;
    Ok(())
}

fn stage_reader_lock(
    path: &Path,
    catalog: &rustix::fs::Stat,
) -> std::io::Result<tempfile::NamedTempFile> {
    use rustix::fs::{Mode, fchmod};
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let file = tempfile::Builder::new()
        .prefix(READER_STAGE)
        .tempfile_in(parent)?;
    if !rustix::process::geteuid().is_root()
        && rustix::process::geteuid().as_raw() != catalog.st_uid
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "The catalog owner must create the reader lock first",
        ));
    }
    crate::utils::stat::give_to_catalog_owner(file.as_file(), catalog)?;
    fchmod(file.as_file(), Mode::from_raw_mode(catalog.st_mode))?;
    Ok(file)
}

/// The process id written in the lock file, if it holds one.
fn recorded_holder(file: &mut File) -> Option<u32> {
    let mut contents = String::new();
    file.seek(SeekFrom::Start(0)).ok()?;
    // A process id is a few digits; never read more than that from a file that
    // could hold anything.
    file.take(32).read_to_string(&mut contents).ok()?;
    contents.trim().parse().ok()
}

/// Replace the lock file's contents with this process's id.
fn record_holder(file: &mut File) -> std::io::Result<()> {
    file.set_len(0)?;
    file.seek(SeekFrom::Start(0))?;
    writeln!(file, "{}", std::process::id())?;
    file.flush()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        process::{Child, Command, Stdio},
        time::Instant,
    };

    /// Set for the child process that [`holder_process`] turns into a lock holder.
    const HOLDER_ENV: &str = "BACKUP_TEST_LOCK_DIR";

    /// A process that is being started holds a copy of every descriptor until
    /// it runs its program. A reader lock that is given up is free all the
    /// same: another copy of its descriptor does not keep it.
    #[test]
    fn a_reader_lock_given_up_is_free_while_a_copy_of_its_descriptor_is_open() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let db = std::fs::canonicalize(dir.path())?.join("t.db");
        crate::db::sqlite::create_metadata_schema(&db)?;
        for exclusive in [true, false] {
            let lock = reader_lock(&db, exclusive)?;
            let copy = lock.file.try_clone()?;
            assert!(reader_lock(&db, true).is_err(), "held");
            drop(lock);
            drop(reader_lock(&db, true)?);
            drop(copy);
        }
        Ok(())
    }

    #[test]
    fn a_reader_publishes_only_a_prepared_lock_and_never_replaces_a_winner() -> Result<()> {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let tmp = tempfile::tempdir()?;
        let db = tmp.path().join("t.db");
        let path = db.with_extension("read");
        std::fs::write(&db, "")?;
        std::fs::set_permissions(&db, std::fs::Permissions::from_mode(0o640))?;
        if rustix::process::geteuid().is_root() {
            rustix::fs::chown(&db, Some(rustix::fs::Uid::from_raw(65534)), None)?;
        }
        let catalog = rustix::fs::stat(&db)?;
        let first = stage_reader_lock(&path, &catalog)?;
        let ready = first.as_file().metadata()?;
        assert_eq!(
            (path.try_exists()?, ready.uid(), ready.mode() & 0o777),
            (false, catalog.st_uid, 0o640)
        );
        let winner = reader_lock(&db, false)?;
        let lost = create_reader_lock(&path, &catalog);
        assert_eq!(
            lost.err().map(|e| e.kind()),
            Some(std::io::ErrorKind::AlreadyExists)
        );
        assert_eq!(
            reader_lock(&db, false)?.file.metadata()?.ino(),
            winner.file.metadata()?.ino()
        );
        Ok(())
    }

    /// The file the holder process creates once it holds the lock.
    const HOLDER_READY: &str = "holder-ready";

    fn busy(result: Result<CatalogLock>) -> Result<CatalogBusy> {
        match result {
            Ok(_) => Err(anyhow!("the lock was taken although it is held")),
            Err(err) => err.downcast::<CatalogBusy>(),
        }
    }

    /// A config directory with something at `t.db`, so "t" counts as a backup.
    fn config_dir() -> Result<tempfile::TempDir> {
        let dir = crate::engine::testing::temp_config()?;
        std::fs::write(dir.path().join("t.db"), "")?;
        Ok(dir)
    }

    #[cfg(target_os = "linux")]
    fn check_gate_opens(lock_name: &str, take: impl Fn(&Path) -> Result<()>) -> Result<()> {
        for alias in [None, Some("t.db"), Some("t.db-journal")] {
            let tmp = config_dir()?;
            let dir = tmp.path();
            std::fs::write(dir.join("t.db-journal"), "")?;
            let lock = dir.join(lock_name);
            let watched = if let Some(name) = alias {
                let target = dir.join(name);
                std::fs::hard_link(&target, &lock)?;
                target
            } else {
                std::fs::write(&lock, "")?;
                lock.clone()
            };

            let closed_writable = crate::engine::testing::writable_close(&watched)?;
            let result = take(dir);
            if let Some(name) = alias {
                assert!(!closed_writable()?, "{lock_name} opened {name} for write");
                let err = result.err().context("accepted a lock alias")?;
                assert!(format!("{err:#}").contains(name), "{err:#}");

                // Sensitivity control on the same empty fixture: a writable
                // descriptor need not write any bytes to cause this event.
                drop(OpenOptions::new().write(true).open(&lock)?);
                assert!(closed_writable()?);
            } else {
                result?;
                assert!(closed_writable()?, "ordinary {lock_name} was not writable");
            }
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn writer_lock_refuses_catalog_and_journal_before_writable_open() -> Result<()> {
        check_gate_opens("t.lock", |dir| {
            CatalogLock::try_acquire_existing(dir, "t").map(drop)
        })
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn exclusive_reader_lock_refuses_catalog_and_journal_before_writable_open() -> Result<()> {
        check_gate_opens("t.read", |dir| {
            let directory = crate::engine::ownership::writer(dir, "t")?;
            exclusive_reader_lock(&directory, &dir.join("t.db")).map(drop)
        })
    }

    #[test]
    fn a_second_holder_is_refused_until_the_first_lets_go() -> Result<()> {
        let dir = crate::engine::testing::temp_config()?;

        let first = CatalogLock::try_acquire(dir.path(), "t")?;
        let refused = busy(CatalogLock::try_acquire(dir.path(), "t"))?;
        assert_eq!(refused.holder(), Some(std::process::id()));
        assert!(
            refused
                .to_string()
                .contains("in use by another backup command"),
            "{refused}"
        );

        drop(first);
        CatalogLock::try_acquire(dir.path(), "t")?;

        Ok(())
    }

    #[test]
    fn backups_are_locked_independently() -> Result<()> {
        let dir = crate::engine::testing::temp_config()?;

        let one = CatalogLock::try_acquire(dir.path(), "one")?;
        let two = CatalogLock::try_acquire(dir.path(), "two")?;

        one.ensure_covers(dir.path(), "one")?;
        assert!(one.ensure_covers(dir.path(), "two").is_err());
        assert!(two.ensure_covers(Path::new("/elsewhere"), "two").is_err());

        Ok(())
    }

    #[tokio::test]
    async fn a_backup_that_does_not_exist_is_not_locked() -> Result<()> {
        let dir = crate::engine::testing::temp_config()?;

        let missing = dir.path().join("missing");
        let err = CatalogLock::try_acquire_existing(&missing, "demo")
            .err()
            .context("locked")?;
        assert_eq!(
            err.to_string(),
            "No backup named \"demo\" found. Create a new backup first."
        );
        assert!(!missing.try_exists()?);

        let Err(err) = CatalogLock::acquire(dir.path(), "t", true, |_| {}).await else {
            return Err(anyhow!("locked a backup that does not exist"));
        };
        assert!(err.to_string().contains("No backup named"), "{err}");
        assert!(!lock_path(dir.path(), "t").exists());

        Ok(())
    }

    /// A name that `new` is still creating is busy, not missing; if it never
    /// becomes a backup, it is missing once the lock is free.
    #[tokio::test]
    async fn a_backup_that_is_being_created_is_busy() -> Result<()> {
        let dir = crate::engine::testing::temp_config()?;
        let creator = CatalogLock::try_acquire(dir.path(), "t")?;

        busy(CatalogLock::acquire(dir.path(), "t", false, |_| {}).await)?;

        let path = dir.path().to_path_buf();
        let waiter =
            tokio::spawn(async move { CatalogLock::acquire(&path, "t", true, |_| {}).await });
        tokio::time::sleep(WAIT_INTERVAL * 2).await;
        assert!(!waiter.is_finished());

        // The creator finishes: the waiter gets the lock of the new backup.
        std::fs::write(dir.path().join("t.db"), "")?;
        drop(creator);
        let lock = tokio::time::timeout(Duration::from_secs(30), waiter).await???;

        // A creator that gave up leaves a lock file and no backup.
        drop(lock);
        std::fs::remove_file(dir.path().join("t.db"))?;
        let Err(err) = CatalogLock::acquire(dir.path(), "t", true, |_| {}).await else {
            return Err(anyhow!("locked a backup that does not exist"));
        };
        assert!(err.to_string().contains("No backup named"), "{err}");

        Ok(())
    }

    /// The lock is the lock of one file: a relative config directory names
    /// another one after the working directory has changed.
    #[test]
    fn a_lock_covers_the_directory_it_was_taken_in() -> Result<()> {
        let dir = crate::engine::testing::temp_config()?;
        let absolute = std::path::absolute(dir.path())?;

        let lock = CatalogLock::try_acquire(&absolute, "t")?;
        lock.ensure_covers(&absolute, "t")?;
        // Relative to the working directory of the tests, which is not `dir`.
        assert!(lock.ensure_covers(Path::new("."), "t").is_err());

        Ok(())
    }

    #[tokio::test]
    async fn acquire_fails_at_once_unless_told_to_wait() -> Result<()> {
        let dir = config_dir()?;
        let _first = CatalogLock::try_acquire(dir.path(), "t")?;

        let mut waited = false;
        let refused = busy(CatalogLock::acquire(dir.path(), "t", false, |_| waited = true).await)?;
        assert_eq!(refused.holder(), Some(std::process::id()));
        assert!(!waited);

        Ok(())
    }

    #[tokio::test]
    async fn wait_blocks_until_the_lock_is_free() -> Result<()> {
        let dir = config_dir()?;
        let first = CatalogLock::try_acquire(dir.path(), "t")?;

        let (waiting_tx, mut waiting_rx) = tokio::sync::mpsc::unbounded_channel();
        let path = dir.path().to_path_buf();
        let waiter = tokio::spawn(async move {
            CatalogLock::acquire(&path, "t", true, |busy| {
                let _ = waiting_tx.send(busy.holder());
            })
            .await
        });

        // It reports that it waits, and for whom, once, and does not get the lock.
        let holder = tokio::time::timeout(Duration::from_secs(30), waiting_rx.recv()).await?;
        assert_eq!(holder, Some(Some(std::process::id())));
        tokio::time::sleep(WAIT_INTERVAL * 3).await;
        assert!(!waiter.is_finished());

        drop(first);
        let second = tokio::time::timeout(Duration::from_secs(30), waiter).await???;
        assert_eq!(waiting_rx.recv().await, None);

        // The waiter holds it now.
        busy(CatalogLock::try_acquire(dir.path(), "t"))?;
        drop(second);

        Ok(())
    }

    /// A waiter that is given up on leaves nothing behind: no thread that still
    /// waits for the lock, which would keep a small thread pool busy and take the
    /// lock later. With one blocking thread in the whole runtime, other blocking
    /// work still gets done after the wait was cancelled, while the lock is held.
    #[test]
    fn a_cancelled_wait_leaves_nothing_waiting() -> Result<()> {
        let dir = config_dir()?;
        let first = CatalogLock::try_acquire(dir.path(), "t")?;

        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .max_blocking_threads(1)
            .build()?;
        let path = dir.path().to_path_buf();
        let outcome = runtime.block_on(async {
            let (waiting_tx, mut waiting_rx) = tokio::sync::mpsc::unbounded_channel();
            let waiter = tokio::spawn(async move {
                CatalogLock::acquire(&path, "t", true, |_| {
                    let _ = waiting_tx.send(());
                })
                .await
            });
            tokio::time::timeout(Duration::from_secs(30), waiting_rx.recv()).await?;

            waiter.abort();
            assert!(waiter.await.is_err_and(|err| err.is_cancelled()));

            let other_work = tokio::task::spawn_blocking(|| ());
            tokio::time::timeout(Duration::from_secs(5), other_work).await??;
            anyhow::Ok(())
        });

        // Before the runtime goes: it waits for its blocking threads.
        drop(first);
        runtime.shutdown_timeout(Duration::from_secs(5));
        outcome?;
        CatalogLock::try_acquire(dir.path(), "t")?;

        Ok(())
    }

    /// Not a test of its own: [`the_lock_is_released_when_the_holder_dies`] runs
    /// this test binary again with [`HOLDER_ENV`] set, and that process takes the
    /// lock here, says so, and keeps it until it is killed.
    #[test]
    fn holder_process() -> Result<()> {
        let Some(dir) = std::env::var_os(HOLDER_ENV) else {
            return Ok(());
        };
        let dir = Path::new(&dir);

        let _lock = CatalogLock::try_acquire(dir, "t")?;
        std::fs::write(dir.join(HOLDER_READY), "")?;
        // Long enough to be killed; not forever, should the parent die first.
        std::thread::sleep(Duration::from_secs(120));

        Ok(())
    }

    /// Kills the child when the test ends early.
    struct KillOnDrop(Child);

    impl Drop for KillOnDrop {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    #[test]
    fn the_lock_is_released_when_the_holder_dies() -> Result<()> {
        let dir = crate::engine::testing::temp_config()?;

        let mut child = KillOnDrop(
            Command::new(std::env::current_exe()?)
                .args(["--exact", "engine::lock::tests::holder_process"])
                .env(HOLDER_ENV, dir.path())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()?,
        );

        // Wait until the child says it holds the lock, without touching the lock:
        // an attempt of ours could get in the way of the child's.
        let deadline = Instant::now() + Duration::from_secs(60);
        while !dir.path().join(HOLDER_READY).exists() {
            if let Some(status) = child.0.try_wait()? {
                return Err(anyhow!("the holder exited early: {status}"));
            }
            if Instant::now() > deadline {
                return Err(anyhow!("the holder never took the lock"));
            }
            std::thread::sleep(Duration::from_millis(20));
        }

        let refused = busy(CatalogLock::try_acquire(dir.path(), "t"))?;
        assert_eq!(refused.holder(), Some(child.0.id()));

        // Killed, not asked to stop: nothing in the holder gets to clean up.
        child.0.kill()?;
        child.0.wait()?;

        CatalogLock::try_acquire(dir.path(), "t")?;

        Ok(())
    }

    #[test]
    fn the_holder_is_left_out_when_the_lock_file_does_not_name_one() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = lock_path(dir.path(), "t");
        std::fs::write(&path, "not a process id")?;

        let mut file = File::open(&path)?;
        assert_eq!(recorded_holder(&mut file), None);

        let message = CatalogBusy {
            name: "t".to_string(),
            holder: None,
        }
        .to_string();
        assert!(!message.contains("process"), "{message}");

        Ok(())
    }
}
