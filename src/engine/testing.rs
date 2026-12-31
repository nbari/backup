//! Helpers shared by the engine's tests.

use anyhow::Result;
use std::path::{Path, PathBuf};

tokio::task_local! {
    // Simulate a volume refusing one component, for the probe and restore alike.
    pub(crate) static REFUSED_NAME: &'static std::ffi::OsStr;
}

pub(crate) fn check_name(name: &std::ffi::OsStr) -> std::io::Result<()> {
    if matches!(REFUSED_NAME.try_with(|refused| name == *refused), Ok(true)) {
        return Err(std::io::Error::from_raw_os_error(libc::EILSEQ));
    }
    Ok(())
}

/// End this process as a crash does, here: macOS lets the calling thread run
/// on for a moment after the signal.
pub(crate) fn crash() {
    let _ = rustix::process::kill_process(rustix::process::getpid(), rustix::process::Signal::KILL);
    loop {
        std::thread::park();
    }
}

pub(crate) fn temp_config() -> std::io::Result<tempfile::TempDir> {
    temp_config_in(&std::env::temp_dir())
}

pub(crate) fn temp_config_in(base: &Path) -> std::io::Result<tempfile::TempDir> {
    use std::os::unix::fs::PermissionsExt;
    tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir_in(base)
}

/// A temporary directory addressed by its canonical path.
///
/// Sources must be canonical paths, and the system's temporary directory can sit
/// behind a symlink (on macOS, `/var` is one).
pub(crate) struct TempRoot {
    _dir: tempfile::TempDir,
    path: PathBuf,
}

impl TempRoot {
    pub(crate) fn new() -> Result<Self> {
        Self::new_in(&std::env::temp_dir())
    }

    pub(crate) fn new_in(base: &Path) -> Result<Self> {
        let dir = temp_config_in(base)?;
        let path = std::fs::canonicalize(dir.path())?;
        Ok(Self { _dir: dir, path })
    }

    pub(crate) fn path(&self) -> &Path {
        &self.path
    }
}

/// The volume that `variable` names, for a test that needs one with a kind of
/// ACL, or nothing: the test is skipped then. Where all of them are promised, a
/// missing one is an error, as a skipped test looks like one that passed.
#[cfg(any(target_os = "freebsd", target_os = "macos"))]
pub(crate) fn acl_volume(variable: &str) -> Result<Option<PathBuf>> {
    let volume = std::env::var_os(variable)
        .filter(|path| !path.is_empty())
        .map(PathBuf::from);
    anyhow::ensure!(
        volume.is_some() || std::env::var_os("BACKUP_TEST_REQUIRE_VOLUMES").is_none(),
        "{variable} names no volume"
    );
    Ok(volume)
}

/// Drop before the temporary tree so a deny-delete ACL cannot strand it.
#[cfg(target_os = "macos")]
pub(crate) struct ClearMacAcls(PathBuf);

#[cfg(target_os = "macos")]
impl ClearMacAcls {
    pub(crate) fn new(root: &Path) -> Self {
        Self(root.to_path_buf())
    }
}

#[cfg(target_os = "macos")]
impl Drop for ClearMacAcls {
    fn drop(&mut self) {
        let result = std::process::Command::new("/bin/chmod")
            .args(["-R", "-N"])
            .arg(&self.0)
            .output();
        if !result.as_ref().is_ok_and(|output| output.status.success()) {
            eprintln!(
                "Could not clear the test ACLs in {}: {result:?}",
                crate::utils::format::escaped_path(&self.0)
            );
        }
    }
}

/// A directory in which nothing can be made or removed, for as long as this
/// lives: what a read-only volume is to a command that only reads.
pub(crate) struct Unwritable(PathBuf);

impl Unwritable {
    /// Take the write permission off `directory`, once the catalogs in it are
    /// closed: the last connection to one folds its write-ahead log into the
    /// database and removes it, which can take a moment after the catalog was
    /// dropped.
    pub(crate) fn new(directory: &Path) -> Result<Self> {
        use std::time::{Duration, Instant};

        let until = Instant::now() + Duration::from_secs(20);
        while has_a_write_ahead_log(directory)? {
            if Instant::now() > until {
                return Err(anyhow::anyhow!("a catalog is still open"));
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        set_mode(directory, 0o555)?;
        Ok(Self(directory.to_path_buf()))
    }
}

impl Drop for Unwritable {
    fn drop(&mut self) {
        // So that the test's directory can be removed.
        let _ = set_mode(&self.0, 0o755);
    }
}

fn has_a_write_ahead_log(directory: &Path) -> Result<bool> {
    for entry in std::fs::read_dir(directory)? {
        if entry?.file_name().to_string_lossy().ends_with("-wal") {
            return Ok(true);
        }
    }
    Ok(false)
}

fn set_mode(path: &Path, mode: u32) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;

    Ok(std::fs::set_permissions(
        path,
        std::fs::Permissions::from_mode(mode),
    )?)
}

/// Make the namespace of the backup of `catalog` at `destination`, as adding
/// the destination does: what a disk that is mounted there has.
///
/// # Errors
/// Returns an error if it cannot be made.
pub(crate) fn make_namespace(
    destination: &Path,
    catalog: &crate::db::sqlite::SqliteCatalog,
) -> Result<PathBuf> {
    let namespace = crate::storage::Namespace::of(&catalog.public_key()?);
    let directory = destination.join(namespace.as_str());
    std::fs::create_dir(&directory)?;
    Ok(directory)
}

/// Make the local destinations of the backup `name` the targets `targets`,
/// as `backup edit` does: those that are added are made and enrolled (with
/// the key cache), those that are left out are removed.
///
/// # Errors
/// Returns an error if the edit fails.
pub(crate) fn set_destinations(config_dir: &Path, name: &str, targets: &[&Path]) -> Result<()> {
    let targets: Vec<String> = targets
        .iter()
        .map(|target| target.to_string_lossy().into_owned())
        .collect();
    let configured =
        crate::db::sqlite::SqliteCatalog::open_to_read(&config_dir.join(format!("{name}.db")))?
            .configured_destinations()?;
    crate::engine::edit::edit(crate::engine::edit::EditBackupRequest {
        retention: Vec::new(),
        name: name.to_string(),
        config_dir: config_dir.to_path_buf(),
        add_directories: Vec::new(),
        add_files: Vec::new(),
        add_destinations: targets
            .iter()
            .filter(|target| !configured.contains(target))
            .cloned()
            .collect(),
        remove_directories: Vec::new(),
        remove_files: Vec::new(),
        remove_destinations: configured
            .iter()
            .filter(|target| !targets.contains(target))
            .cloned()
            .collect(),
        remove_destination_ids: Vec::new(),
        size_limits: Vec::new(),
        version_edits: Vec::new(),
        ask_phrase: None,
    })?;
    Ok(())
}

/// The directory of the one backup whose namespace is in the destination
/// directory `destination`: where its objects are. A test has one backup at a
/// destination, and its namespace is made when the destination is added.
///
/// # Errors
/// Returns an error if there is not exactly one namespace there.
pub(crate) fn namespace_dir(destination: &Path) -> Result<PathBuf> {
    let is_namespace = |name: &str| {
        name.len() == 33
            && name.starts_with('b')
            && name
                .bytes()
                .skip(1)
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    };
    let mut found = Vec::new();
    for entry in std::fs::read_dir(destination)? {
        let name = entry?.file_name();
        if name.to_str().is_some_and(is_namespace) {
            found.push(destination.join(name));
        }
    }
    match found.as_slice() {
        [one] => Ok(one.clone()),
        _ => Err(anyhow::anyhow!(
            "{} has {} namespaces, not one",
            destination.display(),
            found.len()
        )),
    }
}

/// A runtime with one thread for everything that blocks, reading and writing a
/// destination or the catalog included, and the test on the thread of the
/// runtime: what another task does there can be held and let go one call at a
/// time.
pub(crate) fn stepping_runtime() -> Result<tokio::runtime::Runtime> {
    Ok(tokio::runtime::Builder::new_current_thread()
        .max_blocking_threads(1)
        .enable_all()
        .build()?)
}

/// Holds the one blocking thread of a [`stepping_runtime`]. While it is held, a
/// task that needs the thread stands still where it asked for it.
pub(crate) struct Stepper {
    /// Dropped to let go of the thread.
    release: std::sync::mpsc::Sender<()>,
}

impl Stepper {
    /// Ask for the thread, behind whatever waits for it already: what lets go
    /// of it again, and what tells that it was taken.
    fn queue() -> (
        std::sync::mpsc::Sender<()>,
        tokio::sync::oneshot::Receiver<()>,
    ) {
        let (release, released) = std::sync::mpsc::channel::<()>();
        let (taken, is_taken) = tokio::sync::oneshot::channel();
        tokio::task::spawn_blocking(move || {
            let _ = taken.send(());
            // Until the sender is dropped.
            let _ = released.recv();
        });

        (release, is_taken)
    }

    pub(crate) async fn hold() -> Result<Self> {
        let (release, is_taken) = Self::queue();
        is_taken.await?;

        Ok(Self { release })
    }

    /// Let the blocking calls that wait for the thread go ahead (one for each
    /// task that waits), and the tasks that made them run up to their next
    /// one.
    pub(crate) async fn step(&mut self) -> Result<()> {
        // The next hold queues behind the calls that wait; letting go of this
        // one runs those calls, and then the thread is held again.
        let (release, is_taken) = Self::queue();
        self.release = release;
        is_taken.await?;
        self.let_tasks_run().await;

        Ok(())
    }

    /// The other tasks run whenever this one steps aside, up to where they need
    /// the thread that is held.
    pub(crate) async fn let_tasks_run(&self) {
        for _ in 0..20 {
            tokio::task::yield_now().await;
        }
    }

    /// Stop the runtime with its tasks where they stand, as a process is
    /// stopped in the middle of its work: no task goes on from where it is.
    /// The blocking calls that the tasks were waiting for still go through, one
    /// for each task at most, on a thread of their own.
    pub(crate) fn stop(self, runtime: tokio::runtime::Runtime) {
        // The tasks first: none of them is there to go on when the thread is
        // let go.
        runtime.shutdown_background();
        drop(self);
    }
}

/// Every file below `root`, by its path there, with its bytes: what a test
/// compares to tell that nothing there changed.
pub(crate) fn tree(root: &Path) -> Result<std::collections::BTreeMap<PathBuf, Vec<u8>>> {
    let mut files = std::collections::BTreeMap::new();
    let mut waiting = vec![root.to_path_buf()];
    while let Some(directory) = waiting.pop() {
        for entry in std::fs::read_dir(&directory)? {
            let entry = entry?;
            let path = entry.path();
            if entry.file_type()?.is_dir() {
                waiting.push(path);
            } else {
                files.insert(
                    path.strip_prefix(root)?.to_path_buf(),
                    std::fs::read(&path)?,
                );
            }
        }
    }
    Ok(files)
}

pub(crate) fn pack_path(destination: &Path, hash: crate::storage::PackHash) -> Result<PathBuf> {
    let name = hash.to_hex();
    Ok(namespace_dir(destination)?
        .join("packs")
        .join(
            name.get(..2)
                .ok_or_else(|| anyhow::anyhow!("missing pack shard"))?,
        )
        .join(name))
}

pub(crate) fn first_pack(
    catalog: &crate::db::sqlite::SqliteCatalog,
    id: &crate::utils::hash::ContentId,
) -> Result<crate::db::sqlite::EncodingSource> {
    let manifest = catalog.content_manifest(id)?;
    let chunk = catalog
        .manifest_page(&manifest, 0)?
        .into_iter()
        .next()
        .ok_or_else(|| anyhow::anyhow!("missing first chunk of {id}"))?;
    catalog
        .encoding_sources(chunk.hash, (0, 0))?
        .into_iter()
        .next()
        .ok_or_else(|| anyhow::anyhow!("missing encoding of chunk {:?}", chunk.hash))
}

/// Record the manifests for tests that supply scanned files without running the scan.
pub(crate) fn record_test_contents(
    catalog: &crate::db::sqlite::SqliteCatalog,
    files: &[crate::db::sqlite::ScannedFile],
) -> Result<()> {
    use crate::{
        db::sqlite::ManifestChunk,
        utils::{chunk::ChunkHash, hash::ContentId},
    };

    for file in files {
        let mut size = file.observed.signature.size;
        let entries = match file.hash {
            ContentId::Empty => Vec::new(),
            ContentId::One(hash) => {
                size = size.max(1);
                vec![Ok(ManifestChunk {
                    seq: 0,
                    offset: 0,
                    size,
                    hash,
                })]
            }
            ContentId::Many(_) => {
                size = size.max(2);
                let make = |seq, offset, len| {
                    Ok(ManifestChunk {
                        seq,
                        offset,
                        size: len,
                        hash: ChunkHash::of(&[u8::from(seq > 0)], &[0; 32]),
                    })
                };
                vec![make(0, 0, 1), make(1, 1, size - 1)]
            }
        };
        catalog.record_content(&file.hash, size, entries)?;
    }
    Ok(())
}

/// Watch the inode (including opens through aliases), not its directory.
#[cfg(target_os = "linux")]
pub(crate) fn writable_close(path: &Path) -> Result<impl Fn() -> Result<bool> + use<>> {
    use rustix::fs::inotify::{ReadFlags, WatchFlags};
    watch_inode(path, WatchFlags::CLOSE_WRITE, ReadFlags::CLOSE_WRITE)
}

#[cfg(target_os = "linux")]
pub(crate) fn watch_inode(
    path: &Path,
    flags: rustix::fs::inotify::WatchFlags,
    event: rustix::fs::inotify::ReadFlags,
) -> Result<impl Fn() -> Result<bool> + use<>> {
    use rustix::{
        fs::inotify::{self, CreateFlags, Reader},
        io::Errno,
    };
    use std::mem::MaybeUninit;
    // The user's other processes share a small number of these (128 as a rule):
    // wait for a free one.
    let patience = std::time::Instant::now() + std::time::Duration::from_secs(60);
    let watch = loop {
        match inotify::init(CreateFlags::NONBLOCK | CreateFlags::CLOEXEC) {
            Err(Errno::MFILE) if std::time::Instant::now() < patience => {
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
            watch => break watch?,
        }
    };
    let wd = inotify::add_watch(&watch, path, flags)?;
    Ok(move || {
        let mut buf = [MaybeUninit::uninit(); 256];
        match Reader::new(&watch, &mut buf).next() {
            Ok(found) => {
                assert_eq!(found.wd(), wd);
                assert!(found.events().contains(event));
                Ok(true)
            }
            Err(Errno::AGAIN) => Ok(false),
            Err(err) => Err(err.into()),
        }
    })
}
