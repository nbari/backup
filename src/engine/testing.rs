//! Helpers shared by the engine's tests.

use crate::storage::{BlobId, BlobStore, ObjectKey, local::LocalStore};
use anyhow::Result;
use std::path::{Path, PathBuf};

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
        let dir = tempfile::tempdir()?;
        let path = std::fs::canonicalize(dir.path())?;
        Ok(Self { _dir: dir, path })
    }

    pub(crate) fn path(&self) -> &Path {
        &self.path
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

/// The blobs of a destination directory, by the content id the catalog has for
/// each: what a test puts there, takes away, and looks for.
pub(crate) struct Blobs(LocalStore);

impl Blobs {
    pub(crate) fn new(root: impl Into<PathBuf>) -> Self {
        Self(LocalStore::new(root))
    }

    fn key(id: &str) -> Result<ObjectKey> {
        Ok(ObjectKey::Blob(BlobId::new(id)?))
    }

    pub(crate) async fn put(&self, id: &str, bytes: &[u8]) -> Result<()> {
        self.0.put(&Self::key(id)?, bytes).await
    }

    pub(crate) async fn get(&self, id: &str) -> Result<Vec<u8>> {
        self.0.get(&Self::key(id)?, None).await
    }

    pub(crate) async fn exists(&self, id: &str) -> Result<bool> {
        Ok(self.0.head(&Self::key(id)?).await?.is_some())
    }

    pub(crate) async fn remove(&self, id: &str) -> Result<()> {
        self.0.delete(&Self::key(id)?).await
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
