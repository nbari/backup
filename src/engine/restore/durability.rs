//! Keep the names to sync in a private, file-backed queue.

use super::output::{Inode, inode_of};
use crate::utils::{durability, format::escaped_path};
use anyhow::{Context, Result};
use rusqlite::{Connection, OpenFlags, OptionalExtension, params};
use rustix::{
    fd::OwnedFd,
    fs::{Mode, OFlags, fstat, openat},
    io::Errno,
};
use std::{
    ffi::OsStr,
    os::unix::ffi::OsStrExt,
    path::{Path, PathBuf},
    sync::{Mutex, PoisonError},
};

pub(super) const QUEUE_FILE: &str = "directories.sqlite";
const INSERT_BATCH: usize = 256;
// Hold the descriptors across the final chmod/ACL, and let the filesystem
// group the metadata writes before the next flush.
const METADATA_BATCH: usize = 32;

#[cfg(test)]
pub(super) type SyncHook = std::sync::Arc<dyn Fn(&Path) -> Result<(), Errno> + Send + Sync>;

#[cfg(test)]
tokio::task_local! {
    pub(super) static SYNC: SyncHook;
}

pub(super) struct Directories {
    reached: Mutex<Option<Queue>>,
    scratch: PathBuf,
    failure: Mutex<Option<anyhow::Error>>,
    metadata: Mutex<Vec<(OwnedFd, PathBuf)>>,
    #[cfg(test)]
    hook: Option<SyncHook>,
}

struct Queue {
    db: Connection,
    pending: usize,
}

impl Queue {
    fn flush(&mut self) -> rusqlite::Result<()> {
        if !self.db.is_autocommit() {
            self.db.execute_batch("COMMIT")?;
        }
        self.pending = 0;
        Ok(())
    }

    fn abort(&mut self) {
        if !self.db.is_autocommit() {
            let _ = self.db.execute_batch("ROLLBACK");
        }
        self.pending = 0;
    }

    fn remember(&mut self, inode: Inode, path: &Path) -> rusqlite::Result<Option<String>> {
        let key = inode_key(inode);
        let bytes = path.as_os_str().as_bytes();
        let found = self
            .db
            .prepare_cached("SELECT path FROM reached WHERE inode = ?1")?
            .query_row([key.as_slice()], |row| {
                let reached = row.get_ref(0)?.as_blob()?;
                Ok((reached != bytes).then(|| escaped_path(Path::new(OsStr::from_bytes(reached)))))
            })
            .optional()?;
        if let Some(other) = found {
            return Ok(other);
        }
        if self.pending == 0 {
            self.db.execute_batch("BEGIN")?;
        }
        self.db
            .prepare_cached("INSERT INTO reached (inode, path) VALUES (?1, ?2)")?
            .execute(params![key.as_slice(), bytes])?;
        self.pending += 1;
        if self.pending == INSERT_BATCH {
            self.flush()?;
        }
        Ok(None)
    }
}

impl Directories {
    pub(super) fn open(scratch: &Path) -> Result<Self> {
        let db = Connection::open_with_flags(
            scratch.join(QUEUE_FILE),
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .with_context(|| queue_error(scratch))?;
        Self::new(db, scratch.to_path_buf())
    }

    pub(super) fn in_memory() -> Result<Self> {
        Self::new(Connection::open_in_memory()?, PathBuf::new())
    }

    fn new(db: Connection, scratch: PathBuf) -> Result<Self> {
        // Roll back failed writes without creating a journal beside the queue.
        // Scratch itself need not survive a crash.
        db.execute_batch(
            "PRAGMA journal_mode = MEMORY;
             PRAGMA synchronous = OFF;
             PRAGMA locking_mode = EXCLUSIVE;
             PRAGMA cache_size = -2048;
             CREATE TABLE reached (inode BLOB PRIMARY KEY, path BLOB NOT NULL) WITHOUT ROWID;
             CREATE INDEX reached_path ON reached(path);",
        )
        .with_context(|| queue_error(&scratch))?;
        Ok(Self {
            reached: Mutex::new(Some(Queue { db, pending: 0 })),
            scratch,
            failure: Mutex::default(),
            metadata: Mutex::default(),
            #[cfg(test)]
            hook: SYNC.try_with(Clone::clone).ok(),
        })
    }

    pub(super) fn remember(&self, inode: Inode, path: &Path) -> Result<()> {
        let mut db = self.reached.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(queue) = db.as_mut() else {
            // The remaining metadata writes use the descriptor they already open.
            return Ok(());
        };
        match queue.remember(inode, path) {
            Ok(Some(other)) => anyhow::bail!(
                "another directory of this restore, {other}, has this name on this filesystem"
            ),
            Ok(None) => Ok(()),
            Err(err) => {
                queue.abort();
                let message = queue_error(&self.scratch);
                self.note_failure(Err(anyhow::Error::from(err).context(message.clone())));
                anyhow::bail!("{message}.")
            }
        }
    }

    pub(super) fn sync_reached(&self, root: &OwnedFd, at: &Path) -> Vec<(PathBuf, String)> {
        let mut lost = Vec::new();
        let db = self
            .reached
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if let Some(mut queue) = db {
            if let Err(err) = queue.flush() {
                queue.abort();
                self.note_failure(Err(err).with_context(|| queue_error(&self.scratch)));
            }
            self.note_failure(
                self.sync_queue(&queue.db, root, at, &mut lost)
                    .with_context(|| queue_error(&self.scratch)),
            );
        }
        self.sync(root, at);
        lost
    }

    fn sync_queue(
        &self,
        db: &Connection,
        root: &OwnedFd,
        at: &Path,
        lost: &mut Vec<(PathBuf, String)>,
    ) -> Result<()> {
        // A child path extends its parent's byte prefix, so reverse index
        // order visits children first without materializing a second list.
        let mut query = db.prepare("SELECT path, inode FROM reached ORDER BY path DESC")?;
        let mut rows = query.query([])?;
        while let Some(row) = rows.next()? {
            let path = Path::new(OsStr::from_bytes(row.get_ref(0)?.as_blob()?));
            let key = row.get_ref(1)?.as_blob()?;
            let full = at.join(path);
            match reopen(root, path, key) {
                Ok(Some(directory)) => self.sync(&directory, &full),
                Ok(None) => lost.push((
                    Path::new("/").join(path),
                    format!(
                        "directory {} was lost or replaced during the restore",
                        escaped_path(&full)
                    ),
                )),
                Err(err) => self
                    .note_failure(Err(err).with_context(|| {
                        format!("Cannot open {} to sync it", escaped_path(&full))
                    })),
            }
        }
        Ok(())
    }

    pub(super) fn sync(&self, directory: impl rustix::fd::AsFd, path: &Path) {
        #[cfg(test)]
        let result = match &self.hook {
            Some(hook) => hook(path),
            None => durability::sync(directory),
        };
        #[cfg(not(test))]
        let result = durability::sync(directory);
        if let Err(err) = result
            && !durability::unsupported(err)
        {
            self.note_failure(
                Err(err).with_context(|| format!("Cannot sync directory {}", escaped_path(path))),
            );
        }
    }

    pub(super) fn sync_metadata(&self, directory: impl Into<OwnedFd>, path: PathBuf) {
        let mut pending = self.metadata.lock().unwrap_or_else(PoisonError::into_inner);
        pending.push((directory.into(), path));
        if pending.len() == METADATA_BATCH {
            self.flush_metadata(&mut pending);
        }
    }

    fn flush_metadata(&self, pending: &mut Vec<(OwnedFd, PathBuf)>) {
        for (directory, path) in pending.drain(..) {
            self.sync(directory, &path);
        }
    }

    pub(super) fn note_failure(&self, result: Result<()>) {
        if let Err(err) = result {
            self.failure
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .get_or_insert(err);
        }
    }

    pub(super) fn result(&self) -> Result<()> {
        self.flush_metadata(&mut self.metadata.lock().unwrap_or_else(PoisonError::into_inner));
        self.failure
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
            .map_or(Ok(()), Err)
    }
}

fn queue_error(path: &Path) -> String {
    format!(
        "Cannot use the restore directory sync queue in {}",
        escaped_path(path)
    )
}

fn inode_key((device, inode): Inode) -> [u8; 32] {
    let mut bytes = [0; 32];
    let (first, last) = bytes.split_at_mut(16);
    first.copy_from_slice(&device.to_le_bytes());
    last.copy_from_slice(&inode.to_le_bytes());
    bytes
}

fn reopen(root: &OwnedFd, path: &Path, key: &[u8]) -> rustix::io::Result<Option<OwnedFd>> {
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let mut directory = rustix::io::fcntl_dupfd_cloexec(root, 0)?;
    for name in path {
        directory = match openat(&directory, name, flags, Mode::empty()) {
            Ok(directory) => directory,
            Err(Errno::NOENT | Errno::NOTDIR | Errno::LOOP | Errno::MLINK | Errno::STALE) => {
                return Ok(None);
            }
            Err(err) => return Err(err),
        };
    }
    match fstat(&directory) {
        Ok(stat) => Ok((inode_key(inode_of(&stat)) == key).then_some(directory)),
        Err(Errno::NOENT | Errno::STALE) => Ok(None),
        Err(err) => Err(err),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::ownership::reader_base;

    #[test]
    fn a_full_queue_names_private_scratch_and_keeps_earlier_rows() -> Result<()> {
        let base = tempfile::tempdir()?;
        let catalog = base.path().join("t.db");
        std::fs::File::create(&catalog)?;
        let (mut directory, _) = reader_base(&catalog, Some(base.path()))?.scratch()?;
        directory.remove_on_drop = true;
        directory.create_database_file(QUEUE_FILE)?;
        let queue = Directories::open(directory.path())?;
        assert!(directory.path().join(QUEUE_FILE).is_file());
        queue.remember((1, 1), Path::new("first"))?;
        {
            let mut reached = queue.reached.lock().unwrap_or_else(PoisonError::into_inner);
            let reached = reached.as_mut().context("missing queue")?;
            reached.flush()?;
            let db = &reached.db;
            let pages: u32 = db.pragma_query_value(None, "page_count", |r| r.get(0))?;
            db.pragma_update(None, "max_page_count", pages)?;
        }
        assert!(
            queue
                .remember((1, 2), Path::new(&"long".repeat(4096)))
                .is_err()
        );
        let error = queue.result().err().context("expected a full queue")?;
        assert!(error.to_string().contains(&escaped_path(directory.path())));
        assert!(
            matches!(
                error.downcast_ref::<rusqlite::Error>(),
                Some(rusqlite::Error::SqliteFailure(code, _)) if code.code == rusqlite::ErrorCode::DiskFull
            ),
            "{error:#}"
        );
        let reached = queue.reached.lock().unwrap_or_else(PoisonError::into_inner);
        let db = &reached.as_ref().context("missing queue")?.db;
        assert_eq!(
            db.query_row("SELECT path FROM reached", [], |r| r.get::<_, Vec<u8>>(0))?,
            b"first"
        );
        Ok(())
    }

    #[test]
    fn a_replacement_is_reported_and_the_other_directories_are_synced() -> Result<()> {
        let root = tempfile::tempdir()?;
        let calls = std::sync::Arc::new(Mutex::new(Vec::new()));
        let hook: SyncHook = std::sync::Arc::new({
            let calls = calls.clone();
            move |path| {
                calls
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .push(path.to_path_buf());
                Ok(())
            }
        });
        SYNC.sync_scope(hook, || {
            let queue = Directories::in_memory()?;
            let root_fd = openat(
                rustix::fs::CWD,
                root.path(),
                OFlags::RDONLY | OFlags::DIRECTORY,
                Mode::empty(),
            )?;
            for name in ["normal", "replaced"] {
                std::fs::create_dir(root.path().join(name))?;
                let stat = rustix::fs::statat(&root_fd, name, rustix::fs::AtFlags::empty())?;
                queue.remember(inode_of(&stat), Path::new(name))?;
            }
            std::fs::rename(root.path().join("replaced"), root.path().join("away"))?;
            std::fs::create_dir(root.path().join("replaced"))?;
            let lost = queue.sync_reached(&root_fd, root.path());
            queue.result()?;
            assert!(matches!(lost.as_slice(), [(path, _)] if path == Path::new("/replaced")));
            assert_eq!(
                *calls.lock().unwrap_or_else(PoisonError::into_inner),
                [root.path().join("normal"), root.path().to_path_buf()]
            );
            Ok(())
        })
    }
}
