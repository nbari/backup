//! Regular files observed by a scan, kept on disk until the version commits.

use super::{ScannedFile, joined_path, path_bytes};
use crate::utils::{
    hash::ContentId,
    stat::{Attributes, Observed, Signature, Unchecked},
};
use anyhow::{Context, Result};
use rusqlite::{Connection, OpenFlags, Row, params};
use std::{
    iter,
    os::unix::ffi::OsStrExt,
    path::{Path, PathBuf},
    sync::{Mutex, MutexGuard, PoisonError},
};

pub(crate) const SCAN_BATCH: usize = 256;

pub(crate) struct ScanFiles {
    path: PathBuf,
    db: Mutex<Connection>,
}

pub(crate) struct ScanFile {
    pub file: ScannedFile,
    pub read: bool,
    pub cached: bool,
    pub sealed: bool,
}

impl ScanFiles {
    pub(crate) fn open(path: &Path) -> Result<Self> {
        let db = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        db.execute_batch(
            "PRAGMA journal_mode = OFF;
             PRAGMA synchronous = OFF;
             PRAGMA temp_store = FILE;
             PRAGMA cache_size = -8192;
             CREATE TABLE files (
                 directory BLOB NOT NULL, name BLOB NOT NULL, hash BLOB NOT NULL,
                 size INTEGER NOT NULL, mtime INTEGER NOT NULL, ctime INTEGER NOT NULL,
                 ino INTEGER NOT NULL, dev INTEGER NOT NULL, nlink INTEGER NOT NULL,
                 mode INTEGER NOT NULL, uid INTEGER NOT NULL, gid INTEGER NOT NULL,
                 sec INTEGER NOT NULL, nsec INTEGER NOT NULL, racy INTEGER NOT NULL,
                 torn INTEGER NOT NULL, weak INTEGER NOT NULL, read INTEGER NOT NULL,
                 sealed INTEGER NOT NULL, PRIMARY KEY (directory, name)
             ) WITHOUT ROWID;",
        )?;
        Ok(Self {
            path: path.to_path_buf(),
            db: Mutex::new(db),
        })
    }

    pub(super) fn db(&self) -> MutexGuard<'_, Connection> {
        self.db.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn append(&self, batch: &[ScanFile]) -> Result<()> {
        if batch.is_empty() {
            return Ok(());
        }
        let values = iter::repeat_n("(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", batch.len())
            .collect::<Vec<_>>()
            .join(",");
        let db = self.db();
        let mut stmt = db.prepare_cached(&format!("INSERT INTO files VALUES {values}"))?;
        let mut parameter = 1;
        for item in batch {
            let file = &item.file;
            let (dir, name) = key(&file.path).context("Invalid scanned file path")?;
            let Observed {
                signature: s,
                attributes: a,
            } = file.observed;
            for value in params![
                dir,
                name,
                file.hash,
                super::to_stored(s.size),
                s.mtime_ns,
                s.ctime_ns,
                super::to_stored(s.ino),
                super::to_stored(s.dev),
                super::to_stored(s.nlink),
                a.mode,
                a.uid,
                a.gid,
                a.mtime_sec,
                a.mtime_nsec,
                file.racy,
                file.torn,
                file.weak.bits(),
                item.read,
                item.sealed,
            ] {
                stmt.raw_bind_parameter(parameter, value)?;
                parameter += 1;
            }
        }
        stmt.raw_execute()?;
        Ok(())
    }

    pub(crate) fn index_contents(&self) -> Result<()> {
        self.db()
            .execute_batch("CREATE INDEX files_by_hash ON files(hash)")?;
        Ok(())
    }

    pub(crate) fn content_count(&self) -> Result<usize> {
        Ok(usize::try_from(self.db().query_row(
            "SELECT count(*) FROM (SELECT DISTINCT hash FROM files)",
            [],
            |row| row.get::<_, i64>(0),
        )?)?)
    }

    pub(crate) fn hashes(&self, after: Option<ContentId>, limit: usize) -> Result<Vec<ContentId>> {
        let db = self.db();
        let mut stmt = db.prepare_cached(if after.is_some() {
            "SELECT DISTINCT hash FROM files WHERE hash > ?1 ORDER BY hash LIMIT ?2"
        } else {
            "SELECT DISTINCT hash FROM files ORDER BY hash LIMIT ?2"
        })?;
        Ok(stmt
            .query_map(params![after, i64::try_from(limit)?], |row| row.get(0))?
            .collect::<rusqlite::Result<_>>()?)
    }

    pub(crate) fn any_sealed(&self, hash: ContentId) -> Result<bool> {
        Ok(self
            .db()
            .prepare_cached("SELECT EXISTS (SELECT 1 FROM files WHERE hash = ?1 AND sealed = 1)")?
            .query_row([hash], |row| row.get(0))?)
    }

    pub(crate) fn sources(
        &self,
        hash: ContentId,
        after: Option<&Path>,
    ) -> Result<Vec<(PathBuf, bool)>> {
        let db = self.db();
        let mut stmt = db.prepare_cached(
            "SELECT directory, name, read FROM files
             WHERE hash = ?1 AND (directory, name) > (?2, ?3)
             ORDER BY directory, name LIMIT ?4",
        )?;
        let (parent, name) = after.and_then(key).unwrap_or_default();
        Ok(stmt
            .query_map(
                params![hash, parent, name, i64::try_from(SCAN_BATCH)?],
                |row| Ok((joined_path(row.get(0)?, row.get(1)?), row.get(2)?)),
            )?
            .collect::<rusqlite::Result<_>>()?)
    }

    pub(crate) fn contains(&self, path: &Path) -> Result<bool> {
        let Some((parent, name)) = key(path) else {
            return Ok(false);
        };
        self.has_name(parent, name)
    }

    pub(super) fn has_name(&self, parent: &[u8], name: &[u8]) -> Result<bool> {
        Ok(self
            .db()
            .prepare_cached(
                "SELECT EXISTS (SELECT 1 FROM files WHERE directory = ?1 AND name = ?2)",
            )?
            .query_row(params![parent, name], |row| row.get(0))?)
    }

    pub(crate) fn remove(&self, paths: &[PathBuf]) -> Result<()> {
        let db = self.db();
        let mut stmt = db.prepare_cached("DELETE FROM files WHERE directory = ?1 AND name = ?2")?;
        for path in paths {
            let (parent, name) = key(path).context("Invalid scanned file path")?;
            stmt.execute(params![parent, name])?;
        }
        Ok(())
    }

    /// Use a separate reader so recording can still check whether a carried
    /// entry has a regular file above it while the scan cursor is open.
    pub(super) fn reader(&self) -> Result<Connection> {
        let reader = Connection::open_with_flags(
            &self.path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        reader.execute_batch("PRAGMA cache_size = -2048;")?;
        Ok(reader)
    }

    pub(super) fn linked(&self) -> Result<Vec<ScannedFile>> {
        let db = self.db();
        let mut stmt = db.prepare("SELECT * FROM files WHERE nlink NOT IN (0,1) AND torn = 0")?;
        Ok(stmt
            .query_map([], scanned)?
            .collect::<rusqlite::Result<_>>()?)
    }
}

fn key(path: &Path) -> Option<(&[u8], &[u8])> {
    Some((path_bytes(path.parent()?), path.file_name()?.as_bytes()))
}

pub(super) fn scanned(row: &Row<'_>) -> rusqlite::Result<ScannedFile> {
    Ok(ScannedFile {
        path: joined_path(row.get(0)?, row.get(1)?),
        hash: row.get(2)?,
        observed: Observed {
            signature: Signature {
                size: super::from_stored(row.get(3)?),
                mtime_ns: row.get(4)?,
                ctime_ns: row.get(5)?,
                ino: super::from_stored(row.get(6)?),
                dev: super::from_stored(row.get(7)?),
                nlink: super::from_stored(row.get(8)?),
            },
            attributes: Attributes {
                mode: row.get(9)?,
                uid: row.get(10)?,
                gid: row.get(11)?,
                mtime_sec: row.get(12)?,
                mtime_nsec: row.get(13)?,
            },
        },
        racy: row.get(14)?,
        torn: row.get(15)?,
        weak: Unchecked::from_bits(row.get(16)?),
    })
}
