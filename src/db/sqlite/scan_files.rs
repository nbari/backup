//! Regular files observed by a scan, kept on disk until the version commits.

use super::{
    ScannedFile,
    attributes::{Metadata, intern},
    joined_path, path_bytes,
};
use crate::utils::{
    attributes::Snapshot,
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
    db: Mutex<Connection>,
    base: PathBuf,
}

pub(crate) struct ScanFile {
    pub file: ScannedFile,
    pub read: bool,
    pub cached: bool,
    pub sealed: bool,
    pub attrs: AttributeLook,
}

pub(crate) enum AttributeLook {
    NotSeen,
    Cached,
    Read(Snapshot, bool),
    Staged(StagedLook),
}

pub(crate) struct StagedLook {
    state: i64,
    access: i64,
    default: i64,
    missing: u8,
    system: u8,
    set: Option<i64>,
    bytes: usize,
    seen: bool,
}

impl StagedLook {
    fn new(look: &Snapshot, set: Option<i64>, seen: bool) -> Self {
        Self {
            state: look.state,
            access: look.access,
            default: look.default,
            missing: look.missing,
            system: look.system,
            set,
            bytes: look.data.as_ref().map_or(0, |data| data.len()),
            seen,
        }
    }
}

impl AttributeLook {
    pub(crate) fn bytes(&self) -> usize {
        match self {
            Self::Read(look, _) => look.data.as_ref().map_or(0, |data| data.len()),
            Self::Staged(look) => look.bytes,
            Self::NotSeen | Self::Cached => 0,
        }
    }

    fn seen(&self) -> bool {
        matches!(
            self,
            Self::Cached | Self::Staged(StagedLook { seen: true, .. })
        )
    }

    pub(crate) fn stage(&mut self, files: Option<&ScanFiles>) -> Result<()> {
        if let Self::Read(look, seen) = self {
            let set = match (files, look.data.as_deref()) {
                (Some(files), Some(data)) => intern(&files.db(), data)
                    .map(Some)
                    .map_err(|err| files.full(err))?,
                _ => None,
            };
            *self = Self::Staged(StagedLook::new(look, set, *seen));
        }
        Ok(())
    }

    fn staged(&self) -> Result<Option<&StagedLook>> {
        match self {
            Self::Staged(look) => Ok(Some(look)),
            Self::Cached | Self::NotSeen => Ok(None),
            Self::Read(..) => anyhow::bail!("Attribute bytes reached the scan row writer"),
        }
    }
}
impl ScanFiles {
    pub(crate) fn open(
        path: &Path,
        base: &Path,
        unlink: impl FnOnce() -> Result<()>,
    ) -> Result<Self> {
        // Use POSIX locking on all supported platforms, including macOS.
        let db = Connection::open_with_flags_and_vfs(
            path,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
            "unix-excl",
        )?;
        // The Unix pager keeps the main database open. With journaling off it
        // never opens a journal or checks the database name before a write.
        unlink()?;
        db.execute_batch(
            "PRAGMA journal_mode = OFF;
             PRAGMA locking_mode = EXCLUSIVE;
             PRAGMA synchronous = OFF;
             PRAGMA temp_store = FILE;
             PRAGMA cache_size = -8192;
             CREATE TABLE AttributeSets (
                 set_id INTEGER PRIMARY KEY, hash BLOB NOT NULL UNIQUE, data BLOB NOT NULL
             );
             CREATE TABLE files (
                 directory BLOB NOT NULL, name BLOB NOT NULL, hash BLOB NOT NULL,
                 size INTEGER NOT NULL, mtime INTEGER NOT NULL, ctime INTEGER NOT NULL,
                 ino INTEGER NOT NULL, dev INTEGER NOT NULL, nlink INTEGER NOT NULL,
                 mode INTEGER NOT NULL, uid INTEGER NOT NULL, gid INTEGER NOT NULL,
                 sec INTEGER NOT NULL, nsec INTEGER NOT NULL, racy INTEGER NOT NULL,
                 torn INTEGER NOT NULL, weak INTEGER NOT NULL, read INTEGER NOT NULL,
                 sealed INTEGER NOT NULL, attrs_seen INTEGER NOT NULL,
                 attrs_state INTEGER, access_acl INTEGER, default_acl INTEGER,
                 attrs_missing INTEGER, attrs_system INTEGER, attrs_id INTEGER,
                 PRIMARY KEY (directory, name)
             ) WITHOUT ROWID;
             CREATE TABLE directories (
                 path BLOB PRIMARY KEY, attrs_state INTEGER NOT NULL,
                 access_acl INTEGER NOT NULL, default_acl INTEGER NOT NULL,
                 attrs_missing INTEGER NOT NULL, attrs_system INTEGER NOT NULL, attrs_id INTEGER
             ) WITHOUT ROWID;
             CREATE TABLE files_by_hash (
                 hash BLOB NOT NULL, directory BLOB NOT NULL, name BLOB NOT NULL,
                 PRIMARY KEY (hash, directory, name)
             ) WITHOUT ROWID;",
        )?;
        Ok(Self {
            db: Mutex::new(db),
            base: base.to_path_buf(),
        })
    }

    pub(super) fn of_slice(files: &[ScannedFile]) -> Result<Self> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("scan.sqlite");
        std::fs::File::create_new(&path)?;
        let scan = Self::open(&path, directory.path(), || Ok(std::fs::remove_file(&path)?))?;
        for batch in files.chunks(SCAN_BATCH) {
            let batch: Vec<_> = batch
                .iter()
                .cloned()
                .map(|file| ScanFile {
                    file,
                    read: true,
                    cached: false,
                    sealed: false,
                    attrs: AttributeLook::NotSeen,
                })
                .collect();
            scan.append(&batch)?;
        }
        Ok(scan)
    }

    pub(super) fn db(&self) -> MutexGuard<'_, Connection> {
        self.db.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn append(&self, batch: &[ScanFile]) -> Result<()> {
        self.append_rows(batch).map_err(|err| self.full(err))
    }

    fn append_rows(&self, batch: &[ScanFile]) -> Result<()> {
        if batch.is_empty() {
            return Ok(());
        }
        let values = iter::repeat_n(
            "(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            batch.len(),
        )
        .collect::<Vec<_>>()
        .join(",");
        let db = self.db();
        let mut stmt = db.prepare_cached(&format!("INSERT INTO files VALUES {values}"))?;
        let mut parameter = 1;
        for item in batch {
            let file = &item.file;
            let look = item.attrs.staged()?;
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
                item.attrs.seen(),
                look.map(|look| look.state),
                look.map(|look| look.access),
                look.map(|look| look.default),
                look.map(|look| look.missing),
                look.map(|look| look.system),
                look.and_then(|look| look.set),
            ] {
                stmt.raw_bind_parameter(parameter, value)?;
                parameter += 1;
            }
        }
        stmt.raw_execute()?;
        Ok(())
    }

    pub(crate) fn append_directory(&self, path: &Path, look: &Snapshot) -> Result<()> {
        let db = self.db();
        let id = look
            .data
            .as_deref()
            .map(|data| intern(&db, data))
            .transpose()
            .map_err(|err| self.full(err))?;
        db.prepare_cached("INSERT OR REPLACE INTO directories VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)")
            .and_then(|mut stmt| {
                stmt.execute(params![
                    path_bytes(path),
                    look.state,
                    look.access,
                    look.default,
                    look.missing,
                    look.system,
                    id,
                ])
            })
            .map_err(|err| self.full(err.into()))?;
        Ok(())
    }

    pub(crate) fn index_contents(&self) -> Result<()> {
        let started = std::time::Instant::now();
        self.db()
            .execute(INDEX_CONTENTS, [])
            .map_err(|err| self.full(err.into()))?;
        tracing::debug!("Indexed scanned contents in {:?}", started.elapsed());
        Ok(())
    }

    pub(crate) fn content_count(&self) -> Result<usize> {
        Ok(usize::try_from(self.db().query_row(
            COUNT_CONTENTS,
            [],
            |row| row.get::<_, i64>(0),
        )?)?)
    }

    pub(crate) fn hashes(&self, after: Option<ContentId>, limit: usize) -> Result<Vec<ContentId>> {
        let db = self.db();
        let mut stmt = db.prepare_cached(if after.is_some() {
            HASHES_AFTER
        } else {
            HASHES_FIRST
        })?;
        Ok(stmt
            .query_map(params![after, i64::try_from(limit)?], |row| row.get(0))?
            .collect::<rusqlite::Result<_>>()?)
    }

    pub(crate) fn any_sealed(&self, hash: ContentId) -> Result<bool> {
        Ok(self
            .db()
            .prepare_cached(ANY_SEALED)?
            .query_row([hash], |row| row.get(0))?)
    }

    pub(crate) fn sources(
        &self,
        hash: ContentId,
        after: Option<&Path>,
    ) -> Result<Vec<(PathBuf, bool)>> {
        let db = self.db();
        let mut stmt = db.prepare_cached(SOURCES)?;
        let (parent, name) = after.and_then(key).unwrap_or_default();
        Ok(stmt
            .query_map(
                params![hash, parent, name, i64::try_from(SCAN_BATCH)?],
                |row| Ok((joined_path(row.get(0)?, row.get(1)?), row.get(2)?)),
            )?
            .collect::<rusqlite::Result<_>>()?)
    }

    pub(crate) fn contains(&self, path: &Path) -> Result<bool> {
        contains(&self.db(), path)
    }

    pub(crate) fn remove(&self, paths: &[PathBuf]) -> Result<()> {
        self.remove_rows(paths).map_err(|err| self.full(err))
    }

    fn remove_rows(&self, paths: &[PathBuf]) -> Result<()> {
        let db = self.db();
        let mut stmt = db.prepare_cached("DELETE FROM files WHERE directory = ?1 AND name = ?2")?;
        for path in paths {
            let (parent, name) = key(path).context("Invalid scanned file path")?;
            stmt.execute(params![parent, name])?;
        }
        Ok(())
    }

    fn full(&self, err: anyhow::Error) -> anyhow::Error {
        crate::db::space::temporary(err, &self.base)
    }

    pub(super) fn linked(db: &Connection) -> Result<Vec<ScannedFile>> {
        let mut stmt = db.prepare("SELECT * FROM files WHERE nlink NOT IN (0,1) AND torn = 0")?;
        Ok(stmt
            .query_map([], scanned)?
            .collect::<rusqlite::Result<_>>()?)
    }
}

pub(super) fn directory_attributes(db: &Connection, path: &Path) -> Result<Option<Metadata>> {
    use rusqlite::OptionalExtension as _;
    Ok(db
        .prepare_cached(
            "SELECT attrs_state, access_acl, default_acl, attrs_missing, attrs_system, attrs_id
         FROM directories WHERE path = ?1",
        )?
        .query_row([path_bytes(path)], |row| Metadata::staged(row, 0))
        .optional()?
        .flatten())
}

// Build only when planning needs it. Inserting into the existing primary key
// keeps the index in the scan database without a separate SQLite sorter.
const INDEX_CONTENTS: &str = "INSERT INTO files_by_hash SELECT hash, directory, name FROM files";
const COUNT_CONTENTS: &str = "SELECT count(*) FROM (SELECT DISTINCT hash FROM files_by_hash)";
const HASHES_FIRST: &str = "SELECT DISTINCT hash FROM files_by_hash ORDER BY hash LIMIT ?2";
const HASHES_AFTER: &str =
    "SELECT DISTINCT hash FROM files_by_hash WHERE hash > ?1 ORDER BY hash LIMIT ?2";
const ANY_SEALED: &str = "SELECT EXISTS (
    SELECT 1 FROM files_by_hash AS idx CROSS JOIN files USING (directory, name)
    WHERE idx.hash = ?1 AND files.sealed = 1
)";
const SOURCES: &str = "SELECT idx.directory, idx.name, files.read
    FROM files_by_hash AS idx CROSS JOIN files USING (directory, name)
    WHERE idx.hash = ?1 AND (idx.directory, idx.name) > (?2, ?3)
    ORDER BY idx.directory, idx.name LIMIT ?4";
pub(super) const BY_NAME: &str = "SELECT * FROM files ORDER BY directory, name";

pub(super) fn has_name(db: &Connection, parent: &[u8], name: &[u8]) -> Result<bool> {
    Ok(db
        .prepare_cached("SELECT EXISTS (SELECT 1 FROM files WHERE directory = ?1 AND name = ?2)")?
        .query_row(params![parent, name], |row| row.get(0))?)
}

pub(super) fn contains(db: &Connection, path: &Path) -> Result<bool> {
    let Some((parent, name)) = key(path) else {
        return Ok(false);
    };
    has_name(db, parent, name)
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{db::sqlite::assert_indexed_queries, engine::testing::TempRoot};
    use std::{fs, process::Command};

    #[test]
    fn large_sets_are_shared_on_disk_before_file_rows_are_queued() -> Result<()> {
        let scan = ScanFiles::of_slice(&[])?;
        let data = std::sync::Arc::new(vec![7; 240 * 1024]);
        let look = Snapshot {
            data: Some(data.clone()),
            state: 1,
            missing: 0,
            system: 1,
            access: 1,
            default: 0,
        };
        let mut batch = Vec::with_capacity(SCAN_BATCH);
        for i in 0..SCAN_BATCH {
            let mut attrs = AttributeLook::Read(look.clone(), true);
            attrs.stage(Some(&scan))?;
            assert!(matches!(attrs, AttributeLook::Staged(_)));
            assert_eq!(std::sync::Arc::strong_count(&data), 2);
            batch.push(ScanFile {
                file: ScannedFile::of(
                    PathBuf::from(format!("/src/file-{i}")),
                    ContentId::named("content"),
                ),
                read: false,
                cached: true,
                sealed: false,
                attrs,
            });
        }
        scan.append(&batch)?;
        let db = scan.db();
        assert_eq!(
            db.query_row(
                "SELECT count(*), sum(length(data)) FROM AttributeSets",
                [],
                |r| { Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?)) }
            )?,
            (1, i64::try_from(data.len())?)
        );
        assert_eq!(
            db.query_row(
                "SELECT count(*) FROM files JOIN AttributeSets ON attrs_id = set_id WHERE attrs_seen",
                [],
                |r| r.get::<_, i64>(0)
            )?,
            i64::try_from(SCAN_BATCH)?
        );
        Ok(())
    }

    #[test]
    fn a_full_scan_database_names_the_temporary_directory() -> Result<()> {
        let root = TempRoot::new()?;
        let temp = root.path().join("temp");
        fs::create_dir(&temp)?;
        let path = temp.join("scan.sqlite");
        fs::File::create_new(&path)?;
        let scan = ScanFiles::open(&path, &temp, || Ok(fs::remove_file(&path)?))?;
        {
            let db = scan.db();
            let pages: u32 = db.pragma_query_value(None, "page_count", |row| row.get(0))?;
            db.pragma_update(None, "max_page_count", pages)?;
        }
        let batch = (0..SCAN_BATCH)
            .map(|i| ScanFile {
                file: ScannedFile::of(temp.join(format!("file-{i}")), ContentId::named("content")),
                read: true,
                cached: false,
                sealed: false,
                attrs: AttributeLook::NotSeen,
            })
            .collect::<Vec<_>>();
        let Err(err) = scan.append(&batch) else {
            anyhow::bail!("scan should reach its page limit");
        };
        assert!(matches!(err.downcast_ref::<rusqlite::Error>(),
            Some(rusqlite::Error::SqliteFailure(err, _)) if err.code == rusqlite::ErrorCode::DiskFull));
        let shown = format!("{err:#}");
        assert!(
            shown.contains(&format!(
                "temporary directory {}",
                crate::utils::format::escaped_path(&temp)
            )),
            "{shown}"
        );
        assert!(!shown.contains("configuration directory"), "{shown}");
        Ok(())
    }

    #[test]
    fn scan_queries_use_the_database_btrees() -> Result<()> {
        let files = ScanFiles::of_slice(&[])?;
        let db = files.db();
        assert_indexed_queries(
            &db,
            [
                ("index contents", INDEX_CONTENTS),
                ("count contents", COUNT_CONTENTS),
                ("first hashes", HASHES_FIRST),
                ("more hashes", HASHES_AFTER),
                ("sealed", ANY_SEALED),
                ("source paths", SOURCES),
                ("record files", BY_NAME),
            ],
        )
    }

    #[test]
    fn exiting_with_a_live_scan_leaves_no_database() -> Result<()> {
        const CHILD_BASE: &str = "BACKUP_TEST_SCAN_EXIT_BASE";
        const EXIT_WITHOUT_DROPPING: i32 = 27;
        if let Some(base) = std::env::var_os(CHILD_BASE) {
            let _files = exercise_live_scan(Path::new(&base))?;
            // As with a killed scan, no connection or directory destructor runs.
            std::process::exit(EXIT_WITHOUT_DROPPING);
        }
        let directory = TempRoot::new()?;
        let status = Command::new(std::env::current_exe()?)
            .args(["exiting_with_a_live_scan_leaves_no_database", "--nocapture"])
            .env(CHILD_BASE, directory.path())
            .status()?;
        assert_eq!(status.code(), Some(EXIT_WITHOUT_DROPPING));
        assert_eq!(fs::read_dir(directory.path())?.count(), 0);
        Ok(())
    }

    fn exercise_live_scan(directory: &Path) -> Result<ScanFiles> {
        let path = directory.join("scan.sqlite");
        fs::File::create_new(&path)?;
        let files = ScanFiles::open(&path, directory, || Ok(fs::remove_file(&path)?))?;
        {
            let db = files.db();
            assert_eq!(
                db.pragma_query_value(None, "journal_mode", |row| row.get::<_, String>(0))?,
                "off"
            );
            assert_eq!(
                db.pragma_query_value(None, "temp_store", |row| row.get::<_, i64>(0))?,
                1
            );
            db.execute_batch("PRAGMA cache_size = 1;")?;
        }
        for n in 0..4 {
            let batch = (0..SCAN_BATCH)
                .map(|i| {
                    let file = format!("file-{n}-{i:03}");
                    ScanFile {
                        file: ScannedFile::of(directory.join(&file), ContentId::named(&file)),
                        read: true,
                        cached: false,
                        sealed: true,
                        attrs: AttributeLook::NotSeen,
                    }
                })
                .collect::<Vec<_>>();
            files.append(&batch)?;
        }
        files.index_contents()?;
        assert_eq!(files.content_count()?, SCAN_BATCH * 4);
        {
            let db = files.db();
            let mut ordered = db.prepare(BY_NAME)?;
            let mut rows = ordered.query([])?;
            let first = rows.next()?.context("missing scan row")?;
            let file = scanned(first)?;
            assert!(contains(&db, &file.path)?);
        }
        assert!(!path.exists());
        assert_eq!(fs::read_dir(directory)?.count(), 0);
        Ok(files)
    }
}
