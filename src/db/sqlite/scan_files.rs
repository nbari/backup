//! Regular files observed by a scan, kept on disk until the version commits.

use super::{
    ScannedFile,
    attributes::{self, Metadata},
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
    pub cache_tag: bool,
    pub read_bytes: Option<u64>,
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
    attrs_state: u8,
    acl_state: u8,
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
            attrs_state: look.attrs_state as u8,
            acl_state: look.acl_state as u8,
            set,
            bytes: look.data.as_ref().map_or(0, |data| data.len()),
            seen,
        }
    }
}

impl AttributeLook {
    pub(crate) fn needs_staging(&self) -> bool {
        matches!(self, Self::Read(look, _) if look.data.is_some() || !look.indirect.is_empty())
    }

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

    pub(crate) fn stage(
        &mut self,
        files: Option<&ScanFiles>,
        store: impl FnMut(&mut dyn std::io::Read) -> Result<(i64, ContentId)>,
    ) -> Result<()> {
        if let Self::Read(look, seen) = self {
            let set = if let Some(files) = files {
                attributes::stage(&files.db(), look, store).map_err(|err| files.full(err))?
            } else {
                None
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
             CREATE TABLE AttributeContents (
                 set_id INTEGER NOT NULL, item INTEGER NOT NULL, content_id INTEGER NOT NULL,
                 PRIMARY KEY (set_id, item)
             ) WITHOUT ROWID;
             CREATE TABLE StagedAttributeContents (
                 set_id INTEGER NOT NULL, item INTEGER NOT NULL, content_id INTEGER NOT NULL,
                 identity BLOB NOT NULL, PRIMARY KEY (set_id, item)
             ) WITHOUT ROWID;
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
                 extent INTEGER NOT NULL, read_size INTEGER, retried INTEGER NOT NULL, cache_tag INTEGER NOT NULL,
                 birth_sec INTEGER, birth_nsec INTEGER, flags INTEGER,
                 plain_state INTEGER, acl_state INTEGER, flags_state INTEGER NOT NULL,
                 PRIMARY KEY (directory, name)
             ) WITHOUT ROWID;
             CREATE TABLE directories (
                 path BLOB PRIMARY KEY, attrs_state INTEGER NOT NULL,
                 access_acl INTEGER NOT NULL, default_acl INTEGER NOT NULL,
                 attrs_missing INTEGER NOT NULL, attrs_system INTEGER NOT NULL, attrs_id INTEGER,
                 plain_state INTEGER NOT NULL, acl_state INTEGER NOT NULL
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

    pub(crate) fn of_slice(files: &[ScannedFile]) -> Result<Self> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("scan.sqlite");
        std::fs::File::create_new(&path)?;
        let scan = Self::open(&path, directory.path(), || Ok(std::fs::remove_file(&path)?))?;
        for batch in files.chunks(SCAN_BATCH) {
            let batch: Vec<_> = batch
                .iter()
                .cloned()
                .map(|file| ScanFile {
                    cache_tag: false,
                    read_bytes: Some(file.observed.signature.size),
                    file,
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
        self.append_rows(batch, false).map_err(|err| self.full(err))
    }

    pub(crate) fn replace(&self, batch: &[ScanFile]) -> Result<()> {
        self.append_rows(batch, true).map_err(|err| self.full(err))
    }

    fn append_rows(&self, batch: &[ScanFile], retried: bool) -> Result<()> {
        if batch.is_empty() {
            return Ok(());
        }
        let values = iter::repeat_n(
            "(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            batch.len(),
        )
        .collect::<Vec<_>>()
        .join(",");
        let db = self.db();
        let insert = if retried {
            "INSERT OR REPLACE"
        } else {
            "INSERT"
        };
        let mut stmt = db.prepare_cached(&format!("{insert} INTO files VALUES {values}"))?;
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
                item.read_bytes.is_some(),
                item.sealed,
                item.attrs.seen(),
                look.map(|look| look.state),
                look.map(|look| look.access),
                look.map(|look| look.default),
                look.map(|look| look.missing),
                look.map(|look| look.system),
                look.and_then(|look| look.set),
                super::to_stored(item.read_bytes.unwrap_or(s.size)),
                item.read_bytes.map(super::to_stored),
                retried,
                item.cache_tag,
                a.birth_time.map(|(sec, _)| sec),
                a.birth_time.map(|(_, nsec)| nsec),
                a.flags.bits().map(super::to_stored),
                look.map(|look| look.attrs_state),
                look.map(|look| look.acl_state),
                crate::utils::attributes::State::of_flags(a.flags) as u8,
            ] {
                stmt.raw_bind_parameter(parameter, value)?;
                parameter += 1;
            }
        }
        stmt.raw_execute()?;
        Ok(())
    }

    pub(crate) fn set_torn(&self, paths: &[PathBuf], torn: bool) -> Result<()> {
        if paths.is_empty() {
            return Ok(());
        }
        let db = self.db();
        let mut update = db.prepare_cached(
            "UPDATE files SET torn = ?3, racy = racy OR NOT ?3, attrs_seen = 0
             WHERE (directory, name) = (?1, ?2)",
        )?;
        for path in paths {
            let (parent, name) = key(path).context("Invalid scanned file path")?;
            update
                .execute(params![parent, name, torn])
                .map_err(|err| self.full(err.into()))?;
        }
        Ok(())
    }

    /// Reconcile only inodes with a proven retry or disagreeing readings.
    /// Keep the original donor rows while updating names: a name whose
    /// reading is replaced must not change the proof offered to later names.
    pub(crate) fn agree_linked_reads(
        &self,
        look: impl FnMut(&Path) -> Option<Signature>,
    ) -> Result<(usize, usize)> {
        self.reconcile_links(look).map_err(|err| self.full(err))
    }

    fn reconcile_links(
        &self,
        mut look: impl FnMut(&Path) -> Option<Signature>,
    ) -> Result<(usize, usize)> {
        let compared = !crate::utils::file_flags::System::NATIVE.table().ignored;
        let compared = super::to_stored(compared);
        let different = format!(
            "min(hash) != max(hash) OR min(mode) != max(mode)
            OR min(uid) != max(uid) OR min(gid) != max(gid)
            OR min(sec) != max(sec) OR min(nsec) != max(nsec)
            OR min(coalesce(flags, 0) & {compared}) != max(coalesce(flags, 0) & {compared})
            OR min(flags_state >= 2) != max(flags_state >= 2)"
        );
        let db = self.db();
        db.execute_batch(&format!(
            "CREATE TEMP TABLE link_reads AS
             WITH linked AS MATERIALIZED (
                 SELECT DISTINCT dev, ino FROM files WHERE nlink NOT IN (0, 1)
             ), changed AS MATERIALIZED (
                 SELECT dev, ino FROM files CROSS JOIN linked USING (dev, ino)
                 GROUP BY dev, ino HAVING count(*) > 1 AND (max(retried) OR {different})
             )
             SELECT files.* FROM files CROSS JOIN changed USING (dev, ino);
             CREATE INDEX link_proofs ON link_reads (dev, ino, ctime, retried DESC, directory, name)
                 WHERE read AND NOT racy AND NOT torn;"
        ))?;

        let mut agreed = 0;
        {
            let mut query = db.prepare(
                "WITH proofs AS (
                     SELECT dev, ino, min(ctime) AS oldest, max(ctime) AS newest
                     FROM link_reads WHERE read AND NOT racy AND NOT torn GROUP BY dev, ino
                 )
                 SELECT directory, name, dev, ino FROM link_reads JOIN proofs USING (dev, ino)
                 WHERE NOT cache_tag AND (ctime != oldest OR ctime != newest OR racy OR torn OR weak != 0)",
            )?;
            let mut names = query.query([])?;
            let mut adopt = db.prepare(
                "UPDATE files
                 SET (hash, size, mtime, ctime, nlink, mode, uid, gid, sec, nsec, racy, torn, weak, sealed,
                      attrs_seen, attrs_state, access_acl, default_acl, attrs_missing, attrs_system, attrs_id, extent, birth_sec, birth_nsec, flags, plain_state, acl_state, flags_state) =
                     (proof.hash, proof.size, proof.mtime, proof.ctime, proof.nlink,
                      proof.mode, proof.uid, proof.gid, proof.sec, proof.nsec, 0, 0, proof.weak, proof.sealed,
                      proof.attrs_seen, proof.attrs_state, proof.access_acl, proof.default_acl,
                      proof.attrs_missing, proof.attrs_system, proof.attrs_id, proof.extent,
                      proof.birth_sec, proof.birth_nsec, proof.flags, proof.plain_state, proof.acl_state, proof.flags_state)
                 FROM (
                     SELECT * FROM link_reads
                     WHERE (dev, ino, ctime) = (?3, ?4, ?5) AND read AND NOT racy AND NOT torn
                     ORDER BY retried DESC, directory, name LIMIT 1
                 ) AS proof
                 WHERE (files.directory, files.name) = (?1, ?2)
                   AND (files.ctime != proof.ctime OR files.racy OR files.torn OR files.weak != 0)",
            )?;
            while let Some(row) = names.next()? {
                let path = joined_path(row.get(0)?, row.get(1)?);
                let (dev, ino) = (row.get::<_, i64>(2)?, row.get::<_, i64>(3)?);
                if let Some(now) = look(&path)
                    && (super::to_stored(now.dev), super::to_stored(now.ino)) == (dev, ino)
                {
                    let (directory, name) = key(&path).context("Invalid scanned file path")?;
                    agreed += adopt.execute(params![directory, name, dev, ino, now.ctime_ns])?;
                }
            }
        }

        let apart = db.query_row(
            &format!(
                "SELECT count(*) FROM (
                     SELECT 1 FROM files WHERE (dev, ino) IN (SELECT dev, ino FROM link_reads)
                     GROUP BY dev, ino HAVING {different}
                 )"
            ),
            [],
            |row| row.get::<_, i64>(0),
        )?;
        db.execute("DROP TABLE link_reads", [])?;
        Ok((agreed, usize::try_from(apart)?))
    }

    pub(crate) fn scan_sizes(&self) -> Result<(u128, u128)> {
        let db = self.db();
        let mut query = db.prepare("SELECT extent, read_size FROM files")?;
        let mut rows = query.query([])?;
        let (mut seen, mut read) = (0, 0);
        while let Some(row) = rows.next()? {
            let size = super::from_stored(row.get(0)?);
            let bytes = row.get::<_, Option<i64>>(1)?.map(super::from_stored);
            seen += u128::from(size);
            read += u128::from(bytes.unwrap_or_default());
        }
        Ok((seen, read))
    }

    pub(crate) fn torn_page(&self, after: Option<&Path>) -> Result<Vec<PathBuf>> {
        let db = self.db();
        let (parent, name) = after.and_then(key).unwrap_or_default();
        let mut query = db.prepare_cached(
            "SELECT directory, name FROM files
             WHERE torn = 1 AND (directory, name) > (?1, ?2)
             ORDER BY directory, name LIMIT ?3",
        )?;
        Ok(query
            .query_map(params![parent, name, i64::try_from(SCAN_BATCH)?], |row| {
                Ok(joined_path(row.get(0)?, row.get(1)?))
            })?
            .collect::<rusqlite::Result<_>>()?)
    }

    pub(crate) fn append_directory(
        &self,
        path: &Path,
        look: &Snapshot,
        store: impl FnMut(&mut dyn std::io::Read) -> Result<(i64, ContentId)>,
    ) -> Result<()> {
        let db = self.db();
        let id = attributes::stage(&db, look, store).map_err(|err| self.full(err))?;
        db.prepare_cached(
            "INSERT OR REPLACE INTO directories VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        )
        .and_then(|mut stmt| {
            stmt.execute(params![
                path_bytes(path),
                look.state,
                look.access,
                look.default,
                look.missing,
                look.system,
                id,
                look.attrs_state as u8,
                look.acl_state as u8,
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
            "SELECT attrs_state, access_acl, default_acl, attrs_missing, attrs_system, attrs_id, plain_state, acl_state
         FROM directories WHERE path = ?1",
        )?
        .query_row([path_bytes(path)], |row| Metadata::staged(row, 0, 6))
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
                birth_time: super::history::birth_time(row, 30)?,
                flags: super::history::flags_in(row, 32, 35)?,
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
    fn a_reused_inode_can_supply_only_a_reading_with_the_current_ctime() -> Result<()> {
        let file = |name, content, ino, ctime_ns| {
            let mut file = ScannedFile::of(Path::new("/src").join(name), ContentId::named(content));
            file.racy = false;
            file.observed.signature = Signature {
                dev: 5,
                ino,
                ctime_ns,
                nlink: 2,
                ..Signature::default()
            };
            file
        };
        let mut recent = file("recent", "unproven", 17, 30);
        recent.racy = true;
        let mut torn = file("torn", "torn", 17, 40);
        torn.torn = true;
        let scan = ScanFiles::of_slice(&[
            file("gone", "old", 17, 10),
            file("updated", "old", 17, 10),
            file("unmatched", "old", 17, 10),
            file("other-inode", "old", 17, 10),
            file("tag", "old", 17, 10),
            file("new", "new", 17, 20),
            recent,
            torn,
            file("stable-a", "stable", 18, 20),
            file("stable-b", "stable", 18, 20),
        ])?;
        {
            let db = scan.db();
            db.execute("UPDATE files SET retried = 1 WHERE name = ?1", [b"new"])?;
            db.execute("UPDATE files SET cache_tag = 1 WHERE name = ?1", [b"tag"])?;
        }
        let look = |path: &Path| {
            let (ino, ctime_ns) = match path.file_name()?.to_str()? {
                "gone" => return None,
                "updated" | "new" => (17, 20),
                "unmatched" => (17, 30),
                "other-inode" => (19, 20),
                "recent" | "torn" => (17, 40),
                unexpected => unreachable!("Unexpected follow-up look at {unexpected}"),
            };
            Some(Signature {
                dev: 5,
                ino,
                ctime_ns,
                ..Signature::default()
            })
        };
        assert_eq!(scan.agree_linked_reads(look)?, (1, 1));
        let db = scan.db();
        let mut current = db.prepare("SELECT hash, ctime FROM files WHERE name = ?1")?;
        for (name, content, ctime) in [
            ("gone", "old", 10),
            ("updated", "new", 20),
            ("unmatched", "old", 10),
            ("other-inode", "old", 10),
            ("tag", "old", 10),
            ("recent", "unproven", 30),
            ("torn", "torn", 40),
        ] {
            let seen =
                current.query_row([name.as_bytes()], |row| Ok((row.get(0)?, row.get(1)?)))?;
            assert_eq!(seen, (ContentId::named(content), ctime), "{name}");
        }
        Ok(())
    }

    #[test]
    fn large_sets_are_shared_on_disk_before_file_rows_are_queued() -> Result<()> {
        let scan = ScanFiles::of_slice(&[])?;
        let mut data = vec![1, 1];
        for name in [b"user.a", b"user.b", b"user.c", b"user.d"] {
            data.push(1);
            data.push(u8::try_from(name.len())?);
            data.extend(61_440_u32.to_le_bytes());
            data.extend(name);
            data.resize(data.len() + 61_440, 7);
        }
        let data = std::sync::Arc::new(data);
        let look = Snapshot {
            data: Some(data.clone()),
            indirect: std::collections::BTreeMap::new(),
            state: 1,
            missing: 0,
            system: 1,
            access: 1,
            default: 0,
            attrs_state: crate::utils::attributes::State::Present,
            acl_state: crate::utils::attributes::State::Absent,
        };
        let mut batch = Vec::with_capacity(SCAN_BATCH);
        for i in 0..SCAN_BATCH {
            let mut attrs = AttributeLook::Read(look.clone(), true);
            attrs.stage(Some(&scan), |_| {
                anyhow::bail!("Unexpected indirect attribute")
            })?;
            assert!(matches!(attrs, AttributeLook::Staged(_)));
            assert_eq!(std::sync::Arc::strong_count(&data), 2);
            batch.push(ScanFile {
                cache_tag: false,
                file: ScannedFile::of(
                    PathBuf::from(format!("/src/file-{i}")),
                    ContentId::named("content"),
                ),
                read_bytes: None,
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
            (1, 4 + 4 * (13 + 6 + 61_440))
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
                cache_tag: false,
                file: ScannedFile::of(temp.join(format!("file-{i}")), ContentId::named("content")),
                read_bytes: Some(0),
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
                        cache_tag: false,
                        file: ScannedFile::of(directory.join(&file), ContentId::named(&file)),
                        read_bytes: Some(0),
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
