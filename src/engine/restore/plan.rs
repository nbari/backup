//! A restore's working set in SQLite. Locations are shared by all occurrences
//! of a chunk. File progress and the names of closed staged files live here.

use super::output::{Inode, Parked};
use crate::{
    db::sqlite::SqliteCatalog,
    storage::PackHash,
    utils::{
        chunk::{ChunkHash, MAX_CHUNK_LEN, MIN_ENCODING_LEN, framed_len},
        hash::{BlobDigest, ContentId},
    },
};
use anyhow::{Context, Result};
use rusqlite::{Connection, OpenFlags, OptionalExtension, params};
use std::{
    ops::Range,
    path::Path,
    sync::{Mutex, MutexGuard, PoisonError},
};

const SCHEMA: &str = "
CREATE TABLE RestoreFiles (
    id INTEGER PRIMARY KEY, hash BLOB NOT NULL UNIQUE,
    size INTEGER, remaining INTEGER, error TEXT, unrecorded INTEGER NOT NULL DEFAULT 0,
    path_index INTEGER, parked BLOB
);
CREATE INDEX restore_ready ON RestoreFiles(id) WHERE remaining = 0;
CREATE INDEX restore_parked ON RestoreFiles(id) WHERE parked IS NOT NULL;
CREATE TABLE RestoreWork (
    file INTEGER, seq INTEGER, offset INTEGER, chunk INTEGER, PRIMARY KEY(file, seq)
) WITHOUT ROWID;
CREATE INDEX restore_by_chunk ON RestoreWork(chunk, file, seq);
CREATE TABLE RestoreChunks (
    chunk INTEGER PRIMARY KEY, hash BLOB NOT NULL, size INTEGER NOT NULL,
    done INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE RestoreLocations (
    pack INTEGER, offset INTEGER, encoding INTEGER, chunk INTEGER,
    len INTEGER NOT NULL, hash BLOB NOT NULL, key_id INTEGER NOT NULL, seq INTEGER NOT NULL,
    PRIMARY KEY(pack, offset, encoding)
) WITHOUT ROWID;
CREATE INDEX restore_by_encoding ON RestoreLocations(chunk, encoding, pack);
CREATE TABLE RestorePacks (
    id INTEGER PRIMARY KEY, hash BLOB NOT NULL, len INTEGER NOT NULL,
    priority INTEGER NOT NULL, weight INTEGER NOT NULL
);
CREATE INDEX restore_pack_order ON RestorePacks(priority, weight DESC, id);
CREATE TABLE RestoreHolders (
    pack INTEGER, dest INTEGER, PRIMARY KEY(pack, dest)
) WITHOUT ROWID;
CREATE TABLE RestoreInodes (
    inode BLOB PRIMARY KEY, file INTEGER NOT NULL
) WITHOUT ROWID;
CREATE INDEX restore_inodes_file ON RestoreInodes(file);
CREATE TABLE RestoreErrors (
    chunk INTEGER, priority INTEGER, reason TEXT,
    PRIMARY KEY(chunk, priority, reason)
) WITHOUT ROWID;
";

const MANIFESTS: &str = "
UPDATE RestoreFiles AS f
SET (size, remaining) = (SELECT size, chunks FROM Contents WHERE hash = f.hash);

WITH manifest AS (
    SELECT f.id, cc.seq, cc.offset, cc.chunk_id, c.size,
           row_number() OVER parts - 1 AS expected_seq,
           coalesce(sum(c.size) OVER (parts ROWS BETWEEN UNBOUNDED PRECEDING AND 1 PRECEDING), 0)
               AS expected_offset
    FROM RestoreFiles f JOIN Contents ct ON ct.hash = f.hash
    JOIN ContentChunks cc USING (content_id) JOIN Chunks c USING (chunk_id)
    WINDOW parts AS (PARTITION BY f.id ORDER BY cc.seq)
)
INSERT INTO RestoreWork SELECT id, seq, offset, chunk_id FROM manifest
WHERE seq = expected_seq AND offset = expected_offset;

UPDATE RestoreFiles AS f
SET error = CASE WHEN size IS NULL THEN 'cannot read the content manifest'
                 ELSE 'the content manifest is incomplete or out of order' END,
    remaining = -1
WHERE size IS NULL OR (remaining, size) != (
    SELECT count(*), coalesce(max(w.offset + c.size), 0)
    FROM RestoreWork w JOIN Chunks c ON c.chunk_id = w.chunk WHERE w.file = f.id
);
DELETE FROM RestoreWork WHERE file IN (SELECT id FROM RestoreFiles WHERE error IS NOT NULL);
INSERT INTO RestoreChunks(chunk, hash, size)
SELECT DISTINCT w.chunk, c.hash, c.size FROM RestoreWork w JOIN Chunks c ON c.chunk_id = w.chunk;
";

const LOCATIONS: &str = "
INSERT INTO RestoreLocations
SELECT pe.pack_id, pe.offset, e.enc_id, e.chunk_id, e.enc_len, e.enc_hash, e.key_id, e.seq
FROM RestoreChunks c CROSS JOIN Encodings e ON e.chunk_id = c.chunk
CROSS JOIN PackEntries pe USING (enc_id);

INSERT INTO RestoreHolders
SELECT DISTINCT pc.pack_id, pc.dest_id FROM RestoreLocations loc
JOIN PackCopies pc ON pc.pack_id = loc.pack
WHERE pc.state IN ('uploaded', 'verified');

WITH first_places AS MATERIALIZED (
    SELECT c.chunk, (
        SELECT loc.pack FROM RestoreLocations loc
        WHERE loc.chunk = c.chunk
        ORDER BY NOT EXISTS (SELECT 1 FROM RestoreHolders h WHERE h.pack = loc.pack),
                 loc.encoding, loc.pack LIMIT 1
    ) AS pack
    FROM RestoreChunks c
), uses AS MATERIALIZED (
    SELECT w.file, p.pack FROM RestoreWork w JOIN first_places p USING (chunk)
    WHERE p.pack IS NOT NULL GROUP BY w.file, p.pack
), spans AS (
    SELECT file, count(*) AS packs FROM uses GROUP BY file
), ranks AS (
    SELECT u.pack, min(s.packs) AS priority, sum(s.packs = 1) AS weight
    FROM uses u JOIN spans s USING (file) GROUP BY u.pack
)
INSERT INTO RestorePacks
SELECT DISTINCT p.pack_id, p.hash, p.len, coalesce(r.priority, 9223372036854775807),
                coalesce(r.weight, 0)
FROM RestoreLocations loc JOIN Packs p ON p.pack_id = loc.pack
LEFT JOIN ranks r ON r.pack = loc.pack;
";

pub(super) struct Plan {
    conn: Mutex<Connection>,
}

pub(super) struct Pack {
    pub id: i64,
    pub hash: PackHash,
    pub len: u64,
}

pub(super) struct Encoding {
    pub offset: i64,
    pub id: i64,
    pub chunk: i64,
    pub hash: ChunkHash,
    pub size: usize,
    pub digest: BlobDigest,
    pub key: i64,
    pub seq: u64,
}

pub(super) struct Occurrence {
    pub file: i64,
    pub seq: i64,
    pub offset: u64,
}

pub(super) struct FileState {
    pub id: i64,
    pub size: u64,
    pub path_index: Option<usize>,
    pub parked: Option<Parked>,
    pub unrecorded: bool,
    pub error: Option<String>,
}

impl Plan {
    fn conn(&self) -> MutexGuard<'_, Connection> {
        self.conn.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn new(catalog: &SqliteCatalog, scratch: &Path) -> Result<Self> {
        Self::with_connection(catalog, scratch, catalog.restore_connection()?)
    }

    fn with_connection(catalog: &SqliteCatalog, scratch: &Path, conn: Connection) -> Result<Self> {
        if conn
            .execute_batch(
                "PRAGMA temp_store = FILE;
             CREATE TEMP TABLE restore_probe (ok INTEGER);
             INSERT INTO restore_probe VALUES (1);
             DROP TABLE restore_probe;",
            )
            .is_ok()
        {
            conn.execute_batch("PRAGMA temp.journal_mode = OFF; PRAGMA temp.cache_size = -2048;")?;
            conn.execute_batch(&SCHEMA.replace("CREATE TABLE", "CREATE TEMP TABLE"))?;
            conn.execute_batch("BEGIN")?;
            return Ok(Self {
                conn: Mutex::new(conn),
            });
        }
        Self::in_scratch(catalog, scratch)
    }

    fn in_scratch(catalog: &SqliteCatalog, scratch: &Path) -> Result<Self> {
        let conn = Connection::open_with_flags(
            scratch.join("plan.sqlite"),
            OpenFlags::SQLITE_OPEN_READ_WRITE
                | OpenFlags::SQLITE_OPEN_CREATE
                | OpenFlags::SQLITE_OPEN_URI
                | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        conn.execute_batch("PRAGMA main.journal_mode = OFF; PRAGMA temp_store = FILE;")?;
        catalog.attach_for_restore(&conn)?;
        conn.execute_batch(SCHEMA)?;
        conn.execute_batch("BEGIN")?;
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    pub fn add(&self, id: i64, hash: ContentId) -> Result<()> {
        self.conn()
            .prepare_cached("INSERT INTO RestoreFiles(id, hash) VALUES (?1, ?2)")?
            .execute(params![id, hash])?;
        Ok(())
    }

    pub fn build(&self) -> Result<()> {
        let conn = self.conn();
        conn.execute_batch(MANIFESTS)?;
        conn.execute_batch(LOCATIONS)?;
        // Release the catalog snapshot before making any destination reads.
        conn.execute_batch("COMMIT; BEGIN;")?;
        Ok(())
    }

    pub fn next_pack(&self) -> Result<Option<Pack>> {
        let pack = self
            .conn()
            .prepare_cached(
                "SELECT id, hash, len FROM RestorePacks ORDER BY priority, weight DESC, id LIMIT 1",
            )?
            .query_row([], |row| {
                Ok(Pack {
                    id: row.get(0)?,
                    hash: PackHash::from_bytes(row.get(1)?),
                    len: unsigned(row, 2)?,
                })
            })
            .optional()?;
        if let Some(pack) = &pack {
            self.conn()
                .prepare_cached("DELETE FROM RestorePacks WHERE id = ?1")?
                .execute([pack.id])?;
        }
        Ok(pack)
    }

    pub fn holder(&self, pack: i64, dest: i64) -> Result<bool> {
        Ok(self
            .conn()
            .prepare_cached(
                "SELECT EXISTS (SELECT 1 FROM RestoreHolders WHERE pack = ?1 AND dest = ?2)",
            )?
            .query_row([pack, dest], |row| row.get(0))?)
    }

    pub fn bytes_needed(&self, pack: i64) -> Result<u64> {
        Ok(self
            .conn()
            .prepare_cached(
                "SELECT coalesce(sum(len), 0) FROM (
                SELECT DISTINCT l.offset, l.len FROM RestoreLocations l
                JOIN RestoreChunks c USING (chunk)
                WHERE l.pack = ?1 AND NOT c.done
            )",
            )?
            .query_row([pack], |row| unsigned(row, 0))?)
    }

    pub fn encodings(
        &self,
        pack: i64,
        after: (i64, i64),
        end: u64,
    ) -> Result<impl Iterator<Item = rusqlite::Result<Encoding>>> {
        // Small pages let downloads, writes, and plan updates use the same connection.
        let conn = self.conn();
        let mut stmt = conn.prepare_cached(
            "SELECT l.offset, l.encoding, l.chunk, c.hash, c.size, l.len, l.hash, l.key_id, l.seq
             FROM RestoreLocations l JOIN RestoreChunks c USING (chunk)
             WHERE l.pack = ?1 AND (l.offset, l.encoding) > (?2, ?3)
               AND l.offset < ?4 AND NOT c.done
             ORDER BY l.offset, l.encoding LIMIT 64",
        )?;
        let mut page = Vec::new();
        for row in stmt.query_map(
            params![pack, after.0, after.1, i64::try_from(end)?],
            |row| {
                Ok(Encoding {
                    offset: row.get(0)?,
                    id: row.get(1)?,
                    chunk: row.get(2)?,
                    hash: ChunkHash::from_bytes(row.get(3)?),
                    size: unsigned(row, 4)?,
                    digest: BlobDigest {
                        len: unsigned(row, 5)?,
                        hash: row.get(6)?,
                    },
                    key: row.get(7)?,
                    seq: unsigned(row, 8)?,
                })
            },
        )? {
            page.push(row);
        }
        Ok(page.into_iter())
    }

    pub fn remove_invalid(&self, pack: &Pack) -> Result<()> {
        let bounds = params![
            pack.id,
            i64::try_from(MIN_ENCODING_LEN)?,
            i64::try_from(framed_len(MAX_CHUNK_LEN))?,
            i64::try_from(pack.len)?
        ];
        self.conn()
            .prepare_cached(
                "INSERT OR IGNORE INTO RestoreErrors
             SELECT chunk, 2, CASE WHEN len NOT BETWEEN ?2 AND ?3
                 THEN 'invalid encoding length ' || len ELSE 'encoding range is outside pack' END
             FROM RestoreLocations WHERE pack = ?1 AND
                (len NOT BETWEEN ?2 AND ?3 OR offset < 0 OR offset > ?4 - len)",
            )?
            .execute(bounds)?;
        self.conn()
            .prepare_cached(
                "DELETE FROM RestoreLocations WHERE pack = ?1 AND
                (len NOT BETWEEN ?2 AND ?3 OR offset < 0 OR offset > ?4 - len)",
            )?
            .execute(bounds)?;
        Ok(())
    }

    pub fn occurrence(&self, chunk: i64, after: (i64, i64)) -> Result<Option<Occurrence>> {
        Ok(self
            .conn()
            .prepare_cached(
                "SELECT w.file, w.seq, w.offset FROM RestoreWork w
             JOIN RestoreFiles f ON f.id = w.file
             WHERE w.chunk = ?1 AND (w.file, w.seq) > (?2, ?3) AND f.remaining > 0
             ORDER BY w.file, w.seq LIMIT 1",
            )?
            .query_row(params![chunk, after.0, after.1], |row| {
                Ok(Occurrence {
                    file: row.get(0)?,
                    seq: row.get(1)?,
                    offset: unsigned(row, 2)?,
                })
            })
            .optional()?)
    }

    pub fn wrote(&self, id: i64, unrecorded: bool) -> Result<()> {
        self.conn()
            .prepare_cached(
                "UPDATE RestoreFiles SET remaining = remaining - 1, unrecorded = unrecorded OR ?2
             WHERE id = ?1",
            )?
            .execute(params![id, unrecorded])?;
        Ok(())
    }

    pub fn complete(&self, chunk: i64) -> Result<()> {
        self.conn()
            .prepare_cached("UPDATE RestoreChunks SET done = 1 WHERE chunk = ?1")?
            .execute([chunk])?;
        Ok(())
    }

    pub fn done(&self, chunk: i64) -> Result<bool> {
        Ok(self
            .conn()
            .prepare_cached("SELECT done FROM RestoreChunks WHERE chunk = ?1")?
            .query_row([chunk], |row| row.get(0))?)
    }

    pub fn chunk_error(&self, chunk: i64, priority: u8, reason: &str) -> Result<()> {
        self.conn()
            .prepare_cached("INSERT OR IGNORE INTO RestoreErrors VALUES (?1, ?2, ?3)")?
            .execute(params![chunk, priority, reason])?;
        Ok(())
    }

    pub fn range_error(
        &self,
        pack: i64,
        range: Range<u64>,
        priority: u8,
        reason: &str,
    ) -> Result<()> {
        self.conn()
            .prepare_cached(
                "INSERT OR IGNORE INTO RestoreErrors
             SELECT l.chunk, ?4, ?5 FROM RestoreLocations l JOIN RestoreChunks c USING (chunk)
             WHERE l.pack = ?1 AND l.offset >= ?2 AND l.offset < ?3 AND NOT c.done",
            )?
            .execute(params![
                pack,
                i64::try_from(range.start)?,
                i64::try_from(range.end)?,
                priority,
                reason
            ])?;
        Ok(())
    }

    pub fn skip(&self, id: i64, paths: usize) -> Result<()> {
        self.conn()
            .prepare_cached(
                "UPDATE RestoreFiles SET remaining = -1, path_index = ?2, parked = NULL WHERE id = ?1",
            )?
            .execute(params![id, i64::try_from(paths)?])?;
        Ok(())
    }

    pub fn file_error(&self, id: i64, reason: &str) -> Result<()> {
        let conn = self.conn();
        conn.prepare_cached("UPDATE RestoreFiles SET remaining = -1, error = ?2 WHERE id = ?1")?
            .execute(params![id, reason])?;
        // A file that cannot be written no longer needs its remaining chunks.
        conn.prepare_cached(
            "UPDATE RestoreChunks AS c SET done = 1
             WHERE NOT c.done AND c.chunk IN (SELECT chunk FROM RestoreWork WHERE file = ?1)
                AND NOT EXISTS (SELECT 1 FROM RestoreWork w JOIN RestoreFiles f ON f.id = w.file
                                WHERE w.chunk = c.chunk AND f.remaining > 0)",
        )?
        .execute([id])?;
        Ok(())
    }

    pub fn seed(&self, id: i64, path_index: usize, parked: &Parked) -> Result<()> {
        let conn = self.conn();
        let mut insert = conn.prepare_cached("INSERT INTO RestoreInodes VALUES (?1, ?2)")?;
        for inode in parked.identities() {
            insert.execute(params![inode_bytes(inode), id])?;
        }
        conn.prepare_cached("UPDATE RestoreFiles SET path_index = ?2, parked = ?3 WHERE id = ?1")?
            .execute(params![id, i64::try_from(path_index)?, parked.encode()])?;
        Ok(())
    }

    /// Once finalization takes the staged file, its guard owns cleanup.
    pub fn take_seed(&self, id: i64) -> Result<()> {
        self.conn()
            .prepare_cached("UPDATE RestoreFiles SET parked = NULL WHERE id = ?1")?
            .execute([id])?;
        Ok(())
    }

    pub fn release_identities(&self, parked: &Parked) -> Result<()> {
        let conn = self.conn();
        let mut delete = conn.prepare_cached("DELETE FROM RestoreInodes WHERE inode = ?1")?;
        for inode in parked.identities() {
            delete.execute([inode_bytes(inode)])?;
        }
        Ok(())
    }

    pub fn is_staged(&self, inode: Inode) -> Result<bool> {
        Ok(self
            .conn()
            .prepare_cached("SELECT EXISTS (SELECT 1 FROM RestoreInodes WHERE inode = ?1)")?
            .query_row([inode_bytes(inode)], |row| row.get(0))?)
    }

    pub fn file(&self, id: i64) -> Result<FileState> {
        self.state(
            "SELECT id, size, path_index, parked, unrecorded, error FROM RestoreFiles
                    WHERE id = ?1",
            [id],
        )?
        .context("missing file in restore plan")
    }

    pub fn ready(&self) -> Result<Option<FileState>> {
        self.state(
            "SELECT id, size, path_index, parked, unrecorded, error FROM RestoreFiles
                    WHERE remaining = 0 ORDER BY id LIMIT 1",
            [],
        )
    }

    pub fn pending(&self) -> Result<Option<FileState>> {
        self.state(
            "SELECT id, coalesce(size, 0), path_index, parked, unrecorded, error
                    FROM RestoreFiles ORDER BY id LIMIT 1",
            [],
        )
    }

    pub fn parked(&self, after: i64) -> Result<Option<FileState>> {
        self.state(
            "SELECT id, size, path_index, parked, unrecorded, error FROM RestoreFiles
                    WHERE id > ?1 AND parked IS NOT NULL ORDER BY id LIMIT 1",
            [after],
        )
    }

    fn state(&self, sql: &str, params: impl rusqlite::Params) -> Result<Option<FileState>> {
        let file = self
            .conn()
            .prepare_cached(sql)?
            .query_row(params, |row| {
                Ok((
                    FileState {
                        id: row.get(0)?,
                        size: unsigned(row, 1)?,
                        path_index: row
                            .get::<_, Option<i64>>(2)?
                            .map(usize::try_from)
                            .transpose()
                            .map_err(|_| rusqlite::Error::InvalidQuery)?,
                        parked: None,
                        unrecorded: row.get(4)?,
                        error: row.get(5)?,
                    },
                    row.get::<_, Option<Vec<u8>>>(3)?,
                ))
            })
            .optional()?;
        file.map(|(mut file, parked)| {
            file.parked = parked.as_deref().map(Parked::decode).transpose()?;
            Ok(file)
        })
        .transpose()
    }

    pub fn forget(&self, id: i64) -> Result<()> {
        let conn = self.conn();
        conn.prepare_cached("DELETE FROM RestoreInodes WHERE file = ?1")?
            .execute([id])?;
        conn.prepare_cached("DELETE FROM RestoreFiles WHERE id = ?1")?
            .execute([id])?;
        Ok(())
    }

    pub fn missing(&self, id: i64) -> Result<String> {
        let missing: Option<(i64, i64)> = self
            .conn()
            .prepare_cached(
                "SELECT w.chunk, w.seq FROM RestoreWork w JOIN RestoreChunks c USING (chunk)
             WHERE w.file = ?1 AND NOT c.done ORDER BY w.seq LIMIT 1",
            )?
            .query_row([id], |r| Ok((r.get(0)?, r.get(1)?)))
            .optional()?;
        let Some((chunk, seq)) = missing else {
            return Ok("no file could take this content".into());
        };
        let reason: Option<String> = self
            .conn()
            .prepare_cached(
                "SELECT group_concat(reason, '; ') FROM (
                SELECT reason FROM RestoreErrors WHERE chunk = ?1 ORDER BY priority, reason LIMIT 16
            )",
            )?
            .query_row([chunk], |r| r.get(0))?;
        Ok(format!(
            "no destination gave chunk {seq}: {}",
            reason.as_deref().unwrap_or("no encoding is available")
        ))
    }
}

fn inode_bytes((device, inode): Inode) -> [u8; 32] {
    let mut bytes = [0; 32];
    let (a, b) = bytes.split_at_mut(16);
    a.copy_from_slice(&device.to_ne_bytes());
    b.copy_from_slice(&inode.to_ne_bytes());
    bytes
}

fn unsigned<T: TryFrom<i64>>(row: &rusqlite::Row<'_>, index: usize) -> rusqlite::Result<T> {
    let number = row.get(index)?;
    T::try_from(number).map_err(|_| rusqlite::Error::IntegralValueOutOfRange(index, number))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn restore_plan_uses_writable_temp_and_falls_back_when_it_is_refused() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let catalog_path = directory.path().join("backup.db");
        let writer = SqliteCatalog::initialize(&catalog_path)?;
        let hash = ContentId::named("empty test content");
        writer.record_content(&hash, 0, [])?;
        let catalog = SqliteCatalog::open_to_read(&catalog_path)?;

        for query_only in [false, true] {
            let scratch = tempfile::tempdir()?;
            let connection = catalog.restore_connection()?;
            connection.pragma_update(None, "query_only", query_only)?;
            let plan = Plan::with_connection(&catalog, scratch.path(), connection)?;
            plan.add(0, hash)?;
            plan.build()?;
            let ready = plan.ready()?.context("missing planned empty file")?;
            assert_eq!(ready.size, 0);
            assert_eq!(scratch.path().join("plan.sqlite").is_file(), query_only);
            assert_eq!(
                writer.restore_connection()?.query_row(
                    "SELECT count(*) FROM sqlite_schema WHERE name = 'RestoreFiles'",
                    [],
                    |row| row.get::<_, i64>(0),
                )?,
                0
            );
        }
        Ok(())
    }
}
