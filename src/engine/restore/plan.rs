//! A restore's working set in SQLite. Locations are shared by all occurrences
//! of a chunk. File progress and the names of closed staged files live here.

use super::{
    output::{Inode, Parked},
    packs::Sealed,
};

mod sql;
use crate::{
    db::sqlite::{CatalogConnection, SqliteCatalog},
    format1::chunk::{MAX_ENCODING_LEN, MIN_ENCODING_LEN},
    storage::PackHash,
    utils::{
        chunk::ChunkHash,
        hash::{BlobDigest, ContentId},
    },
};
use anyhow::{Context, Result};
use rusqlite::{Connection, OptionalExtension, params};
#[cfg(test)]
use std::{fs::OpenOptions, os::unix::fs::OpenOptionsExt};
use std::{
    ops::Range,
    path::Path,
    sync::{Mutex, MutexGuard, PoisonError},
};

pub(super) const PLAN_FILE: &str = "plan.sqlite";

const SCHEMA: &str = "
CREATE TABLE RestoreFiles (
    id INTEGER PRIMARY KEY, hash BLOB NOT NULL UNIQUE,
    content INTEGER,
    form INTEGER,
    size INTEGER, remaining INTEGER, error TEXT, unrecorded INTEGER NOT NULL DEFAULT 0,
    path_index INTEGER, parked BLOB, packs INTEGER
);
CREATE INDEX restore_ready ON RestoreFiles(id) WHERE remaining = 0;
CREATE INDEX restore_retry ON RestoreFiles(id) WHERE remaining = -2;
CREATE INDEX restore_replan ON RestoreFiles(id) WHERE remaining > 0 OR remaining = -2;
CREATE INDEX restore_parked ON RestoreFiles(id) WHERE parked IS NOT NULL;
CREATE TABLE RestoreWork (
    file INTEGER, seq INTEGER, offset INTEGER, chunk INTEGER, written INTEGER, PRIMARY KEY(file, seq)
) WITHOUT ROWID;
CREATE INDEX restore_by_chunk ON RestoreWork(chunk, file, seq);
CREATE TABLE RestoreChunks (
    chunk INTEGER PRIMARY KEY, hash BLOB NOT NULL, size INTEGER NOT NULL,
    done INTEGER NOT NULL DEFAULT 0, first_holder INTEGER, preferred_pack INTEGER
);
CREATE TABLE RestoreLocations (
    pack INTEGER, offset INTEGER, encoding INTEGER, chunk INTEGER,
    len INTEGER NOT NULL, hash BLOB NOT NULL, key_id INTEGER NOT NULL, seq INTEGER NOT NULL,
    codec INTEGER NOT NULL, PRIMARY KEY(pack, offset, encoding)
) WITHOUT ROWID;
CREATE INDEX restore_location_lengths ON RestoreLocations(pack, offset, len);
CREATE INDEX restore_by_encoding ON RestoreLocations(chunk, encoding, pack);
CREATE INDEX restore_chunk_pack ON RestoreLocations(chunk, pack, offset);
CREATE TABLE RestorePacks (
    id INTEGER PRIMARY KEY, hash BLOB NOT NULL, len INTEGER NOT NULL,
    priority INTEGER NOT NULL, weight INTEGER NOT NULL, queued INTEGER NOT NULL DEFAULT 1,
    first_holder INTEGER
);
CREATE INDEX restore_pack_order ON RestorePacks(priority, weight DESC, id) WHERE queued;
CREATE TABLE RestoreReaders (dest INTEGER PRIMARY KEY, down INTEGER NOT NULL DEFAULT 0);
CREATE TABLE RestoreBindings (catalog INTEGER PRIMARY KEY, source INTEGER NOT NULL UNIQUE);
CREATE TABLE RestoreTried (
    hash BLOB NOT NULL, dest INTEGER NOT NULL, tier INTEGER NOT NULL,
    state TEXT NOT NULL, generation INTEGER NOT NULL,
    PRIMARY KEY(hash, dest, tier, state, generation)
) WITHOUT ROWID;
CREATE INDEX restore_reader_order ON RestoreReaders(down, dest);
CREATE TABLE RestoreHolders (
    pack INTEGER, dest INTEGER, priority INTEGER, weight INTEGER,
    queued INTEGER NOT NULL DEFAULT 1, state TEXT NOT NULL,
    generation INTEGER NOT NULL, PRIMARY KEY(pack, dest)
) WITHOUT ROWID;
CREATE INDEX restore_holder_order ON RestoreHolders(dest, priority, weight DESC, pack) WHERE queued;
CREATE TABLE RestoreRetiring (
    pack INTEGER, dest INTEGER, priority INTEGER, weight INTEGER,
    queued INTEGER NOT NULL DEFAULT 1, state TEXT NOT NULL,
    generation INTEGER NOT NULL, PRIMARY KEY(pack, dest)
) WITHOUT ROWID;
CREATE INDEX restore_retiring_order ON RestoreRetiring(dest, priority, weight DESC, pack) WHERE queued;
CREATE TABLE RestoreFilePacks (
    file INTEGER, pack INTEGER, PRIMARY KEY(file, pack)
) WITHOUT ROWID;
CREATE INDEX restore_pack_files ON RestoreFilePacks(pack, file);
CREATE TABLE RestoreInodes (
    inode BLOB PRIMARY KEY, file INTEGER NOT NULL
) WITHOUT ROWID;
CREATE INDEX restore_inodes_file ON RestoreInodes(file);
CREATE TABLE RestoreErrors (
    chunk INTEGER, priority INTEGER, reason TEXT,
    PRIMARY KEY(chunk, priority, reason)
) WITHOUT ROWID;
";

pub(super) struct Plan {
    conn: Mutex<CatalogConnection>,
    data_version: Mutex<i64>,
    pub(super) format: i64,
}

pub(super) struct Pack {
    pub id: i64,
    pub holder: Option<i64>,
    pub retiring: bool,
    pub hash: PackHash,
    pub len: u64,
    state: Option<String>,
    generation: Option<i64>,
}

pub(super) struct Encoding {
    pub offset: i64,
    pub id: i64,
    pub chunk: i64,
    pub hash: ChunkHash,
    pub size: usize,
    pub digest: BlobDigest,
    pub sealed: Sealed,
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
    #[cfg(test)]
    pub fn scratch_transaction_open(&self) -> bool {
        !self.conn().is_autocommit()
    }
    fn conn(&self) -> MutexGuard<'_, CatalogConnection> {
        self.conn.lock().unwrap_or_else(PoisonError::into_inner)
    }

    #[cfg(test)]
    pub fn new(catalog: &SqliteCatalog, scratch: &Path) -> Result<Self> {
        let path = scratch.join(PLAN_FILE);
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)?;
        Self::open(catalog, scratch)
    }

    pub(super) fn open(catalog: &SqliteCatalog, scratch: &Path) -> Result<Self> {
        let conn = catalog.open_work(&scratch.canonicalize()?.join(PLAN_FILE))?;
        conn.execute_batch(SCHEMA)?;
        conn.execute_batch("BEGIN")?;
        let format = conn.query_row(sql::CATALOG_FORMAT, [], |row| row.get(0))?;
        Ok(Self {
            conn: Mutex::new(conn),
            format,
            data_version: Mutex::new(0),
        })
    }

    pub fn add(&self, id: i64, hash: ContentId) -> Result<()> {
        self.conn()
            .prepare_cached(sql::ADD)?
            .execute(params![id, hash])?;
        Ok(())
    }

    pub fn build(&self, readers: impl IntoIterator<Item = i64>) -> Result<()> {
        let conn = self.conn();
        {
            let mut insert = conn.prepare_cached(sql::ADD_READER)?;
            for id in readers {
                insert.execute([id])?;
                conn.prepare_cached(sql::ADD_BINDING)?.execute([id, id])?;
            }
        }
        for query in sql::MANIFESTS {
            conn.execute(query, [])?;
        }
        for_id(&conn, sql::INVALID_MANIFESTS, |id| {
            conn.prepare_cached(sql::REJECT_MANIFEST)?.execute([id])?;
            conn.prepare_cached(sql::FORGET_WORK)?.execute([id])?;
            Ok(())
        })?;
        for query in sql::LOCATIONS {
            conn.execute(query, [])?;
        }
        *self
            .data_version
            .lock()
            .unwrap_or_else(PoisonError::into_inner) =
            conn.query_row("PRAGMA catalog.data_version", [], |row| row.get(0))?;
        // Release the catalog snapshot before making any destination reads.
        conn.execute_batch("COMMIT; BEGIN")?;
        Ok(())
    }

    /// Rebuild locations from a newer catalog while keeping staged file progress.
    pub fn refresh(&self, version: i64) -> Result<Option<bool>> {
        let conn = self.conn();
        conn.execute_batch("COMMIT; BEGIN")?;
        let format: i64 = conn.query_row(sql::CATALOG_FORMAT, [], |row| row.get(0))?;
        if format != self.format {
            conn.execute_batch("COMMIT; BEGIN")?;
            return Ok(None);
        }
        let current: i64 = conn.query_row("PRAGMA catalog.data_version", [], |row| row.get(0))?;
        let mut prior = self
            .data_version
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if current == *prior {
            conn.execute_batch("COMMIT; BEGIN")?;
            return Ok(None);
        }
        rebuild_locations(&conn, version, false)?;
        *prior = current;
        let added = untried(&conn)?;
        conn.execute_batch("COMMIT; BEGIN")?;
        Ok(Some(added))
    }

    pub fn rebase(&self, catalog: &SqliteCatalog, version: i64) -> Result<bool> {
        let mut conn = self.conn();
        conn.execute_batch("COMMIT")?;
        conn.detach_catalog()?;
        catalog.attach_work(&mut conn)?;
        conn.execute_batch("BEGIN")?;
        rebuild_locations(&conn, version, true)?;
        *self
            .data_version
            .lock()
            .unwrap_or_else(PoisonError::into_inner) =
            conn.query_row("PRAGMA catalog.data_version", [], |row| row.get(0))?;
        let added = untried(&conn)?;
        conn.execute_batch("COMMIT; BEGIN")?;
        Ok(added)
    }

    pub fn bindings(&self, pairs: &[(i64, i64)]) -> Result<()> {
        let conn = self.conn();
        conn.prepare_cached(sql::CLEAR_BINDINGS)?.execute([])?;
        let mut insert = conn.prepare_cached(sql::ADD_BINDING)?;
        for &(catalog, source) in pairs {
            insert.execute(params![catalog, source])?;
        }
        Ok(())
    }

    pub fn peek_pack(&self) -> Result<Option<Pack>> {
        let conn = self.conn();
        let next = |query| {
            conn.prepare_cached(query)?
                .query_row([], |row| {
                    Ok(Pack {
                        id: row.get(0)?,
                        hash: PackHash::from_bytes(row.get(1)?),
                        len: unsigned(row, 2)?,
                        holder: row.get(3)?,
                        retiring: row.get(4)?,
                        state: row.get(5)?,
                        generation: row.get(6)?,
                    })
                })
                .optional()
        };
        if let Some(pack) = next(sql::NEXT_COUNTED)? {
            Ok(Some(pack))
        } else if let Some(pack) = next(sql::NEXT_RETIRING)? {
            Ok(Some(pack))
        } else {
            Ok(next(sql::NEXT_UNRECORDED)?)
        }
    }

    pub fn take_pack(&self, pack: &Pack) -> Result<()> {
        let conn = self.conn();
        if let Some(holder) = pack.holder {
            conn.prepare_cached(sql::RECORD_TRIED)?.execute(params![
                pack.hash.as_bytes().as_slice(),
                holder,
                i64::from(pack.retiring),
                pack.state.as_deref(),
                pack.generation
            ])?;
            let query = if pack.retiring {
                sql::DEQUEUE_RETIRING
            } else {
                sql::DEQUEUE_HOLDER
            };
            conn.prepare_cached(query)?.execute([pack.id, holder])?;
        } else {
            conn.prepare_cached(sql::DEQUEUE_PACK)?.execute([pack.id])?;
        }
        Ok(())
    }

    pub fn finish_pack(&self, pack: i64) -> Result<()> {
        let conn = self.conn();
        conn.prepare_cached(sql::DEQUEUE_PACK)?.execute([pack])?;
        conn.prepare_cached(sql::QUEUE_HOLDERS)?
            .execute(params![pack, false])?;
        conn.prepare_cached(sql::QUEUE_RETIRING)?
            .execute(params![pack, false])?;
        Ok(())
    }

    pub fn needs_pack(&self, pack: i64) -> Result<bool> {
        Ok(self
            .conn()
            .prepare_cached(sql::NEEDS_PACK)?
            .query_row([pack], |row| row.get(0))?)
    }

    pub fn reader_down(&self, id: i64) -> Result<()> {
        self.conn()
            .prepare_cached(sql::READER_DOWN)?
            .execute([id])?;
        Ok(())
    }

    pub fn prefetch_overlaps(&self, next: i64, current: i64) -> Result<bool> {
        Ok(self
            .conn()
            .prepare_cached(sql::PREFETCH_OVERLAPS)?
            .query_row(params![next, current], |row| row.get(0))?)
    }

    pub fn holder(&self, pack: i64, dest: i64) -> Result<bool> {
        Ok(self
            .conn()
            .prepare_cached(sql::HOLDER)?
            .query_row([pack, dest], |row| row.get(0))?)
    }

    pub fn retiring_holder(&self, pack: i64, dest: i64) -> Result<bool> {
        Ok(self
            .conn()
            .prepare_cached(sql::RETIRING_HOLDER)?
            .query_row([pack, dest], |row| row.get(0))?)
    }

    pub fn source_bound(&self, dest: i64) -> Result<bool> {
        Ok(self
            .conn()
            .prepare_cached(sql::SOURCE_BOUND)?
            .query_row([dest], |row| row.get(0))?)
    }

    pub fn off_record_untried(&self, hash: PackHash, dest: i64) -> Result<bool> {
        Ok(self
            .conn()
            .prepare_cached(sql::OFF_RECORD_UNTRIED)?
            .query_row(params![hash.as_bytes().as_slice(), dest], |row| row.get(0))?)
    }

    pub fn record_off_record(&self, hash: PackHash, dest: i64) -> Result<()> {
        self.conn()
            .prepare_cached(sql::RECORD_TRIED)?
            .execute(params![
                hash.as_bytes().as_slice(),
                dest,
                2,
                "off-record",
                0
            ])?;
        Ok(())
    }

    pub fn record_off_record_success(&self, hash: PackHash, dest: i64) -> Result<()> {
        self.conn()
            .prepare_cached(sql::OFF_RECORD_SUCCESS)?
            .execute(params![hash.as_bytes().as_slice(), dest])?;
        Ok(())
    }

    pub fn bytes_needed(&self, pack: i64) -> Result<u64> {
        Ok(self
            .conn()
            .prepare_cached(sql::BYTES_NEEDED)?
            .query_row([pack], |row| unsigned(row, 0))?)
    }

    pub fn encodings(
        &self,
        pack: i64,
        after: (i64, i64),
        range: &Range<u64>,
    ) -> Result<impl Iterator<Item = rusqlite::Result<Encoding>> + use<>> {
        // Small pages let downloads, writes, and plan updates use the same connection.
        let conn = self.conn();
        let mut stmt = conn.prepare_cached(sql::ENCODINGS)?;
        let mut page = Vec::new();
        for row in stmt.query_map(
            params![
                pack,
                after.0,
                after.1,
                i64::try_from(range.end)?,
                i64::try_from(range.start)?
            ],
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
                    sealed: Sealed {
                        key_id: row.get(7)?,
                        seq: unsigned(row, 8)?,
                        codec: row.get(9)?,
                    },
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
            i64::try_from(MAX_ENCODING_LEN)?,
            i64::try_from(pack.len)?
        ];
        self.conn()
            .prepare_cached(sql::RECORD_INVALID_LOCATIONS)?
            .execute(bounds)?;
        self.conn()
            .prepare_cached(sql::DROP_INVALID_LOCATIONS)?
            .execute(bounds)?;
        Ok(())
    }

    pub fn occurrence(&self, chunk: i64, after: (i64, i64)) -> Result<Option<Occurrence>> {
        Ok(self
            .conn()
            .prepare_cached(sql::OCCURRENCE)?
            .query_row(params![chunk, after.0, after.1], |row| {
                Ok(Occurrence {
                    file: row.get(0)?,
                    seq: row.get(1)?,
                    offset: unsigned(row, 2)?,
                })
            })
            .optional()?)
    }

    pub fn wrote(&self, occurrence: &Occurrence, unrecorded: bool, hole: bool) -> Result<()> {
        let conn = self.conn();
        conn.prepare_cached(sql::WRITE_OCCURRENCE)?
            .execute(params![occurrence.file, occurrence.seq, !hole])?;
        conn.prepare_cached(sql::COUNT_WRITTEN)?
            .execute(params![occurrence.file, unrecorded])?;
        Ok(())
    }

    pub fn for_data_extent(
        &self,
        id: i64,
        mut take: impl FnMut(Range<u64>) -> Result<()>,
    ) -> Result<()> {
        let mut cursor = -1;
        loop {
            let extents = self.data_extents(id, cursor)?;
            if extents.is_empty() {
                return Ok(());
            }
            for (seq, offset, len) in extents {
                cursor = seq;
                take(offset..offset + len)?;
            }
        }
    }

    fn data_extents(&self, id: i64, after: i64) -> Result<Vec<(i64, u64, u64)>> {
        let conn = self.conn();
        let mut stmt = conn.prepare_cached(sql::DATA_EXTENTS)?;
        Ok(stmt
            .query_map([id, after], |row| {
                Ok((row.get(0)?, unsigned(row, 1)?, unsigned(row, 2)?))
            })?
            .collect::<rusqlite::Result<_>>()?)
    }

    pub fn lost_seed(&self, id: i64, next: usize) -> Result<()> {
        self.conn()
            .prepare_cached(sql::LOST_SEED)?
            .execute(params![id, i64::try_from(next)?])?;
        Ok(())
    }

    /// Replay lost seeds after the current pass. A surviving file keeps the
    /// occurrences already written, even when it shares a chunk with a replay.
    pub fn retry_lost_seeds(&self) -> Result<bool> {
        let conn = self.conn();
        let retry: bool = conn.query_row(sql::HAS_RETRIES, [], |row| row.get(0))?;
        if retry {
            let mut reset = conn.prepare_cached(sql::RESET_CHUNK)?;
            for_id(&conn, sql::RETRY_CHUNKS, |id| {
                reset.execute([id])?;
                Ok(())
            })?;
            let mut queue = conn.prepare_cached(sql::QUEUE_PACK)?;
            let mut holders = conn.prepare_cached(sql::QUEUE_HOLDERS)?;
            let mut retiring = conn.prepare_cached(sql::QUEUE_RETIRING)?;
            for_id(&conn, sql::RETRY_PACKS, |id| {
                replay_off_record(&conn, id)?;
                queue.execute([id])?;
                holders.execute(params![id, true])?;
                retiring.execute(params![id, true])?;
                Ok(())
            })?;
            for_id(&conn, sql::LOST_FILES, |id| {
                conn.prepare_cached(sql::RETRY_WORK)?.execute([id])?;
                conn.prepare_cached(sql::RETRY_FILE)?.execute([id])?;
                Ok(())
            })?;
        }
        Ok(retry)
    }

    pub fn complete(&self, chunk: i64) -> Result<()> {
        self.conn()
            .prepare_cached(sql::COMPLETE)?
            .execute([chunk])?;
        Ok(())
    }

    pub fn done(&self, chunk: i64) -> Result<bool> {
        Ok(self
            .conn()
            .prepare_cached(sql::DONE)?
            .query_row([chunk], |row| row.get(0))?)
    }

    pub fn chunk_error(&self, chunk: i64, priority: u8, reason: &str) -> Result<()> {
        self.conn()
            .prepare_cached(sql::CHUNK_ERROR)?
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
            .prepare_cached(sql::RANGE_ERROR)?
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
            .prepare_cached(sql::SKIP)?
            .execute(params![id, i64::try_from(paths)?])?;
        Ok(())
    }

    pub fn file_error(&self, id: i64, reason: &str) -> Result<()> {
        let conn = self.conn();
        conn.prepare_cached(sql::FILE_ERROR)?
            .execute(params![id, reason])?;
        // A file that cannot be written no longer needs its remaining chunks.
        let mut chunks = conn.prepare_cached(sql::FILE_CHUNKS)?;
        let mut release = conn.prepare_cached(sql::RELEASE_UNUSED_CHUNK)?;
        for chunk in chunks.query_map([id], |row| row.get::<_, i64>(0))? {
            release.execute([chunk?])?;
        }
        Ok(())
    }

    pub fn seed(&self, id: i64, path_index: usize, parked: &Parked) -> Result<()> {
        let conn = self.conn();
        let mut insert = conn.prepare_cached(sql::SEED_INODE)?;
        for inode in parked.identities() {
            insert.execute(params![inode_bytes(inode), id])?;
        }
        conn.prepare_cached(sql::SEED_FILE)?.execute(params![
            id,
            i64::try_from(path_index)?,
            parked.encode()
        ])?;
        Ok(())
    }

    /// Once finalization takes the staged file, its guard owns cleanup.
    pub fn take_seed(&self, id: i64) -> Result<()> {
        self.conn().prepare_cached(sql::TAKE_SEED)?.execute([id])?;
        Ok(())
    }

    pub fn release_identities(&self, parked: &Parked) -> Result<()> {
        let conn = self.conn();
        let mut delete = conn.prepare_cached(sql::RELEASE_INODE)?;
        for inode in parked.identities() {
            delete.execute([inode_bytes(inode)])?;
        }
        Ok(())
    }

    pub fn is_staged(&self, inode: Inode) -> Result<bool> {
        Ok(self
            .conn()
            .prepare_cached(sql::IS_STAGED)?
            .query_row([inode_bytes(inode)], |row| row.get(0))?)
    }

    pub fn file(&self, id: i64) -> Result<FileState> {
        self.state(sql::FILE, [id])?
            .context("missing file in restore plan")
    }

    pub fn ready(&self) -> Result<Option<FileState>> {
        self.state(sql::READY, [])
    }

    pub fn pending(&self) -> Result<Option<FileState>> {
        self.state(sql::PENDING, [])
    }

    pub fn has_pending_content(&self) -> Result<bool> {
        Ok(self
            .conn()
            .prepare_cached(sql::HAS_PENDING_CONTENT)?
            .query_row([], |row| row.get(0))?)
    }

    pub fn parked(&self, after: i64) -> Result<Option<FileState>> {
        self.state(sql::PARKED, [after])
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
        conn.prepare_cached(sql::FORGET_INODES)?.execute([id])?;
        conn.prepare_cached(sql::FORGET_WORK)?.execute([id])?;
        conn.prepare_cached(sql::FORGET_FILE)?.execute([id])?;
        Ok(())
    }

    pub fn missing(&self, id: i64) -> Result<(String, bool)> {
        let conn = self.conn();
        let mut stmt = conn.prepare_cached(sql::MISSING)?;
        let mut rows = stmt.query([id])?;
        let mut missing = None;
        while let Some(row) = rows.next()? {
            let accepted: bool = row.get(2)?;
            if missing.is_none() || !accepted {
                missing = Some((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?, accepted));
            }
            if !accepted {
                break;
            }
        }
        let Some((chunk, seq, accepted)) = missing else {
            return Ok(("no file could take this content".into(), false));
        };
        let reason: Option<String> = conn
            .prepare_cached(sql::MISSING_REASON)?
            .query_row([chunk], |r| r.get(0))?;
        let loss = if accepted { " with accepted loss" } else { "" };
        Ok((
            format!(
                "no destination gave chunk {seq}{loss}: {}",
                reason.as_deref().unwrap_or("no encoding is available")
            ),
            accepted,
        ))
    }
}

fn replay_off_record(conn: &Connection, pack: i64) -> Result<()> {
    let hash: Vec<u8> = conn
        .prepare_cached(sql::REPLAY_PACK_HASH)?
        .query_row([pack], |row| row.get(0))?;
    let destinations = conn
        .prepare_cached(sql::REPLAYABLE_OFF_RECORD)?
        .query_map([&hash], |row| row.get::<_, i64>(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let mut delete = conn.prepare_cached(sql::REPLAY_OFF_RECORD)?;
    for dest in destinations {
        for state in ["off-record", "off-record-done"] {
            delete.execute(params![hash, dest, state])?;
        }
    }
    Ok(())
}

// Read a bounded page before changing any rows the query visits.
fn rebuild_locations(conn: &Connection, version: i64, rebased: bool) -> Result<()> {
    let kept: bool = conn.query_row(
        "SELECT EXISTS (SELECT 1 FROM catalog.Versions WHERE version_id = ?1
         AND completed_at IS NOT NULL)",
        [version],
        |row| row.get(0),
    )?;
    anyhow::ensure!(kept, "version {version} was retired during restore");
    for query in sql::CLEAR_LOCATIONS {
        conn.execute(query, [])?;
    }
    let locations = if rebased {
        sql::REBASE_LOCATIONS
    } else {
        sql::REFRESH_LOCATIONS
    };
    conn.execute(locations, [])?;
    for query in sql::LOCATIONS.iter().skip(2) {
        conn.execute(query, [])?;
    }
    Ok(())
}

fn untried(conn: &Connection) -> Result<bool> {
    Ok(conn
        .prepare_cached(sql::UNTRIED)?
        .query_row([], |row| row.get(0))?)
}

fn for_id(conn: &Connection, query: &str, mut take: impl FnMut(i64) -> Result<()>) -> Result<()> {
    let mut stmt = conn.prepare_cached(query)?;
    let mut after = -1;
    loop {
        let ids = stmt
            .query_map([after], |row| row.get(0))?
            .collect::<rusqlite::Result<Vec<i64>>>()?;
        if ids.is_empty() {
            return Ok(());
        }
        for id in ids {
            take(id)?;
            after = id;
        }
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
    fn output_error_alone_does_not_need_a_replan() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let catalog = SqliteCatalog::initialize(&directory.path().join("backup.db"))?;
        let (scratch, _) = crate::engine::scratch::scratch(directory.path())?;
        let plan = Plan::new(&catalog, scratch.path())?;
        plan.conn().execute(
            "INSERT INTO RestoreFiles(id, hash, remaining, error) VALUES (1, zeroblob(32), -1, 'output failed')",
            [],
        )?;
        assert!(plan.pending()?.is_some());
        assert!(!plan.has_pending_content()?);
        Ok(())
    }

    #[test]
    fn every_plan_query_uses_persistent_indexes_for_ordering_and_deduplication() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let catalog = SqliteCatalog::initialize(&directory.path().join("backup.db"))?;
        let (scratch, _) = crate::engine::scratch::scratch(directory.path())?;
        let plan = Plan::new(&catalog, scratch.path())?;
        crate::db::sqlite::assert_indexed_queries(&plan.conn(), sql::ALL.iter().copied())
    }

    #[test]
    fn restore_refresh_keeps_its_starting_format() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("backup.db");
        let catalog = SqliteCatalog::initialize(&path)?;
        let (scratch, _) = crate::engine::scratch::scratch(directory.path())?;
        let plan = Plan::new(&catalog, scratch.path())?;
        plan.build([])?;
        let writer = Connection::open(path)?;
        writer.pragma_update(None, "user_version", plan.format + 1)?;
        assert_eq!(plan.refresh(1)?, None);
        assert!(plan.scratch_transaction_open());
        Ok(())
    }

    #[test]
    fn build_keeps_the_scratch_transaction_open() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let catalog = SqliteCatalog::initialize(&directory.path().join("backup.db"))?;
        let (scratch, _) = crate::engine::scratch::scratch(directory.path())?;
        let plan = Plan::new(&catalog, scratch.path())?;
        plan.build([])?;
        assert!(!plan.conn().is_autocommit());
        Ok(())
    }

    #[test]
    fn a_partial_stage_copy_keeps_holes_and_ignores_unwritten_extents() -> Result<()> {
        use std::{fs::File, os::unix::fs::FileExt};

        let directory = tempfile::tempdir()?;
        let catalog = SqliteCatalog::initialize(&directory.path().join("backup.db"))?;
        let (scratch, _) = crate::engine::scratch::scratch(directory.path())?;
        let plan = Plan::new(&catalog, scratch.path())?;
        plan.conn().execute_batch(
            "INSERT INTO RestoreChunks(chunk, hash, size) VALUES (1, zeroblob(32), 4096);
             INSERT INTO RestoreWork VALUES (1, 0, 0, 1, 1);
             INSERT INTO RestoreWork VALUES (1, 1, 4096, 1, 0);
             INSERT INTO RestoreWork VALUES (1, 2, 8192, 1, NULL);",
        )?;
        let from = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(scratch.path().join("from"))?;
        let path = scratch.path().join("to");
        let to = File::create(&path)?;
        from.write_all_at(&vec![1; 12288], 0)?;
        to.set_len(12288)?;
        super::super::copy_extents(&plan, 1, &from, &to)?;
        let bytes = std::fs::read(path)?;
        let (copied, holes) = bytes.split_at(4096);
        assert!(copied.iter().all(|byte| *byte == 1));
        assert!(holes.iter().all(|byte| *byte == 0));
        Ok(())
    }

    #[test]
    fn range_cursor_excludes_an_overlapping_encoding_before_its_start() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let catalog = SqliteCatalog::initialize(&directory.path().join("backup.db"))?;
        let (scratch, _) = crate::engine::scratch::scratch(directory.path())?;
        let plan = Plan::new(&catalog, scratch.path())?;
        plan.conn().execute_batch(
            "INSERT INTO RestoreChunks(chunk, hash, size) VALUES (1, zeroblob(32), 32);
             INSERT INTO RestoreLocations VALUES (1, 99, 5, 1, 30, zeroblob(32), 1, 0, 0);
             INSERT INTO RestoreLocations VALUES (1, 100, 6, 1, 30, zeroblob(32), 1, 0, 0);",
        )?;
        let rows = plan
            .encodings(1, (100, i64::MIN), &(100..130))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        assert_eq!(rows.first().map(|row| row.id), Some(6));
        assert_eq!(rows.len(), 1);
        Ok(())
    }

    #[test]
    fn restore_plan_is_private_and_keeps_its_tables_in_scratch() -> Result<()> {
        use std::os::unix::fs::PermissionsExt;

        let directory = tempfile::tempdir()?;
        let catalog_path = directory.path().join("backup.db");
        let writer = SqliteCatalog::initialize(&catalog_path)?;
        let hash = ContentId::Empty;
        writer.record_content(&hash, 0, [])?;
        let catalog = SqliteCatalog::open_to_read(&catalog_path)?;
        let (scratch, _) = crate::engine::scratch::scratch(directory.path())?;
        assert_eq!(scratch.path().parent(), Some(directory.path()));
        assert!(scratch.path().file_name().is_some_and(|name| {
            name.as_encoded_bytes()
                .starts_with(crate::engine::scratch::SCRATCH_PREFIX.as_bytes())
        }));
        assert_eq!(
            scratch.path().metadata()?.permissions().mode() & 0o777,
            0o700
        );
        let plan = Plan::new(&catalog, scratch.path())?;
        plan.add(0, hash)?;
        plan.build([])?;
        assert_eq!(
            plan.conn()
                .pragma_query_value(None, "temp_store", |row| row.get::<_, i64>(0))?,
            0
        );
        assert!(plan.conn().is_readonly("catalog")?);
        assert!(!plan.conn().is_readonly("main")?);
        let ready = plan.ready()?.context("missing planned empty file")?;
        assert_eq!(ready.size, 0);
        assert_eq!(
            scratch
                .path()
                .join("plan.sqlite")
                .metadata()?
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        Ok(())
    }
}
