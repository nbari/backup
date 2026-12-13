//! Read the recorded pack copies that can supply a run.

use super::{PackEntry, SqliteCatalog, joined_path};
use crate::{
    storage::PackHash,
    utils::{
        chunk::ChunkHash,
        hash::{BlobDigest, ContentId},
    },
};
use anyhow::Result;
use rusqlite::{Connection, OpenFlags, OptionalExtension, params, params_from_iter};
use std::{iter, path::PathBuf};

pub(crate) struct PackSource {
    pub id: i64,
    pub hash: PackHash,
    pub len: u64,
}

pub(crate) struct CopyPlan {
    pub holders: Vec<i64>,
    pub lacking: Vec<i64>,
}

/// The chunks a particular supply pass may take from a pack.
#[derive(Clone, Copy)]
pub(crate) enum Supply {
    Live(Option<ChunkHash>),
    Salvage,
    Repair(Option<i64>),
    All,
}

const PAGE: i64 = 128;

pub(crate) struct ActiveFile {
    pub content: i64,
    pub entry: i64,
    pub path: PathBuf,
    pub hash: ContentId,
}

fn destination_ids(at: &[i64]) -> String {
    let ids = at.iter().map(i64::to_string).collect::<Vec<_>>().join(",");
    format!("[{ids}]")
}

// Every answer about coverage comes from counted copies. The aliases in
// this predicate must be distinct from those in its callers.
macro_rules! missing {
    ($chunk:literal, $dest:literal) => {
        missing!($chunk, $dest, "")
    };
    ($chunk:literal, $dest:literal, $filter:literal) => {
        concat!(
            "NOT EXISTS (
                SELECT 1 FROM Encodings AS covered_encoding
                CROSS JOIN PackEntries AS covered_entry USING (enc_id)
                CROSS JOIN PackCopies AS covered_copy USING (pack_id)
                WHERE covered_encoding.chunk_id = ",
            $chunk,
            " AND covered_copy.dest_id = ",
            $dest,
            $filter,
            "
                  AND covered_copy.state IN ('uploaded', 'verified')
             )"
        )
    };
}

impl SqliteCatalog {
    /// Look up a batch of distinct contents. A missing row needs a manifest
    /// even when there is no destination to write to.
    pub(crate) fn contents_to_supply(
        &self,
        hashes: &[ContentId],
        at: &[i64],
        previously_unheld: &[i64],
    ) -> Result<Vec<(ContentId, Option<i64>)>> {
        let values = iter::repeat_n("(?)", hashes.len())
            .collect::<Vec<_>>()
            .join(",");
        let sql = format!(
            "WITH wanted(hash) AS (VALUES {values}),
                  at(dest_id) AS MATERIALIZED (SELECT value FROM json_each(?)),
                  unheld(dest_id) AS MATERIALIZED (SELECT value FROM json_each(?))
             SELECT wanted.hash, f.content_id FROM wanted LEFT JOIN Contents AS f USING (hash)
             WHERE CASE
                 WHEN f.content_id IS NULL THEN 1
                 WHEN NOT EXISTS (SELECT 1 FROM at) THEN 0
                 WHEN (SELECT count(*) FROM unheld) < (SELECT count(*) FROM at)
                  AND EXISTS (
                     SELECT 1 FROM Entries AS e
                     WHERE e.content_id = f.content_id AND e.last_version IS NULL
                 ) THEN EXISTS (
                     SELECT 1 FROM unheld AS d CROSS JOIN ContentChunks AS c
                     WHERE c.content_id = f.content_id AND {missing}
                 )
                 ELSE EXISTS (
                     SELECT 1 FROM ContentChunks AS c CROSS JOIN at AS d
                     WHERE c.content_id = f.content_id AND {missing}
                 )
             END",
            missing = missing!("c.chunk_id", "d.dest_id")
        );
        let destinations = destination_ids(at);
        let unheld = destination_ids(previously_unheld);
        let conn = self.pool.get()?;
        let mut query = conn.prepare_cached(&sql)?;
        let rows = query.query_map(
            params_from_iter(
                hashes
                    .iter()
                    .map(|hash| hash as &dyn rusqlite::ToSql)
                    .chain([&destinations as &dyn rusqlite::ToSql, &unheld]),
            ),
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// A held preceding version proves coverage of its active entries at that
    /// destination. Only the other destinations need those chunks checked.
    pub(crate) fn latest_unheld(&self, at: &[i64]) -> Result<Vec<i64>> {
        let conn = self.pool.get()?;
        let mut query = conn.prepare_cached(
            "SELECT d.value FROM json_each(?1) AS d WHERE NOT EXISTS (
                 SELECT 1 FROM HeldVersions AS hv WHERE hv.dest_id = d.value
                 AND hv.version_id = (
                     SELECT max(version_id) FROM Versions WHERE completed_at IS NOT NULL
                 )
             )",
        )?;
        let rows = query.query_map([destination_ids(at)], |row| row.get(0))?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Page the files of the preceding version in content order. Seek past
    /// the last entry within its content, then take later contents if needed.
    /// The two ranges let the index seek by row id even in a large group.
    pub(crate) fn active_files_page(&self, after: (i64, i64)) -> Result<Vec<ActiveFile>> {
        let conn = self.pool.get()?;
        let mut query = conn.prepare_cached(
            "WITH same_content AS MATERIALIZED (
                 SELECT content_id, entry_id FROM Entries
                 WHERE last_version IS NULL AND content_id = ?1 AND entry_id > ?2
                 ORDER BY entry_id LIMIT ?3
             ), later_contents AS (
                 SELECT content_id, entry_id FROM Entries
                 WHERE last_version IS NULL AND content_id > ?1
                 ORDER BY content_id, entry_id LIMIT (SELECT ?3 - count(*) FROM same_content)
             ), page AS (
                 SELECT * FROM same_content UNION ALL SELECT * FROM later_contents
             )
             SELECT page.content_id, page.entry_id, p.path, e.name, f.hash
             FROM page
             CROSS JOIN Entries AS e USING (entry_id)
             CROSS JOIN Paths AS p USING (path_id)
             JOIN Contents AS f ON f.content_id = page.content_id
             ORDER BY page.content_id, page.entry_id",
        )?;
        let rows = query.query_map(params![after.0, after.1, PAGE], |row| {
            Ok(ActiveFile {
                content: row.get(0)?,
                entry: row.get(1)?,
                path: joined_path(row.get(2)?, row.get(3)?),
                hash: row.get(4)?,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Page the current names of one content, seeking by entry id.
    pub(crate) fn files_for_repair(
        &self,
        content: i64,
        after: i64,
        latest: bool,
    ) -> Result<Vec<ActiveFile>> {
        let conn = self.pool.get()?;
        // A path still on record can have bytes from an earlier version.
        let entries = if latest {
            "AND e.last_version IS NULL"
        } else {
            "AND e.last_version IS NOT NULL AND EXISTS (
                SELECT 1 FROM Entries AS current
                WHERE current.path_id = e.path_id AND current.name = e.name
                  AND current.last_version IS NULL AND current.kind = 'file'
                  AND current.content_id <> e.content_id
             )"
        };
        let mut query = conn.prepare_cached(&format!(
            "SELECT e.entry_id, p.path, e.name, f.hash FROM Entries AS e
             CROSS JOIN Paths AS p USING (path_id)
             JOIN Contents AS f ON f.content_id = e.content_id
             WHERE e.content_id = ?1 AND e.entry_id > ?2 AND e.kind = 'file' {entries}
             ORDER BY e.entry_id LIMIT ?3"
        ))?;
        let rows = query.query_map(params![content, after, PAGE], |row| {
            Ok(ActiveFile {
                content,
                entry: row.get(0)?,
                path: joined_path(row.get(1)?, row.get(2)?),
                hash: row.get(3)?,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Page distinct chunks before checking coverage. The cursor advances
    /// even when none of the chunks in the page have a copy to pass on.
    pub(crate) fn copyable_chunks(
        &self,
        content: i64,
        after: i64,
        at: &[i64],
        readers: &[i64],
    ) -> Result<Vec<(i64, Option<ChunkHash>)>> {
        let conn = self.pool.get()?;
        let mut query = conn.prepare_cached(concat!(
            "WITH page AS MATERIALIZED (
                 SELECT DISTINCT chunk_id FROM ContentChunks
                 WHERE content_id = ?1 AND chunk_id > ?2 ORDER BY chunk_id LIMIT ?4
             )
             SELECT c.chunk_id, CASE WHEN EXISTS (
                SELECT 1 FROM json_each(?3) AS d WHERE ",
            missing!("c.chunk_id", "d.value"),
            ") AND EXISTS (
                SELECT 1 FROM Encodings AS e
                CROSS JOIN PackEntries AS pe USING (enc_id)
                CROSS JOIN PackCopies AS pc USING (pack_id)
                WHERE e.chunk_id = c.chunk_id AND pc.state IN ('uploaded', 'verified')
                  AND pc.dest_id IN (SELECT value FROM json_each(?5))
             ) THEN h.hash END
             FROM page AS c CROSS JOIN Chunks AS h USING (chunk_id)
             ORDER BY c.chunk_id"
        ))?;
        let rows = query.query_map(
            params![
                content,
                after,
                destination_ids(at),
                PAGE,
                destination_ids(readers)
            ],
            |row| {
                Ok((
                    row.get(0)?,
                    row.get::<_, Option<[u8; 32]>>(1)?
                        .map(ChunkHash::from_bytes),
                ))
            },
        )?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    pub(crate) fn chunk_needed(&self, hash: ChunkHash, at: &[i64]) -> Result<bool> {
        let conn = self.pool.get()?;
        Ok(conn
            .prepare_cached(concat!(
                "SELECT EXISTS (
                SELECT 1 FROM json_each(?2) AS d WHERE ",
                missing!("(SELECT chunk_id FROM Chunks WHERE hash = ?1)", "d.value"),
                ")"
            ))?
            .query_row(
                params![hash.as_bytes().as_slice(), destination_ids(at)],
                |row| row.get(0),
            )?)
    }

    pub(crate) fn lacking_content(&self, content: i64, at: &[i64]) -> Result<Vec<i64>> {
        let conn = self.pool.get()?;
        let mut query = conn.prepare_cached(concat!(
            "SELECT d.value FROM json_each(?2) AS d WHERE EXISTS (
                SELECT 1 FROM ContentChunks AS c WHERE c.content_id = ?1 AND ",
            missing!("c.chunk_id", "d.value"),
            ")"
        ))?;
        let rows = query.query_map(params![content, destination_ids(at)], |row| row.get(0))?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// A changed source can still supply a chunk owed to a version. Ignore
    /// bytes that are absent from every recorded version. Leave chunks in
    /// pending writes to reconciliation while their packs might still be found.
    pub(crate) fn repair_chunk_needed(&self, hash: ChunkHash, at: &[i64]) -> Result<bool> {
        let conn = self.pool.get()?;
        Ok(conn
            .prepare_cached(concat!(
                "SELECT EXISTS (
                    SELECT 1 FROM Chunks AS h WHERE h.hash = ?1
                      AND EXISTS (
                          SELECT 1 FROM ContentChunks AS c
                          CROSS JOIN Entries AS e ON e.content_id = c.content_id
                          WHERE c.chunk_id = h.chunk_id
                      )
                      AND NOT EXISTS (
                          SELECT 1 FROM Encodings AS enc
                          CROSS JOIN PackEntries AS pe USING (enc_id)
                          CROSS JOIN WriteIntents AS pi USING (pack_id)
                          WHERE enc.chunk_id = h.chunk_id AND pi.state = 'intended'
                      )
                      AND EXISTS (SELECT 1 FROM json_each(?2) AS d WHERE ",
                missing!("h.chunk_id", "d.value"),
                "))"
            ))?
            .query_row(
                params![hash.as_bytes().as_slice(), destination_ids(at)],
                |row| row.get(0),
            )?)
    }

    /// Restrict a newly sealed repair pack to destinations still missing
    /// something it supplies. Limit the number of SQL parameters per batch.
    pub(crate) fn repair_pack_destinations(
        &self,
        entries: &[super::PackEntry],
        mut at: Vec<i64>,
    ) -> Result<Vec<i64>> {
        let conn = self.pool.get()?;
        let mut lacking = Vec::new();
        for entries in entries.chunks(128) {
            if at.is_empty() {
                break;
            }
            let values = iter::repeat_n("(?)", entries.len())
                .collect::<Vec<_>>()
                .join(",");
            let sql = format!(
                "WITH wanted(hash) AS (VALUES {values})
                 SELECT d.value FROM json_each(?) AS d WHERE EXISTS (
                     SELECT 1 FROM wanted CROSS JOIN Chunks AS h USING (hash) WHERE {}
                 )",
                missing!("h.chunk_id", "d.value")
            );
            let destinations = destination_ids(&at);
            let mut query = conn.prepare_cached(&sql)?;
            let hashes = entries
                .iter()
                .map(|entry| entry.chunk.as_bytes().as_slice())
                .collect::<Vec<_>>();
            let rows = query.query_map(
                params_from_iter(
                    hashes
                        .iter()
                        .map(|hash| hash as &dyn rusqlite::ToSql)
                        .chain([&destinations as &dyn rusqlite::ToSql]),
                ),
                |row| row.get::<_, i64>(0),
            )?;
            let needed = rows.collect::<rusqlite::Result<Vec<_>>>()?;
            at.retain(|id| !needed.contains(id));
            lacking.extend(needed);
        }
        Ok(lacking)
    }

    /// Visit each recorded pack in order, including packs retained only by
    /// an intent or an unreachable holder.
    pub(crate) fn repair_packs_page(
        &self,
        after: i64,
        at: &[i64],
        affected: Option<i64>,
    ) -> Result<Vec<PackSource>> {
        let conn = self.pool.get()?;
        let candidates = if affected.is_some() {
            "SELECT DISTINCT alternative.pack_id FROM PackEntries AS lost
             CROSS JOIN Encodings AS old ON old.enc_id = lost.enc_id
             CROSS JOIN Encodings AS new ON new.chunk_id = old.chunk_id
             CROSS JOIN PackEntries AS alternative ON alternative.enc_id = new.enc_id
             WHERE lost.pack_id = ?4 AND alternative.pack_id > ?1"
        } else {
            "SELECT pack_id FROM Packs WHERE pack_id > ?1 AND ?4 IS NULL"
        };
        let sql = format!(
            concat!(
                "SELECT p.pack_id, p.hash, p.len FROM ({candidates}) AS candidates
                 CROSS JOIN Packs AS p USING (pack_id)
             WHERE EXISTS (
                 SELECT 1 FROM PackCopies WHERE pack_id = p.pack_id
                 UNION ALL SELECT 1 FROM WriteIntents WHERE pack_id = p.pack_id
             ) AND EXISTS (
                 SELECT 1 FROM json_each(?2) AS d
                 WHERE NOT EXISTS (
                     SELECT 1 FROM PackCopies WHERE pack_id = p.pack_id AND dest_id = d.value
                 ) AND EXISTS (
                     SELECT 1 FROM PackEntries AS pe CROSS JOIN Encodings AS e USING (enc_id)
                     WHERE pe.pack_id = p.pack_id AND EXISTS (
                         SELECT 1 FROM ContentChunks AS c
                         CROSS JOIN Entries AS f ON f.content_id = c.content_id
                         WHERE c.chunk_id = e.chunk_id
                     ) AND ",
                missing!("e.chunk_id", "d.value"),
                "))
             ORDER BY candidates.pack_id LIMIT ?3"
            ),
            candidates = candidates
        );
        let mut query = conn.prepare_cached(&sql)?;
        let page = query.query_map(params![after, destination_ids(at), PAGE, affected], |row| {
            Ok(PackSource {
                id: row.get(0)?,
                hash: PackHash::from_bytes(row.get(1)?),
                len: u64::from(row.get::<_, u32>(2)?),
            })
        })?;
        Ok(page.collect::<rusqlite::Result<_>>()?)
    }

    pub(crate) fn orphan_packs_page(&self, after: i64) -> Result<Vec<PackSource>> {
        let conn = self.pool.get()?;
        let mut query = conn.prepare_cached(
            "SELECT pack_id, hash, len FROM Packs WHERE orphaned = 1 AND pack_id > ?1
             AND NOT EXISTS (SELECT 1 FROM PackCopies WHERE pack_id = Packs.pack_id)
             AND NOT EXISTS (SELECT 1 FROM WriteIntents WHERE pack_id = Packs.pack_id)
             ORDER BY pack_id LIMIT ?2",
        )?;
        let rows = query.query_map(params![after, PAGE], |row| {
            Ok(PackSource {
                id: row.get(0)?,
                hash: PackHash::from_bytes(row.get(1)?),
                len: u64::from(row.get::<_, u32>(2)?),
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    pub(crate) fn pack_repair_work(&self) -> Result<RepairWork> {
        // Leave the catalog pool available while the repair holds this
        // connection, even when the pool has only one connection.
        let work = RepairWork(Connection::open_with_flags(
            &self.db_path,
            OpenFlags::SQLITE_OPEN_READ_ONLY,
        )?);
        work.0.pragma_update(None, "temp_store", "FILE")?;
        work.0.execute_batch(
            "CREATE TEMP TABLE repair_late_losses (
                 pack_id INTEGER, dest_id INTEGER, PRIMARY KEY (pack_id, dest_id)
             ) WITHOUT ROWID;
             CREATE TEMP TABLE repair_contents (content_id INTEGER PRIMARY KEY);",
        )?;
        Ok(work)
    }

    /// Find the destinations that lack this chunk and, if any do, its next
    /// counted source. A new chunk still needs sealing even with no source.
    pub(crate) fn chunk_supply(
        &self,
        hash: ChunkHash,
        after: i64,
        at: &[i64],
        readers: &[i64],
    ) -> Result<(Vec<i64>, Option<PackSource>)> {
        if at.is_empty() {
            return Ok((Vec::new(), None));
        }
        let conn = self.pool.get()?;
        let mut query = conn.prepare_cached(concat!(
            "WITH chunk(id) AS MATERIALIZED (SELECT chunk_id FROM Chunks WHERE hash = ?1),
                  lacking(dest_id) AS MATERIALIZED (
                      SELECT d.value FROM json_each(?3) AS d WHERE ",
            missing!("(SELECT id FROM chunk)", "d.value"),
            "
                  ), source AS MATERIALIZED (
                      SELECT p.pack_id, p.hash, p.len FROM chunk
                      CROSS JOIN Encodings AS e ON e.chunk_id = chunk.id
                      CROSS JOIN PackEntries AS pe USING (enc_id)
                      CROSS JOIN Packs AS p USING (pack_id)
                      WHERE EXISTS (SELECT 1 FROM lacking) AND p.pack_id > ?2
                        AND EXISTS (
                            SELECT 1 FROM PackCopies AS pc
                            WHERE pc.pack_id = p.pack_id AND pc.state IN ('uploaded', 'verified')
                              AND pc.dest_id IN (SELECT value FROM json_each(?4))
                        )
                      ORDER BY p.pack_id LIMIT 1
                  )
             SELECT dest_id, pack_id, hash, len FROM lacking LEFT JOIN source ON 1"
        ))?;
        let mut rows = query.query(params![
            hash.as_bytes().as_slice(),
            after,
            destination_ids(at),
            destination_ids(readers)
        ])?;
        let mut lacking = Vec::new();
        let mut source = None;
        while let Some(row) = rows.next()? {
            if lacking.is_empty()
                && let Some(id) = row.get(1)?
            {
                source = Some(PackSource {
                    id,
                    hash: PackHash::from_bytes(row.get(2)?),
                    len: u64::from(row.get::<_, u32>(3)?),
                });
            }
            lacking.push(row.get(0)?);
        }
        Ok((lacking, source))
    }

    pub(crate) fn pack_entries(
        &self,
        pack: i64,
        dest: i64,
        supply: Supply,
    ) -> Result<Vec<PackEntry>> {
        let conn = self.pool.get()?;
        let (all, exclude, chunk) = match supply {
            Supply::Live(chunk) => (false, None, chunk.map(|hash| *hash.as_bytes())),
            Supply::Repair(_) => (false, None, None),
            Supply::Salvage => (false, Some(pack), None),
            Supply::All => (true, None, None),
        };
        let mut query = conn.prepare_cached(concat!(
            "SELECT c.hash, c.size, k.ident, e.seq, e.codec, pe.offset, e.enc_len, e.enc_hash
             FROM PackEntries AS pe CROSS JOIN Encodings AS e USING (enc_id)
             CROSS JOIN Chunks AS c USING (chunk_id) CROSS JOIN Keys AS k USING (key_id)
             WHERE pe.pack_id = ?1 AND CASE WHEN ?3 THEN 1 ELSE ",
            missing!("e.chunk_id", "?2", " AND covered_copy.pack_id IS NOT ?4"),
            " AND (c.hash = ?5 OR EXISTS (
                     SELECT 1 FROM ContentChunks AS cc
                     CROSS JOIN Entries AS f ON f.content_id = cc.content_id
                     WHERE cc.chunk_id = e.chunk_id
                 )) END ORDER BY pe.offset"
        ))?;
        let mut rows = query.query(params![pack, dest, all, exclude, chunk])?;
        let mut entries = Vec::new();
        while let Some(row) = rows.next()? {
            entries.push(PackEntry {
                chunk: ChunkHash::from_bytes(row.get(0)?),
                size: u64::from(row.get::<_, u32>(1)?),
                key: row.get(2)?,
                seq: u64::try_from(row.get::<_, i64>(3)?)?,
                codec: row.get(4)?,
                offset: u64::from(row.get::<_, u32>(5)?),
                digest: BlobDigest {
                    len: u64::from(row.get::<_, u32>(6)?),
                    hash: row.get(7)?,
                },
            });
        }
        Ok(entries)
    }

    pub(crate) fn pack_source(&self, hash: PackHash) -> Result<PackSource> {
        let conn = self.pool.get()?;
        Ok(conn
            .prepare_cached("SELECT pack_id, len FROM Packs WHERE hash = ?1")?
            .query_one([hash.as_bytes().as_slice()], |row| {
                Ok(PackSource {
                    id: row.get(0)?,
                    hash,
                    len: u64::from(row.get::<_, u32>(1)?),
                })
            })?)
    }

    pub(crate) fn pack_holders(&self, pack: i64, readers: &[i64]) -> Result<Vec<i64>> {
        let conn = self.pool.get()?;
        let mut query = conn.prepare_cached(
            "SELECT d.value FROM json_each(?2) AS d WHERE EXISTS (
                SELECT 1 FROM PackCopies AS pc WHERE pc.pack_id = ?1 AND pc.dest_id = d.value
                  AND pc.state IN ('uploaded', 'verified')
             )",
        )?;
        let rows = query.query_map(params![pack, destination_ids(readers)], |row| row.get(0))?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Locate copies to confirm at their original name during repair.
    pub(crate) fn plan_pack_copy(
        &self,
        pack: i64,
        at: &[i64],
        readers: &[i64],
    ) -> Result<CopyPlan> {
        let conn = self.pool.get()?;
        let mut query = conn.prepare_cached(concat!(
            "SELECT d.value, EXISTS (
                 SELECT 1 FROM PackCopies AS pc WHERE pc.pack_id = ?1 AND pc.dest_id = d.value
                   AND pc.state IN ('uploaded', 'verified')
             ), d.value IN (SELECT value FROM json_each(?2)) AND NOT EXISTS (
                 SELECT 1 FROM PackCopies WHERE pack_id = ?1 AND dest_id = d.value
             ) AND EXISTS (
                 SELECT 1 FROM PackEntries AS pe CROSS JOIN Encodings AS e USING (enc_id)
                 WHERE pe.pack_id = ?1 AND EXISTS (
                     SELECT 1 FROM ContentChunks AS c
                     CROSS JOIN Entries AS f ON f.content_id = c.content_id
                     WHERE c.chunk_id = e.chunk_id
                 ) AND ",
            missing!("e.chunk_id", "d.value"),
            ") FROM json_each(?3) AS d"
        ))?;
        let mut rows = query.query(params![pack, destination_ids(at), destination_ids(readers)])?;
        let mut plan = CopyPlan {
            holders: Vec::new(),
            lacking: Vec::new(),
        };
        while let Some(row) = rows.next()? {
            if row.get::<_, bool>(1)? {
                plan.holders.push(row.get(0)?);
            } else if row.get::<_, bool>(2)? {
                plan.lacking.push(row.get(0)?);
            }
        }
        Ok(plan)
    }
}

// Keep work proportional to the debt on disk and a page at a time in memory.
// The connection owns these tables for one repair.
pub(crate) struct RepairWork(Connection);

impl RepairWork {
    pub(crate) fn queue_loss(&mut self, pack_id: i64, dest_id: i64) -> Result<()> {
        self.0.execute(
            "INSERT OR IGNORE INTO repair_late_losses VALUES (?1, ?2)",
            params![pack_id, dest_id],
        )?;
        Ok(())
    }

    pub(crate) fn next_loss(&mut self) -> Result<Option<(i64, i64)>> {
        Ok(self
            .0
            .query_row(
                "DELETE FROM repair_late_losses
                 WHERE (pack_id, dest_id) = (
                     SELECT pack_id, dest_id FROM repair_late_losses ORDER BY pack_id, dest_id LIMIT 1
                 ) RETURNING pack_id, dest_id",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?)
    }

    pub(crate) fn collect_contents(
        &mut self,
        catalog: &SqliteCatalog,
        at: &[i64],
        latest: bool,
    ) -> Result<()> {
        self.0.execute("DELETE FROM repair_contents", [])?;
        let active = if latest {
            "AND e.last_version IS NULL"
        } else {
            ""
        };
        let sql = format!(
            "INSERT OR IGNORE INTO repair_contents
             SELECT c.content_id FROM json_each(?1) AS chunk
             CROSS JOIN ContentChunks AS c ON c.chunk_id = chunk.value
             WHERE EXISTS (
                 SELECT 1 FROM Entries AS e WHERE e.content_id = c.content_id {active}
             )"
        );
        let mut insert = self.0.prepare_cached(&sql)?;
        for &destination in at {
            let mut first = i64::MIN;
            loop {
                let page = catalog.missing_chunks_page(destination, first, PAGE.try_into()?)?;
                let Some(last) = page.last() else { break };
                insert.execute([destination_ids(&page)])?;
                let Some(next) = last.checked_add(1) else {
                    break;
                };
                first = next;
            }
        }
        Ok(())
    }

    pub(crate) fn content_page(&mut self, after: i64) -> Result<Vec<(i64, ContentId)>> {
        let mut query = self.0.prepare_cached(
            "SELECT c.content_id, f.hash FROM repair_contents AS c
             CROSS JOIN Contents AS f ON f.content_id = c.content_id
             WHERE c.content_id > ?1 ORDER BY c.content_id LIMIT ?2",
        )?;
        let rows = query.query_map(params![after, PAGE], |row| Ok((row.get(0)?, row.get(1)?)))?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }
}
