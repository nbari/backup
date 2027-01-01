//! Read the recorded pack copies that can supply a run.

mod search;
use super::contents::{self, chunk_reached, content_reached, live_entry};
use super::{CatalogConnection, PackEntry, SqliteCatalog, joined_path};
use crate::{
    storage::PackHash,
    utils::{
        chunk::ChunkHash,
        hash::{BlobDigest, ContentId},
    },
};
use anyhow::{Context, Result};
use rusqlite::{Connection, OptionalExtension, params, params_from_iter};
#[cfg(test)]
pub(crate) use search::FULL_SEARCH;
pub(crate) use search::SearchEntry;
use std::{
    iter,
    path::{Path, PathBuf},
};

pub(crate) struct PackSource {
    pub id: i64,
    pub hash: PackHash,
    pub len: u64,
}

pub(crate) struct PackLocation {
    pub dest: i64,
    pub pack: PackSource,
}

pub(crate) struct CopyPlan {
    pub holders: Vec<i64>,
    pub retiring: Vec<i64>,
    pub lacking: Vec<i64>,
}

/// The chunks a particular supply pass may take from a pack.
#[derive(Clone, Copy)]
pub(crate) enum Supply {
    Live(Option<ChunkHash>),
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

pub(crate) struct RepairAttribute {
    pub cursor: (i64, u32, i64),
    pub path: PathBuf,
    pub directory: bool,
    pub system: u8,
}

fn destination_ids(at: &[i64]) -> String {
    let ids = at.iter().map(i64::to_string).collect::<Vec<_>>().join(",");
    format!("[{ids}]")
}

// Every answer about coverage comes from counted copies. The aliases in
// this predicate must be distinct from those in its callers.
macro_rules! missing {
    ($chunk:literal, $dest:literal) => {
        concat!(
            "NOT EXISTS (
                SELECT 1 FROM Encodings AS covered_encoding
                CROSS JOIN PackEntries AS covered_entry USING (enc_id)
                CROSS JOIN PackCopies AS covered_copy USING (pack_id)
                WHERE covered_encoding.chunk_id = ",
            $chunk,
            " AND covered_copy.dest_id = ",
            $dest,
            "
                  AND covered_copy.state IN ('uploaded', 'verified')
             )"
        )
    };
}

// Seek eligible readers by destination ID so LIMIT stops at the first
// reader with a matching pack. Within each reader, seek by chunk and copy.
const CHUNK_SUPPLY: &str = concat!(
    "WITH chunk(id) AS MATERIALIZED (SELECT chunk_id FROM Chunks WHERE hash = ?1),
          lost AS MATERIALIZED (SELECT 1 FROM LostChunks WHERE chunk_id = (SELECT id FROM chunk)),
          lacking(dest_id) AS MATERIALIZED (
              SELECT d.value FROM json_each(?4) AS d WHERE EXISTS (SELECT 1 FROM lost) OR ",
    missing!("(SELECT id FROM chunk)", "d.value"),
    "
          ), source AS MATERIALIZED (
              SELECT p.pack_id, d.dest_id AS reader, p.hash, p.len
              FROM Destinations AS d CROSS JOIN Packs AS p ON p.pack_id = (
                  SELECT min(pe.pack_id) FROM chunk
                  CROSS JOIN Encodings AS e ON e.chunk_id = chunk.id
                  CROSS JOIN PackEntries AS pe USING (enc_id)
                  CROSS JOIN PackCopies AS pc ON pc.pack_id = pe.pack_id AND pc.dest_id = d.dest_id
                  WHERE pc.state IN ('uploaded', 'verified')
                    AND pe.pack_id > CASE WHEN d.dest_id = ?2 THEN ?3 ELSE 0 END
              )
              WHERE EXISTS (SELECT 1 FROM lacking) AND d.dest_id >= ?2
                AND d.dest_id IN (SELECT value FROM json_each(?5))
                AND NOT EXISTS (SELECT 1 FROM lost)
              ORDER BY d.dest_id LIMIT 1
          )
     SELECT dest_id, pack_id, reader, hash, len FROM lacking LEFT JOIN source ON 1"
);

macro_rules! owed_counted_pack {
    () => {
        concat!(
            "EXISTS (SELECT 1 FROM json_each(?2) AS d WHERE NOT EXISTS (
                SELECT 1 FROM PackCopies WHERE pack_id = p.pack_id AND dest_id = d.value
                  AND state IN ('uploaded', 'verified')
            ) AND EXISTS (
                SELECT 1 FROM PackEntries AS pe CROSS JOIN Encodings AS e USING (enc_id)
                WHERE pe.pack_id = p.pack_id AND ",
            chunk_reached!("", "e.chunk_id", live_entry!("")),
            " AND ",
            missing!("e.chunk_id", "d.value"),
            "))"
        )
    };
}

macro_rules! first_holder {
    () => {
        "NOT EXISTS (
           SELECT 1 FROM json_each(?5) AS earlier
           CROSS JOIN PackCopies AS copy ON copy.pack_id = pc.pack_id AND copy.dest_id = earlier.value
           WHERE copy.state IN ('uploaded', 'verified')
         )"
    };
}

// Each reader is one segment of the (best holder, pack ID) cursor.
const REPAIR_PACKS: &str = concat!(
    "SELECT p.pack_id, p.hash, p.len
     FROM PackCopies AS pc INDEXED BY idx_packcopies_destination
     CROSS JOIN Packs AS p USING (pack_id)
     WHERE pc.dest_id = ?4 AND pc.pack_id > ?1 AND pc.state IN ('uploaded', 'verified') AND ",
    first_holder!(),
    " AND ",
    owed_counted_pack!(),
    " ORDER BY pc.pack_id LIMIT ?3"
);

// Seek retiring holders only after counted readers have exhausted their work.
const RETIRING_PACKS: &str = concat!(
    "SELECT p.pack_id, p.hash, p.len FROM PackCopies AS pc INDEXED BY idx_packcopies_destination
     CROSS JOIN Packs AS p USING (pack_id)
     WHERE pc.dest_id = ?4 AND pc.pack_id > ?1 AND pc.state = 'retiring'
       AND NOT EXISTS (SELECT 1 FROM json_each(?5) AS earlier
         CROSS JOIN PackCopies AS prior ON prior.pack_id = pc.pack_id
           AND prior.dest_id = earlier.value AND prior.state = 'retiring') AND ",
    owed_counted_pack!(),
    " ORDER BY pc.pack_id LIMIT ?3"
);

// A late loss only needs packs covering its chunks. Seek the next pack ID
// from the encoding index so overlapping encodings need no sort or
// deduplication. The seek applies only the checks one row can answer; whether
// the pack is owed is asked once per candidate, in the outer row, never once
// per entry of the lost pack.
const REPAIR_ALTERNATIVE: &str = concat!(
    "SELECT p.pack_id, p.hash, p.len, ",
    owed_counted_pack!(),
    " FROM Packs AS p WHERE p.pack_id = (
         SELECT min(alternative.pack_id) FROM PackEntries AS lost
         CROSS JOIN Encodings AS old ON old.enc_id = lost.enc_id
         CROSS JOIN Encodings AS new ON new.chunk_id = old.chunk_id
         CROSS JOIN PackEntries AS alternative INDEXED BY idx_packentries_encoding
             ON alternative.enc_id = new.enc_id
         CROSS JOIN PackCopies AS pc ON pc.pack_id = alternative.pack_id AND pc.dest_id = ?4
         WHERE lost.pack_id = ?3 AND alternative.pack_id > ?1
           AND pc.state IN ('uploaded', 'verified') AND ",
    first_holder!(),
    ")"
);

const UNRECORDED_PACKS: &str = concat!(
    "SELECT p.pack_id, p.hash, p.len FROM Packs AS p WHERE p.pack_id > ?1 AND EXISTS (
        SELECT 1 FROM PackCopies WHERE pack_id = p.pack_id AND state != 'deleted'
        UNION ALL SELECT 1 FROM WriteIntents WHERE pack_id = p.pack_id
    ) AND ",
    owed_counted_pack!(),
    " ORDER BY p.pack_id LIMIT ?3"
);

fn supply_page(
    conn: &Connection,
    sql: &str,
    args: impl rusqlite::Params,
) -> Result<Vec<PackSource>> {
    let mut query = conn.prepare_cached(sql)?;
    let page = query.query_map(args, pack_source_row)?;
    Ok(page.collect::<rusqlite::Result<_>>()?)
}

fn pack_source_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<PackSource> {
    Ok(PackSource {
        id: row.get(0)?,
        hash: PackHash::from_bytes(row.get(1)?),
        len: u64::from(row.get::<_, u32>(2)?),
    })
}

// Page the indexed physical manifest before combining it with the synthetic slot.
const COPYABLE_CHUNKS: &str = concat!(
    "WITH page AS MATERIALIZED (
                 SELECT chunk_id FROM Contents
                 WHERE content_id = ?1 AND form = 1 AND chunk_id > ?2
                 UNION ALL
                 SELECT chunk_id FROM (
                     SELECT DISTINCT chunk_id FROM ContentChunks
                     WHERE content_id = ?1 AND chunk_id > ?2 ORDER BY chunk_id LIMIT ?4
                 )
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
);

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
            "WITH input(hash) AS (VALUES {values}),
                  wanted AS MATERIALIZED (SELECT hash, {number} AS content_id FROM input),
                  at(dest_id) AS MATERIALIZED (SELECT value FROM json_each(?)),
                  unheld(dest_id) AS MATERIALIZED (SELECT value FROM json_each(?))
             SELECT f.hash, f.content_id FROM wanted AS f
             WHERE CASE
                 WHEN f.content_id IS NULL THEN 1
                 WHEN NOT EXISTS (SELECT 1 FROM at) THEN 0
                 WHEN (SELECT count(*) FROM unheld) < (SELECT count(*) FROM at)
                  AND EXISTS (
                     SELECT 1 FROM Entries AS e
                     WHERE e.content_id = f.content_id AND e.is_active = 1
                 ) THEN EXISTS (
                     SELECT 1 FROM unheld AS d CROSS JOIN ContentChunks AS c
                     WHERE c.content_id = f.content_id AND {missing}
                 ) OR EXISTS (
                     SELECT 1 FROM unheld AS d CROSS JOIN Contents AS c
                     WHERE c.content_id = f.content_id AND c.form = 1 AND {missing}
                 )
                 ELSE EXISTS (
                     SELECT 1 FROM ContentChunks AS c CROSS JOIN at AS d
                     WHERE c.content_id = f.content_id AND {missing}
                 ) OR EXISTS (
                     SELECT 1 FROM Contents AS c CROSS JOIN at AS d
                     WHERE c.content_id = f.content_id AND c.form = 1 AND {missing}
                 )
             END",
            missing = missing!("c.chunk_id", "d.dest_id"),
            number = super::contents::content_number!("input.hash")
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
                 WHERE is_active = 1 AND content_id = ?1 AND entry_id > ?2
                 ORDER BY entry_id LIMIT ?3
             ), later_contents AS (
                 SELECT content_id, entry_id FROM Entries
                 WHERE is_active = 1 AND content_id > ?1
                 ORDER BY content_id, entry_id LIMIT (SELECT ?3 - count(*) FROM same_content)
             ), page AS (
                 SELECT * FROM same_content UNION ALL SELECT * FROM later_contents
             )
             SELECT page.content_id, page.entry_id, p.path, e.name, f.identity
             FROM page
             CROSS JOIN Entries AS e USING (entry_id)
             CROSS JOIN Paths AS p USING (path_id)
             CROSS JOIN ContentIdentities AS f ON f.content_id = page.content_id",
        )?;
        let rows = query.query_map(params![after.0, after.1, PAGE], |row| {
            Ok(ActiveFile {
                content: row.get(0)?,
                entry: row.get(1)?,
                path: joined_path(row.get(2)?, row.get(3)?),
                hash: row.get(4)?,
            })
        })?;
        // Only this bounded page needs ordering. Keep wide paths out of
        // SQLite's temporary sorter.
        let mut page = rows.collect::<rusqlite::Result<Vec<_>>>()?;
        page.sort_unstable_by_key(|file| (file.content, file.entry));
        Ok(page)
    }

    pub(crate) fn active_indirect_page(
        &self,
        after: (i64, i64),
    ) -> Result<Vec<(i64, i64, PathBuf, ContentId)>> {
        let conn = self.pool.get()?;
        let mut query = conn.prepare_cached(
            "WITH page AS MATERIALIZED (
                 SELECT e.entry_id, e.path_id, e.name, ac.item, ac.content_id
                 FROM Entries AS e
                 CROSS JOIN AttributeContents AS ac ON ac.set_id = e.attrs_id
                 WHERE e.entry_id >= ?1 AND e.is_active = 1 AND e.attrs_id IS NOT NULL
                   AND ac.item > CASE WHEN e.entry_id = ?1 THEN ?2 ELSE -1 END
                 ORDER BY e.entry_id, ac.item LIMIT ?3
             )
             SELECT page.entry_id, page.item, p.path, page.name, f.identity
             FROM page
             CROSS JOIN Paths AS p USING (path_id)
             CROSS JOIN ContentIdentities AS f USING (content_id)
             ORDER BY page.entry_id, page.item",
        )?;
        Ok(query
            .query_map(params![after.0, after.1, PAGE], |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    joined_path(row.get(2)?, row.get(3)?),
                    row.get(4)?,
                ))
            })?
            .collect::<rusqlite::Result<_>>()?)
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
            "AND e.is_active = 1"
        } else {
            "AND e.is_active = 0 AND EXISTS (
                SELECT 1 FROM Entries AS current
                WHERE current.path_id = e.path_id AND current.name = e.name
                  AND current.is_active = 1 AND current.kind = 'file'
                  AND current.content_id <> e.content_id
             )"
        };
        let mut query = conn.prepare_cached(&format!(
            "SELECT e.entry_id, p.path, e.name, f.identity FROM Entries AS e
             CROSS JOIN Paths AS p USING (path_id)
             JOIN ContentIdentities AS f ON f.content_id = e.content_id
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

    /// Find indirect values on files and directories that still have a source path.
    pub(crate) fn attributes_for_repair(
        &self,
        content: i64,
        after: (i64, u32, i64),
        latest: bool,
    ) -> Result<Vec<RepairAttribute>> {
        let conn = self.pool.get()?;
        repair_attributes_page(&conn, content, after, latest)
    }

    pub(crate) fn repair_attribute_item(
        &self,
        at: &RepairAttribute,
    ) -> Result<Option<(Vec<u8>, u64)>> {
        use crate::utils::attributes::{SYSTEM, encoding::catalog};
        if at.system != SYSTEM {
            return Ok(None);
        }
        let conn = self.pool.get()?;
        let data = super::attributes::set_bytes(&conn, at.cursor.0)?;
        let items = catalog::read(&data)?;
        let item = items
            .get(at.cursor.1 as usize)
            .context("Missing repair attribute item")?;
        Ok((item.kind == 1)
            .then(|| catalog::native_name(item, at.system))
            .flatten()
            .map(|name| (name.to_vec(), item.size)))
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
        let mut query = conn.prepare_cached(COPYABLE_CHUNKS)?;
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
                SELECT 1 FROM json_each(?2) AS d WHERE EXISTS (
                    SELECT 1 FROM Chunks AS h CROSS JOIN LostChunks USING (chunk_id) WHERE h.hash = ?1
                ) OR ",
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
                SELECT 1 FROM ContentMap AS c WHERE c.content_id = ?1 AND ",
            missing!("c.chunk_id", "d.value"),
            ")"
        ))?;
        let rows = query.query_map(params![content, destination_ids(at)], |row| row.get(0))?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// A changed source can still supply a chunk owed to a version. Ignore
    /// bytes that are absent from every completed version. Leave chunks in
    /// pending writes to reconciliation while their packs might still be found.
    pub(crate) fn repair_chunk_needed(&self, hash: ChunkHash, at: &[i64]) -> Result<bool> {
        let conn = self.pool.get()?;
        Ok(conn
            .prepare_cached(concat!(
                "SELECT EXISTS (
                    SELECT 1 FROM Chunks AS h WHERE h.hash = ?1
                      AND ",
                chunk_reached!("", "h.chunk_id", live_entry!("")),
                " AND NOT EXISTS (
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
                     SELECT 1 FROM wanted CROSS JOIN Chunks AS h USING (hash) WHERE {} AND {}
                 )",
                chunk_reached!("", "h.chunk_id", live_entry!("")),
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

    pub(crate) fn repair_packs_page(
        &self,
        mut after: i64,
        at: &[i64],
        holder: Option<(i64, &[i64])>,
        affected: Option<i64>,
    ) -> Result<Vec<PackSource>> {
        let conn = self.pool.get()?;
        if let Some((reader, earlier)) = holder {
            let targets = destination_ids(at);
            let earlier = destination_ids(earlier);
            if let Some(lost) = affected {
                let mut query = conn.prepare_cached(REPAIR_ALTERNATIVE)?;
                let mut page = Vec::new();
                // A candidate that is not owed is passed over, and the cursor
                // still rises past it: the page ends full or at the last one.
                while i64::try_from(page.len())? < PAGE {
                    let Some((pack, owed)) = query
                        .query_row(params![after, targets, lost, reader, earlier], |row| {
                            Ok((pack_source_row(row)?, row.get::<_, bool>(3)?))
                        })
                        .optional()?
                    else {
                        break;
                    };
                    after = pack.id;
                    if owed {
                        page.push(pack);
                    }
                }
                Ok(page)
            } else {
                supply_page(
                    &conn,
                    REPAIR_PACKS,
                    params![after, targets, PAGE, reader, earlier],
                )
            }
        } else {
            supply_page(
                &conn,
                UNRECORDED_PACKS,
                params![after, destination_ids(at), PAGE],
            )
        }
    }

    pub(crate) fn retiring_packs_page(
        &self,
        after: i64,
        at: &[i64],
        reader: i64,
        earlier: &[i64],
    ) -> Result<Vec<PackSource>> {
        let conn = self.pool.get()?;
        supply_page(
            &conn,
            RETIRING_PACKS,
            params![
                after,
                destination_ids(at),
                PAGE,
                reader,
                destination_ids(earlier)
            ],
        )
    }

    pub(crate) fn orphan_packs_page(&self, after: i64) -> Result<Vec<PackSource>> {
        let conn = self.pool.get()?;
        let mut query = conn.prepare_cached(
            "SELECT pack_id, hash, len FROM Packs WHERE orphaned = 1 AND pack_id > ?1
             AND NOT EXISTS (SELECT 1 FROM PackCopies WHERE pack_id = Packs.pack_id AND state != 'deleted')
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

    /// Find the destinations that lack this chunk and, if any do, its next
    /// counted source. A new chunk still needs sealing even with no source.
    pub(crate) fn chunk_supply(
        &self,
        hash: ChunkHash,
        after: (i64, i64),
        at: &[i64],
        readers: &[i64],
    ) -> Result<(Vec<i64>, Option<PackLocation>)> {
        if at.is_empty() {
            return Ok((Vec::new(), None));
        }
        let conn = self.pool.get()?;
        let mut query = conn.prepare_cached(CHUNK_SUPPLY)?;
        let mut rows = query.query(params![
            hash.as_bytes().as_slice(),
            after.0,
            after.1,
            destination_ids(at),
            destination_ids(readers)
        ])?;
        let mut lacking = Vec::new();
        let mut source = None;
        while let Some(row) = rows.next()? {
            if lacking.is_empty()
                && let Some(id) = row.get(1)?
            {
                source = Some(PackLocation {
                    dest: row.get(2)?,
                    pack: PackSource {
                        id,
                        hash: PackHash::from_bytes(row.get(3)?),
                        len: u64::from(row.get::<_, u32>(4)?),
                    },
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
        let (all, scan, chunk) = match supply {
            Supply::Live(chunk) => (false, true, chunk.map(|hash| *hash.as_bytes())),
            Supply::Repair(_) => (false, false, None),
            Supply::All => (true, false, None),
        };
        let filter = concat!(
            "CASE WHEN ?3 THEN 1 ELSE ",
            missing!("e.chunk_id", "?2"),
            " AND (c.hash = ?5 OR CASE WHEN ?4 THEN EXISTS (
                 SELECT 1 FROM ContentChunks AS cc WHERE cc.chunk_id = e.chunk_id
             ) OR EXISTS (
                 SELECT 1 FROM Contents AS cc WHERE cc.chunk_id = e.chunk_id AND cc.form = 1
             ) ELSE ",
            chunk_reached!("", "e.chunk_id", live_entry!("")),
            " END) END"
        );
        pack_entries(&conn, filter, params![pack, dest, all, scan, chunk])
    }

    pub(crate) fn pack_work(&self, path: &Path) -> Result<PackWork> {
        let conn = self.open_work(path)?;
        conn.execute_batch(
            "CREATE TABLE planned (
                 hash BLOB, reader INTEGER, dest_id INTEGER, PRIMARY KEY (hash, reader, dest_id)
             ) WITHOUT ROWID;
             CREATE TABLE checked (
                 hash BLOB, dest_id INTEGER, PRIMARY KEY (hash, dest_id)
             ) WITHOUT ROWID;
             CREATE TABLE backfill_retries (chunk BLOB PRIMARY KEY) WITHOUT ROWID;
             CREATE TABLE salvaged (
                 hash BLOB, dest_id INTEGER, complete INTEGER NOT NULL,
                 PRIMARY KEY (hash, dest_id)
             ) WITHOUT ROWID;
             CREATE TABLE repair_late_losses (
                 pack_id INTEGER, dest_id INTEGER, pending INTEGER NOT NULL,
                 PRIMARY KEY (pack_id, dest_id)
             ) WITHOUT ROWID;
             CREATE INDEX repair_pending_losses ON repair_late_losses (pack_id, dest_id)
                 WHERE pending = 1;
             CREATE TABLE absent_orphans (pack_id INTEGER PRIMARY KEY);
             CREATE TABLE repair_contents (content_id INTEGER PRIMARY KEY);",
        )?;
        Ok(PackWork(conn))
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
             ), EXISTS (
                 SELECT 1 FROM PackCopies AS pc WHERE pc.pack_id = ?1 AND pc.dest_id = d.value
                   AND pc.state = 'retiring'
             ), d.value IN (SELECT value FROM json_each(?2)) AND NOT EXISTS (
                 SELECT 1 FROM PackCopies WHERE pack_id = ?1 AND dest_id = d.value
                   AND state IN ('uploaded', 'verified')
             ) AND EXISTS (
                 SELECT 1 FROM PackEntries AS pe CROSS JOIN Encodings AS e USING (enc_id)
                 WHERE pe.pack_id = ?1 AND ",
            chunk_reached!("", "e.chunk_id", live_entry!("")),
            " AND ",
            missing!("e.chunk_id", "d.value"),
            ") FROM json_each(?3) AS d ORDER BY d.key"
        ))?;
        let mut rows = query.query(params![pack, destination_ids(at), destination_ids(readers)])?;
        let mut plan = CopyPlan {
            holders: Vec::new(),
            retiring: Vec::new(),
            lacking: Vec::new(),
        };
        while let Some(row) = rows.next()? {
            if row.get::<_, bool>(1)? {
                plan.holders.push(row.get(0)?);
            }
            if row.get::<_, bool>(2)? {
                plan.retiring.push(row.get(0)?);
            }
            if row.get::<_, bool>(3)? {
                plan.lacking.push(row.get(0)?);
            }
        }
        Ok(plan)
    }

    pub(crate) fn old_name_pack_targets(
        &self,
        hash: PackHash,
        targets: &[i64],
    ) -> Result<Vec<i64>> {
        let conn = self.pool.get()?;
        let mut query = conn.prepare_cached(
            "SELECT d.value FROM json_each(?2) AS d WHERE EXISTS (
                SELECT 1 FROM Packs AS p CROSS JOIN PackCopies AS pc
                ON pc.pack_id = p.pack_id AND pc.dest_id = d.value
                WHERE p.hash = ?1 AND pc.state IN ('retiring', 'deleted')
            )",
        )?;
        let rows = query.query_map(
            params![hash.as_bytes().as_slice(), destination_ids(targets)],
            |row| row.get(0),
        )?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }
}

pub(super) fn pack_entries(
    conn: &Connection,
    filter: &str,
    params: impl rusqlite::Params,
) -> Result<Vec<PackEntry>> {
    let sql = pack_entries_sql(filter);
    let mut query = conn.prepare_cached(&sql)?;
    let mut rows = query.query(params)?;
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

pub(super) fn pack_entries_sql(filter: &str) -> String {
    format!(
        "SELECT c.hash, c.size, k.ident, e.seq, e.codec, pe.offset, e.enc_len, e.enc_hash
         FROM PackEntries AS pe CROSS JOIN Encodings AS e USING (enc_id)
         CROSS JOIN Chunks AS c USING (chunk_id) CROSS JOIN Keys AS k USING (key_id)
         WHERE pe.pack_id = ?1 AND {filter} ORDER BY pe.offset"
    )
}

// These indexes live in SQLite's scratch file for the command.
pub(crate) struct PackWork(CatalogConnection);

const PLAN: &str = "INSERT OR IGNORE INTO planned VALUES (?1, ?2, ?3)";
const QUEUE_BACKFILL: &str = "INSERT OR IGNORE INTO backfill_retries VALUES (?1)";
const FIRST_BACKFILL: &str = "SELECT chunk FROM backfill_retries ORDER BY chunk LIMIT 1";
const FINISH_BACKFILL: &str = "DELETE FROM backfill_retries WHERE chunk = ?1";
const SALVAGED: &str = "SELECT complete FROM salvaged WHERE hash = ?1 AND dest_id = ?2";
const RECORD_SALVAGE: &str = "INSERT INTO salvaged VALUES (?1, ?2, ?3)
    ON CONFLICT (hash, dest_id) DO UPDATE SET complete = excluded.complete";
const CHECKED: &str = "INSERT OR IGNORE INTO checked VALUES (?1, ?2)";
const QUEUE_LOSS: &str = "INSERT INTO repair_late_losses VALUES (?1, ?2, 1)
    ON CONFLICT (pack_id, dest_id) DO UPDATE SET pending = 1";
const FIRST_LOSS: &str = "SELECT pack_id, dest_id FROM repair_late_losses
    WHERE pending = 1 ORDER BY pack_id, dest_id LIMIT 1";
const FINISH_LOSS: &str =
    "UPDATE repair_late_losses SET pending = 0 WHERE pack_id = ?1 AND dest_id = ?2";
const PACK_HOLDERS: &str = "SELECT d.value, EXISTS (
        SELECT 1 FROM repair_late_losses AS lost WHERE lost.pack_id = ?1 AND lost.dest_id = d.value
    ) FROM json_each(?2) AS d WHERE EXISTS (
        SELECT 1 FROM catalog.PackCopies AS pc WHERE pc.pack_id = ?1 AND pc.dest_id = d.value
          AND pc.state IN ('uploaded', 'verified')
    ) ORDER BY d.key";
const CLEAR_CONTENTS: &str = "DELETE FROM repair_contents";
const COLLECT_ONE_CHUNK: &str = "INSERT OR IGNORE INTO repair_contents
     SELECT member.content_id FROM json_each(?1) AS chunk
     CROSS JOIN catalog.Contents AS member ON member.chunk_id = chunk.value
     WHERE member.form = 1";
const COLLECT_MANY_CHUNKS: &str = "INSERT OR IGNORE INTO repair_contents
     SELECT member.content_id FROM json_each(?1) AS chunk
     CROSS JOIN catalog.ContentChunks AS member ON member.chunk_id = chunk.value";
const KEEP_CURRENT_CONTENTS: &str = concat!(
    "DELETE FROM repair_contents WHERE NOT ",
    content_reached!(
        "catalog.",
        "repair_contents.content_id",
        concat!(" AND origin.is_active = 1", live_entry!("catalog."))
    )
);
const KEEP_LIVE_CONTENTS: &str = concat!(
    "DELETE FROM repair_contents WHERE NOT ",
    content_reached!(
        "catalog.",
        "repair_contents.content_id",
        live_entry!("catalog.")
    )
);
const CONTENT_PAGE: &str = "SELECT c.content_id, f.identity FROM repair_contents AS c
    CROSS JOIN catalog.ContentIdentities AS f ON f.content_id = c.content_id
    WHERE c.content_id > ?1 ORDER BY c.content_id LIMIT ?2";
macro_rules! live_encoding {
    () => {
        chunk_reached!("catalog.", "e.chunk_id", live_entry!("catalog."))
    };
}

macro_rules! no_checked_cover {
    ($encoding:literal) => {
        concat!(
            "NOT EXISTS (
                 SELECT 1 FROM catalog.Encodings AS other
                 CROSS JOIN catalog.PackEntries AS alternate USING (enc_id)
                 CROSS JOIN catalog.PackCopies AS pc USING (pack_id)
                 CROSS JOIN catalog.Packs AS p USING (pack_id)
                 CROSS JOIN checked AS verified ON verified.hash = p.hash
                   AND verified.dest_id = pc.dest_id
                 WHERE other.chunk_id = e.chunk_id AND alternate.pack_id != ?1
                   AND pc.dest_id = ?2 AND pc.state IN ('uploaded', 'verified')",
            $encoding,
            ")"
        )
    };
}

const SALVAGE_FILTER: &str = concat!(
    live_encoding!(),
    " AND CASE WHEN ?3 THEN ",
    no_checked_cover!(" AND other.enc_id = pe.enc_id"),
    " ELSE ",
    missing!("e.chunk_id", "?2"),
    " END"
);

const UNCHECKED_COVER: &str = concat!(
    "SELECT EXISTS (
         SELECT 1 FROM catalog.PackEntries AS pe
         CROSS JOIN catalog.Encodings AS e USING (enc_id)
         WHERE pe.pack_id = ?1 AND ",
    live_encoding!(),
    " AND NOT ",
    missing!("e.chunk_id", "?2"),
    " AND ",
    no_checked_cover!(""),
    ")"
);

impl PackWork {
    pub(crate) fn queue_backfill(&self, hash: ChunkHash) -> Result<()> {
        self.0
            .prepare_cached(QUEUE_BACKFILL)?
            .execute([hash.as_bytes().as_slice()])?;
        Ok(())
    }

    pub(crate) fn next_backfill(&self) -> Result<Option<ChunkHash>> {
        let next = self
            .0
            .prepare_cached(FIRST_BACKFILL)?
            .query_row([], |row| row.get::<_, [u8; 32]>(0))
            .optional()?;
        if let Some(hash) = next {
            self.0
                .prepare_cached(FINISH_BACKFILL)?
                .execute([hash.as_slice()])?;
        }
        Ok(next.map(ChunkHash::from_bytes))
    }

    pub(crate) fn plan(&self, hash: PackHash, reader: i64, dest: i64) -> Result<bool> {
        Ok(self.0.prepare_cached(PLAN)?.execute(params![
            hash.as_bytes().as_slice(),
            reader,
            dest
        ])? != 0)
    }

    pub(crate) fn new_plans(
        &self,
        hash: PackHash,
        reader: i64,
        targets: &mut Vec<i64>,
    ) -> Result<()> {
        for dest in std::mem::take(targets) {
            if self.plan(hash, reader, dest)? {
                targets.push(dest);
            }
        }
        Ok(())
    }

    /// Reuse the outcome for this command. An incomplete salvage pins the map.
    pub(crate) fn salvaged(&self, hash: PackHash, dest: i64) -> Result<Option<bool>> {
        Ok(self
            .0
            .prepare_cached(SALVAGED)?
            .query_row(params![hash.as_bytes().as_slice(), dest], |row| row.get(0))
            .optional()?)
    }

    pub(crate) fn record_salvage(&self, hash: PackHash, dest: i64, complete: bool) -> Result<()> {
        self.0.prepare_cached(RECORD_SALVAGE)?.execute(params![
            hash.as_bytes().as_slice(),
            dest,
            complete
        ])?;
        Ok(())
    }

    pub(crate) fn checked(&self, hash: PackHash, dest: i64) -> Result<()> {
        self.0
            .prepare_cached(CHECKED)?
            .execute(params![hash.as_bytes().as_slice(), dest])?;
        Ok(())
    }

    /// A counted pack can be the only good copy even when the catalog lists
    /// alternatives. After its loss, retry only chunks the destination owes.
    pub(crate) fn salvage_entries(
        &self,
        pack: i64,
        dest: i64,
        counted: bool,
    ) -> Result<Vec<PackEntry>> {
        pack_entries(&self.0, SALVAGE_FILTER, params![pack, dest, counted])
    }

    /// A counted copy stops repeated salvage writes, but only a whole
    /// check of an alternative lets repair give up an orphan's map.
    pub(crate) fn unchecked_cover(&self, pack: i64, dest: i64) -> Result<bool> {
        Ok(self
            .0
            .prepare_cached(UNCHECKED_COVER)?
            .query_row(params![pack, dest], |row| row.get(0))?)
    }

    pub(crate) fn pack_holders(&self, pack: i64, readers: &[i64]) -> Result<Vec<(i64, bool)>> {
        let mut query = self.0.prepare_cached(PACK_HOLDERS)?;
        let rows = query.query_map(params![pack, destination_ids(readers)], |row| {
            Ok((row.get(0)?, row.get(1)?))
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    pub(crate) fn queue_loss(&self, pack_id: i64, dest_id: i64) -> Result<()> {
        self.0
            .prepare_cached(QUEUE_LOSS)?
            .execute(params![pack_id, dest_id])?;
        Ok(())
    }

    pub(crate) fn next_loss(&self) -> Result<Option<(i64, i64)>> {
        let next = self
            .0
            .prepare_cached(FIRST_LOSS)?
            .query_row([], |row| Ok((row.get(0)?, row.get(1)?)))
            .optional()?;
        if let Some((pack, dest)) = next {
            // Keep the loss on record so this repair does not retry that holder.
            self.0
                .prepare_cached(FINISH_LOSS)?
                .execute(params![pack, dest])?;
        }
        Ok(next)
    }

    pub(crate) fn collect_contents(
        &self,
        catalog: &SqliteCatalog,
        at: &[i64],
        latest: bool,
    ) -> Result<()> {
        self.0.execute(CLEAR_CONTENTS, [])?;
        let mut one = self.0.prepare_cached(COLLECT_ONE_CHUNK)?;
        let mut many = self.0.prepare_cached(COLLECT_MANY_CHUNKS)?;
        for &destination in at {
            let mut first = i64::MIN;
            loop {
                let page =
                    catalog.chunks_without_copy(destination, first, PAGE.try_into()?, false)?;
                let Some(last) = page.last() else { break };
                let chunks = destination_ids(&page);
                one.execute([&chunks])?;
                many.execute([&chunks])?;
                let Some(next) = last.checked_add(1) else {
                    break;
                };
                first = next;
            }
        }
        // One indirect value can supply many missing chunks and be shared by
        // many historical entries. Test reachability once per content.
        self.0
            .prepare_cached(if latest {
                KEEP_CURRENT_CONTENTS
            } else {
                KEEP_LIVE_CONTENTS
            })?
            .execute([])?;
        Ok(())
    }

    pub(crate) fn content_page(&self, after: i64) -> Result<Vec<(i64, ContentId)>> {
        let mut query = self.0.prepare_cached(CONTENT_PAGE)?;
        let rows = query.query_map(params![after, PAGE], |row| Ok((row.get(0)?, row.get(1)?)))?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    pub(crate) fn remember_absent_orphan(&self, pack: i64) -> Result<()> {
        self.0
            .prepare_cached("INSERT INTO absent_orphans VALUES (?1)")?
            .execute([pack])?;
        Ok(())
    }

    pub(crate) fn absent_orphans_page(&self, through: i64) -> Result<Vec<i64>> {
        let mut query = self.0.prepare_cached(
            "SELECT pack_id FROM absent_orphans WHERE pack_id <= ?1 ORDER BY pack_id DESC LIMIT ?2",
        )?;
        let rows = query.query_map(params![through, PAGE], |row| row.get(0))?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }
}
const NEXT_REPAIR_BINDING: &str =
    "SELECT set_id, item FROM AttributeContents INDEXED BY idx_attributecontents_content
     WHERE content_id = ?1 AND (set_id, item) > (?2, ?3)
     ORDER BY set_id, item LIMIT 1";

macro_rules! repair_attribute_entries {
    ($index:literal, $scope:literal) => {
        concat!(
            "SELECT e.entry_id, p.path, e.name, e.kind = 'dir', e.attrs_system
             FROM Entries AS e INDEXED BY ",
            $index,
            " CROSS JOIN Paths AS p USING (path_id)
             WHERE e.attrs_id = ?1 AND e.entry_id > ?2
               AND e.kind IN ('file', 'dir') AND e.attrs_system IS NOT NULL AND ",
            $scope,
            " ORDER BY e.entry_id LIMIT ?3"
        )
    };
}

const REPAIR_CURRENT_ATTRIBUTE_ENTRIES: &str =
    repair_attribute_entries!("idx_entries_active_attr_set", "e.is_active = 1");
const REPAIR_ATTRIBUTE_ENTRIES: &str = repair_attribute_entries!(
    "idx_entries_attrs",
    "(e.is_active = 1 OR EXISTS (
        SELECT 1 FROM Entries AS current
        WHERE current.path_id = e.path_id AND current.name = e.name
          AND current.kind = e.kind AND current.is_active = 1
    ))"
);

fn repair_attributes_page(
    conn: &Connection,
    content: i64,
    mut after: (i64, u32, i64),
    latest: bool,
) -> Result<Vec<RepairAttribute>> {
    // In this WITHOUT ROWID table the content index ends with (set_id, item).
    // Seek it separately from the entry index so each page resumes both
    // ranges, even when one binding has many entries.
    let mut next_binding = conn.prepare_cached(NEXT_REPAIR_BINDING)?;
    let mut entries = conn.prepare_cached(if latest {
        REPAIR_CURRENT_ATTRIBUTE_ENTRIES
    } else {
        REPAIR_ATTRIBUTE_ENTRIES
    })?;
    let mut page = Vec::new();
    loop {
        let (set, item, entry) = after;
        let left = PAGE - i64::try_from(page.len())?;
        let rows = entries.query_map(params![set, entry, left], |row| {
            Ok(RepairAttribute {
                cursor: (set, item, row.get(0)?),
                path: joined_path(row.get(1)?, row.get(2)?),
                directory: row.get(3)?,
                system: row.get(4)?,
            })
        })?;
        for row in rows {
            page.push(row?);
        }
        if i64::try_from(page.len())? == PAGE {
            return Ok(page);
        }
        let binding = next_binding
            .query_row(params![content, set, item], |row| {
                Ok((row.get(0)?, row.get(1)?))
            })
            .optional()?;
        let Some((set, item)) = binding else {
            return Ok(page);
        };
        after = (set, item, 0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn collecting_repair_contents_checks_shared_history_in_linear_work() -> Result<()> {
        use rusqlite::StatementStatus::VmStep;

        fn steps(size: i64) -> Result<i32> {
            let dir = tempfile::tempdir()?;
            let catalog = SqliteCatalog::initialize(&dir.path().join("catalog.db"))?;
            let conn = catalog.pool.get()?;
            conn.execute_batch(
                "INSERT INTO Paths (path) VALUES (x'2f');
                 INSERT INTO AttributeSets (hash, data) VALUES (zeroblob(32), x'');
                 INSERT INTO Destinations (kind, target, ident) VALUES ('filesystem', '/disk', zeroblob(16));",
            )?;
            conn.execute(
                "WITH RECURSIVE ids(n) AS (VALUES(1) UNION ALL SELECT n + 1 FROM ids WHERE n < ?1)
                 INSERT INTO Chunks (hash, size) SELECT CAST(printf('%032d', n) AS BLOB), 512 FROM ids",
                [size],
            )?;
            conn.execute(
                "INSERT INTO Contents (form, hash, size, chunks, profile)
                 VALUES (2, zeroblob(32), ?1 * 512, ?1, 1)",
                [size],
            )?;
            conn.execute_batch(
                "INSERT INTO ContentChunks SELECT 1, chunk_id - 1, chunk_id, (chunk_id - 1) * 512 FROM Chunks;
                 INSERT INTO AttributeContents VALUES (1, 0, 1);
                 INSERT INTO Versions (version_id, scanned_at, completed_at, created_gen, needs_gen, system)
                 SELECT chunk_id, 1, 1, 1, 1, 'linux' FROM Chunks;
                 INSERT INTO Versions (scanned_at, completed_at, created_gen, needs_gen, system)
                 VALUES (1, 1, 1, 1, 'linux');
                 INSERT INTO Entries (path_id, name, kind, first_version, mode, uid, gid,
                                      mtime_sec, mtime_nsec, attrs_id, attrs_state)
                 SELECT 1, CAST(chunk_id AS BLOB), 'dir', chunk_id, 448, 1, 1, 0, 0, 1, 1 FROM Chunks;
                 INSERT INTO Ends SELECT entry_id, first_version FROM Entries;",
            )?;
            let path = dir.path().join("work.db");
            std::fs::File::create_new(&path)?;
            let work = catalog.pack_work(&path)?;
            work.collect_contents(&catalog, &[1], true)?;
            assert_eq!(work.content_page(0)?, [] as [(i64, ContentId); 0]);
            let steps = work.0.prepare_cached(COLLECT_ONE_CHUNK)?.get_status(VmStep)
                + work
                    .0
                    .prepare_cached(COLLECT_MANY_CHUNKS)?
                    .get_status(VmStep)
                + work
                    .0
                    .prepare_cached(KEEP_CURRENT_CONTENTS)?
                    .get_status(VmStep);
            work.collect_contents(&catalog, &[1], false)?;
            assert_eq!(work.content_page(0)?.len(), 1);
            Ok(steps)
        }

        let (small, large) = (steps(128)?, steps(512)?);
        assert!(
            small > 0 && large <= 5 * small,
            "collection grew from {small} to {large} instructions"
        );
        Ok(())
    }

    #[test]
    fn current_attribute_repair_skips_closed_entries_of_the_same_set() -> Result<()> {
        use rusqlite::StatementStatus::VmStep;
        let dir = tempfile::tempdir()?;
        let catalog = SqliteCatalog::initialize(&dir.path().join("catalog.db"))?;
        let conn = catalog.pool.get()?;
        conn.execute_batch(
            "INSERT INTO Paths (path) VALUES (x'2f');
             INSERT INTO AttributeSets (hash, data) VALUES (zeroblob(32), x'');
             INSERT INTO Contents (form, size, chunks, profile) VALUES (0, 0, 0, 1);
             INSERT INTO AttributeContents VALUES (1, 0, 1);
             WITH RECURSIVE ids(n) AS (VALUES(1) UNION ALL SELECT n + 1 FROM ids WHERE n < 1024)
             INSERT INTO Entries (path_id, name, kind, first_version, mode, uid, gid,
                                  mtime_sec, mtime_nsec, attrs_id, attrs_state, attrs_system)
             SELECT 1, CAST(n AS BLOB), 'dir', 1, 448, 1, 1, 0, 0, 1, 1, 1 FROM ids;
             INSERT INTO Ends SELECT entry_id, 1 FROM Entries;",
        )?;
        assert_eq!(repair_attributes_page(&conn, 1, (0, 0, 0), true)?.len(), 0);
        let steps = conn
            .prepare_cached(REPAIR_CURRENT_ATTRIBUTE_ENTRIES)?
            .get_status(VmStep);
        assert!(
            (1..128).contains(&steps),
            "read {steps} SQLite instructions"
        );
        Ok(())
    }

    #[test]
    fn unsuccessful_attribute_repair_candidates_take_linear_sqlite_work() -> Result<()> {
        use rusqlite::StatementStatus::VmStep;

        fn steps(size: i64) -> Result<i32> {
            let dir = tempfile::tempdir()?;
            let catalog = SqliteCatalog::initialize(&dir.path().join("catalog.db"))?;
            let conn = catalog.pool.get()?;
            let source = dir.path().join("gone");
            conn.execute(
                "INSERT INTO Paths (path) VALUES (?1)",
                [super::super::path_bytes(&source)],
            )?;
            conn.execute_batch(
                "INSERT INTO Chunks (hash, size) VALUES (zeroblob(32), 65537);
                 INSERT INTO Contents (form, chunk_id, size, chunks, profile) VALUES (1, 1, 65537, 1, 1);",
            )?;
            conn.execute(
                "WITH RECURSIVE ids(n) AS (VALUES(1) UNION ALL SELECT n + 1 FROM ids WHERE n < ?1)
                 INSERT INTO AttributeSets (set_id, hash, data)
                 SELECT n, CAST(printf('%032d', n) AS BLOB), x'' FROM ids",
                [size],
            )?;
            conn.execute_batch(
                "INSERT INTO AttributeContents SELECT set_id, 0, 1 FROM AttributeSets;
                 INSERT INTO AttributeContents VALUES (1, 1, 1);
                 INSERT INTO Entries (path_id, name, kind, first_version, mode, uid, gid,
                                      mtime_sec, mtime_nsec, state, attrs_id, attrs_system, is_active, attrs_state)
                 SELECT 1, CAST(set_id AS BLOB), 'dir', 1, 448, 1, 1, 0, 0, 0,
                        (SELECT max(set_id) FROM AttributeSets) + 1 - set_id, 1, 1, 1
                 FROM AttributeSets ORDER BY set_id;",
            )?;
            // One binding itself spans pages, and the insertion order of the
            // other entries runs opposite to the order of their bindings.
            conn.execute(
                "WITH RECURSIVE ids(n) AS (VALUES(1) UNION ALL SELECT n + 1 FROM ids WHERE n < ?1)
                 INSERT INTO Entries (path_id, name, kind, first_version, mode, uid, gid,
                                      mtime_sec, mtime_nsec, state, attrs_id, attrs_system, is_active, attrs_state)
                 SELECT 1, CAST('missing-' || n AS BLOB), 'dir', 1, 448, 1, 1, 0, 0, 0, 1, 1, 1, 1
                 FROM ids",
                [size / 2],
            )?;
            let mut after = (0, 0, 0);
            let mut attempted = 0;
            loop {
                let page = repair_attributes_page(&conn, 1, after, true)?;
                if page.is_empty() {
                    break;
                }
                for candidate in page {
                    assert!(candidate.cursor > after);
                    assert!(!candidate.path.try_exists()?);
                    after = candidate.cursor;
                    attempted += 1;
                }
            }
            assert_eq!(attempted, 2 * size + 1);
            Ok(conn.prepare_cached(NEXT_REPAIR_BINDING)?.get_status(VmStep)
                + conn
                    .prepare_cached(REPAIR_CURRENT_ATTRIBUTE_ENTRIES)?
                    .get_status(VmStep))
        }
        let small = steps(1024)?;
        let large = steps(4096)?;
        assert!(
            small > 0 && large < 5 * small,
            "SQLite instructions grew from {small} to {large}"
        );
        Ok(())
    }

    #[test]
    fn backfill_pages_distinct_chunks_in_linear_steps() -> Result<()> {
        fn steps(size: i64) -> Result<i32> {
            let dir = tempfile::tempdir()?;
            let catalog = SqliteCatalog::initialize(&dir.path().join("catalog.db"))?;
            let conn = catalog.pool.get()?;
            conn.execute(
                "WITH RECURSIVE ids(n) AS (VALUES(1) UNION ALL SELECT n + 1 FROM ids WHERE n < ?1)
                 INSERT INTO Chunks(chunk_id, hash, size)
                 SELECT n, CAST(printf('%032d', n) AS BLOB), 1 FROM ids",
                [size],
            )?;
            conn.execute(
                "INSERT INTO Contents(content_id, form, hash, chunk_id, size, chunks, profile)
                 VALUES (1, 2, zeroblob(32), NULL, ?1 * 2, ?1 * 2, 1),
                        (2, 1, NULL, ?1, 1, 1, 1),
                        (3, 0, NULL, NULL, 0, 0, 1)",
                [size],
            )?;
            conn.execute(
                "INSERT INTO ContentChunks
                 SELECT 1, chunk_id - 1, chunk_id, chunk_id - 1 FROM Chunks
                 UNION ALL
                 SELECT 1, ?1 + chunk_id - 1, chunk_id, ?1 + chunk_id - 1 FROM Chunks",
                [size],
            )?;
            assert_eq!(catalog.copyable_chunks(2, 0, &[], &[])?, [(size, None)]);
            assert_eq!(
                catalog.copyable_chunks(2, size, &[], &[])?,
                [] as [(i64, Option<ChunkHash>); 0]
            );
            assert_eq!(
                catalog.copyable_chunks(3, 0, &[], &[])?,
                [] as [(i64, Option<ChunkHash>); 0]
            );
            let mut query = conn.prepare(COPYABLE_CHUNKS)?;
            let mut after = 0;
            loop {
                let mut rows = query.query(params![1, after, "[]", PAGE, "[]"])?;
                let before = after;
                while let Some(row) = rows.next()? {
                    after += 1;
                    assert_eq!(row.get::<_, i64>(0)?, after);
                }
                if after == before {
                    break;
                }
            }
            assert_eq!(after, size);
            Ok(query.get_status(rusqlite::StatementStatus::VmStep))
        }
        let small = steps(2048)?;
        let large = steps(8192)?;
        assert!(
            large < 5 * small,
            "SQLite instructions grew from {small} to {large}"
        );
        Ok(())
    }

    #[test]
    fn every_pack_plan_query_uses_persistent_indexes() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let catalog = SqliteCatalog::initialize(&dir.path().join("catalog.db"))?;
        let path = dir.path().join("plan.sqlite");
        std::fs::File::create_new(&path)?;
        let work = catalog.pack_work(&path)?;
        let mut explain = work
            .0
            .prepare(&format!("EXPLAIN QUERY PLAN {PACK_HOLDERS}"))?;
        let details = explain
            .query_map(params![1, "[1,2]"], |row| row.get::<_, String>(3))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        assert_eq!(
            details,
            [
                "SCAN d VIRTUAL TABLE INDEX 1:",
                "SEARCH pc EXISTS USING PRIMARY KEY (pack_id=? AND dest_id=?)",
                "CORRELATED SCALAR SUBQUERY 1",
                "SEARCH lost USING PRIMARY KEY (pack_id=? AND dest_id=?)",
                "USE TEMP B-TREE FOR ORDER BY",
            ],
        );
        super::super::assert_indexed_queries(
            &work.0,
            [
                ("plan", PLAN),
                ("queue backfill", QUEUE_BACKFILL),
                ("first backfill", FIRST_BACKFILL),
                ("finish backfill", FINISH_BACKFILL),
                ("repair packs", REPAIR_PACKS),
                ("retiring packs", RETIRING_PACKS),
                ("repair alternative", REPAIR_ALTERNATIVE),
                ("unrecorded packs", UNRECORDED_PACKS),
                ("salvaged", SALVAGED),
                ("record salvage", RECORD_SALVAGE),
                ("checked", CHECKED),
                ("queue loss", QUEUE_LOSS),
                ("first loss", FIRST_LOSS),
                ("finish loss", FINISH_LOSS),
                ("clear contents", CLEAR_CONTENTS),
                ("collect one-chunk contents", COLLECT_ONE_CHUNK),
                ("collect many-chunk contents", COLLECT_MANY_CHUNKS),
                ("content page", CONTENT_PAGE),
                ("salvage entries", &pack_entries_sql(SALVAGE_FILTER)),
            ],
        )
    }

    #[test]
    fn late_repair_seeks_alternatives_through_the_lost_packs_encodings() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let catalog = SqliteCatalog::initialize(&dir.path().join("catalog.db"))?;
        let conn = catalog.pool.get()?;
        let mut explain = conn.prepare(&format!("EXPLAIN QUERY PLAN {REPAIR_ALTERNATIVE}"))?;
        let details = explain
            .query_map(params![0, "[1]", 100, 2, "[1]"], |row| {
                row.get::<_, String>(3)
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        for expected in [
            "SEARCH lost USING",
            "SEARCH alternative USING COVERING INDEX idx_packentries_encoding (enc_id=? AND pack_id>?)",
            "SEARCH pc USING PRIMARY KEY (pack_id=? AND dest_id=?)",
        ] {
            assert!(
                details.iter().any(|line| line.starts_with(expected)),
                "{details:?}"
            );
        }
        for unexpected in ["idx_packcopies_destination", "USE TEMP B-TREE"] {
            assert!(
                details.iter().all(|line| !line.contains(unexpected)),
                "{details:?}"
            );
        }
        Ok(())
    }

    /// The steps SQLite takes to find a late loss's alternative after the
    /// lost copy's intact encodings were salvaged at the destination that
    /// lost it: a lost pack of `entries` single-chunk encodings, held at
    /// destination 2, and a salvage pack holding all but its last at 1.
    fn late_loss_steps(entries: u16, retiring: bool) -> Result<i32> {
        use crate::{
            db::sqlite::{
                ManifestChunk,
                tests::{idents_of, scan},
            },
            utils::chunk::ChunkHash,
        };
        let dir = tempfile::tempdir()?;
        let catalog = SqliteCatalog::initialize(&dir.path().join("catalog.db"))?;
        let targets = ["/a".to_string(), "/b".to_string()];
        catalog.save_destinations(&targets, &idents_of(&targets))?;
        let chunk = |byte: u16| ChunkHash::of(&byte.to_be_bytes(), &[0; 32]);
        catalog.record_content(
            &ContentId::from_bytes([1; 32]),
            u64::from(entries),
            (0..entries).map(|byte| {
                Ok(ManifestChunk {
                    seq: u64::from(byte),
                    offset: u64::from(byte),
                    hash: chunk(byte),
                    size: 1,
                })
            }),
        )?;
        scan(&catalog, &[(b"/file", "file")])?;
        let mut conn = catalog.pool.get()?;
        conn.execute(
            "UPDATE Entries SET content_id = (SELECT content_id FROM Contents WHERE form = 2),
             size = ?1",
            [entries],
        )?;
        let tx = conn.transaction()?;
        crate::db::sqlite::packs::insert_test_key(&tx, 1, [0; 16])?;
        for (pack, dest) in [(1_i64, 2_i64), (2, 1)] {
            tx.execute(
                "INSERT INTO Packs (pack_id, hash, len, body_len) VALUES (?1, ?2, 100000, 100000)",
                params![pack, [u8::try_from(pack)?; 32].as_slice()],
            )?;
            tx.execute(
                "INSERT INTO PackCopies (pack_id, dest_id, state, recorded_gen)
                 VALUES (?1, ?2, 'uploaded', 1)",
                params![pack, dest],
            )?;
        }
        for byte in 0..entries {
            let enc_id: i64 = tx.query_row(
                "INSERT INTO Encodings (chunk_id, key_id, seq, codec, enc_len, enc_hash)
                 SELECT chunk_id, 1, ?1, 0, 21, zeroblob(32) FROM Chunks WHERE hash = ?2
                 RETURNING enc_id",
                params![byte, chunk(byte).as_bytes().as_slice()],
                |row| row.get(0),
            )?;
            let offset = 16 + i64::from(byte) * 21;
            tx.execute(
                "INSERT INTO PackEntries (pack_id, offset, enc_id) VALUES (1, ?1, ?2)",
                params![offset, enc_id],
            )?;
            if byte + 1 < entries {
                tx.execute(
                    "INSERT INTO PackEntries (pack_id, offset, enc_id) VALUES (2, ?1, ?2)",
                    params![offset, enc_id],
                )?;
            }
        }
        tx.commit()?;
        if retiring {
            conn.execute("UPDATE PackCopies SET state = 'retiring', retired_gen = recorded_gen WHERE pack_id = 1", [])?;
            let mut query = conn.prepare(RETIRING_PACKS)?;
            let found =
                query.query_row(params![0, "[1]", 64, 2, "[]"], |row| row.get::<_, i64>(0))?;
            assert_eq!(found, 1);
            return Ok(query.get_status(rusqlite::StatementStatus::VmStep));
        }
        let mut query = conn.prepare(REPAIR_ALTERNATIVE)?;
        let (found, owed) = query.query_row(params![0, "[1]", 1, 2, "[]"], |row| {
            Ok((row.get::<_, i64>(0)?, row.get::<_, bool>(3)?))
        })?;
        assert_eq!((found, owed), (1, true));
        Ok(query.get_status(rusqlite::StatementStatus::VmStep))
    }

    /// Whether a candidate is owed is asked once per pack, not once per entry
    /// of the lost pack, so twice the entries take about twice the steps.
    #[test]
    fn a_late_loss_after_salvage_costs_steps_linear_in_the_lost_pack() -> Result<()> {
        let small = late_loss_steps(100, false)?;
        let large = late_loss_steps(200, false)?;
        assert!(
            large < small * 3,
            "{small} steps for 100 entries, {large} for 200"
        );
        Ok(())
    }

    #[test]
    fn retiring_page_costs_steps_linear_in_the_pack() -> Result<()> {
        let small = late_loss_steps(100, true)?;
        let large = late_loss_steps(200, true)?;
        assert!(
            large < small * 3,
            "{small} steps for 100 entries, {large} for 200"
        );
        Ok(())
    }

    #[test]
    fn retiring_selection_has_linear_vm_steps_without_global_debt_restarts() -> Result<()> {
        let small = late_loss_steps(1024, true)?;
        let large = late_loss_steps(2048, true)?;
        assert!(large < small * 3, "{small} then {large} VM steps");
        Ok(())
    }

    #[test]
    fn chunk_supply_seeks_the_locations_of_one_chunk() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let catalog = SqliteCatalog::initialize(&dir.path().join("catalog.db"))?;
        let conn = catalog.pool.get()?;
        let mut explain = conn.prepare(&format!("EXPLAIN QUERY PLAN {CHUNK_SUPPLY}"))?;
        let mut rows = explain.raw_query();
        let mut details = Vec::new();
        while let Some(row) = rows.next()? {
            details.push(row.get::<_, String>(3)?);
        }
        for expected in [
            "SEARCH Chunks",
            "SEARCH e USING COVERING INDEX idx_encodings_chunk",
            "SEARCH pe USING COVERING INDEX idx_packentries_encoding",
            "SEARCH pc USING PRIMARY KEY",
        ] {
            assert!(
                details.iter().any(|line| line.starts_with(expected)),
                "{details:?}"
            );
        }
        assert!(
            details.iter().all(|line| !line.contains("USE TEMP B-TREE")),
            "{details:?}"
        );
        Ok(())
    }

    #[test]
    fn chunk_supply_stops_at_the_first_of_one_hundred_readers() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let catalog = SqliteCatalog::initialize(&dir.path().join("catalog.db"))?;
        let conn = catalog.pool.get()?;
        crate::db::sqlite::packs::insert_test_key(&conn, 1, [0; 16])?;
        conn.execute_batch(
            "WITH RECURSIVE ids(n) AS (VALUES (1) UNION ALL SELECT n + 1 FROM ids WHERE n < 101)
             INSERT INTO Destinations (dest_id, kind, target) SELECT n, 's3', n FROM ids;
             INSERT INTO Chunks VALUES (1, zeroblob(32), 1);
             INSERT INTO Encodings VALUES (1, 1, 1, 0, 0, 21, zeroblob(32));
             INSERT INTO Packs (pack_id, hash, len, body_len) VALUES
                (1, zeroblob(32), 100, 100), (2, CAST(printf('%032d', 2) AS BLOB), 100, 100);
             INSERT INTO PackEntries VALUES (1, 16, 1), (2, 16, 1);
             INSERT INTO PackCopies (pack_id, dest_id, state, recorded_gen)
                SELECT CASE WHEN dest_id = 1 THEN 2 ELSE 1 END, dest_id, 'uploaded', 1
                FROM Destinations WHERE dest_id <= 100;",
        )?;
        let steps = |readers: &[i64], after: i64, expected: (i64, i64)| -> Result<i32> {
            let mut query = conn.prepare(CHUNK_SUPPLY)?;
            let selected = query.query_row(
                params![
                    [0_u8; 32].as_slice(),
                    1,
                    after,
                    "[101]",
                    destination_ids(readers)
                ],
                |row| Ok((row.get::<_, i64>(1)?, row.get::<_, i64>(2)?)),
            )?;
            assert_eq!(selected, expected);
            Ok(query.get_status(rusqlite::StatementStatus::VmStep))
        };
        let readers: Vec<i64> = (1..=100).collect();
        // Both inputs contain a hundred JSON elements. Repeating the first
        // ID gives the same list setup cost with only one possible pack seek.
        let one = steps(&[1; 100], 0, (2, 1))?;
        let hundred = steps(&readers, 0, (2, 1))?;
        assert_eq!(hundred, one, "later readers added VM steps");
        steps(&readers, 2, (1, 2))?;
        Ok(())
    }

    #[test]
    fn plan_history_uses_a_file_backed_index_per_pack_and_destination() -> Result<()> {
        // SQLite names its file by the canonical path (/private/var on macOS).
        let dir = crate::engine::testing::TempRoot::new()?;
        let catalog = SqliteCatalog::initialize(&dir.path().join("catalog.db"))?;
        let path = dir.path().join("plan.sqlite");
        std::fs::File::create_new(&path)?;
        let work = catalog.pack_work(&path)?;
        assert_eq!(
            work.0
                .pragma_query_value(None, "temp_store", |row| row.get::<_, i64>(0))?,
            0
        );
        assert_eq!(
            work.0
                .pragma_query_value(None, "journal_mode", |row| row.get::<_, String>(0))?,
            "off"
        );
        assert_eq!(work.0.path().map(Path::new), Some(path.as_path()));
        let pack = PackHash::from_bytes([1; 32]);
        let different = PackHash::from_bytes([2; 32]);
        let mut targets = vec![1, 2, 1];
        work.new_plans(pack, 1, &mut targets)?;
        assert_eq!(targets, [1, 2]);
        let mut targets = vec![1, 2, 3];
        work.new_plans(pack, 1, &mut targets)?;
        assert_eq!(targets, [3]);
        work.new_plans(pack, 2, &mut targets)?;
        assert_eq!(targets, [3]);
        work.new_plans(different, 1, &mut targets)?;
        assert_eq!(targets, [3]);
        let path = dir.path().join("next.sqlite");
        std::fs::File::create_new(&path)?;
        let next = catalog.pack_work(&path)?;
        next.new_plans(pack, 1, &mut targets)?;
        assert_eq!(targets, [3]);
        Ok(())
    }
}
