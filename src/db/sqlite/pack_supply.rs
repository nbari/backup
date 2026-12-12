//! Read the recorded copies that can supply a run of a pack catalog.

use super::SqliteCatalog;
use crate::{
    storage::PackHash,
    utils::{chunk::ChunkHash, hash::ContentId},
};
use anyhow::Result;
use rusqlite::{OptionalExtension, params, params_from_iter};
use std::iter;

pub(crate) struct PackSource {
    pub id: i64,
    pub hash: PackHash,
    pub len: u64,
}

pub(crate) struct CopyPlan {
    pub holders: Vec<i64>,
    pub lacking: Vec<i64>,
}

const PAGE: i64 = 128;

fn destination_ids(at: &[i64]) -> String {
    let ids = at.iter().map(i64::to_string).collect::<Vec<_>>().join(",");
    format!("[{ids}]")
}

// Every answer about coverage comes from counted copies. Intents can only
// rule out a destination for a particular pack.
macro_rules! missing {
    ($chunk:literal, $dest:literal) => {
        concat!(
            "NOT EXISTS (
                SELECT 1 FROM Encodings AS e
                CROSS JOIN PackEntries AS pe USING (enc_id)
                CROSS JOIN PackCopies AS pc USING (pack_id)
                WHERE e.chunk_id = ",
            $chunk,
            " AND pc.dest_id = ",
            $dest,
            "
                  AND pc.state IN ('uploaded', 'verified')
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
        previous_held: bool,
    ) -> Result<Vec<(ContentId, Option<i64>)>> {
        let values = iter::repeat_n("(?)", hashes.len())
            .collect::<Vec<_>>()
            .join(",");
        let sql = format!(
            "WITH wanted(hash) AS (VALUES {values}),
                  at(dest_id) AS MATERIALIZED (SELECT value FROM json_each(?))
             SELECT wanted.hash, f.file_id FROM wanted LEFT JOIN Files AS f USING (hash)
             WHERE CASE
                 WHEN f.file_id IS NULL THEN 1
                 WHEN NOT EXISTS (SELECT 1 FROM at) THEN 0
                 WHEN ? AND EXISTS (
                     SELECT 1 FROM Entries AS e
                     WHERE e.file_id = f.file_id AND e.last_version IS NULL
                 ) THEN 0
                 ELSE EXISTS (
                     SELECT 1 FROM ContentChunks AS c CROSS JOIN at AS d
                     WHERE c.content_id = f.file_id AND {}
                 )
             END",
            missing!("c.chunk_id", "d.dest_id")
        );
        let destinations = destination_ids(at);
        let conn = self.pool.get()?;
        let mut query = conn.prepare_cached(&sql)?;
        let rows = query.query_map(
            params_from_iter(
                hashes
                    .iter()
                    .map(|hash| hash as &dyn rusqlite::ToSql)
                    .chain([&destinations as &dyn rusqlite::ToSql, &previous_held]),
            ),
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// A held preceding version proves coverage of its active entries.
    pub(crate) fn latest_held_at_all(&self, at: &[i64]) -> Result<bool> {
        let conn = self.pool.get()?;
        Ok(conn
            .prepare_cached(
                "SELECT NOT EXISTS (
                 SELECT 1 FROM json_each(?1) AS d WHERE NOT EXISTS (
                     SELECT 1 FROM HeldVersions AS hv WHERE hv.dest_id = d.value
                     AND hv.version_id = (
                         SELECT max(version_id) FROM Versions WHERE completed_at IS NOT NULL
                     )
                 )
             )",
            )?
            .query_row([destination_ids(at)], |row| row.get(0))?)
    }

    /// One page of missing chunks with a recorded copy at an active holder.
    pub(crate) fn copyable_chunks(
        &self,
        content: i64,
        after: i64,
        at: &[i64],
    ) -> Result<Vec<(i64, ChunkHash)>> {
        let conn = self.pool.get()?;
        let mut query = conn.prepare_cached(concat!(
            "SELECT c.seq, h.hash FROM ContentChunks AS c
             CROSS JOIN Chunks AS h USING (chunk_id)
             WHERE c.content_id = ?1 AND c.seq > ?2 AND EXISTS (
                SELECT 1 FROM json_each(?3) AS d WHERE ",
            missing!("c.chunk_id", "d.value"),
            ") AND EXISTS (
                SELECT 1 FROM Encodings AS e
                CROSS JOIN PackEntries AS pe USING (enc_id)
                CROSS JOIN PackCopies AS pc USING (pack_id)
                WHERE e.chunk_id = c.chunk_id AND pc.state IN ('uploaded', 'verified')
                  AND pc.dest_id IN (SELECT value FROM json_each(?3))
             ) ORDER BY c.seq LIMIT ?4"
        ))?;
        let rows = query.query_map(params![content, after, destination_ids(at), PAGE], |row| {
            Ok((row.get(0)?, ChunkHash::from_bytes(row.get(1)?)))
        })?;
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

    pub(crate) fn next_pack_source(
        &self,
        hash: ChunkHash,
        after: i64,
        at: &[i64],
    ) -> Result<Option<PackSource>> {
        let conn = self.pool.get()?;
        Ok(conn
            .prepare_cached(
                "SELECT p.pack_id, p.hash, p.len FROM Chunks AS h
             CROSS JOIN Encodings AS e USING (chunk_id)
             CROSS JOIN PackEntries AS pe USING (enc_id)
             CROSS JOIN Packs AS p USING (pack_id)
             WHERE h.hash = ?1 AND p.pack_id > ?2 AND EXISTS (
                 SELECT 1 FROM PackCopies AS pc
                 WHERE pc.pack_id = p.pack_id AND pc.state IN ('uploaded', 'verified')
                   AND pc.dest_id IN (SELECT value FROM json_each(?3))
             )
             ORDER BY p.pack_id LIMIT 1",
            )?
            .query_row(
                params![hash.as_bytes().as_slice(), after, destination_ids(at)],
                |row| {
                    Ok(PackSource {
                        id: row.get(0)?,
                        hash: PackHash::from_bytes(row.get(1)?),
                        len: u64::from(row.get::<_, u32>(2)?),
                    })
                },
            )
            .optional()?)
    }

    /// Take the pack once for every active target missing any of its chunks.
    /// A known conflict at its name leaves those chunks to another pack.
    pub(crate) fn plan_pack_copy(&self, pack: i64, at: &[i64]) -> Result<CopyPlan> {
        let conn = self.pool.get()?;
        let mut query = conn.prepare_cached(concat!(
            "SELECT d.value, EXISTS (
                 SELECT 1 FROM PackCopies AS pc WHERE pc.pack_id = ?1 AND pc.dest_id = d.value
                   AND pc.state IN ('uploaded', 'verified')
             ), NOT EXISTS (
                 SELECT 1 FROM PackCopies WHERE pack_id = ?1 AND dest_id = d.value
             ) AND NOT EXISTS (
                 SELECT 1 FROM PackIntents WHERE pack_id = ?1 AND dest_id = d.value
                   AND state = 'conflict'
             ) AND EXISTS (
                 SELECT 1 FROM PackEntries AS pe CROSS JOIN Encodings AS e USING (enc_id)
                 WHERE pe.pack_id = ?1 AND ",
            missing!("e.chunk_id", "d.value"),
            ") FROM json_each(?2) AS d"
        ))?;
        let mut rows = query.query(params![pack, destination_ids(at)])?;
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
