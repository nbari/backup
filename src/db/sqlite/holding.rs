//! Holding and catalog credit for versions stored in packs.

use super::GENERATION_MAX;
use anyhow::Result;
use rusqlite::{Connection, OptionalExtension, Transaction, params};

#[cfg(test)]
mod tests;

// Above any possible copy generation. This lets MAX distinguish a missing
// chunk from a version with no chunks, for which the aggregate returns NULL.
const MISSING: i64 = GENERATION_MAX + 2;

pub(super) fn hold_version_by_chunks(
    tx: &Transaction<'_>,
    version: i64,
    at: Option<&[i64]>,
) -> Result<()> {
    let mut destinations = tx.prepare_cached("SELECT dest_id FROM Destinations")?;
    let mut previous = tx.prepare_cached(
        "SELECT seal_gen FROM HeldVersions WHERE version_id = ?1 - 1 AND dest_id = ?2",
    )?;
    let mut hold = tx.prepare_cached(
        "INSERT INTO HeldVersions (version_id, dest_id, seal_gen)
         SELECT version_id, dest_id, max(needs_gen, ?3)
         FROM Versions, Destinations
         WHERE version_id = ?1 AND dest_id = ?2 AND completed_at IS NOT NULL
         ON CONFLICT (version_id, dest_id) DO NOTHING",
    )?;
    let mut at_one = |dest_id| -> Result<()> {
        let before = previous
            .query_row(params![version, dest_id], |row| row.get::<_, i64>(0))
            .optional()?;
        let needed = match before {
            Some(before) => {
                added_chunks_gen(tx, version, dest_id)?.map(|generation| before.max(generation))
            }
            None => version_chunks_gen(tx, version, dest_id)?,
        };
        if let Some(needed) = needed {
            hold.execute(params![version, dest_id, needed])?;
        }
        Ok(())
    };
    if let Some(at) = at {
        for &dest_id in at {
            at_one(dest_id)?;
        }
    } else {
        let mut rows = destinations.query([])?;
        while let Some(row) = rows.next()? {
            at_one(row.get(0)?)?;
        }
    }
    Ok(())
}

/// When the version before is held, every entry kept from it is covered.
/// Look at the new entries first for a missing copy, then for catalog credit.
fn added_chunks_gen(conn: &Connection, version: i64, dest_id: i64) -> Result<Option<i64>> {
    Ok(conn
        .prepare_cached(
            "WITH added AS NOT MATERIALIZED (
             SELECT c.chunk_id
             FROM Entries AS e INDEXED BY idx_files_version
             CROSS JOIN ContentChunks AS c ON c.content_id = e.file_id
             WHERE e.first_version = ?1 AND e.file_id IS NOT NULL
         )
         SELECT CASE WHEN NOT EXISTS (
             SELECT 1 FROM added
             WHERE NOT EXISTS (
                 SELECT 1 FROM Encodings AS enc
                 CROSS JOIN PackEntries AS pe USING (enc_id)
                 CROSS JOIN PackCopies AS pc USING (pack_id)
                 WHERE enc.chunk_id = added.chunk_id AND pc.dest_id = ?2
                   AND pc.state IN ('uploaded', 'verified')
             )
         ) THEN coalesce((
             SELECT max((
                 SELECT min(pc.recorded_gen) FROM Encodings AS enc
                 CROSS JOIN PackEntries AS pe USING (enc_id)
                 CROSS JOIN PackCopies AS pc USING (pack_id)
                 WHERE enc.chunk_id = added.chunk_id AND pc.dest_id = ?2
                   AND pc.state IN ('uploaded', 'verified')
             ))
             FROM added
         ), 0) END",
        )?
        .query_row(params![version, dest_id], |row| row.get(0))?)
}

/// Find the exact copy generation for just this version at a destination that
/// did not hold the version before it.
fn version_chunks_gen(conn: &Connection, version: i64, dest_id: i64) -> Result<Option<i64>> {
    let generation: i64 = conn
        .prepare_cached(
            "WITH needed AS (
                 SELECT DISTINCT c.chunk_id FROM Entries AS e
                 CROSS JOIN ContentChunks AS c ON c.content_id = e.file_id
                 WHERE e.first_version <= ?1
                   AND (e.last_version IS NULL OR e.last_version >= ?1)
             )
             SELECT coalesce(max(coalesce((
                 SELECT min(pc.recorded_gen) FROM Encodings AS enc
                 CROSS JOIN PackEntries AS pe USING (enc_id)
                 CROSS JOIN PackCopies AS pc USING (pack_id)
                 WHERE enc.chunk_id = needed.chunk_id AND pc.dest_id = ?2
                   AND pc.state IN ('uploaded', 'verified')
             ), ?3)), 0)
             FROM needed",
        )?
        .query_row(params![version, dest_id, MISSING], |row| row.get(0))?;
    Ok((generation < MISSING).then_some(generation))
}

/// Revoke holdings and raise seal thresholds after deleting a copy, while
/// the pack's map is still available in the same transaction.
pub(super) fn lose_pack_holding(tx: &Transaction<'_>, pack_id: i64, dest_id: i64) -> Result<()> {
    let held: bool = tx
        .prepare_cached("SELECT EXISTS (SELECT 1 FROM HeldVersions WHERE dest_id = ?1)")?
        .query_row([dest_id], |row| row.get(0))?;
    if !held {
        return Ok(());
    }

    let mut remaining = tx.prepare_cached(
        "WITH affected AS (
             SELECT DISTINCT enc.chunk_id FROM PackEntries AS pe
             CROSS JOIN Encodings AS enc USING (enc_id)
             WHERE pe.pack_id = ?1
         )
         SELECT chunk_id, (
             SELECT min(pc.recorded_gen) FROM Encodings AS enc
             CROSS JOIN PackEntries AS pe USING (enc_id)
             CROSS JOIN PackCopies AS pc USING (pack_id)
             WHERE enc.chunk_id = affected.chunk_id AND pc.dest_id = ?2
               AND pc.state IN ('uploaded', 'verified')
         )
         FROM affected",
    )?;
    let mut rows = remaining.query(params![pack_id, dest_id])?;
    let mut intervals = tx.prepare_cached(
        "WITH contents AS (
             SELECT DISTINCT content_id FROM ContentChunks WHERE chunk_id = ?1
         )
         SELECT e.first_version, e.last_version FROM contents AS c
         CROSS JOIN Entries AS e ON e.file_id = c.content_id",
    )?;
    let mut release = tx.prepare_cached(
        "DELETE FROM HeldVersions WHERE dest_id = ?1 AND version_id BETWEEN ?2 AND ?3",
    )?;
    let mut threshold = 0;
    while let Some(row) = rows.next()? {
        if let Some(generation) = row.get::<_, Option<i64>>(1)? {
            threshold = threshold.max(generation);
        } else {
            let mut intervals = intervals.query([row.get::<_, i64>(0)?])?;
            while let Some(entry) = intervals.next()? {
                let first: i64 = entry.get(0)?;
                let last: Option<i64> = entry.get(1)?;
                release.execute(params![dest_id, first, last.unwrap_or(i64::MAX)])?;
            }
        }
    }

    // Use one conservative bound at this destination. A higher threshold
    // delays a seal until publication without changing which versions it holds.
    tx.prepare_cached(
        "UPDATE HeldVersions SET seal_gen = ?2 WHERE dest_id = ?1 AND seal_gen < ?2",
    )?
    .execute(params![dest_id, threshold])?;
    Ok(())
}
