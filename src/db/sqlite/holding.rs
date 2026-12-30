//! Holding and catalog credit for versions stored in packs.

use super::{NamesOf, SqliteCatalog};
use anyhow::Result;
use rusqlite::{Connection, OptionalExtension, Transaction, params};

#[cfg(test)]
mod tests;

impl SqliteCatalog {
    /// Chunks used by any version with no counted copy at this destination.
    /// Start with the chunk index so a page needs no deduplication or sort.
    pub(crate) fn missing_chunks_page(
        &self,
        dest_id: i64,
        first: i64,
        limit: usize,
    ) -> Result<Vec<i64>> {
        let conn = self.pool.get()?;
        let mut stmt = conn.prepare_cached(
            "SELECT c.chunk_id FROM Chunks AS c
             WHERE c.chunk_id >= ?2
               AND EXISTS (SELECT 1 FROM Destinations WHERE dest_id = ?1)
               AND EXISTS (
                   SELECT 1 FROM ContentChunks AS cc
                   CROSS JOIN Entries AS e ON e.content_id = cc.content_id
                   WHERE cc.chunk_id = c.chunk_id
               )
               AND NOT EXISTS (
                   SELECT 1 FROM Encodings AS enc
                   CROSS JOIN PackEntries AS pe USING (enc_id)
                   CROSS JOIN PackCopies AS pc USING (pack_id)
                   WHERE enc.chunk_id = c.chunk_id AND pc.dest_id = ?1
                     AND pc.state IN ('uploaded', 'verified')
               )
             ORDER BY c.chunk_id LIMIT ?3",
        )?;
        let rows = stmt.query_map(params![dest_id, first, i64::try_from(limit)?], |row| {
            row.get(0)
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }
}

/// Walk completed versions in order so newly held versions can prove
/// coverage of the entries kept by their successors.
pub(super) fn hold_checked(tx: &Transaction<'_>, at: &[i64]) -> Result<()> {
    for &dest in at {
        hold_history(tx, dest, i64::MAX)?;
    }
    Ok(())
}

fn hold_history(tx: &Transaction<'_>, dest: i64, through: i64) -> Result<()> {
    let mut next = tx.prepare_cached(
        "SELECT version_id FROM Versions AS v
         WHERE version_id > ?1 AND version_id <= ?3 AND completed_at IS NOT NULL AND NOT EXISTS (
             SELECT 1 FROM HeldVersions WHERE version_id = v.version_id AND dest_id = ?2
         )
         ORDER BY version_id LIMIT 1",
    )?;
    let mut after = 0;
    while let Some(version) = next
        .query_row(params![after, dest, through], |row| row.get(0))
        .optional()?
    {
        after = if hold_one(tx, version, NamesOf::At(version), dest)? {
            version
        } else {
            missing_through(tx, version, dest)?
        };
    }
    tx.prepare_cached("UPDATE Destinations SET pack_hold_dirty = 0 WHERE dest_id = ?1")?
        .execute([dest])?;
    Ok(())
}

/// One entry with an uncovered chunk prevents holding through its last version.
fn missing_through(conn: &Connection, version: i64, dest: i64) -> Result<i64> {
    Ok(conn
        .prepare_cached(
            "SELECT x.last_version FROM Entries AS e
         CROSS JOIN ContentChunks AS c ON c.content_id = e.content_id
         LEFT JOIN Ends AS x USING (entry_id)
         WHERE e.first_version <= ?1 AND (x.last_version IS NULL OR x.last_version >= ?1)
           AND NOT EXISTS (
               SELECT 1 FROM Encodings AS enc
               CROSS JOIN PackEntries AS pe USING (enc_id)
               CROSS JOIN PackCopies AS pc USING (pack_id)
               WHERE enc.chunk_id = c.chunk_id AND pc.dest_id = ?2
                 AND pc.state IN ('uploaded', 'verified')
           )
         LIMIT 1",
        )?
        .query_row(params![version, dest], |row| row.get::<_, Option<i64>>(0))?
        .unwrap_or(i64::MAX))
}

// Only uploaded and verified copies count. Retention proves coverage before
// retiring any copies.
macro_rules! chunk_generation_query {
    ($chunks:literal, $generation_chunks:literal) => {
        concat!(
            "WITH needed AS NOT MATERIALIZED (",
            $chunks,
            ")
             SELECT CASE WHEN NOT EXISTS (
                 SELECT 1 FROM needed
                 WHERE NOT EXISTS (
                     SELECT 1 FROM Encodings AS enc
                     CROSS JOIN PackEntries AS pe USING (enc_id)
                     CROSS JOIN PackCopies AS pc USING (pack_id)
                     WHERE enc.chunk_id = needed.chunk_id AND pc.dest_id = ?2
                       AND pc.state IN ('uploaded', 'verified')
                 )
             ) THEN coalesce((
                 SELECT max((
                     SELECT min(pc.recorded_gen) FROM Encodings AS enc
                     CROSS JOIN PackEntries AS pe USING (enc_id)
                     CROSS JOIN PackCopies AS pc USING (pack_id)
                     WHERE enc.chunk_id = chunks.chunk_id AND pc.dest_id = ?2
                       AND pc.state IN ('uploaded', 'verified')
                 ))
                 FROM ",
            $generation_chunks,
            " AS chunks
             ), 0) END",
        )
    };
}

pub(super) fn hold_version_by_chunks(
    tx: &Transaction<'_>,
    version: i64,
    at: Option<&[i64]>,
) -> Result<()> {
    let mut destinations = tx.prepare_cached("SELECT dest_id FROM Destinations")?;
    let ids = destinations
        .query_map([], |row| row.get(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    for dest in ids {
        if at.is_none_or(|admitted| admitted.contains(&dest)) {
            hold_after_scan(tx, version, dest)?;
        } else {
            // Check the skipped version when the destination is admitted again,
            // even if it already has all the copies it needs.
            tx.prepare_cached(
                "UPDATE Destinations SET pack_hold_dirty = 1
                 WHERE dest_id = ?1 AND pack_hold_dirty = 0",
            )?
            .execute([dest])?;
        }
    }
    Ok(())
}

fn hold_after_scan(tx: &Transaction<'_>, version: i64, dest: i64) -> Result<()> {
    // Recheck history after new copies or a scan that skipped this destination.
    let dirty: bool = tx
        .prepare_cached("SELECT pack_hold_dirty FROM Destinations WHERE dest_id = ?1")?
        .query_row([dest], |row| row.get(0))?;
    if dirty {
        hold_history(tx, dest, version - 1)?;
    }
    hold_one(tx, version, NamesOf::Latest, dest)?;
    Ok(())
}

fn hold_one(tx: &Transaction<'_>, version: i64, names: NamesOf, dest_id: i64) -> Result<bool> {
    let before = tx
        .prepare_cached(
            "SELECT seal_gen FROM HeldVersions WHERE version_id = ?1 - 1 AND dest_id = ?2",
        )?
        .query_row(params![version, dest_id], |row| row.get::<_, i64>(0))
        .optional()?;
    let needed = match before {
        Some(before) => {
            added_chunks_gen(tx, version, dest_id)?.map(|generation| before.max(generation))
        }
        None => version_chunks_gen(tx, names, dest_id)?,
    };
    let Some(needed) = needed else {
        return Ok(false);
    };
    tx.prepare_cached(
        "INSERT INTO HeldVersions (version_id, dest_id, seal_gen)
         SELECT version_id, dest_id, max(needs_gen, ?3)
         FROM Versions, Destinations
         WHERE version_id = ?1 AND dest_id = ?2 AND completed_at IS NOT NULL
         ON CONFLICT (version_id, dest_id) DO NOTHING",
    )?
    .execute(params![version, dest_id, needed])?;
    Ok(true)
}

/// When the version before is held, every entry kept from it is covered.
/// Look at the new entries first for a missing copy, then for catalog credit.
fn added_chunks_gen(conn: &Connection, version: i64, dest_id: i64) -> Result<Option<i64>> {
    Ok(conn
        .prepare_cached(chunk_generation_query!(
            "SELECT c.chunk_id
             FROM Entries AS e INDEXED BY idx_entries_version
             CROSS JOIN ContentChunks AS c ON c.content_id = e.content_id
             WHERE e.first_version = ?1 AND e.content_id IS NOT NULL",
            "needed"
        ))?
        .query_row(params![version, dest_id], |row| row.get(0))?)
}

/// Find the exact copy generation when the preceding version does not cover
/// these entries. Check for a missing copy before collecting distinct chunks.
fn version_chunks_gen(conn: &Connection, names: NamesOf, dest_id: i64) -> Result<Option<i64>> {
    let sql = match names {
        NamesOf::Latest => chunk_generation_query!(
            "SELECT c.chunk_id
             FROM Entries AS e INDEXED BY idx_entries_one_active
             CROSS JOIN ContentChunks AS c ON c.content_id = e.content_id
             WHERE e.is_active = 1",
            "(SELECT DISTINCT chunk_id FROM needed)"
        ),
        NamesOf::At(_) => chunk_generation_query!(
            "SELECT c.chunk_id FROM Entries AS e
             CROSS JOIN ContentChunks AS c ON c.content_id = e.content_id
             LEFT JOIN Ends AS x USING (entry_id)
             WHERE e.first_version <= ?1
               AND (x.last_version IS NULL OR x.last_version >= ?1)",
            "(SELECT DISTINCT chunk_id FROM needed)"
        ),
    };
    Ok(conn
        .prepare_cached(sql)?
        .query_row(params![names.version(), dest_id], |row| row.get(0))?)
}

/// Revoke holdings and raise seal thresholds after a copy stops counting,
/// while the pack's map is still available in the same transaction.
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
         SELECT e.first_version, x.last_version FROM contents AS c
         CROSS JOIN Entries AS e ON e.content_id = c.content_id
         LEFT JOIN Ends AS x USING (entry_id)",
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
