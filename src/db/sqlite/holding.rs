//! Holding and catalog credit for versions stored in packs.

use super::{SqliteCatalog, contents};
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
        self.chunks_without_copy(dest_id, first, limit, true)
    }

    pub(super) fn chunks_without_copy(
        &self,
        dest_id: i64,
        first: i64,
        limit: usize,
        live: bool,
    ) -> Result<Vec<i64>> {
        let conn = self.pool.get()?;
        let mut stmt = conn.prepare_cached(concat!(
            "SELECT c.chunk_id FROM Chunks AS c
             WHERE c.chunk_id >= ?2
               AND EXISTS (SELECT 1 FROM Destinations WHERE dest_id = ?1)
               AND (NOT ?4 OR ",
            contents::chunk_reached!("", "c.chunk_id", contents::live_entry!("")),
            ") AND NOT EXISTS (
                   SELECT 1 FROM Encodings AS enc
                   CROSS JOIN PackEntries AS pe USING (enc_id)
                   CROSS JOIN PackCopies AS pc USING (pack_id)
                   WHERE enc.chunk_id = c.chunk_id AND pc.dest_id = ?1
                     AND pc.state IN ('uploaded', 'verified')
               )
             ORDER BY c.chunk_id LIMIT ?3",
        ))?;
        let rows = stmt.query_map(
            params![dest_id, first, i64::try_from(limit)?, live],
            |row| row.get(0),
        )?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }
}

/// Check retained history once per destination, including history with gaps.
pub(super) fn hold_checked(tx: &Transaction<'_>, at: &[i64]) -> Result<()> {
    for &dest in at {
        hold_history(tx, dest, i64::MAX)?;
    }
    Ok(())
}

fn hold_history(tx: &Transaction<'_>, dest: i64, through: i64) -> Result<()> {
    let pending: bool = tx
        .prepare_cached(
            "SELECT EXISTS (SELECT 1 FROM Versions AS v
         WHERE v.version_id <= ?2 AND v.completed_at IS NOT NULL AND NOT EXISTS (
             SELECT 1 FROM HeldVersions WHERE version_id = v.version_id AND dest_id = ?1
         ))",
        )?
        .query_one(params![dest, through], |row| row.get(0))?;
    if pending {
        fill_history(tx, dest, through)?;
    }
    tx.prepare_cached("UPDATE DestinationAttempts SET pack_hold_dirty = 0 WHERE dest_id = ?1")?
        .execute([dest])?;
    Ok(())
}

const UNAVAILABLE: i64 = i64::MAX;

fn fill_history(tx: &Transaction<'_>, dest: i64, through: i64) -> Result<()> {
    tx.execute_batch(
        "CREATE TEMP TABLE HoldingPending (version_id INTEGER PRIMARY KEY, gen INTEGER);
         CREATE INDEX HoldingUnfilled ON HoldingPending(version_id) WHERE gen IS NULL;",
    )?;
    let pending = tx.execute(
        "INSERT INTO HoldingPending (version_id)
         SELECT v.version_id FROM Versions AS v
         WHERE v.version_id <= ?2 AND v.completed_at IS NOT NULL AND NOT EXISTS (
             SELECT 1 FROM HeldVersions WHERE version_id = v.version_id AND dest_id = ?1
         )",
        params![dest, through],
    )?;
    fill_intervals(
        tx,
        HISTORY_INTERVALS,
        "UPDATE HoldingPending SET gen = ?2
         WHERE ?1 = ?1 AND gen IS NULL AND version_id BETWEEN ?3 AND ?4",
        dest,
        pending,
    )?;
    tx.execute(
        "INSERT INTO HeldVersions (version_id, dest_id, seal_gen)
         SELECT v.version_id, ?1, max(v.needs_gen, coalesce(p.gen, 0))
         FROM HoldingPending AS p CROSS JOIN Versions AS v USING (version_id)
         WHERE p.gen IS NOT ?2",
        params![dest, UNAVAILABLE],
    )?;
    tx.execute_batch("DROP TABLE HoldingPending;")?;
    Ok(())
}

// Work on distinct contents and chunks before assigning their requirements
// to entry intervals. An uncovered chunk outranks any publication generation.
macro_rules! counted_gen {
    ($dest:literal) => {
        concat!(
            "SELECT min(pc.recorded_gen) FROM Encodings AS enc
         CROSS JOIN PackEntries AS pe USING (enc_id)
         CROSS JOIN PackCopies AS pc USING (pack_id)
         WHERE enc.chunk_id = needed.chunk_id AND pc.dest_id = ",
            $dest,
            "
           AND pc.state IN ('uploaded', 'verified')"
        )
    };
}

const HISTORY_INTERVALS: &str = concat!(
    "WITH selected AS MATERIALIZED (
         SELECT e.content_id, e.attrs_id, e.first_version,
                coalesce(x.last_version, 9223372036854775807) AS last_version
         FROM Entries AS e LEFT JOIN Ends AS x USING (entry_id)
         WHERE (SELECT p.version_id FROM HoldingPending AS p
                WHERE p.version_id >= e.first_version ORDER BY p.version_id LIMIT 1)
               <= coalesce(x.last_version, 9223372036854775807)
     ), sets AS MATERIALIZED (SELECT DISTINCT attrs_id AS set_id FROM selected WHERE attrs_id IS NOT NULL),
     needed_contents AS MATERIALIZED (
         SELECT content_id FROM selected WHERE content_id IS NOT NULL
         UNION SELECT ac.content_id FROM sets CROSS JOIN AttributeContents AS ac USING (set_id)
     ), needed AS MATERIALIZED (",
    reached_chunks!(),
    "), chunk_seals AS MATERIALIZED (
         SELECT needed.chunk_id, coalesce((",
    counted_gen!("?1"),
    "), 9223372036854775807) AS gen FROM needed
     ), content_seals AS MATERIALIZED (
         SELECT n.content_id, max(c.gen) AS gen FROM needed_contents AS n
         CROSS JOIN ContentMap AS m USING (content_id)
         CROSS JOIN chunk_seals AS c USING (chunk_id)
         GROUP BY n.content_id
     ), set_seals AS MATERIALIZED (
         SELECT sets.set_id, max(c.gen) AS gen FROM sets
         CROSS JOIN AttributeContents AS ac USING (set_id)
         CROSS JOIN content_seals AS c USING (content_id)
         GROUP BY sets.set_id
     )
     SELECT max(coalesce(c.gen, 0), coalesce(a.gen, 0)) AS gen, e.first_version, e.last_version
     FROM selected AS e LEFT JOIN content_seals AS c USING (content_id)
     LEFT JOIN set_seals AS a ON a.set_id = e.attrs_id
     WHERE c.gen IS NOT NULL OR a.gen IS NOT NULL
     GROUP BY 1, 2, 3
     ORDER BY 1 DESC, 2, 3",
);

/// Assign the highest requirement first. The partial index on the unfilled
/// versions lets later intervals skip all versions already assigned.
pub(super) fn fill_intervals(
    tx: &Transaction<'_>,
    intervals: &str,
    update: &str,
    dest: i64,
    mut remaining: usize,
) -> Result<()> {
    let mut stmt = tx.prepare(intervals)?;
    let mut rows = stmt.query([dest])?;
    let mut fill = tx.prepare(update)?;
    while remaining > 0 {
        let Some(row) = rows.next()? else { break };
        remaining -= fill.execute(params![
            dest,
            row.get::<_, i64>(0)?,
            row.get::<_, i64>(1)?,
            row.get::<_, i64>(2)?
        ])?;
    }
    Ok(())
}

// Only uploaded and verified copies count. Retention proves coverage before
// retiring any copies.
use super::contents::{reached_chunks, reached_contents};

macro_rules! chunk_generation_query {
    ($entries:literal) => {
        concat!(
            "WITH needed_contents AS MATERIALIZED (",
            reached_contents!($entries),
            "), needed AS MATERIALIZED (",
            reached_chunks!(),
            "), generations AS MATERIALIZED (
                 SELECT (",
            counted_gen!("?2"),
            ") AS gen FROM needed
             )
             SELECT CASE WHEN count(*) = count(gen) THEN coalesce(max(gen), 0) END
             FROM generations",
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
                "UPDATE DestinationAttempts SET pack_hold_dirty = 1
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
        .prepare_cached("SELECT pack_hold_dirty FROM DestinationState WHERE dest_id = ?1")?
        .query_row([dest], |row| row.get(0))?;
    if dirty {
        hold_history(tx, dest, version - 1)?;
    }
    hold_one(tx, version, dest)?;
    Ok(())
}

fn hold_one(tx: &Transaction<'_>, version: i64, dest_id: i64) -> Result<bool> {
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
        None => version_chunks_gen(tx, version, dest_id)?,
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
            "SELECT e.content_id, e.attrs_id
             FROM Entries AS e INDEXED BY idx_entries_version
             WHERE e.first_version = ?1"
        ))?
        .query_row(params![version, dest_id], |row| row.get(0))?)
}

/// Find the exact copy generation when the preceding version does not cover
/// these entries. Check for a missing copy before collecting distinct chunks.
fn version_chunks_gen(conn: &Connection, version: i64, dest_id: i64) -> Result<Option<i64>> {
    Ok(conn
        .prepare_cached(chunk_generation_query!(
            "SELECT e.content_id, e.attrs_id
             FROM Entries AS e INDEXED BY idx_entries_one_active
             WHERE e.is_active = 1"
        ))?
        .query_row(params![version, dest_id], |row| row.get(0))?)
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
        "WITH affected AS MATERIALIZED (
             SELECT DISTINCT enc.chunk_id FROM PackEntries AS pe
             CROSS JOIN Encodings AS enc USING (enc_id)
             WHERE pe.pack_id = ?1
         ), remaining AS MATERIALIZED (
             SELECT chunk_id, (
                 SELECT min(pc.recorded_gen) FROM Encodings AS enc
                 CROSS JOIN PackEntries AS pe USING (enc_id)
                 CROSS JOIN PackCopies AS pc USING (pack_id)
                 WHERE enc.chunk_id = affected.chunk_id AND pc.dest_id = ?2
                   AND pc.state IN ('uploaded', 'verified')
             ) AS gen FROM affected
         ), missing AS MATERIALIZED (
             SELECT chunk_id FROM remaining WHERE gen IS NULL
         ), missing_contents AS MATERIALIZED (
             SELECT f.content_id FROM missing CROSS JOIN Contents AS f USING (chunk_id)
             UNION
             SELECT m.content_id FROM missing CROSS JOIN ContentChunks AS m USING (chunk_id)
         ), sets AS MATERIALIZED (
             SELECT DISTINCT a.set_id FROM missing_contents
             CROSS JOIN AttributeContents AS a USING (content_id)
         ), affected_entries AS (
             SELECT e.entry_id FROM missing_contents CROSS JOIN Entries AS e USING (content_id)
             UNION
             SELECT e.entry_id FROM sets CROSS JOIN Entries AS e ON e.attrs_id = sets.set_id
         )
         SELECT 0, coalesce(max(gen), 0) FROM remaining
         UNION ALL
         SELECT DISTINCT e.first_version, coalesce(x.last_version, 9223372036854775807)
         FROM affected_entries CROSS JOIN Entries AS e USING (entry_id) LEFT JOIN Ends AS x USING (entry_id)",
    )?;
    let mut rows = remaining.query(params![pack_id, dest_id])?;
    let mut release = tx.prepare_cached(
        "DELETE FROM HeldVersions INDEXED BY idx_heldversions_destination
         WHERE dest_id = ?1 AND version_id BETWEEN ?2 AND ?3",
    )?;
    let mut threshold = 0;
    while let Some(row) = rows.next()? {
        let first: i64 = row.get(0)?;
        let last: i64 = row.get(1)?;
        if first == 0 {
            threshold = last;
        } else {
            release.execute(params![dest_id, first, last])?;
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
