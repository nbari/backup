//! The on-disk mark and the transaction that applies it.

use super::{PruneRecord, visit_versions};
use crate::db::sqlite::{
    GENERATION_MAX, PackToCheck, SqliteCatalog, catalog_cache, catalog_uri, check::pages,
    check_catalog_format, prune::LATEST_COMPLETED,
};
use crate::storage::PackHash;
use anyhow::{Result, ensure};
use rusqlite::{Connection, OpenFlags, Transaction, TransactionBehavior, params};
use std::path::Path;

mod sweep;
#[cfg(test)]
mod tests;

const SCHEMA: &str = "
    CREATE TABLE mark.Kept (version_id INTEGER PRIMARY KEY);
    CREATE TABLE mark.Expired (version_id INTEGER PRIMARY KEY);
    CREATE TABLE mark.LiveEntries (entry_id INTEGER PRIMARY KEY);
    CREATE TABLE mark.LiveContents (content_id INTEGER PRIMARY KEY);
    CREATE TABLE mark.LiveChunks (chunk_id INTEGER PRIMARY KEY);
    CREATE TABLE mark.Retire (
        dest_id INTEGER, pack_id INTEGER, PRIMARY KEY (dest_id, pack_id)
    ) WITHOUT ROWID;
    CREATE INDEX mark.retire_by_pack ON Retire(pack_id, dest_id);
    CREATE TABLE mark.CheckedCopies (
        dest_id INTEGER, pack_id INTEGER, PRIMARY KEY (dest_id, pack_id)
    ) WITHOUT ROWID;
    CREATE TABLE mark.Coverage (chunk_id INTEGER PRIMARY KEY, recorded_gen INTEGER);
    CREATE TABLE mark.ContentSeals (content_id INTEGER PRIMARY KEY, gen INTEGER);
    CREATE TABLE mark.EntrySeals (
        entry_id INTEGER PRIMARY KEY, first_version INTEGER, last_version INTEGER, gen INTEGER
    );
    CREATE INDEX mark.entry_seals_by_gen ON EntrySeals(gen DESC, entry_id);
    CREATE TABLE mark.MissingSeals (version_id INTEGER PRIMARY KEY, gen INTEGER);
    CREATE INDEX mark.unfilled_seals ON MissingSeals(version_id) WHERE gen IS NULL;";

// Find the first retained ID in each interval with a single seek. Endpoints
// may name pruned or incomplete versions and are kept as recorded.
const MARK: &str = "
    INSERT INTO mark.LiveEntries
    SELECT e.entry_id FROM Entries AS e
    WHERE (
        SELECT k.version_id FROM mark.Kept AS k
        WHERE k.version_id >= e.first_version ORDER BY k.version_id LIMIT 1
    ) <= coalesce(e.last_version, 9223372036854775807);
    INSERT OR IGNORE INTO mark.LiveContents
    SELECT e.content_id FROM mark.LiveEntries AS live
    CROSS JOIN Entries AS e USING (entry_id) WHERE e.kind = 'file';
    INSERT OR IGNORE INTO mark.LiveChunks
    SELECT cc.chunk_id FROM mark.LiveContents AS live
    CROSS JOIN ContentChunks AS cc USING (content_id);

    INSERT INTO mark.Retire
    SELECT pc.dest_id, pc.pack_id
    FROM Packs AS p
    CROSS JOIN PackCopies AS pc USING (pack_id)
    CROSS JOIN Destinations AS d USING (dest_id)
    WHERE d.kind != 'detached' AND pc.state IN ('uploaded', 'verified')
      AND NOT EXISTS (
          SELECT 1 FROM PackEntries AS pe
          CROSS JOIN Encodings AS e USING (enc_id)
          CROSS JOIN mark.LiveChunks AS live USING (chunk_id)
          WHERE pe.pack_id = p.pack_id
      );";

/// The scratch file is private to the caller. The backup lock covers marking,
/// checking witnesses and committing. Only the catalog has to survive a crash.
pub(crate) struct RetentionMark {
    conn: Connection,
    data_version: i64,
}

impl SqliteCatalog {
    pub(crate) fn mark_retention(
        &self,
        scratch: &Path,
        mut keep: impl FnMut(i64, bool) -> Result<bool>,
    ) -> Result<RetentionMark> {
        ensure!(
            !self.pool.get()?.is_readonly("main")?,
            "Retention requires a writable catalog"
        );
        let mut conn = Connection::open_with_flags(
            &self.db_path,
            OpenFlags::SQLITE_OPEN_READ_WRITE
                | OpenFlags::SQLITE_OPEN_URI
                | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        check_catalog_format(&conn)?;
        catalog_cache(&conn)?;
        conn.execute_batch(
            "PRAGMA main.synchronous = FULL; PRAGMA fullfsync = ON; PRAGMA foreign_keys = ON;",
        )?;
        conn.execute(
            "ATTACH DATABASE ?1 AS mark",
            [catalog_uri(&scratch.canonicalize()?, "?mode=rw")],
        )?;
        conn.execute_batch("PRAGMA mark.journal_mode = OFF; PRAGMA mark.cache_size = -2048;")?;
        conn.execute_batch(SCHEMA)?;
        let tx = conn.transaction()?;
        let data_version = data_version(&tx)?;
        check_ready(&tx)?;
        let mut kept = tx.prepare("INSERT INTO mark.Kept VALUES (?1)")?;
        let mut expired = tx.prepare("INSERT INTO mark.Expired VALUES (?1)")?;
        visit_versions(&tx, &mut |record| {
            if let PruneRecord::Version {
                id,
                completed_at,
                latest,
            } = record
            {
                let keep = keep(completed_at, latest)? || latest;
                (if keep { &mut kept } else { &mut expired }).execute([id])?;
            }
            Ok(())
        })?;
        drop((kept, expired));
        tx.execute_batch(MARK)?;
        tx.commit()?;
        Ok(RetentionMark { conn, data_version })
    }
}

fn check_ready(conn: &Connection) -> Result<()> {
    ensure!(
        conn.query_row(
            "SELECT count(*) > 0 AND NOT EXISTS (
                 SELECT 1 FROM Destinations WHERE kind = 'detached' OR ident IS NULL
             ) FROM Destinations",
            [],
            |row| row.get::<_, bool>(0)
        )?,
        "Prune requires all destinations to be enrolled and attached"
    );
    ensure!(
        !conn.query_row(
            "SELECT EXISTS (
                 SELECT 1 FROM WriteIntents AS w JOIN Destinations AS d USING (dest_id)
                 WHERE d.kind != 'detached' AND w.state = 'intended'
             )",
            [],
            |row| row.get::<_, bool>(0)
        )?,
        "Prune requires pending pack writes to be reconciled"
    );
    Ok(())
}

fn data_version(conn: &Connection) -> Result<i64> {
    Ok(conn.query_row("PRAGMA main.data_version", [], |row| row.get(0))?)
}

impl RetentionMark {
    /// Record which surviving counted copies passed the caller's inventory or
    /// digest check. A witness is tied to this snapshot, marker and pack key.
    pub(crate) fn check_witnesses(
        mut self,
        mut checked: impl FnMut(i64, [u8; 16], PackToCheck) -> Result<bool>,
    ) -> Result<Self> {
        let tx = self.conn.transaction()?;
        ensure!(
            data_version(&tx)? == self.data_version,
            "Catalog changed while checking retention"
        );
        tx.execute("DELETE FROM mark.CheckedCopies", [])?;
        let mut stmt = tx.prepare(
            "SELECT pc.dest_id, d.ident, pc.pack_id, p.hash, p.len
             FROM Destinations AS d
             CROSS JOIN PackCopies AS pc ON pc.dest_id = d.dest_id
             CROSS JOIN Packs AS p USING (pack_id)
             WHERE d.kind != 'detached' AND pc.state IN ('uploaded', 'verified')
               AND NOT EXISTS (
                   SELECT 1 FROM mark.Retire AS r
                   WHERE r.dest_id = pc.dest_id AND r.pack_id = pc.pack_id
               )
             ORDER BY d.dest_id, pc.pack_id",
        )?;
        let mut record = tx.prepare("INSERT INTO mark.CheckedCopies VALUES (?1, ?2)")?;
        let mut rows = stmt.query([])?;
        while let Some(row) = rows.next()? {
            let (dest, marker, pack_id) = (row.get(0)?, row.get(1)?, row.get(2)?);
            let pack = PackToCheck {
                id: pack_id,
                hash: PackHash::from_bytes(row.get(3)?),
                len: u64::from(row.get::<_, u32>(4)?),
            };
            if checked(dest, marker, pack)? {
                record.execute(params![dest, pack_id])?;
            }
        }
        drop(rows);
        drop((stmt, record));
        tx.commit()?;
        Ok(self)
    }

    pub(crate) fn commit(mut self) -> Result<()> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        // Every mark and witness was derived from this catalog snapshot.
        // Reject any intervening commit before using its IDs for mutation.
        ensure!(
            data_version(&tx)? == self.data_version,
            "Catalog changed while checking retention"
        );
        let latest: Option<i64> = tx.query_row(LATEST_COMPLETED, [], |row| row.get(0))?;
        let marked: Option<i64> =
            tx.query_row("SELECT max(version_id) FROM mark.Kept", [], |row| {
                row.get(0)
            })?;
        ensure!(
            latest == marked,
            "Retention must keep the latest completed version"
        );
        let generation: i64 =
            tx.query_row("SELECT catalog_gen + 1 FROM Generations", [], |row| {
                row.get(0)
            })?;

        prove_holdings(&tx)?;
        let changed = sweep::history(&tx)? | sweep::unreferenced(&tx)?;
        let retired = retire(&tx, generation)?;
        if changed || retired {
            // A stopped first run with no published head has no old closure
            // to supersede. The retired rows still record their generation.
            let needs_barrier = latest.is_some()
                || tx.query_row(
                    "SELECT EXISTS (SELECT 1 FROM Destinations WHERE floor_gen > 0)
                        OR EXISTS (SELECT 1 FROM PublicationHeads WHERE state = 'pending')",
                    [],
                    |row| row.get::<_, bool>(0),
                )?;
            if needs_barrier {
                ensure!(
                    generation < GENERATION_MAX,
                    "Prune needs two catalog generations"
                );
                tx.execute(
                    "UPDATE Destinations SET prune_barrier_gen = max(prune_barrier_gen, ?1)
                     WHERE kind != 'detached'",
                    [generation],
                )?;
            }
        }
        tx.commit()?;
        Ok(())
    }
}

fn retire(tx: &Transaction<'_>, generation: i64) -> Result<bool> {
    let mut changed = false;
    let mut update = tx.prepare(
        "UPDATE PackCopies SET state = 'retiring', retired_gen = ?3
         WHERE (pack_id, dest_id) IN (
             SELECT pack_id, dest_id FROM mark.Retire WHERE pack_id BETWEEN ?1 AND ?2
         )",
    )?;
    pages(tx, "Packs", "pack_id", |first, last| {
        changed |= update.execute(params![first, last, generation])? != 0;
        Ok(())
    })?;
    if changed {
        // One threshold per affected destination covers the entire retirement.
        tx.execute(
            "UPDATE HeldVersions SET seal_gen = ?1
             WHERE seal_gen < ?1 AND EXISTS (
                 SELECT 1 FROM mark.Retire AS r WHERE r.dest_id = HeldVersions.dest_id
             )",
            [generation],
        )?;
    }
    Ok(changed)
}

fn prove_holdings(tx: &Transaction<'_>) -> Result<()> {
    let mut destinations = tx.prepare(
        "SELECT dest_id, kind, target FROM Destinations WHERE kind != 'detached' ORDER BY dest_id",
    )?;
    let mut rows = destinations.query([])?;
    while let Some(row) = rows.next()? {
        let dest = row.get(0)?;
        tx.execute("DELETE FROM mark.Coverage", [])?;
        tx.execute(
            "INSERT INTO mark.Coverage
             SELECT live.chunk_id, (
                 SELECT min(pc.recorded_gen) FROM Encodings AS e
                 CROSS JOIN PackEntries AS pe USING (enc_id)
                 CROSS JOIN PackCopies AS pc USING (pack_id)
                 CROSS JOIN mark.CheckedCopies AS checked ON checked.dest_id = pc.dest_id
                   AND checked.pack_id = pc.pack_id
                 WHERE e.chunk_id = live.chunk_id AND pc.dest_id = ?1
                   AND pc.state IN ('uploaded', 'verified')
                   AND NOT EXISTS (
                       SELECT 1 FROM mark.Retire AS r
                       WHERE r.dest_id = pc.dest_id AND r.pack_id = pc.pack_id
                   )
             )
             FROM mark.LiveChunks AS live",
            [dest],
        )?;
        let covered: bool = tx.query_row(
            "SELECT NOT EXISTS (SELECT 1 FROM mark.Coverage WHERE recorded_gen IS NULL)",
            [],
            |row| row.get(0),
        )?;
        if !covered {
            let kind = super::DestinationKind::from_tag(row.get_ref(1)?.as_str()?)
                .ok_or_else(|| anyhow::anyhow!("Unknown destination kind in the catalog"))?;
            let label = crate::storage::label(kind, dest, row.get_ref(2)?.as_str()?);
            anyhow::bail!(
                "The kept versions lack checked pack coverage at {label}. Run verify --repair."
            );
        }
        fill_holdings(tx, dest)?;
    }
    Ok(())
}

fn fill_holdings(tx: &Transaction<'_>, dest: i64) -> Result<()> {
    tx.execute_batch(
        "DELETE FROM mark.MissingSeals; DELETE FROM mark.ContentSeals; DELETE FROM mark.EntrySeals;",
    )?;
    if tx.execute(
        "INSERT INTO mark.MissingSeals (version_id)
         SELECT k.version_id FROM mark.Kept AS k WHERE NOT EXISTS (
             SELECT 1 FROM HeldVersions AS h WHERE h.version_id = k.version_id AND h.dest_id = ?1
         )",
        [dest],
    )? == 0
    {
        return Ok(());
    }
    tx.execute_batch(
        "INSERT INTO mark.ContentSeals
         SELECT live.content_id, (
             SELECT max(c.recorded_gen) FROM ContentChunks AS cc
             CROSS JOIN mark.Coverage AS c USING (chunk_id)
             WHERE cc.content_id = live.content_id
         )
         FROM mark.LiveContents AS live;

         INSERT INTO mark.EntrySeals
         SELECT e.entry_id, e.first_version, coalesce(e.last_version, 9223372036854775807), c.gen
         FROM mark.LiveEntries AS live
         CROSS JOIN Entries AS e USING (entry_id)
         CROSS JOIN mark.ContentSeals AS c USING (content_id) WHERE c.gen IS NOT NULL;",
    )?;
    // Each missing version takes the highest requirement of any entry that
    // covers it. The partial index lets later intervals skip filled versions.
    let mut stmt = tx.prepare(
        "SELECT first_version, last_version, gen FROM mark.EntrySeals ORDER BY gen DESC, entry_id",
    )?;
    let mut rows = stmt.query([])?;
    let mut fill = tx.prepare(
        "UPDATE mark.MissingSeals SET gen = ?3
         WHERE gen IS NULL AND version_id BETWEEN ?1 AND ?2",
    )?;
    while let Some(row) = rows.next()? {
        fill.execute(params![
            row.get::<_, i64>(0)?,
            row.get::<_, i64>(1)?,
            row.get::<_, i64>(2)?
        ])?;
    }
    tx.execute(
        "INSERT INTO HeldVersions (version_id, dest_id, seal_gen)
         SELECT m.version_id, ?1, max(v.needs_gen, coalesce(m.gen, 0))
         FROM mark.MissingSeals AS m CROSS JOIN Versions AS v USING (version_id)",
        [dest],
    )?;
    Ok(())
}
