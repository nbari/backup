//! The on-disk mark and the transaction that applies it.

use super::{PruneRecord, visit_versions};
use crate::db::sqlite::{
    GENERATION_MAX, SqliteCatalog, catalog_cache, catalog_uri, check::pages, check_catalog_format,
    contents::reached_contents, enable_wal, prune::LATEST_COMPLETED,
};
#[cfg(test)]
use crate::{db::sqlite::PackToCheck, storage::PackHash};
use anyhow::{Result, ensure};
use rusqlite::{Connection, OpenFlags, Transaction, TransactionBehavior, params};
use std::path::{Path, PathBuf};

pub(super) mod orphans;
pub(crate) use orphans::OrphanSummary;
mod proof;
mod repack;
pub(crate) use repack::RepackLimits;
pub(super) use repack::{plan_repack, start_inventory};
mod sweep;
#[cfg(test)]
mod tests;

const SCHEMA: &str = "
    CREATE TABLE mark.Kept (version_id INTEGER PRIMARY KEY);
    CREATE TABLE mark.Expired (version_id INTEGER PRIMARY KEY);
    CREATE TABLE mark.LiveEntries (entry_id INTEGER PRIMARY KEY, torn INTEGER NOT NULL);
    CREATE INDEX mark.live_torn ON LiveEntries(torn) WHERE torn = 1;
    CREATE TABLE mark.LiveContents (content_id INTEGER PRIMARY KEY);
    CREATE TABLE mark.LiveChunks (chunk_id INTEGER PRIMARY KEY);
    CREATE TABLE mark.Accepted (dest_id INTEGER,chunk_id INTEGER,PRIMARY KEY(dest_id,chunk_id)) WITHOUT ROWID;
    CREATE TABLE mark.Retire (
        dest_id INTEGER, pack_id INTEGER, PRIMARY KEY (dest_id, pack_id)
    ) WITHOUT ROWID;
    CREATE INDEX mark.retire_by_pack ON Retire(pack_id, dest_id);
    CREATE TABLE mark.CheckedCopies (
        dest_id INTEGER, pack_id INTEGER, PRIMARY KEY (dest_id, pack_id)
    ) WITHOUT ROWID;";

// Find the first retained ID in each interval with a single seek. Endpoints
// may name pruned or incomplete versions and are kept as recorded.
const LIVE: &str = concat!(
    "
    INSERT OR IGNORE INTO mark.LiveEntries
    SELECT e.entry_id, (e.state IN (1, 3))
    FROM Entries AS e LEFT JOIN Ends AS x USING (entry_id)
    WHERE (
        SELECT k.version_id FROM mark.Kept AS k
        WHERE k.version_id >= e.first_version ORDER BY k.version_id LIMIT 1
    ) <= coalesce(x.last_version, 9223372036854775807);
    INSERT OR IGNORE INTO mark.LiveContents
    ",
    reached_contents!(
        "SELECT e.content_id, e.attrs_id FROM mark.LiveEntries AS live
    CROSS JOIN Entries AS e USING (entry_id)"
    ),
    ";
    INSERT OR IGNORE INTO mark.LiveChunks
    SELECT cc.chunk_id FROM mark.LiveContents AS live
    CROSS JOIN ContentMap AS cc USING (content_id);"
);

pub(super) fn mark_all(conn: &Connection) -> Result<()> {
    conn.execute_batch(
        "INSERT OR IGNORE INTO mark.Kept SELECT version_id FROM Versions WHERE completed_at IS NOT NULL;",
    )?;
    Ok(conn.execute_batch(LIVE)?)
}

const MARK: &str = "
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
    pub(super) conn: Connection,
    data_version: i64,
    scratch: PathBuf,
    planned: bool,
}

impl SqliteCatalog {
    #[cfg(test)]
    pub(crate) fn mark_retention(
        &self,
        scratch: &Path,
        mut keep: impl FnMut(i64, i64, bool) -> Result<bool>,
    ) -> Result<RetentionMark> {
        let mut mark = self.open_retention_mark(scratch)?;
        prepare_mark(&mark.conn, &mark.scratch)?;
        let tx = mark.conn.transaction()?;
        check_ready(&tx)?;
        fill_mark(&tx, &mut keep)?;
        tx.commit()?;
        Ok(mark)
    }

    pub(crate) fn resume_retention_mark(
        &self,
        scratch: &Path,
        plan: &super::PlannedPrune,
    ) -> Result<Option<RetentionMark>> {
        let mut mark = self.open_retention_mark(scratch)?;
        // Check the same reader that planned the mark. The writable mark's
        // own change counter covers commits from here through application.
        if !plan.unchanged()? {
            return Ok(None);
        }
        attach_mark(&mark.conn, &mark.scratch)?;
        check_ready(&mark.conn)?;
        mark.planned = true;
        Ok(Some(mark))
    }

    fn open_retention_mark(&self, scratch: &Path) -> Result<RetentionMark> {
        ensure!(
            !self.pool.get()?.is_readonly("main")?,
            "Retention requires a writable catalog"
        );
        let conn = Connection::open_with_flags(
            &self.db_path,
            OpenFlags::SQLITE_OPEN_READ_WRITE
                | OpenFlags::SQLITE_OPEN_URI
                | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        check_catalog_format(&conn, &self.db_path)?;
        RetentionMark::new(conn, scratch)
    }
}

impl RetentionMark {
    fn new(conn: Connection, scratch: &Path) -> Result<Self> {
        catalog_cache(&conn)?;
        enable_wal(&conn)?;
        conn.execute_batch(
            "PRAGMA main.synchronous = FULL; PRAGMA fullfsync = ON; PRAGMA foreign_keys = ON;",
        )?;
        Ok(Self {
            data_version: data_version(&conn)?,
            conn,
            scratch: scratch.canonicalize()?,
            planned: false,
        })
    }
}

pub(super) fn prepare_mark(conn: &Connection, scratch: &Path) -> Result<()> {
    conn.execute_batch("PRAGMA temp_store = FILE; PRAGMA temp.cache_size = -2048;")?;
    attach_mark(conn, scratch)?;
    conn.execute_batch(SCHEMA)?;
    conn.execute_batch(proof::SCHEMA)?;
    conn.execute_batch(orphans::SCHEMA)?;
    Ok(())
}

fn attach_mark(conn: &Connection, scratch: &Path) -> Result<()> {
    conn.execute(
        "ATTACH DATABASE ?1 AS mark",
        [catalog_uri(scratch, "?mode=rw")],
    )?;
    conn.execute_batch(
        "PRAGMA mark.journal_mode = OFF; PRAGMA mark.synchronous = OFF;
                        PRAGMA mark.cache_size = -2048;",
    )?;
    Ok(())
}

pub(super) fn fill_mark(
    tx: &Transaction<'_>,
    keep: &mut impl FnMut(i64, i64, bool) -> Result<bool>,
) -> Result<()> {
    let mut kept = tx.prepare("INSERT INTO mark.Kept VALUES (?1)")?;
    let mut expired = tx.prepare("INSERT INTO mark.Expired VALUES (?1)")?;
    visit_versions(tx, &mut |record| {
        if let PruneRecord::Version {
            id,
            completed_at,
            latest,
            pinned,
        } = record
        {
            let keep = keep(id, completed_at, latest)? || latest || pinned;
            (if keep { &mut kept } else { &mut expired }).execute([id])?;
        }
        Ok(())
    })?;
    tx.execute_batch(LIVE)?;
    tx.execute_batch(MARK)?;
    orphans::candidates(tx)
}

fn check_ready(conn: &Connection) -> Result<()> {
    ensure!(
        !conn.query_row(
            "SELECT EXISTS (SELECT 1 FROM Destinations d WHERE NOT EXISTS (SELECT 1 FROM DestinationAttempts a WHERE a.dest_id=d.dest_id))",
            [],
            |row| row.get::<_, bool>(0)
        )?,
        "Retention requires publication attempt state for every destination"
    );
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
    #[cfg(test)]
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
                recorded_gen: None,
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

    pub(crate) fn expired(&self) -> Result<u64> {
        Ok(u64::try_from(self.conn.query_row(
            "SELECT count(*) FROM mark.Expired",
            [],
            |row| row.get::<_, i64>(0),
        )?)?)
    }

    pub(crate) fn commit(mut self) -> Result<()> {
        self.finish_proof()?;
        self.apply()
    }

    fn finish_proof(&mut self) -> Result<()> {
        let proof = self.conn.transaction()?;
        check_snapshot(&proof, self.data_version)?;
        proof::build(&proof)?;
        proof.commit()?;

        // A late scratch write failure must never follow a catalog commit.
        self.conn.execute_batch("DETACH DATABASE mark")?;
        self.conn.execute(
            "ATTACH DATABASE ?1 AS mark",
            [catalog_uri(&self.scratch, "?mode=ro")],
        )?;
        self.conn.execute_batch("PRAGMA mark.cache_size = -2048")?;
        Ok(())
    }

    fn apply(mut self) -> Result<()> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let pinned: bool = tx.query_one(
            "SELECT EXISTS (
                SELECT 1 FROM mark.Expired CROSS JOIN Versions USING (version_id) WHERE pinned = 1
             )",
            [],
            |row| row.get(0),
        )?;
        ensure!(
            !pinned,
            "A version selected for removal was pinned during retention"
        );
        let latest = check_snapshot(&tx, self.data_version)?;
        proof::recheck(&tx)?;

        {
            let mut q = tx.prepare("SELECT dest_id,pack_id FROM mark.Damaged")?;
            let mut rows = q.query([])?;
            while let Some(row) = rows.next()? {
                SqliteCatalog::lose_copy(&tx, row.get(1)?, row.get(0)?)?;
            }
        }
        let held = proof::apply(&tx)?;
        let changed = sweep::history(&tx)? | sweep::unreferenced(&tx)? | held;
        let retiring: bool =
            tx.query_row("SELECT EXISTS (SELECT 1 FROM mark.Retire)", [], |row| {
                row.get(0)
            })?;
        let orphan_retirements: bool =
            tx.query_row(orphans::HAS_RETIREMENTS, [], |row| row.get(0))?;
        if changed || retiring || orphan_retirements {
            apply_barrier(&tx, latest, retiring, orphan_retirements)?;
        }
        tx.commit()?;
        Ok(())
    }
}

fn check_snapshot(conn: &Connection, expected: i64) -> Result<Option<i64>> {
    // Every mark and witness names rows from this catalog snapshot.
    ensure!(
        data_version(conn)? == expected,
        "Catalog changed while checking retention"
    );
    let latest: Option<i64> = conn.query_row(LATEST_COMPLETED, [], |row| row.get(0))?;
    let marked: Option<i64> =
        conn.query_row("SELECT max(version_id) FROM mark.Kept", [], |row| {
            row.get(0)
        })?;
    ensure!(
        latest == marked,
        "Retention must keep the latest completed version"
    );
    Ok(latest)
}

fn apply_barrier(
    tx: &Transaction<'_>,
    latest: Option<i64>,
    retiring: bool,
    orphan_retirements: bool,
) -> Result<()> {
    // A stopped first run with no head has no old closure to supersede.
    let needs_barrier = latest.is_some()
        || tx.query_row(
            "SELECT EXISTS (SELECT 1 FROM Destinations WHERE floor_gen > 0)
                 OR EXISTS (SELECT 1 FROM Format1PublicationHeads WHERE state = 'pending')",
            [],
            |row| row.get::<_, bool>(0),
        )?;
    if needs_barrier || retiring || orphan_retirements {
        let catalog: i64 = tx.query_one(
            crate::db::sqlite::format1::publications::GENERATION_HIGHWATER,
            [],
            |r| r.get(0),
        )?;
        ensure!(
            catalog <= GENERATION_MAX - 2,
            "Prune needs two catalog generations"
        );
        let generation = catalog + 1;
        if retiring {
            retire(tx, generation)?;
        }
        if orphan_retirements {
            orphans::retire(tx, generation)?;
        }
        if needs_barrier {
            tx.execute(
                "UPDATE DestinationAttempts SET prune_barrier_gen = max(prune_barrier_gen, ?1)
                 WHERE dest_id IN (SELECT dest_id FROM DestinationState WHERE kind != 'detached')",
                [generation],
            )?;
        }
    }
    Ok(())
}

fn retire(tx: &Transaction<'_>, generation: i64) -> Result<()> {
    let mut destinations = tx.prepare(
        "SELECT d.dest_id FROM Destinations AS d
         WHERE EXISTS (SELECT 1 FROM mark.Retire AS r WHERE r.dest_id = d.dest_id)",
    )?;
    let mut copies = tx.prepare(
        "UPDATE PackCopies SET state = 'retiring', retired_gen = ?4
         WHERE dest_id = ?1 AND pack_id IN (
             SELECT pack_id FROM mark.Retire WHERE dest_id = ?1 AND pack_id BETWEEN ?2 AND ?3
         )",
    )?;
    let mut seals = tx.prepare(
        "UPDATE HeldVersions SET seal_gen = ?4
         WHERE dest_id = ?1 AND version_id BETWEEN ?2 AND ?3 AND seal_gen < ?4",
    )?;
    let mut rows = destinations.query([])?;
    while let Some(row) = rows.next()? {
        let dest: i64 = row.get(0)?;
        pages(tx, "Packs", "pack_id", |first, last| {
            copies.execute(params![dest, first, last, generation])?;
            Ok(())
        })?;
        // One threshold per destination covers the entire retirement.
        pages(tx, "Versions", "version_id", |first, last| {
            seals.execute(params![dest, first, last, generation])?;
            Ok(())
        })?;
    }
    Ok(())
}
