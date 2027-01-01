//! Plan mixed retirements and replacements in the private mark database.

use super::{RetentionMark, check_snapshot, data_version, proof::CHUNK_GENERATION};
use crate::{
    db::sqlite::{GENERATION_MAX, PackEntry, PackToCheck, check, pack_supply},
    storage::PackHash,
    utils::chunk::ChunkHash,
};
use anyhow::{Context, Result, ensure};
use rusqlite::{Connection, params};

const PAGE: u16 = 128;

#[derive(Clone, Copy)]
pub(crate) struct RepackLimits {
    pub(crate) min_dead_percent: u8,
    pub(crate) max_repack: u64,
}

impl Default for RepackLimits {
    fn default() -> Self {
        Self {
            min_dead_percent: 50,
            max_repack: 0,
        }
    }
}

const SCHEMA: &str = "
    CREATE TABLE mark.PackDead (pack_id INTEGER PRIMARY KEY, bytes INTEGER);
    CREATE TABLE mark.Mixed (
        dest_id INTEGER, pack_id INTEGER, marker BLOB, hash BLOB, len INTEGER,
        body_len INTEGER, dead INTEGER, fraction REAL,
        PRIMARY KEY (dest_id, pack_id)
    ) WITHOUT ROWID;
    CREATE INDEX mark.mixed_by_fraction ON Mixed(fraction DESC, marker, hash);
    CREATE TABLE mark.Inventory (hash BLOB PRIMARY KEY, len INTEGER) WITHOUT ROWID;
    CREATE TABLE mark.Needed (chunk_id INTEGER PRIMARY KEY);
    CREATE TABLE mark.Alternatives (
        dest_id INTEGER, pack_id INTEGER, PRIMARY KEY (dest_id, pack_id)
    ) WITHOUT ROWID;";

// A pack has a 16 byte salt. Only its encoding bytes enter the fraction.
// At the catalog's pack length limit (40 MiB), distinct fractions with
// those denominators differ by more than one double's rounding step.
const MIXED: &str = "
    INSERT INTO mark.PackDead
    SELECT p.pack_id, (
        SELECT coalesce(sum(e.enc_len), 0)
        FROM PackEntries AS pe CROSS JOIN Encodings AS e USING (enc_id)
        WHERE pe.pack_id = p.pack_id AND NOT EXISTS (
            SELECT 1 FROM mark.LiveChunks AS live WHERE live.chunk_id = e.chunk_id
        )
    ) FROM Packs AS p WHERE EXISTS (
        SELECT 1 FROM PackCopies AS pc WHERE pc.pack_id = p.pack_id
          AND pc.state IN ('uploaded', 'verified')
    );
    INSERT INTO mark.Mixed
    SELECT d.dest_id, p.pack_id, d.ident, p.hash, p.len, p.body_len, dead.bytes,
           CAST(dead.bytes AS REAL) / (p.body_len - 16)
    FROM mark.PackDead AS dead
    CROSS JOIN Packs AS p USING (pack_id)
    CROSS JOIN PackCopies AS pc USING (pack_id)
    CROSS JOIN Destinations AS d USING (dest_id)
    WHERE dead.bytes > 0 AND dead.bytes < p.body_len - 16
      AND NOT EXISTS(SELECT 1 FROM PackEntries pe CROSS JOIN Encodings e USING(enc_id) CROSS JOIN LostChunks l USING(chunk_id) WHERE pe.pack_id=p.pack_id)
      AND pc.state IN ('uploaded', 'verified')";

impl RetentionMark {
    pub(crate) fn select_repack(&mut self, limits: &RepackLimits) -> Result<()> {
        ensure!(
            limits.min_dead_percent <= 100,
            "Invalid dead byte threshold"
        );
        let tx = self.conn.transaction()?;
        check_snapshot(&tx, self.data_version)?;
        check::pack_extents(&tx).context("Catalog check failed")?;
        if !self.planned {
            plan_repack(&tx, limits)?;
        }
        tx.commit()?;
        Ok(())
    }

    pub(crate) fn generation_room(&self, count: i64) -> Result<()> {
        let highest: i64 = self.conn.query_row(
            crate::db::sqlite::format1::publications::GENERATION_HIGHWATER,
            [],
            |row| row.get(0),
        )?;
        ensure!(
            highest <= GENERATION_MAX - count,
            "Prune needs {count} catalog generations"
        );
        Ok(())
    }

    pub(crate) fn check_current(&self) -> Result<()> {
        check_snapshot(&self.conn, self.data_version)?;
        Ok(())
    }

    // The caller holds the writer lock throughout and has just recorded
    // replacement packs or a baseline. These writes preserve the marked
    // versions, original copy rows and their pack maps.
    pub(crate) fn after_repack_writes(&mut self) -> Result<()> {
        self.data_version = data_version(&self.conn)?;
        self.check_current()
    }

    pub(crate) fn inventory(&self) -> Result<Connection> {
        start_inventory(&self.conn, &self.scratch)
    }

    pub(crate) fn inventory_size(conn: &Connection, hash: PackHash, len: u64) -> Result<()> {
        let inserted = conn
            .prepare_cached("INSERT OR IGNORE INTO Inventory VALUES (?1, ?2)")?
            .execute(params![hash.as_bytes().as_slice(), i64::try_from(len)?])?;
        ensure!(inserted == 1, "Duplicate pack in retention inventory");
        Ok(())
    }

    pub(crate) fn witness_page(&self, dest: i64, after: i64) -> Result<Vec<(PackToCheck, bool)>> {
        let mut stmt = self.conn.prepare_cached(
            "SELECT pc.pack_id, p.hash, p.len, coalesce(i.len = p.len, 0)
             FROM PackCopies AS pc
             CROSS JOIN Packs AS p USING (pack_id)
             LEFT JOIN mark.Inventory AS i USING (hash)
             WHERE pc.dest_id = ?1 AND pc.pack_id > ?2 AND pc.state IN ('uploaded', 'verified')
               AND NOT EXISTS (
                   SELECT 1 FROM mark.Retire AS r WHERE r.dest_id = ?1 AND r.pack_id = pc.pack_id
               )
             ORDER BY pc.pack_id LIMIT ?3",
        )?;
        let rows = stmt.query_map(params![dest, after, PAGE], |row| {
            Ok((pack(row, 0)?, row.get(3)?))
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    pub(crate) fn checked_copies(
        &self,
        dest: i64,
        hashes: impl IntoIterator<Item = PackHash>,
    ) -> Result<()> {
        let tx = self.conn.unchecked_transaction()?;
        let mut insert = tx.prepare_cached(
            "INSERT INTO mark.CheckedCopies
             SELECT pc.dest_id, pc.pack_id FROM Packs AS p CROSS JOIN PackCopies AS pc USING (pack_id)
             WHERE p.hash = ?1 AND pc.dest_id = ?2 AND pc.state IN ('uploaded', 'verified')",
        )?;
        for hash in hashes {
            let count = insert.execute(params![hash.as_bytes().as_slice(), dest])?;
            ensure!(
                count == 1,
                "Checked pack {hash} has no counted copy at destination {dest}"
            );
        }
        drop(insert);
        tx.commit()?;
        Ok(())
    }

    pub(crate) fn prepare_needed(&self, dest: i64, label: &str, whole: bool) -> Result<()> {
        self.conn.execute_batch("DELETE FROM mark.Needed")?;
        self.conn.execute(
            &format!(
                "INSERT INTO mark.Needed
                      SELECT live.chunk_id FROM mark.LiveChunks AS live
                      WHERE ({CHUNK_GENERATION}) IS NULL"
            ),
            [dest],
        )?;
        if whole {
            return Ok(());
        }
        let outside: bool = self.conn.query_row(
            "SELECT EXISTS (
                SELECT 1 FROM mark.Needed AS n WHERE NOT EXISTS (
                    SELECT 1 FROM Encodings AS e
                    CROSS JOIN PackEntries AS pe USING (enc_id)
                    CROSS JOIN mark.Retire AS r ON r.pack_id = pe.pack_id AND r.dest_id = ?1
                    WHERE e.chunk_id = n.chunk_id
                )
            )",
            [dest],
            |row| row.get(0),
        )?;
        ensure!(
            !outside,
            "The kept versions lack checked pack coverage at {label}. Run verify --deep --repair."
        );
        Ok(())
    }

    pub(crate) fn needs_repack(&self) -> Result<bool> {
        Ok(self
            .conn
            .query_row("SELECT EXISTS (SELECT 1 FROM mark.Needed)", [], |row| {
                row.get(0)
            })?)
    }

    pub(crate) fn supplied(&self, chunks: impl IntoIterator<Item = ChunkHash>) -> Result<()> {
        let tx = self.conn.unchecked_transaction()?;
        let mut stmt = tx.prepare_cached(
            "DELETE FROM mark.Needed WHERE chunk_id = (SELECT chunk_id FROM Chunks WHERE hash = ?1)",
        )?;
        for chunk in chunks {
            stmt.execute([chunk.as_bytes().as_slice()])?;
        }
        drop(stmt);
        tx.commit()?;
        Ok(())
    }

    pub(crate) fn local_sources(
        &self,
        dest: i64,
        after: i64,
        whole: bool,
    ) -> Result<Vec<PackToCheck>> {
        let mut stmt = self.conn.prepare_cached(
            "SELECT r.pack_id, m.hash, m.len FROM mark.Retire AS r
             CROSS JOIN mark.Mixed AS m USING (dest_id, pack_id)
             WHERE r.dest_id = ?1 AND r.pack_id > ?2 AND (NOT ?4 OR EXISTS (
                 SELECT 1 FROM mark.CheckedCopies AS checked
                 WHERE checked.dest_id = r.dest_id AND checked.pack_id = r.pack_id
             )) ORDER BY r.pack_id LIMIT ?3",
        )?;
        let rows = stmt.query_map(params![dest, after, PAGE, whole], |row| pack(row, 0))?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    pub(crate) fn prepare_alternatives(&self, dest: i64, whole: bool) -> Result<()> {
        self.conn.execute("DELETE FROM mark.Alternatives", [])?;
        self.conn.execute(
            "INSERT OR IGNORE INTO mark.Alternatives
             SELECT pc.dest_id, pc.pack_id FROM mark.Needed AS n
             CROSS JOIN Encodings AS e USING (chunk_id)
             CROSS JOIN PackEntries AS pe USING (enc_id)
             CROSS JOIN PackCopies AS pc USING (pack_id)
             WHERE pc.state IN ('uploaded', 'verified') AND (NOT ?2 OR EXISTS (
                 SELECT 1 FROM mark.CheckedCopies AS checked
                 WHERE checked.dest_id = pc.dest_id AND checked.pack_id = pc.pack_id
             )) AND NOT EXISTS (
                 SELECT 1 FROM mark.Retire AS r WHERE r.dest_id = ?1
                   AND r.dest_id = pc.dest_id AND r.pack_id = pc.pack_id
             )",
            params![dest, whole],
        )?;
        Ok(())
    }

    pub(crate) fn alternatives(&self, after: (i64, i64)) -> Result<Vec<(i64, PackToCheck)>> {
        let mut stmt = self.conn.prepare_cached(
            "SELECT a.dest_id, a.pack_id, p.hash, p.len FROM mark.Alternatives AS a
             CROSS JOIN Packs AS p USING (pack_id)
             WHERE (a.dest_id, a.pack_id) > (?1, ?2) ORDER BY a.dest_id, a.pack_id LIMIT ?3",
        )?;
        let rows = stmt.query_map(params![after.0, after.1, PAGE], |row| {
            Ok((row.get(0)?, pack(row, 1)?))
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    pub(crate) fn replacement_entries(&self, pack: i64) -> Result<Vec<PackEntry>> {
        pack_supply::pack_entries(
            &self.conn,
            "EXISTS (SELECT 1 FROM mark.Needed AS n WHERE n.chunk_id = e.chunk_id)",
            [pack],
        )
    }

    /// The baseline must include both the kept versions and their witnesses.
    pub(crate) fn publication_needed(&self, dest: i64) -> Result<Option<bool>> {
        let (floor, ack, needs): (i64, i64, Option<i64>) = self.conn.query_row(
            "SELECT floor_gen, acked_gen, (
                SELECT max(v.needs_gen) FROM mark.Kept AS k CROSS JOIN Versions AS v USING (version_id)
             ) FROM DestinationState WHERE dest_id = ?1",
            [dest],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )?;
        if floor == 0 && needs.is_none() {
            return Ok(None);
        }
        let copies: Option<i64> = self.conn.query_row(
            &format!("SELECT max(({CHUNK_GENERATION})) FROM mark.LiveChunks AS live"),
            [dest],
            |row| row.get(0),
        )?;
        Ok(Some(ack < needs.max(copies).unwrap_or(0)))
    }
}

pub(in crate::db::sqlite::prune) fn start_inventory(
    conn: &Connection,
    file: &std::path::Path,
) -> Result<Connection> {
    conn.execute("DELETE FROM mark.Inventory", [])?;
    let conn = Connection::open(file)?;
    conn.execute_batch(
        "PRAGMA journal_mode = OFF; PRAGMA synchronous = OFF; PRAGMA cache_size = -2048; BEGIN",
    )?;
    Ok(conn)
}

pub(in crate::db::sqlite::prune) fn plan_repack(
    tx: &Connection,
    limits: &RepackLimits,
) -> Result<()> {
    tx.execute_batch(SCHEMA)?;
    tx.execute_batch(MIXED)?;
    tx.execute(
        "INSERT INTO mark.Retire
             SELECT dest_id, pack_id FROM mark.Mixed WHERE dead * 100 > (body_len - 16) * ?1",
        [limits.min_dead_percent],
    )?;
    if limits.max_repack > 0 {
        charge_allowance(tx, limits)?;
    }
    Ok(())
}

fn charge_allowance(conn: &Connection, limits: &RepackLimits) -> Result<()> {
    let mut stmt = conn.prepare(
        "SELECT dest_id, pack_id, len FROM mark.Mixed INDEXED BY mixed_by_fraction
         WHERE dead * 100 <= (body_len - 16) * ?1 ORDER BY fraction DESC, marker, hash",
    )?;
    let mut rows = stmt.query([limits.min_dead_percent])?;
    let mut insert = conn.prepare("INSERT INTO mark.Retire VALUES (?1, ?2)")?;
    let mut left = limits.max_repack;
    while left > 0 {
        let Some(row) = rows.next()? else { break };
        let len = u64::from(row.get::<_, u32>(2)?);
        if len <= left {
            insert.execute(params![row.get::<_, i64>(0)?, row.get::<_, i64>(1)?])?;
            left -= len;
        }
    }
    Ok(())
}

pub(super) fn pack(row: &rusqlite::Row<'_>, column: usize) -> rusqlite::Result<PackToCheck> {
    Ok(PackToCheck {
        id: row.get(column)?,
        hash: PackHash::from_bytes(row.get(column + 1)?),
        len: u64::from(row.get::<_, u32>(column + 2)?),
        recorded_gen: None,
    })
}
