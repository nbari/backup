//! Identify uncounted packs left by recovery and retire their known copies.

use super::RetentionMark;
use crate::db::sqlite::check::pages;
use anyhow::Result;
use rusqlite::{Connection, Transaction, params};

pub(super) const SCHEMA: &str = "
    CREATE TABLE mark.OrphanDeletePins (hash BLOB PRIMARY KEY) WITHOUT ROWID;
    CREATE TABLE mark.Orphans (pack_id INTEGER PRIMARY KEY);
    CREATE TABLE mark.Unresolved (pack_id INTEGER PRIMARY KEY);
    CREATE TABLE mark.Damaged (dest_id INTEGER, pack_id INTEGER, PRIMARY KEY(dest_id,pack_id)) WITHOUT ROWID;
    CREATE TABLE mark.OrphanObjects (
        pack_id INTEGER, dest_id INTEGER, PRIMARY KEY (pack_id, dest_id)
    ) WITHOUT ROWID;
    CREATE TABLE mark.OrphansWithoutSurvivors (pack_id INTEGER PRIMARY KEY);";

const HAS_ORPHANS: &str = "SELECT EXISTS (SELECT 1 FROM Packs WHERE orphaned = 1)";

// A settled receipt for a deleted copy must not prevent a later prune from
// looking for the same pack elsewhere. Keep every outstanding delete pinned.
const PIN_DELETES: &str = "INSERT OR IGNORE INTO OrphanDeletePins
    SELECT i.hash FROM DeleteIntents AS i WHERE i.active = 1 AND i.kind = 'pack'
      AND (i.state != 'settled' OR NOT EXISTS (
          SELECT 1 FROM Packs AS p CROSS JOIN Destinations AS d
          CROSS JOIN PackCopies AS pc USING (pack_id, dest_id)
          WHERE p.hash = i.hash AND d.ident = i.ident AND pc.state = 'deleted'
      ))";

const CANDIDATES: &str = "INSERT INTO Orphans
    SELECT p.pack_id FROM Packs AS p WHERE p.orphaned = 1
      AND NOT EXISTS (SELECT 1 FROM PackCopies AS pc
          WHERE pc.pack_id = p.pack_id AND pc.state != 'deleted')
      AND NOT EXISTS (SELECT 1 FROM PackEntries AS pe CROSS JOIN Encodings AS e USING(enc_id) CROSS JOIN LostChunks AS l USING(chunk_id) WHERE pe.pack_id=p.pack_id)
      AND NOT EXISTS (SELECT 1 FROM WriteIntents AS w WHERE w.pack_id = p.pack_id)
      AND NOT EXISTS (SELECT 1 FROM OrphanDeletePins AS pin WHERE pin.hash = p.hash)";

pub(in crate::db::sqlite::prune) const CANDIDATE_COUNT: &str = "SELECT count(*) FROM mark.Orphans";

const FIND_OBJECTS: &str = "INSERT INTO mark.OrphanObjects
    SELECT o.pack_id, ?3 FROM mark.Orphans AS o
    CROSS JOIN Packs AS p USING (pack_id)
    CROSS JOIN mark.Inventory AS i ON i.hash = p.hash AND i.len = p.len
    WHERE o.pack_id BETWEEN ?1 AND ?2";

const FIND_MISSING_SURVIVORS: &str = "INSERT OR IGNORE INTO mark.OrphansWithoutSurvivors
    SELECT o.pack_id FROM mark.OrphanObjects AS o
    WHERE o.pack_id BETWEEN ?1 AND ?2 AND EXISTS (
        SELECT 1 FROM PackEntries AS pe
        CROSS JOIN Encodings AS e USING (enc_id)
        CROSS JOIN mark.LiveChunks AS live USING (chunk_id)
        WHERE pe.pack_id = o.pack_id AND NOT EXISTS (
            SELECT 1 FROM Encodings AS other
            CROSS JOIN PackEntries AS mapped USING (enc_id)
            CROSS JOIN PackCopies AS pc USING (pack_id)
            WHERE other.chunk_id = live.chunk_id AND pc.dest_id = o.dest_id
              AND pc.state IN ('uploaded', 'verified')
        )
    )";

const LEFT_ORPHANS: &str = "SELECT
    (SELECT count(*) FROM mark.OrphansWithoutSurvivors),
    (SELECT count(*) FROM mark.Orphans AS o WHERE NOT EXISTS (
        SELECT 1 FROM mark.OrphanObjects AS found WHERE found.pack_id = o.pack_id
    ))";

pub(in crate::db::sqlite::prune) const HAS_RETIREMENTS: &str = "SELECT EXISTS (
    SELECT 1 FROM mark.OrphanObjects AS o WHERE NOT EXISTS (
        SELECT 1 FROM mark.OrphansWithoutSurvivors AS missing WHERE missing.pack_id = o.pack_id
    )
)";

const RETIRING_OBJECTS: &str = "SELECT o.pack_id, o.dest_id FROM mark.OrphanObjects AS o
    WHERE o.pack_id BETWEEN ?1 AND ?2 AND NOT EXISTS (
        SELECT 1 FROM mark.OrphansWithoutSurvivors AS missing WHERE missing.pack_id = o.pack_id
    )
    ORDER BY o.pack_id, o.dest_id";

const RETIRE: &str = "INSERT INTO PackCopies (pack_id, dest_id, state, recorded_gen, retired_gen)
    VALUES (?1, ?2, 'retiring', ?3, ?3)
    ON CONFLICT (pack_id, dest_id) DO UPDATE SET state = excluded.state,
        recorded_gen = excluded.recorded_gen, retired_gen = excluded.retired_gen,
        uploaded_at = NULL, verified_at = NULL
    WHERE PackCopies.state = 'deleted'";

const CLEAR_ORPHAN: &str = "UPDATE Packs SET orphaned = 0 WHERE pack_id = ?1
    AND NOT EXISTS(SELECT 1 FROM mark.Unresolved WHERE pack_id=?1)";

#[derive(Clone, Debug, Default, serde::Serialize)]
pub(crate) struct OrphanSummary {
    #[serde(skip)]
    pub(crate) conflicts: Vec<String>,
    #[serde(skip)]
    pub(crate) more: usize,
    pub(crate) without_survivors: u64,
    pub(crate) unidentified: u64,
}

pub(in crate::db::sqlite::prune) fn candidates(tx: &Transaction<'_>) -> Result<()> {
    if tx.query_row(HAS_ORPHANS, [], |row| row.get::<_, bool>(0))? {
        tx.execute(PIN_DELETES, [])?;
        tx.execute(CANDIDATES, [])?;
    }
    Ok(())
}

impl RetentionMark {
    pub(crate) fn unlisted_siblings(
        &self,
        dest: i64,
        after: i64,
    ) -> Result<Vec<crate::db::sqlite::PackToCheck>> {
        let mut q=self.conn.prepare_cached("SELECT o.pack_id,p.hash,p.len FROM mark.Orphans o
            JOIN Packs p USING(pack_id) WHERE o.pack_id>?2
            AND EXISTS(SELECT 1 FROM mark.OrphanObjects a WHERE a.pack_id=o.pack_id)
            AND NOT EXISTS(SELECT 1 FROM mark.OrphanObjects a WHERE a.pack_id=o.pack_id AND a.dest_id=?1)
            AND NOT EXISTS(SELECT 1 FROM mark.Unresolved u WHERE u.pack_id=o.pack_id)
            ORDER BY o.pack_id LIMIT 128")?;
        Ok(
            q.query_map(params![dest, after], |r| super::repack::pack(r, 0))?
                .collect::<rusqlite::Result<_>>()?,
        )
    }

    pub(crate) fn keep_orphan(&self, id: i64) -> Result<()> {
        self.conn
            .execute("INSERT OR IGNORE INTO mark.Unresolved VALUES(?)", [id])?;
        Ok(())
    }

    pub(crate) fn targets(
        &self,
        dest: i64,
        after: i64,
    ) -> Result<Vec<(crate::db::sqlite::PackToCheck, bool)>> {
        let mut q = self.conn.prepare_cached(
            "WITH targets AS (
            SELECT pack_id FROM mark.Retire WHERE dest_id=?1 AND pack_id>?2
            UNION ALL SELECT pack_id FROM mark.OrphanObjects o WHERE dest_id=?1 AND pack_id>?2
              AND NOT EXISTS(SELECT 1 FROM mark.OrphansWithoutSurvivors m WHERE m.pack_id=o.pack_id)
            ORDER BY pack_id LIMIT 128)
            SELECT p.pack_id,p.hash,p.len,EXISTS(SELECT 1 FROM mark.CheckedCopies c
                WHERE c.dest_id=?1 AND c.pack_id=p.pack_id)
            FROM targets t CROSS JOIN Packs p USING(pack_id) ORDER BY p.pack_id",
        )?;
        Ok(q.query_map(params![dest, after], |r| {
            Ok((super::repack::pack(r, 0)?, r.get(3)?))
        })?
        .collect::<rusqlite::Result<_>>()?)
    }

    pub(crate) fn defer_target(&self, dest: i64, pack: i64) -> Result<()> {
        self.keep_orphan(pack)?;
        self.conn.execute(
            "DELETE FROM mark.OrphanObjects WHERE dest_id=? AND pack_id=?",
            params![dest, pack],
        )?;
        self.conn.execute(
            "DELETE FROM mark.Retire WHERE dest_id=? AND pack_id=?",
            params![dest, pack],
        )?;
        Ok(())
    }

    pub(crate) fn exclude_target(&self, dest: i64, pack: i64) -> Result<()> {
        let tx = self.conn.unchecked_transaction()?;
        tx.execute("INSERT OR IGNORE INTO mark.Unresolved VALUES(?)", [pack])?;
        tx.execute(
            "DELETE FROM mark.OrphanObjects WHERE dest_id=? AND pack_id=?",
            params![dest, pack],
        )?;
        if tx.execute(
            "DELETE FROM mark.Retire WHERE dest_id=? AND pack_id=?",
            params![dest, pack],
        )? != 0
        {
            tx.execute(
                "DELETE FROM mark.CheckedCopies WHERE dest_id=? AND pack_id=?",
                params![dest, pack],
            )?;
            tx.execute("INSERT INTO mark.Damaged VALUES(?,?)", params![dest, pack])?;
        }
        tx.commit()?;
        Ok(())
    }

    pub(crate) fn identify_orphan_objects(&self, dest: i64) -> Result<()> {
        identify_objects(&self.conn, dest)
    }

    pub(crate) fn check_orphan_survivors(&self) -> Result<OrphanSummary> {
        // Keep the whole orphan map available to repair if any identified
        // copy is still needed. Settling its last retirement removes the map.
        // The mark's own proof already refuses to commit while a live chunk
        // lacks a counted copy at a destination: this is a second guard, and
        // it gives the summary its count.
        orphan_summary(&self.conn)
    }
}

pub(in crate::db::sqlite::prune) fn candidate_count(conn: &Connection) -> Result<u64> {
    Ok(u64::try_from(conn.query_row(
        CANDIDATE_COUNT,
        [],
        |r| r.get::<_, i64>(0),
    )?)?)
}

pub(in crate::db::sqlite::prune) fn identify_objects(conn: &Connection, dest: i64) -> Result<()> {
    // Only the inventory identifies orphan names. This records no holding.
    conn.execute("DELETE FROM mark.OrphanObjects WHERE dest_id = ?1", [dest])?;
    orphan_pages(conn, |first, last| {
        conn.execute(
            "INSERT OR IGNORE INTO mark.Unresolved
            SELECT o.pack_id FROM mark.Orphans o CROSS JOIN Packs p USING(pack_id)
            CROSS JOIN mark.Inventory i USING(hash)
            WHERE o.pack_id BETWEEN ?1 AND ?2 AND i.len IS NOT p.len",
            params![first, last],
        )?;
        conn.prepare_cached(FIND_OBJECTS)?
            .execute(params![first, last, dest])?;
        Ok(())
    })
}

pub(in crate::db::sqlite::prune) fn orphan_summary(conn: &Connection) -> Result<OrphanSummary> {
    conn.execute("DELETE FROM mark.OrphansWithoutSurvivors", [])?;
    orphan_pages(conn, |first, last| {
        conn.prepare_cached(FIND_MISSING_SURVIVORS)?
            .execute(params![first, last])?;
        Ok(())
    })?;
    let (without_survivors, unidentified): (i64, i64) =
        conn.query_row(LEFT_ORPHANS, [], |row| Ok((row.get(0)?, row.get(1)?)))?;
    Ok(OrphanSummary {
        without_survivors: u64::try_from(without_survivors)?,
        unidentified: u64::try_from(unidentified)?,
        ..Default::default()
    })
}

pub(super) fn retire(tx: &Transaction<'_>, generation: i64) -> Result<()> {
    let mut objects = tx.prepare_cached(RETIRING_OBJECTS)?;
    let mut insert = tx.prepare_cached(RETIRE)?;
    let mut clear = tx.prepare_cached(CLEAR_ORPHAN)?;
    orphan_pages(tx, |first, last| {
        let mut rows = objects.query(params![first, last])?;
        let mut previous = None;
        while let Some(row) = rows.next()? {
            let pack = row.get::<_, i64>(0)?;
            let dest = row.get::<_, i64>(1)?;
            let changed = insert.execute(params![pack, dest, generation])?;
            anyhow::ensure!(
                changed == 1,
                "Orphan pack {pack} already has a copy at destination {dest}"
            );
            if previous != Some(pack) {
                clear.execute([pack])?;
                previous = Some(pack);
            }
        }
        Ok(())
    })
}

fn orphan_pages(conn: &Connection, visit: impl FnMut(i64, i64) -> Result<()>) -> Result<()> {
    pages(conn, "mark.Orphans", "pack_id", visit)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::sqlite::{RepackLimits, SqliteCatalog, assert_indexed_queries};

    #[test]
    fn prune_orphan_mark_uses_indexed_scratch() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let catalog = SqliteCatalog::initialize(&temp.path().join("t.db"))?;
        let file = tempfile::NamedTempFile::new_in(temp.path())?;
        let conn = Connection::open(catalog.db_path())?;
        super::super::prepare_mark(&conn, file.path())?;
        super::super::plan_repack(&conn, &RepackLimits::default())?;
        assert_indexed_queries(
            &conn,
            [
                HAS_ORPHANS,
                PIN_DELETES,
                CANDIDATES,
                CANDIDATE_COUNT,
                FIND_OBJECTS,
                FIND_MISSING_SURVIVORS,
                LEFT_ORPHANS,
                HAS_RETIREMENTS,
                RETIRING_OBJECTS,
                CLEAR_ORPHAN,
            ]
            .map(|sql| (sql, sql)),
        )?;
        // PackCopies' state CHECK builds a lookup of four string literals.
        // The statement itself writes exactly one row by its primary key.
        assert_indexed_queries(&conn, [("retire one orphan copy", RETIRE, true)])
    }
}
