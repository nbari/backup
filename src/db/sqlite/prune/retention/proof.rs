use anyhow::{Result, anyhow, ensure};
use rusqlite::{Transaction, params};

const ENTRY_INTERVALS: &str = "
    WITH selected AS MATERIALIZED (
        SELECT e.content_id, e.attrs_id, e.first_version,
               coalesce(x.last_version, 9223372036854775807) AS last_version
        FROM mark.LiveEntries AS live
        CROSS JOIN Entries AS e USING (entry_id)
        LEFT JOIN Ends AS x USING (entry_id)
    ), sets AS MATERIALIZED (
        SELECT DISTINCT attrs_id AS set_id FROM selected WHERE attrs_id IS NOT NULL
    ), set_seals AS MATERIALIZED (
        SELECT sets.set_id, max(c.gen) AS gen FROM sets
        CROSS JOIN AttributeContents AS ac USING (set_id)
        CROSS JOIN mark.ContentSeals AS c USING (content_id)
        GROUP BY sets.set_id
    )
    INSERT OR IGNORE INTO mark.Intervals
    SELECT max(coalesce(c.gen, 0), coalesce(a.gen, 0)), e.first_version, e.last_version
    FROM selected AS e LEFT JOIN mark.ContentSeals AS c USING (content_id)
    LEFT JOIN set_seals AS a ON a.set_id = e.attrs_id
    WHERE c.gen IS NOT NULL OR a.gen IS NOT NULL";

const FILL_SEALS: &str = "UPDATE mark.Seals INDEXED BY unfilled_seals SET gen = ?2
    WHERE dest_id = ?1 AND gen IS NULL AND version_id BETWEEN ?3 AND ?4";

pub(super) const SCHEMA: &str = "
    CREATE TABLE mark.Coverage (
        dest_id INTEGER, chunk_id INTEGER, recorded_gen INTEGER,
        PRIMARY KEY (dest_id, chunk_id)
    ) WITHOUT ROWID;
    CREATE TABLE mark.Seals (
        dest_id INTEGER, version_id INTEGER, gen INTEGER,
        PRIMARY KEY (dest_id, version_id)
    ) WITHOUT ROWID;
    CREATE INDEX mark.unfilled_seals ON Seals(dest_id, version_id) WHERE gen IS NULL;
    CREATE TABLE mark.ContentSeals (content_id INTEGER PRIMARY KEY, gen INTEGER);
    CREATE TABLE mark.Partial(dest_id INTEGER,version_id INTEGER,PRIMARY KEY(dest_id,version_id)) WITHOUT ROWID;
    CREATE TABLE mark.Intervals (
        gen INTEGER, first_version INTEGER, last_version INTEGER,
        PRIMARY KEY (gen DESC, first_version, last_version)
    ) WITHOUT ROWID;";

// Use the earliest checked copy that will still count after retirement.
pub(super) const CHUNK_GENERATION: &str = "
    SELECT coalesce((SELECT min(pc.recorded_gen) FROM Encodings AS e
    CROSS JOIN PackEntries AS pe USING (enc_id)
    CROSS JOIN PackCopies AS pc USING (pack_id)
    CROSS JOIN mark.CheckedCopies AS checked
      ON checked.dest_id = pc.dest_id AND checked.pack_id = pc.pack_id
    WHERE e.chunk_id = live.chunk_id AND pc.dest_id = ?1
      AND pc.state IN ('uploaded', 'verified')
      AND NOT EXISTS (
          SELECT 1 FROM mark.Retire AS r
          WHERE r.dest_id = pc.dest_id AND r.pack_id = pc.pack_id
      )), (SELECT 0 FROM mark.Accepted a JOIN LostChunks l USING(chunk_id) WHERE a.dest_id=?1 AND a.chunk_id=live.chunk_id))";

pub(super) fn build(tx: &Transaction<'_>) -> Result<()> {
    let mut destinations = tx.prepare(
        "SELECT dest_id, kind, target, acked_gen FROM DestinationState ORDER BY dest_id",
    )?;
    let mut rows = destinations.query([])?;
    let mut cover = tx.prepare(&format!(
        "INSERT INTO mark.Coverage
         SELECT ?1, live.chunk_id, ({CHUNK_GENERATION}) FROM mark.LiveChunks AS live"
    ))?;
    let mut bounds = tx.prepare(
        "SELECT coalesce(max(recorded_gen), 0), count(*) = count(recorded_gen)
         FROM mark.Coverage WHERE dest_id = ?1",
    )?;
    let needs: i64 = tx.query_row(
        "SELECT coalesce(max(v.needs_gen), 0)
         FROM mark.Kept AS k CROSS JOIN Versions AS v USING (version_id)",
        [],
        |row| row.get(0),
    )?;
    while let Some(row) = rows.next()? {
        let dest = row.get(0)?;
        let acked = publication_credit(row, 3)?;
        cover.execute([dest])?;
        let (copies, covered): (i64, bool) =
            bounds.query_row([dest], |row| Ok((row.get(0)?, row.get(1)?)))?;
        if !covered || copies.max(needs) > acked {
            let kind = super::super::DestinationKind::from_tag(row.get_ref(1)?.as_str()?)
                .ok_or_else(|| anyhow!("Unknown destination kind in the catalog"))?;
            let label = crate::storage::label(kind, dest, row.get_ref(2)?.as_str()?);
            let label = crate::utils::format::escaped_text(&label);
            ensure!(
                covered,
                "The kept versions lack checked pack coverage at {label}. Run verify --deep --repair."
            );
            anyhow::bail!("Retention needs a catalog publication at {label} first.");
        }
        seal_requirements(tx, dest)?;
    }
    Ok(())
}

fn seal_requirements(tx: &Transaction<'_>, dest: i64) -> Result<()> {
    tx.execute("WITH gaps AS MATERIALIZED (
       SELECT DISTINCT m.content_id FROM mark.Coverage c CROSS JOIN ContentMap m USING(chunk_id)
       WHERE c.dest_id=?1 AND c.recorded_gen=0
    ), intervals AS MATERIALIZED (
       SELECT e.first_version,coalesce(x.last_version,9223372036854775807) AS last_version
       FROM gaps g CROSS JOIN EntryContents ec USING(content_id) CROSS JOIN Entries e USING(entry_id)
       LEFT JOIN Ends x USING(entry_id)
    ) INSERT INTO mark.Partial SELECT ?1,k.version_id FROM mark.Kept k WHERE EXISTS(
       SELECT 1 FROM intervals i WHERE k.version_id BETWEEN i.first_version AND i.last_version)",[dest])?;
    let remaining = tx.execute(
        "INSERT INTO mark.Seals (dest_id, version_id) SELECT ?1, version_id FROM mark.Kept k WHERE NOT EXISTS(SELECT 1 FROM mark.Partial p WHERE p.dest_id=?1 AND p.version_id=k.version_id)",
        [dest],
    )?;
    if remaining == 0 {
        return Ok(());
    }
    tx.execute_batch("DELETE FROM mark.ContentSeals; DELETE FROM mark.Intervals;")?;
    tx.execute(
        "INSERT INTO mark.ContentSeals
         SELECT live.content_id, max(c.recorded_gen)
         FROM mark.LiveContents AS live
         JOIN ContentMap AS cc USING (content_id)
         JOIN mark.Coverage AS c USING (chunk_id)
         WHERE c.dest_id = ?1 GROUP BY live.content_id",
        [dest],
    )?;
    tx.execute(ENTRY_INTERVALS, [])?;
    fill_seals(tx, dest, remaining)
}

fn fill_seals(tx: &Transaction<'_>, dest: i64, remaining: usize) -> Result<()> {
    super::super::super::holding::fill_intervals(
        tx,
        "SELECT gen, first_version, last_version
         FROM mark.Intervals WHERE ?1 = ?1 ORDER BY gen DESC, first_version, last_version",
        FILL_SEALS,
        dest,
        remaining,
    )
}

pub(super) fn recheck(tx: &Transaction<'_>) -> Result<()> {
    let mut dests = tx.prepare("SELECT dest_id, acked_gen FROM DestinationState")?;
    let mut rows = dests.query([])?;
    let mut uncovered = tx.prepare(&format!(
        "SELECT EXISTS (
             SELECT 1 FROM mark.LiveChunks AS live
             LEFT JOIN mark.Coverage AS c ON c.dest_id = ?1 AND c.chunk_id = live.chunk_id
             WHERE c.recorded_gen IS NULL OR c.recorded_gen > ?2
                OR c.recorded_gen IS NOT ({CHUNK_GENERATION})
         )"
    ))?;
    while let Some(row) = rows.next()? {
        let dest: i64 = row.get(0)?;
        let acked = publication_credit(row, 1)?;
        ensure!(
            !uncovered.query_row(params![dest, acked], |row| row.get::<_, bool>(0))?,
            "Checked retention coverage changed"
        );
    }
    Ok(())
}

pub(super) fn apply(tx: &Transaction<'_>) -> Result<bool> {
    let cleared=tx.execute("DELETE FROM HeldVersions WHERE (dest_id,version_id) IN (SELECT dest_id,version_id FROM mark.Partial)",[])?;
    Ok(tx.execute(
        "INSERT INTO HeldVersions (version_id, dest_id, seal_gen)
         SELECT s.version_id, s.dest_id, max(v.needs_gen, coalesce(s.gen, 0))
         FROM mark.Seals AS s CROSS JOIN Versions AS v USING (version_id)
         WHERE true
         ON CONFLICT(version_id, dest_id) DO UPDATE SET seal_gen = excluded.seal_gen
         WHERE HeldVersions.seal_gen < excluded.seal_gen",
        [],
    )? != 0
        || cleared != 0)
}

fn publication_credit(row: &rusqlite::Row<'_>, column: usize) -> Result<i64> {
    use anyhow::Context;
    row.get::<_, Option<i64>>(column)?
        .context("Retention requires publication attempt state for every destination")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::sqlite::{SqliteCatalog, tests::vm_steps};
    use rusqlite::StatementStatus::VmStep;

    #[test]
    fn shared_attributes_are_aggregated_before_visiting_entries() -> Result<()> {
        fn steps(size: i64) -> Result<i32> {
            let dir = tempfile::tempdir()?;
            let catalog = SqliteCatalog::initialize(&dir.path().join("catalog.db"))?;
            let conn = catalog.pool.get()?;
            let scratch = tempfile::NamedTempFile::new()?;
            super::super::prepare_mark(&conn, scratch.path())?;
            conn.execute_batch(
                "INSERT INTO Paths VALUES (1, x'2f');
                 INSERT INTO AttributeSets (set_id, hash, data) VALUES (1, zeroblob(32), x'01');",
            )?;
            conn.execute(
                "WITH RECURSIVE ids(id) AS (VALUES (1) UNION ALL SELECT id + 1 FROM ids WHERE id < ?1)
                 INSERT INTO Contents (content_id, form, hash, size, chunks, profile)
                 SELECT id, 2, randomblob(32), 65537, 2, 1 FROM ids",
                [size],
            )?;
            conn.execute_batch(
                "INSERT INTO AttributeContents SELECT 1, content_id - 1, content_id FROM Contents;
                 INSERT INTO mark.ContentSeals SELECT content_id, 7 FROM Contents;
                 INSERT INTO Entries (path_id, name, kind, first_version, mode, uid, gid,
                                      mtime_sec, mtime_nsec, attrs_id, attrs_state)
                 SELECT 1, CAST(content_id AS BLOB), 'dir', 1, 448, 0, 0, 0, 0, 1, 1
                 FROM Contents;
                 INSERT INTO mark.LiveEntries SELECT entry_id, 0 FROM Entries;",
            )?;
            let mut statement = conn.prepare(ENTRY_INTERVALS)?;
            assert_eq!(statement.execute([])?, 1);
            let intervals = conn.query_one(
                "SELECT gen, first_version, last_version FROM mark.Intervals",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )?;
            assert_eq!(intervals, (7_i64, 1_i64, i64::MAX));
            Ok(statement.get_status(VmStep))
        }

        let small = steps(128)?;
        let large = steps(512)?;
        assert!(large < 6 * small, "{small} to {large} VM steps");
        Ok(())
    }

    #[test]
    fn filled_versions_are_skipped_even_with_an_empty_first_version() -> Result<()> {
        fn steps(size: i64) -> Result<u64> {
            let mut conn = rusqlite::Connection::open_in_memory()?;
            conn.execute_batch("ATTACH ':memory:' AS mark;")?;
            conn.execute_batch(SCHEMA)?;
            conn.execute(
                "WITH RECURSIVE ids(id) AS (VALUES (1) UNION ALL SELECT id + 1 FROM ids WHERE id < ?1)
                 INSERT INTO mark.Seals (dest_id, version_id) SELECT 1, id FROM ids",
                [size],
            )?;
            conn.execute_batch(
                "INSERT INTO mark.Intervals
                 SELECT 4, version_id, 9223372036854775807 FROM mark.Seals WHERE version_id > 1;",
            )?;
            let tx = conn.transaction()?;
            let count = vm_steps(&tx, || fill_seals(&tx, 1, usize::try_from(size)?))?;
            let assigned = tx.query_one(
                "SELECT count(*) FROM mark.Seals WHERE version_id > 1 AND gen = 4",
                [],
                |row| row.get::<_, i64>(0),
            )?;
            assert_eq!(assigned, size - 1);
            assert!(tx.query_one(
                "SELECT gen IS NULL FROM mark.Seals WHERE version_id = 1",
                [],
                |row| { row.get::<_, bool>(0) }
            )?);
            Ok(count)
        }

        let small = steps(256)?;
        let large = steps(1024)?;
        assert!(large < 6 * small, "{small} to {large} VM steps");
        Ok(())
    }
}
