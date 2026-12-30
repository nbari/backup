use anyhow::{Result, anyhow, ensure};
use rusqlite::{Transaction, params};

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
    CREATE TABLE mark.Intervals (
        gen INTEGER, first_version INTEGER, last_version INTEGER,
        PRIMARY KEY (gen DESC, first_version, last_version)
    ) WITHOUT ROWID;";

// Use the earliest checked copy that will still count after retirement.
pub(super) const CHUNK_GENERATION: &str = "
    SELECT min(pc.recorded_gen) FROM Encodings AS e
    CROSS JOIN PackEntries AS pe USING (enc_id)
    CROSS JOIN PackCopies AS pc USING (pack_id)
    CROSS JOIN mark.CheckedCopies AS checked
      ON checked.dest_id = pc.dest_id AND checked.pack_id = pc.pack_id
    WHERE e.chunk_id = live.chunk_id AND pc.dest_id = ?1
      AND pc.state IN ('uploaded', 'verified')
      AND NOT EXISTS (
          SELECT 1 FROM mark.Retire AS r
          WHERE r.dest_id = pc.dest_id AND r.pack_id = pc.pack_id
      )";

pub(super) fn build(tx: &Transaction<'_>) -> Result<()> {
    let mut destinations =
        tx.prepare("SELECT dest_id, kind, target, acked_gen FROM Destinations ORDER BY dest_id")?;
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
        let acked: i64 = row.get(3)?;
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
    let mut remaining = tx.execute(
        "INSERT INTO mark.Seals (dest_id, version_id) SELECT ?1, version_id FROM mark.Kept",
        [dest],
    )?;
    if remaining == 0 {
        return Ok(());
    }
    tx.execute_batch("DELETE FROM mark.ContentSeals; DELETE FROM mark.Intervals;")?;
    tx.execute(
        "INSERT INTO mark.ContentSeals
         SELECT live.content_id, (
             SELECT max(c.recorded_gen) FROM ContentChunks AS cc
             CROSS JOIN mark.Coverage AS c USING (chunk_id)
             WHERE cc.content_id = live.content_id AND c.dest_id = ?1
         )
         FROM mark.LiveContents AS live",
        [dest],
    )?;
    tx.execute(
        "INSERT OR IGNORE INTO mark.Intervals
         SELECT c.gen, e.first_version, coalesce(x.last_version, 9223372036854775807)
         FROM mark.LiveEntries AS live
         CROSS JOIN Entries AS e USING (entry_id)
         CROSS JOIN mark.ContentSeals AS c USING (content_id)
         LEFT JOIN Ends AS x USING (entry_id) WHERE c.gen IS NOT NULL",
        [],
    )?;
    // Share identical intervals across files. Visit the highest requirements
    // first so the partial index lets each later range skip filled versions.
    let mut stmt = tx.prepare(
        "SELECT gen, first_version, last_version
         FROM mark.Intervals ORDER BY gen DESC, first_version, last_version",
    )?;
    let mut rows = stmt.query([])?;
    let mut fill = tx.prepare(
        "UPDATE mark.Seals SET gen = ?2
         WHERE dest_id = ?1 AND gen IS NULL AND version_id BETWEEN ?3 AND ?4",
    )?;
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

pub(super) fn recheck(tx: &Transaction<'_>) -> Result<()> {
    let mut dests = tx.prepare("SELECT dest_id, acked_gen FROM Destinations")?;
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
        let acked: i64 = row.get(1)?;
        ensure!(
            !uncovered.query_row(params![dest, acked], |row| row.get::<_, bool>(0))?,
            "Checked retention coverage changed"
        );
    }
    Ok(())
}

pub(super) fn apply(tx: &Transaction<'_>) -> Result<bool> {
    Ok(tx.execute(
        "INSERT INTO HeldVersions (version_id, dest_id, seal_gen)
         SELECT s.version_id, s.dest_id, max(v.needs_gen, coalesce(s.gen, 0))
         FROM mark.Seals AS s CROSS JOIN Versions AS v USING (version_id)
         WHERE true
         ON CONFLICT(version_id, dest_id) DO UPDATE SET seal_gen = excluded.seal_gen
         WHERE HeldVersions.seal_gen < excluded.seal_gen",
        [],
    )? != 0)
}
