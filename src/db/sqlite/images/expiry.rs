use anyhow::Result;
use rusqlite::{Connection, OptionalExtension as _, Transaction, params};

use super::projection::Table;

pub(in crate::db::sqlite) const SCHEMA: &str = "
    CREATE TABLE ImageExpiry (
        table_name TEXT NOT NULL,
        first_id INTEGER NOT NULL,
        second_id INTEGER NOT NULL,
        expired_at INTEGER NOT NULL,
        PRIMARY KEY (table_name, first_id, second_id)
    ) STRICT, WITHOUT ROWID;";

// Prune computes the next live sets before deleting versions or cascading
// Ends. Record only transitions, so a later no-op prune cannot age a row.
pub(in crate::db::sqlite) fn retention(tx: &Transaction<'_>) -> Result<()> {
    let Some(now) = record_time(tx)? else {
        return Ok(());
    };
    for (table, rows) in REMOVED {
        record(tx, table, rows, now, 0)?;
    }
    Ok(())
}

const REMOVED: &[(&str, &str)] = &[
    (
        "Entries",
        "SELECT entry_id,0 FROM main.LiveEntries
      WHERE entry_id NOT IN (SELECT entry_id FROM mark.LiveEntries)",
    ),
    (
        "Ends",
        "SELECT last_version,entry_id FROM main.Ends
      WHERE entry_id IN (SELECT entry_id FROM main.LiveEntries)
        AND entry_id NOT IN (SELECT entry_id FROM mark.LiveEntries)",
    ),
    (
        "Paths",
        "SELECT path_id,0 FROM (
          SELECT e.path_id FROM main.LiveEntries CROSS JOIN main.Entries e USING(entry_id)
          EXCEPT
          SELECT e.path_id FROM mark.LiveEntries CROSS JOIN main.Entries e USING(entry_id)
        )",
    ),
    (
        "Contents",
        "SELECT content_id,0 FROM main.LiveContents
      WHERE content_id NOT IN (SELECT content_id FROM mark.LiveContents)",
    ),
    (
        "ContentChunks",
        "SELECT content_id,seq FROM main.LiveContents
      CROSS JOIN main.ContentChunks USING(content_id)
      WHERE content_id NOT IN (SELECT content_id FROM mark.LiveContents)",
    ),
    (
        "Chunks",
        "SELECT chunk_id,0 FROM main.LiveChunks
      WHERE chunk_id NOT IN (SELECT chunk_id FROM mark.LiveChunks)",
    ),
];

pub(in crate::db::sqlite) fn pack_removed(tx: &Transaction<'_>, pack_id: i64) -> Result<()> {
    let Some(now) = record_time(tx)? else {
        return Ok(());
    };
    record(
        tx,
        "PackEntries",
        "SELECT pack_id,offset FROM main.PackEntries WHERE pack_id=?3",
        now,
        pack_id,
    )?;
    record(
        tx,
        "Encodings",
        "SELECT p.enc_id,0 FROM main.PackEntries p WHERE p.pack_id=?3
        AND NOT EXISTS (SELECT 1 FROM main.PackEntries other
          WHERE other.enc_id=p.enc_id AND other.pack_id<>?3)",
        now,
        pack_id,
    )
}

fn record_time(db: &Connection) -> Result<Option<i64>> {
    Ok(db
        .query_row(
            "SELECT unixepoch() FROM main.ImageMark WHERE checked_at IS NOT NULL",
            [],
            |r| r.get(0),
        )
        .optional()?)
}

fn record(db: &Connection, table: &str, rows: &str, now: i64, key: i64) -> Result<()> {
    db.prepare_cached(&format!(
        "INSERT INTO main.ImageExpiry SELECT ?1,ids.*,?2 FROM ({rows}) ids WHERE ?3 IS NOT NULL
         ON CONFLICT(table_name,first_id,second_id) DO UPDATE SET expired_at=excluded.expired_at",
    ))?
    .execute(params![table, now, key])?;
    Ok(())
}

pub(super) fn prepare(db: &Connection) -> Result<()> {
    db.execute_batch(
        "CREATE TEMP TABLE IF NOT EXISTS CheckedExpiry(
           table_name TEXT NOT NULL,first_id INTEGER NOT NULL,second_id INTEGER NOT NULL,
           expired_at INTEGER NOT NULL,PRIMARY KEY(table_name,first_id,second_id)
         ) WITHOUT ROWID;
         DELETE FROM temp.CheckedExpiry;",
    )?;
    Ok(())
}

// Consult expiry evidence only for rows that the reader independently
// found expired and outside mandatory coverage.
pub(super) fn oldest(
    db: &Connection,
    read: &Connection,
    table: &Table,
    alias: &str,
    now: i64,
) -> Result<Option<i64>> {
    let mut query = read.prepare(&table.expired_keys(alias))?;
    let mut rows = query.query([])?;
    let mut lookup = db.prepare_cached(
        "SELECT expired_at FROM main.ImageExpiry WHERE table_name=? AND first_id=? AND second_id=?",
    )?;
    let mut store = db.prepare_cached("INSERT INTO temp.CheckedExpiry VALUES (?,?,?,?)")?;
    let mut oldest: Option<i64> = None;
    while let Some(row) = rows.next()? {
        let id: i64 = row.get(0)?;
        let second: i64 = row.get(1)?;
        let time = lookup
            .query_row(params![table.name, id, second], |r| r.get(0))
            .optional()?
            .unwrap_or(now)
            .min(now);
        store.execute(params![table.name, id, second, time])?;
        oldest = Some(oldest.map_or(time, |old| old.min(time)));
    }
    Ok(oldest)
}

pub(super) fn retain(db: &Connection) -> Result<()> {
    db.execute_batch(
        "DELETE FROM main.ImageExpiry AS old WHERE NOT EXISTS (
           SELECT 1 FROM temp.CheckedExpiry AS kept WHERE kept.table_name=old.table_name
             AND kept.first_id=old.first_id AND kept.second_id=old.second_id
         );
         INSERT INTO main.ImageExpiry SELECT * FROM temp.CheckedExpiry WHERE true
         ON CONFLICT(table_name,first_id,second_id) DO UPDATE SET expired_at=excluded.expired_at
         WHERE ImageExpiry.expired_at <> excluded.expired_at;",
    )?;
    Ok(())
}

#[test]
fn path_expiry_visits_entries_once_per_live_set() -> Result<()> {
    use anyhow::Context as _;
    use rusqlite::StatementStatus::VmStep;

    let db = Connection::open_in_memory()?;
    db.execute_batch(
        "ATTACH ':memory:' AS mark;
         CREATE TABLE main.LiveEntries(entry_id INTEGER PRIMARY KEY);
         CREATE TABLE mark.LiveEntries(entry_id INTEGER PRIMARY KEY);
         CREATE TABLE main.Entries(entry_id INTEGER PRIMARY KEY,path_id INTEGER,name TEXT,first_version INTEGER);
         CREATE INDEX entries_path ON Entries(path_id,name,first_version);
         WITH RECURSIVE ids(id) AS (VALUES(1) UNION ALL SELECT id+1 FROM ids WHERE id<1024)
         INSERT INTO Entries SELECT id,1,printf('%04d',id),1 FROM ids;
         INSERT INTO Entries VALUES (1025,2,'a',1),(1026,2,'b',1);
         INSERT INTO main.LiveEntries SELECT entry_id FROM Entries;
         INSERT INTO mark.LiveEntries VALUES(1026);",
    )?;
    let (_, sql) = REMOVED
        .iter()
        .find(|(table, _)| *table == "Paths")
        .context("Missing path expiry query")?;
    let mut query = db.prepare(sql)?;
    let expired = query
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<rusqlite::Result<Vec<(i64, i64)>>>()?;
    assert_eq!(expired, [(1, 0)]);
    let steps = query.get_status(VmStep);
    assert!(steps < 30_000, "Path expiry used {steps} VM steps");
    Ok(())
}
