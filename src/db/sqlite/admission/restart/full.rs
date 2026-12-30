//! Run out of catalog pages without filling the host, then retry the write.

use super::{admit_writer, checked_rows, refusal, seed};
use crate::engine::{lock::CatalogLock, testing::temp_config};
use anyhow::{Result, ensure};
use rusqlite::{Connection, ErrorCode, TransactionBehavior};

fn write(conn: &mut Connection, batch: usize, full: bool) -> Result<()> {
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    tx.execute(
        "UPDATE Config SET value = value || ?1 WHERE name LIKE 'spill-%'",
        [format!(":grown-{batch}")],
    )?;
    if full {
        let pages: i64 = tx.query_row("PRAGMA main.page_count", [], |row| row.get(0))?;
        let limit: i64 = tx.query_row(
            &format!("PRAGMA main.max_page_count = {pages}"),
            [],
            |row| row.get(0),
        )?;
        ensure!(limit == pages, "Page limit {limit}, expected {pages}");
    }
    let grown = tx.execute(
        "WITH RECURSIVE n(i) AS (VALUES(1) UNION ALL SELECT i + 1 FROM n WHERE i < 16)
         INSERT INTO Config SELECT ?1 || '-' || i, hex(zeroblob(4096)) FROM n",
        [format!("grown-{batch}")],
    );
    if grown.is_err() {
        assert!(!tx.is_autocommit(), "The transaction still owes a rollback");
    }
    grown?;
    Ok(tx.commit()?)
}

#[test]
fn catalog_write_out_of_pages_rolls_back_and_retries() -> Result<()> {
    for mode in ["wal", "delete"] {
        let expected = temp_config()?;
        seed(expected.path(), mode)?;
        let expected_path = expected.path().join("t.db");
        let mut oracle = Connection::open(&expected_path)?;
        let mut checked = vec![checked_rows(&expected_path)?];
        for batch in 0..2 {
            write(&mut oracle, batch, false)?;
            checked.push(checked_rows(&expected_path)?);
        }
        let [seeded, first, finished] = checked.as_slice() else {
            anyhow::bail!("Missing expected writes");
        };
        for (full, committed) in [seeded, first].into_iter().enumerate() {
            let home = temp_config()?;
            let dir = home.path();
            seed(dir, mode)?;
            let path = dir.join("t.db");
            let lock = CatalogLock::try_acquire(dir, "t")?;
            admit_writer(&path, &lock)?;
            let mut conn = Connection::open(&path)?;
            for batch in 0..full {
                write(&mut conn, batch, false)?;
            }
            let err = refusal(write(&mut conn, full, true))?;
            assert!(
                matches!(err.downcast_ref::<rusqlite::Error>(),
                    Some(rusqlite::Error::SqliteFailure(failure, _)) if failure.code == ErrorCode::DiskFull),
                "{mode}: {err:#}"
            );
            drop(conn);
            assert!(!dir.join("t.db-journal").try_exists()?, "{mode}");
            assert_eq!(&checked_rows(&path)?, committed, "{mode} {full}");
            admit_writer(&path, &lock)?;
            let mut conn = Connection::open(&path)?;
            for batch in full..2 {
                write(&mut conn, batch, false)?;
            }
            assert_eq!(&checked_rows(&path)?, finished, "{mode} {full}");
        }
    }
    Ok(())
}
