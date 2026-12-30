//! Lose the writer around ordinary commits in WAL and DELETE modes.

use super::{WRITER, admit_writer, checked_rows, interrupt_test, rows, seed, write_rows};
use crate::engine::{lock::CatalogLock, testing::temp_config};
use anyhow::{Result, ensure};
use rusqlite::{Connection, OpenFlags};
use std::{fs, path::Path};

type Rows = Vec<(String, String)>;

fn played_back(dir: &Path) -> Result<Rows> {
    let scratch = temp_config()?;
    let db = scratch.path().join("t.db");
    fs::copy(dir.join("t.db"), &db)?;
    for suffix in ["-wal", "-journal"] {
        let side = dir.join(format!("t.db{suffix}"));
        if side.try_exists()? {
            fs::copy(side, scratch.path().join(format!("t.db{suffix}")))?;
        }
    }
    let conn = Connection::open_with_flags(&db, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
    let integrity: String = conn.query_row("PRAGMA integrity_check", [], |row| row.get(0))?;
    ensure!(integrity == "ok", "Played-back catalog: {integrity}");
    checked_rows(&db)
}

#[tokio::test]
async fn writer_restarts_after_every_wal_stop_of_one_write() -> Result<()> {
    restart_after_stops("wal", false).await
}

#[tokio::test]
async fn writer_restarts_after_every_delete_stop_of_one_write() -> Result<()> {
    restart_after_stops("delete", false).await
}

#[tokio::test]
async fn writer_restarts_after_wal_stops_between_two_writes() -> Result<()> {
    restart_after_stops("wal", true).await
}

#[tokio::test]
async fn writer_restarts_after_delete_stops_between_two_writes() -> Result<()> {
    restart_after_stops("delete", true).await
}

async fn restart_after_stops(mode: &str, two: bool) -> Result<()> {
    let oracle = temp_config()?;
    seed(oracle.path(), mode)?;
    let path = oracle.path().join("t.db");
    let seeded = rows(&path)?;
    let mut conn = Connection::open(&path)?;
    if two {
        conn.execute(
            "UPDATE Config SET value = value || ':once' WHERE name LIKE 'spill-%'",
            [],
        )?;
    }
    let first = rows(&path)?;
    write_rows(&mut conn)?;
    let finished = checked_rows(&path)?;
    assert_ne!(first, finished);

    let stops = if two {
        &["first-commit", "spill", "before-commit", "commit"][..]
    } else {
        &[
            "before-admission",
            "before-write",
            "spill",
            "before-commit",
            "commit",
        ][..]
    };
    for point in stops {
        let home = temp_config()?;
        let dir = home.path();
        let path = dir.join("t.db");
        interrupt_test(WRITER, dir, mode, point, two.then_some("two")).await?;
        if matches!(*point, "spill" | "before-commit") {
            if mode == "delete" {
                assert!(dir.join("t.db-journal").try_exists()?, "{point}");
                assert!(
                    has_spill(&path)?,
                    "{point}: main did not receive spilled pages"
                );
            } else {
                let wal = dir.join("t.db-wal");
                assert!(
                    wal.metadata()?.len() > 32 && has_spill(&wal)?,
                    "{point}: no WAL spill"
                );
            }
        }
        let committed = match *point {
            "before-admission" | "before-write" => &seeded,
            "commit" => &finished,
            _ => &first,
        };
        assert_eq!(
            &played_back(dir)?,
            committed,
            "{mode} {point}: ordinary playback"
        );
        let lock = CatalogLock::try_acquire_existing(dir, "t")?;
        admit_writer(&path, &lock)?;
        assert_eq!(
            &checked_rows(&path)?,
            committed,
            "{mode} {point}: after admission"
        );
        let mut writer = Connection::open(&path)?;
        if *point != "commit" {
            write_rows(&mut writer)?;
        }
        assert_eq!(
            checked_rows(&path)?,
            finished,
            "{mode} {point}: after restart"
        );
    }
    Ok(())
}

fn has_spill(path: &Path) -> Result<bool> {
    Ok(fs::read(path)?.windows(8).any(|bytes| bytes == b":applied"))
}

#[tokio::test]
async fn a_killed_writer_leaves_its_committed_wal_for_the_next_writer() -> Result<()> {
    let home = temp_config()?;
    let dir = home.path();
    interrupt_test(WRITER, dir, "wal", "first-commit", Some("two")).await?;
    let path = dir.join("t.db");
    let main = fs::read(&path)?;
    let wal = fs::read(dir.join("t.db-wal"))?;
    assert!(!main.windows(5).any(|bytes| bytes == b":once"));
    assert!(wal.windows(5).any(|bytes| bytes == b":once"));
    let lock = CatalogLock::try_acquire_existing(dir, "t")?;
    admit_writer(&path, &lock)?;
    let after = checked_rows(&path)?;
    assert!(
        after
            .iter()
            .filter(|(key, _)| key.starts_with("spill-"))
            .all(|(_, value)| value.ends_with(":once"))
    );
    assert!(after.iter().any(|(key, _)| key.starts_with("spill-")));
    assert_eq!(fs::read(&path)?, main);
    assert_eq!(fs::read(dir.join("t.db-wal"))?, wal);
    Ok(())
}
