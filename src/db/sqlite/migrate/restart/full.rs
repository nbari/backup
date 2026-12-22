//! Run out of space in a step and in the copy, never filling the host, then
//! retry through the ordinary writer once there is room again.
use super::{
    RELEASE, STEP, enter, entered,
    stops::{CHAIN, Oracle, check_copy, contains, copies, played_back, prepare},
    writer,
};
use crate::{
    db::sqlite::{
        CATALOG_FORMAT, format_number,
        migrate::{
            CURRENT_SCHEMA, Formats, Migration, bring_forward, copy, test_formats, tests::refusal,
        },
    },
    engine::{lock::CatalogLock, testing::temp_config},
};
use anyhow::{Result, ensure};
use rusqlite::{ErrorCode, Transaction};
use std::{cell::Cell, fs, os::unix::fs::MetadataExt as _};

thread_local! {
    /// The format whose step finds its connection limited to the pages it has.
    static FULL_AT: Cell<Option<i64>> = const { Cell::new(None) };
    /// Whether the transaction was still open when the step ran out of pages.
    static LEFT_OPEN: Cell<Option<bool>> = const { Cell::new(None) };
}

/// Two steps that each append to existing rows, then add rows that need new pages.
const GROWING: Formats = Formats {
    oldest: CATALOG_FORMAT - 2,
    current: CATALOG_FORMAT,
    schemas: &[CURRENT_SCHEMA; 3],
    steps: &[GROW, GROW],
};
const GROW: Migration = Migration {
    release: RELEASE,
    apply: |tx, _| {
        enter(tx)?;
        grow(tx)
    },
};

fn grow(tx: &Transaction<'_>) -> Result<()> {
    let to = format_number(tx)? + 1;
    tx.execute(
        "UPDATE Config SET value = value || ?1 WHERE name LIKE 'spill-%'",
        [format!(":grown-{to}")],
    )?;
    if FULL_AT.get() == Some(to) {
        // The migration's own connection, limited to the pages it already has.
        let pages: i64 = tx.query_row(copy::PAGE_COUNT, [], |row| row.get(0))?;
        let limit: i64 = tx.query_row(
            &format!("PRAGMA main.max_page_count = {pages}"),
            [],
            |row| row.get(0),
        )?;
        ensure!(limit == pages, "Page limit {limit}, not {pages}");
    }
    // Several rows under a key that may conflict: SQLite undoes only this
    // statement when it runs out of pages, so the step's transaction, with
    // the rows it appended to, is still open for the runner to roll back.
    let grown = tx.execute(
        "WITH RECURSIVE n(i) AS (VALUES(1) UNION ALL SELECT i + 1 FROM n WHERE i < 16)
         INSERT INTO Config SELECT ?1 || '-' || i, hex(zeroblob(4096)) FROM n",
        [format!("grown-{to}")],
    );
    if grown.is_err() {
        LEFT_OPEN.set(Some(!tx.is_autocommit()));
    }
    grown?;
    Ok(())
}

fn disk_full(err: &anyhow::Error) -> bool {
    err.chain().any(|cause| {
        matches!(
            cause.downcast_ref::<rusqlite::Error>(),
            Some(rusqlite::Error::SqliteFailure(failure, _)) if failure.code == ErrorCode::DiskFull
        )
    })
}

#[test]
fn migration_step_out_of_pages_rolls_back_and_retries() -> Result<()> {
    for mode in ["wal", "delete"] {
        let oracle = Oracle::new(mode, GROWING)?;
        let grown = format!(":grown-{}:grown-{}\"", GROWING.oldest + 1, GROWING.current);
        assert!(contains(&oracle.expected, grown.as_bytes()));
        for full in GROWING.oldest + 1..=GROWING.current {
            let committed = full - 1;
            let home = temp_config()?;
            let dir = home.path();
            prepare(dir, mode, GROWING)?;
            let path = dir.join("t.db");
            {
                let _formats = test_formats(GROWING);
                let lock = CatalogLock::try_acquire_existing(dir, "t")?;
                FULL_AT.set(Some(full));
                let result = bring_forward(&path, &lock);
                FULL_AT.set(None);
                let err = refusal(result)?;
                assert!(disk_full(&err), "{mode} {full}: {err:#}");
                assert_eq!(LEFT_OPEN.take(), Some(true), "{mode} {full}");
                assert!(
                    format!("{err:#}").contains(&format!(
                        "Migration from format {committed} to {full} failed"
                    )),
                    "{err:#}"
                );
            }
            // The step that failed left nothing; a step before it stays committed once.
            assert!(!dir.join("t.db-journal").try_exists()?, "{mode} {full}");
            let (format, listing) = played_back(dir, GROWING)?;
            assert_eq!(format, committed, "{mode} {full}");
            assert!(
                listing == oracle.rows_at(committed)?,
                "{mode} {full}: rows differ from format {committed}"
            );
            // The copy published before the failure is checked and kept as it is.
            let copy = dir.join(format!("t.db.format-{}", GROWING.oldest));
            assert!(copy.try_exists()?, "{mode} {full}: published copy lost");
            check_copy(dir, GROWING.oldest, oracle.rows_at(GROWING.oldest)?)?;
            let held = fs::File::open(&copy)?;
            let identity = (held.metadata()?.dev(), held.metadata()?.ino());
            let saved = fs::read(&copy)?;
            let _formats = test_formats(GROWING);
            entered();
            assert!(
                writer(dir)? == oracle.expected,
                "{mode} {full}: retry differs"
            );
            assert_eq!(
                entered(),
                (full..=GROWING.current).collect::<Vec<_>>(),
                "{mode} {full}: steps entered by the retry"
            );
            let now = fs::symlink_metadata(&copy)?;
            assert_eq!(
                (now.dev(), now.ino()),
                identity,
                "{mode} {full}: copy replaced"
            );
            assert_ne!(held.metadata()?.nlink(), 0);
            assert!(fs::read(&copy)? == saved, "{mode} {full}: copy changed");
            check_copy(dir, GROWING.oldest, oracle.rows_at(GROWING.oldest)?)?;
            if committed > GROWING.oldest {
                check_copy(dir, committed, oracle.rows_at(committed)?)?;
            }
        }
    }
    Ok(())
}

#[test]
fn migration_copy_out_of_space_publishes_nothing_and_retries() -> Result<()> {
    for mode in ["wal", "delete"] {
        let oracle = Oracle::new(mode, STEP)?;
        let home = temp_config()?;
        let dir = home.path();
        prepare(dir, mode, STEP)?;
        let path = dir.join("t.db");
        let seeded = fs::read(&path)?;
        let page = match seeded.get(16..18) {
            Some(&[1, 0]) => 65536,
            Some(&[high, low]) => usize::from(u16::from_be_bytes([high, low])),
            _ => anyhow::bail!("No database header"),
        };
        let pages = u32::try_from(seeded.len() / page)?;
        // Room for the first batch of 1,024 pages, not for the whole copy.
        let room = 1024 + (pages - 1024) / 2;
        ensure!(room < pages, "{pages} pages fit in {room}");
        {
            let _formats = test_formats(STEP);
            let lock = CatalogLock::try_acquire_existing(dir, "t")?;
            copy::COPY_PAGES.set(Some(room));
            let result = bring_forward(&path, &lock);
            copy::COPY_PAGES.set(None);
            let err = refusal(result)?;
            assert!(disk_full(&err), "{mode}: {err:#}");
            assert!(
                format!("{err:#}").contains(&format!(
                    "Cannot keep a copy of catalog format {}",
                    STEP.oldest
                )),
                "{err:#}"
            );
        }
        // No copy, partial or private, and the catalog as it was.
        assert_eq!(copies(dir, STEP.oldest)?, Vec::<std::ffi::OsString>::new());
        assert!(fs::read(&path)? == seeded, "{mode}: catalog changed");
        assert!(!dir.join("t.db-journal").try_exists()?);
        let (format, listing) = played_back(dir, STEP)?;
        assert_eq!(format, STEP.oldest);
        assert!(listing == oracle.rows_at(STEP.oldest)?, "{mode}");
        let _formats = test_formats(STEP);
        entered();
        assert!(writer(dir)? == oracle.expected, "{mode}: retry differs");
        assert_eq!(entered(), [STEP.current], "{mode}");
        check_copy(dir, STEP.oldest, oracle.rows_at(STEP.oldest)?)?;
    }
    Ok(())
}

/// At the first real format above 48 each step records its first release,
/// which has to be canonical. Run the synthetic steps there.
#[test]
fn migration_synthetic_steps_stamp_their_release_above_the_floor() -> Result<()> {
    for steps in [CHAIN.steps, GROWING.steps] {
        let above = Formats {
            oldest: CATALOG_FORMAT + 1,
            current: CATALOG_FORMAT + 3,
            schemas: &[CURRENT_SCHEMA; 3],
            steps,
        };
        let home = temp_config()?;
        let dir = home.path();
        prepare(dir, "wal", above)?;
        let path = dir.join("t.db");
        let _formats = test_formats(above);
        entered();
        bring_forward(&path, &CatalogLock::try_acquire_existing(dir, "t")?)?;
        assert_eq!(entered(), [above.oldest + 1, above.current]);
        let conn = rusqlite::Connection::open_with_flags(&path, crate::db::sqlite::READ_ONLY)?;
        assert_eq!(format_number(&conn)?, above.current);
        for format in above.oldest + 1..=above.current {
            let release: String = conn.query_row(
                "SELECT value FROM Config WHERE name = ?1",
                [format!("minimum_release:{format}")],
                |row| row.get(0),
            )?;
            assert_eq!(release, RELEASE);
        }
    }
    Ok(())
}
