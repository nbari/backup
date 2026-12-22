use super::{STEP, seed};
use crate::{
    db::sqlite::migrate::{Formats, Migration, bring_forward, copy, test_formats, tests::refusal},
    engine::{lock::CatalogLock, testing::temp_config},
};
use anyhow::Result;
use rusqlite::Connection;
use std::{cell::Cell, fs, os::unix::fs::symlink};

#[test]
fn migration_copy_cannot_be_the_live_catalog() -> Result<()> {
    let home = temp_config()?;
    let dir = home.path();
    seed(dir, "delete")?;
    let path = dir.join("t.db");
    let saved = dir.join(format!("t.db.format-{}", STEP.oldest));
    fs::hard_link(&path, &saved)?;
    let original = fs::read(&path)?;
    let _formats = test_formats(STEP);
    let lock = CatalogLock::try_acquire_existing(dir, "t")?;
    let result = bring_forward(&path, &lock);
    assert!(
        fs::read(&saved)? == original,
        "migration changed its own copy"
    );
    let err = refusal(result)?;
    assert!(format!("{err:#}").contains("hard link"), "{err:#}");
    fs::remove_file(&saved)?;
    symlink(&path, &saved)?;
    let err = refusal(bring_forward(&path, &lock))?;
    assert!(format!("{err:#}").contains("symbolic link"), "{err:#}");
    assert_eq!(fs::read_link(saved)?, path);
    assert!(fs::read(path)? == original);
    Ok(())
}

#[test]
fn migration_keeps_incompatible_copies_but_does_not_use_them() -> Result<()> {
    let home = temp_config()?;
    let dir = home.path();
    seed(dir, "delete")?;
    let path = dir.join("t.db");
    let saved = dir.join(format!("t.db.format-{}", STEP.oldest));
    let original = fs::read(&path)?;
    let _formats = test_formats(STEP);
    let lock = CatalogLock::try_acquire_existing(dir, "t")?;
    for (sql, reason) in [
        ("PRAGMA application_id = 0", "catalog mark"),
        ("PRAGMA user_version = 1", "not catalog format"),
        ("PRAGMA journal_mode = WAL", "DELETE-mode"),
        (
            "UPDATE Config SET value = 'AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=' WHERE name = 'public_key'",
            "another backup",
        ),
    ] {
        fs::copy(&path, &saved)?;
        Connection::open(&saved)?.execute_batch(sql)?;
        let before = fs::read(&saved)?;
        let err = refusal(bring_forward(&path, &lock))?;
        assert!(format!("{err:#}").contains(reason), "{err:#}");
        assert!(fs::read(&saved)? == before);
        assert!(fs::read(&path)? == original);
    }
    Ok(())
}

#[test]
fn migration_syncs_the_copy_directory_again_before_entering_step_one() -> Result<()> {
    thread_local! { static ENTERED: Cell<usize> = const { Cell::new(0) }; }
    let home = temp_config()?;
    let dir = home.path();
    seed(dir, "wal")?;
    let path = dir.join("t.db");
    let saved = dir.join(format!("t.db.format-{}", STEP.oldest));
    let _formats = test_formats(Formats {
        steps: &[Migration {
            release: "0.0.1",
            apply: |_, _| {
                ENTERED.set(ENTERED.get() + 1);
                Ok(())
            },
        }],
        ..STEP
    });
    let lock = CatalogLock::try_acquire_existing(dir, "t")?;
    for attempt in 1..=3 {
        copy::FAIL_SYNC.set(true);
        let result = bring_forward(&path, &lock);
        copy::FAIL_SYNC.set(false);
        assert_eq!(ENTERED.get(), 0, "step started on attempt {attempt}");
        let err = refusal(result)?;
        assert!(
            format!("{err:#}").contains("injected directory sync failure"),
            "{err:#}"
        );
        assert!(saved.is_file());
    }
    bring_forward(&path, &lock)?;
    assert_eq!(ENTERED.get(), 1);
    Ok(())
}
