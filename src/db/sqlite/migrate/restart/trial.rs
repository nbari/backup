//! Compare the result of named admission to independent playback of the same spill.
use super::{CHILD, STATE, STEP, WRITER, admission::opens, interrupt_test, rows, stop_at};
use crate::{
    cli::exit,
    db::sqlite::migrate::{bring_forward, test_formats, tests::refusal},
    engine::{ROLLBACK_PREFIX, lock::CatalogLock, testing},
    utils::format::escaped_path,
};
use anyhow::{Context, Result, ensure};
use rusqlite::Connection;
use std::{
    cell::RefCell,
    fs,
    os::unix::fs::MetadataExt as _,
    path::{Path, PathBuf},
};

const COMMAND: &str = "db::sqlite::migrate::restart::trial::hot_trial_writer";
const COPIED: &str = "trial-copied";
const REMNANT: &str = "BACKUP_TEST_OLD_TRIAL";
thread_local! {
    static CONTROL: RefCell<Option<PathBuf>> = const { RefCell::new(None) };
    static PRIVATE: RefCell<Option<PathBuf>> = const { RefCell::new(None) };
}

pub(in crate::db::sqlite::migrate) fn copied(path: &Path) -> Result<()> {
    PRIVATE.set(Some(path.to_owned()));
    stop_at(COPIED)
}

pub(in crate::db::sqlite::migrate) fn trial_classified(path: &Path) -> Result<()> {
    if let Some(control) = CONTROL.with_borrow(Clone::clone) {
        ensure!(
            rows(path)? == rows(&control)?,
            "Private trial rows differ from independent rollback"
        );
        ensure!(
            fs::read(path)? == fs::read(control)?,
            "Recovered database images differ"
        );
    }
    Ok(())
}

pub(in crate::db::sqlite::migrate) fn live_classified(path: &Path) -> Result<()> {
    if let Some(control) = CONTROL.take() {
        assert_eq!(
            opens::take(),
            (3, 1),
            "admission must open live writable exactly once"
        );
        ensure!(
            rows(path)? == rows(&control)?,
            "Live rows differ from independent rollback"
        );
        ensure!(
            fs::read(path)? == fs::read(control)?,
            "Live image differs from independent rollback"
        );
    }
    Ok(())
}

type Image = (Vec<u8>, u32, u32, u32, u64, u64);
fn image(path: &Path) -> Result<Image> {
    let m = fs::symlink_metadata(path)?;
    Ok((
        fs::read(path)?,
        m.uid(),
        m.gid(),
        m.mode(),
        m.dev(),
        m.ino(),
    ))
}
fn pair(dir: &Path, main: &str) -> Result<[Image; 2]> {
    Ok([
        image(&dir.join(main))?,
        image(&dir.join(format!("{main}-journal")))?,
    ])
}

#[test]
fn hot_trial_writer() -> Result<()> {
    let Some(dir) = std::env::var_os(CHILD) else {
        return Ok(());
    };
    let dir = Path::new(&dir);
    let state = std::env::var(STATE)?;
    let main = dir.join("t.db");
    #[cfg(target_os = "linux")]
    let journal = dir.join("t.db-journal");
    let original = pair(dir, "t.db")?;
    let [db, log] = &original;
    assert!(db.0.windows(8).any(|w| w == b":applied"));
    if state == "newer" {
        assert_eq!(db.0.get(60..64), Some(9876_i32.to_be_bytes().as_slice()));
    }
    let control = testing::temp_config()?;
    let other = control.path().join("control.db");
    fs::write(&other, &db.0)?;
    fs::write(control.path().join("control.db-journal"), &log.0)?;
    let conn = Connection::open(&other)?;
    let committed = super::format_number(&conn)?;
    conn.close().map_err(|(_, err)| err)?;
    let recoverable = matches!(state.as_str(), "current" | "supported");
    let expected = match state.as_str() {
        "current" => {
            assert_eq!(committed, STEP.current);
            String::new()
        }
        "supported" => {
            assert_eq!(committed, STEP.oldest);
            String::new()
        }
        "newer" => {
            assert_eq!(committed, STEP.current + 1);
            format!(
                "a newer catalog of format {committed}; the catalog reports that format {committed} needs backup 7.1.0 or later"
            )
        }
        "below" => format!("below the supported floor (format {committed})"),
        "foreign" => "a foreign database".to_owned(),
        "unmarked" => "an unmarked database".to_owned(),
        "legacy" => "an unmarked legacy catalog".to_owned(),
        _ => anyhow::bail!("unexpected fixture state {state}"),
    };
    if recoverable {
        CONTROL.set(Some(other));
    }
    opens::install(&main)?;
    #[cfg(target_os = "linux")]
    let watches = [
        testing::writable_close(&main)?,
        testing::writable_close(&journal)?,
    ];
    let _formats = test_formats(STEP);
    let lock = CatalogLock::try_acquire_existing(dir, "t")?;
    let result = bring_forward(&main, &lock);
    if recoverable {
        result?;
        let busy = refusal(crate::engine::lock::reader_lock(&main, false))?;
        assert_eq!(
            exit::status(&busy),
            75,
            "rollback gate released before ordinary work"
        );
        assert_eq!(lock.read_catalog()?.format()?, STEP.current);
        assert!(!dir.join("t.db-journal").try_exists()?);
    } else {
        let err = refusal(result)?;
        let message = format!("{err:#}");
        assert!(message.contains(&expected), "{state}: {message}");
        assert!(
            message.contains(&escaped_path(&main)) && message.contains("sidecars together"),
            "{message}"
        );
        assert_eq!(exit::status(&err), 1);
        assert_eq!(opens::take(), (2, 0));
        ensure!(pair(dir, "t.db")? == original, "{state}: changed live pair");
    }
    assert!(CONTROL.take().is_none(), "no row comparison");
    let copy = PRIVATE.take().context("Private pair was not copied")?;
    let scratch = copy.parent().context("Missing scratch parent")?;
    assert!(!scratch.try_exists()?);
    if let Some(old) = std::env::var_os(REMNANT) {
        assert_ne!(scratch, Path::new(&old));
    }
    #[cfg(target_os = "linux")]
    for (closed, path) in watches.into_iter().zip([&main, &journal]) {
        assert_eq!(
            closed()?,
            recoverable,
            "writable open on {}",
            escaped_path(path)
        );
        if recoverable {
            continue;
        }
        drop(fs::OpenOptions::new().write(true).open(path)?);
        assert!(closed()?, "missed positive control");
    }
    Ok(())
}

fn fresh(dir: &Path, state: &str, old: Option<&Path>) -> Result<()> {
    let mut child = std::process::Command::new(std::env::current_exe()?);
    child
        .args(["--exact", COMMAND, "--nocapture"])
        .env(CHILD, dir)
        .env(STATE, state);
    if let Some(path) = old {
        child.env(REMNANT, path);
    }
    let output = child.output()?;
    let stderr = String::from_utf8_lossy(&output.stderr);
    ensure!(
        output.status.success(),
        "{state}: {stderr} {}",
        String::from_utf8_lossy(&output.stdout)
    );
    assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed"));
    if let Some(path) = old {
        assert!(
            stderr.contains(&escaped_path(path)),
            "missing remnant: {stderr}"
        );
    }
    Ok(())
}

#[tokio::test]
async fn hot_pair_trial_outcomes() -> Result<()> {
    for state in [
        "supported",
        "current",
        "newer",
        "below",
        "unmarked",
        "foreign",
        "legacy",
    ] {
        let home = testing::TempRoot::new()?;
        interrupt_test(WRITER, home.path(), "delete", "spill", Some(state)).await?;
        if state == "newer" {
            // This spill leaves dirty page one in cache. Model its later write,
            // before finalization: the genuine journal already holds its preimage.
            use std::os::unix::fs::FileExt as _;
            fs::OpenOptions::new()
                .write(true)
                .open(home.path().join("t.db"))?
                .write_all_at(&9876_i32.to_be_bytes(), 60)?;
        }
        fresh(home.path(), state, None)?;
    }
    Ok(())
}

#[tokio::test]
async fn named_trial_through_linked_and_canonical_ancestors() -> Result<()> {
    let root = testing::TempRoot::new()?;
    let real = root.path().join("real");
    fs::create_dir(&real)?;
    let config = testing::temp_config_in(&real)?;
    let via = root.path().join("via");
    std::os::unix::fs::symlink(&real, &via)?;
    let linked_config = testing::temp_config_in(&real)?;
    for (config, spelling) in [(&config, real.as_path()), (&linked_config, via.as_path())] {
        interrupt_test(WRITER, config.path(), "delete", "spill", Some("current")).await?;
        fresh(
            &spelling.join(config.path().file_name().context("missing config name")?),
            "current",
            None,
        )?;
    }
    Ok(())
}

#[tokio::test]
async fn interrupted_trial_is_reported_and_not_reused() -> Result<()> {
    let home = testing::TempRoot::new()?;
    let dir = home.path();
    let state = "supported";
    interrupt_test(WRITER, dir, "delete", "spill", Some(state)).await?;
    let original = pair(dir, "t.db")?;
    interrupt_test(COMMAND, dir, "delete", COPIED, Some(state)).await?;
    ensure!(
        pair(dir, "t.db")? == original,
        "Killed trial changed live files"
    );
    let mut remnants = Vec::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        if entry
            .file_name()
            .as_encoded_bytes()
            .starts_with(ROLLBACK_PREFIX.as_bytes())
        {
            remnants.push(entry.path());
        }
    }
    let [old] = remnants.as_slice() else {
        anyhow::bail!("Expected exactly one interrupted trial");
    };
    let before = pair(old, "x.db")?;
    fresh(dir, state, Some(old))?;
    ensure!(
        pair(old, "x.db")? == before,
        "Fresh command changed prior files"
    );
    Ok(())
}
