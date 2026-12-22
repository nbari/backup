//! Restart the original catalog, not the saved copy, after losing a writer.

mod admission;
pub(super) mod boundary;
mod hot;
mod reuse;
mod trial;

pub(super) use admission::before_retry;
pub(super) use trial::{copied, live_classified, trial_classified};

use super::*;
use crate::db::sqlite::{SqliteCatalog, create_metadata_schema};
use std::{fs, io::Read as _, process::Stdio, time::Duration};
use tokio::{
    io::AsyncReadExt as _,
    process::{Child, Command},
    time::timeout,
};

const CHILD: &str = "BACKUP_TEST_MIGRATION_DIR";
const STOP: &str = "BACKUP_TEST_MIGRATION_STOP";
const MODE: &str = "BACKUP_TEST_MIGRATION_MODE";
const STATE: &str = "BACKUP_TEST_MIGRATION_STATE";
const WRITER: &str = "db::sqlite::migrate::restart::migration_writer_process";
const LIMIT: Duration = Duration::from_secs(30);
const STEP: Formats = Formats {
    oldest: CATALOG_FORMAT - 1,
    current: CATALOG_FORMAT,
    schemas: &[CURRENT_SCHEMA; 2],
    steps: &[SPILL],
};
const SPILL: Migration = Migration {
    release: "test",
    apply: |tx, _| {
        tx.execute_batch(
            "PRAGMA cache_size = 5;
             UPDATE Config SET value = value || ':applied' WHERE name LIKE 'spill-%';",
        )?;
        stop_at("spill")
    },
};

pub(super) fn stop_at(point: &str) -> Result<()> {
    if std::env::var(STOP).as_deref() == Ok(point) {
        // The test harness writes to stdout. Use the other pipe for readiness.
        std::io::stderr().write_all(point.as_bytes())?;
        std::io::stdin().read_exact(&mut [0])?;
        return Err(anyhow!("Migration child was not killed"));
    }
    Ok(())
}

fn seed(dir: &Path, mode: &str) -> Result<()> {
    let path = dir.join("t.db");
    create_metadata_schema(&path)?;
    let conn = Connection::open(path)?;
    conn.pragma_update(None, "journal_mode", mode)?;
    conn.pragma_update(None, "user_version", STEP.oldest)?;
    conn.execute_batch(
        "WITH RECURSIVE numbers(n) AS (
            VALUES(1) UNION ALL SELECT n+1 FROM numbers WHERE n < 512
         )
         INSERT INTO Config SELECT 'spill-' || n, printf('%0512d', n) FROM numbers;
         INSERT INTO Config VALUES ('public_key', 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=');",
    )?;
    Ok(())
}

#[test]
fn migration_writer_process() -> Result<()> {
    let Some(dir) = std::env::var_os(CHILD) else {
        return Ok(());
    };
    let dir = Path::new(&dir);
    let lock = CatalogLock::try_acquire(dir, "t")?;
    seed(dir, &std::env::var(MODE)?)?;
    if let Some(state) = std::env::var_os(STATE) {
        return spill_committed(dir, state.to_str().context("Invalid committed state")?);
    }
    let _formats = test_formats(STEP);
    bring_forward(&dir.join("t.db"), &lock)
}

/// Commit what a catalog of this kind holds before its transaction starts.
/// The names say what the pair rolls back to, so a test reads its outcome.
fn commit_state(dir: &Path, state: &str) -> Result<()> {
    let conn = Connection::open(dir.join("t.db"))?;
    match state {
        "supported" => {}
        "current" => conn.pragma_update(None, "user_version", STEP.current)?,
        "newer" => {
            conn.pragma_update(None, "user_version", STEP.current + 1)?;
            conn.execute(
                "INSERT INTO Config VALUES (?1, '7.1.0')",
                [format!("minimum_release:{}", STEP.current + 1)],
            )?;
        }
        "below" => conn.pragma_update(None, "user_version", STEP.oldest - 1)?,
        "foreign" => conn.pragma_update(None, "application_id", 0x0bad_f00d)?,
        "unmarked" => conn.pragma_update(None, "application_id", 0)?,
        "legacy" => {
            conn.pragma_update(None, "application_id", 0)?;
            conn.execute_batch(&format!(
                "CREATE TABLE \"{}\" (x)",
                crate::db::sqlite::EARLIER_VERSIONS_TABLE
            ))?;
        }
        other => return Err(anyhow!("Unknown committed state {other}")),
    }
    Ok(())
}

/// The same spilled transaction as the migration's, over a catalog committed
/// in `state`. Nothing is migrated: only the pair on disk is of interest.
fn spill_committed(dir: &Path, state: &str) -> Result<()> {
    commit_state(dir, state)?;
    let conn = Connection::open(dir.join("t.db"))?;
    conn.execute_batch(
        "PRAGMA cache_size = 5;
         BEGIN IMMEDIATE;
         PRAGMA user_version = 9876;
         UPDATE Config SET value = value || ':applied' WHERE name LIKE 'spill-%';",
    )?;
    stop_at("spill")
}

fn spawn(dir: &Path, mode: &str, point: &str) -> Result<Child> {
    spawn_test(WRITER, dir, mode, point, None)
}

fn spawn_test(
    test: &str,
    dir: &Path,
    mode: &str,
    point: &str,
    state: Option<&str>,
) -> Result<Child> {
    Ok(Command::new(std::env::current_exe()?)
        .args(["--exact", test])
        .env(CHILD, dir)
        .env(MODE, mode)
        .env(STOP, point)
        .envs(state.map(|state| (STATE, state)))
        .stdin(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()?)
}

async fn reap(child: &mut Child, limit: Duration) -> Result<std::process::ExitStatus> {
    let failure = match timeout(limit, child.wait()).await {
        Ok(Ok(status)) => return Ok(status),
        Ok(Err(err)) => anyhow!(err),
        Err(_) => anyhow!("Timed out reaping migration child"),
    };
    kill_and_wait(child).await?;
    Err(failure)
}

async fn kill_and_wait(child: &mut Child) -> Result<()> {
    let killed = child.start_kill();
    child.wait().await?;
    killed?;
    Ok(())
}

async fn interrupt(dir: &Path, mode: &str, point: &str) -> Result<()> {
    interrupt_test(WRITER, dir, mode, point, None).await
}

/// Run the named child test until it reports `point`, then kill it there.
async fn interrupt_test(
    test: &str,
    dir: &Path,
    mode: &str,
    point: &str,
    state: Option<&str>,
) -> Result<()> {
    use std::os::unix::process::ExitStatusExt as _;
    let mut child = spawn_test(test, dir, mode, point, state)?;
    let mut signal = vec![0; point.len()];
    let ready = timeout(LIMIT, async {
        let pipe = child.stderr.as_mut().context("Missing child pipe")?;
        pipe.read_exact(&mut signal).await?;
        Ok::<_, anyhow::Error>(())
    })
    .await;
    let killed = child.start_kill();
    if ready.is_err() {
        kill_and_wait(&mut child).await?;
        return Err(anyhow!("Timed out waiting for {point}"));
    }
    let status = reap(&mut child, LIMIT).await?;
    ready??;
    killed?;
    assert_eq!(signal, point.as_bytes());
    assert_eq!(status.signal(), Some(libc::SIGKILL));
    Ok(())
}

#[tokio::test]
async fn migration_reap_timeout_collects_a_live_child() -> Result<()> {
    use std::os::unix::process::ExitStatusExt as _;
    let home = crate::engine::testing::temp_config()?;
    let mut child = spawn(home.path(), "wal", "copy")?;
    // wait closes stdin unless we take it. EOF would release the child before the kill.
    let _stdin = child.stdin.take().context("Missing child stdin")?;
    let failed = reap(&mut child, Duration::ZERO).await;
    let collected = child.try_wait()?;
    if collected.is_none() {
        kill_and_wait(&mut child).await?;
    }
    assert!(
        collected.is_some(),
        "child still running after reap timeout"
    );
    assert_eq!(
        collected.and_then(|status| status.signal()),
        Some(libc::SIGKILL)
    );
    assert!(
        super::tests::refusal(failed)?
            .to_string()
            .contains("Timed out")
    );
    Ok(())
}

fn rows(path: &Path) -> Result<Vec<u8>> {
    let conn = Connection::open_with_flags(path, READ_ONLY)?;
    let mut listing = Vec::new();
    fixture::write_rows(&conn, &mut listing)?;
    Ok(listing)
}

fn writer(dir: &Path) -> Result<Vec<u8>> {
    let lock = CatalogLock::try_acquire_existing(dir, "t")?;
    let path = dir.join("t.db");
    bring_forward(&path, &lock)?;
    let catalog = SqliteCatalog::open(&path)?;
    assert_eq!(catalog.format()?, STEP.current);
    rows(&path)
}

#[tokio::test]
async fn migration_restarts_after_wal_spill_commit_and_copy() -> Result<()> {
    compare_restart("wal", &["spill", "commit", "copy"]).await
}

#[tokio::test]
async fn migration_restarts_after_delete_spill() -> Result<()> {
    compare_restart("delete", &["spill"]).await
}

async fn compare_restart(mode: &str, stops: &[&str]) -> Result<()> {
    use std::os::unix::fs::MetadataExt as _;
    let control = crate::engine::testing::temp_config()?;
    seed(control.path(), mode)?;
    let before = rows(&control.path().join("t.db"))?;
    let _formats = test_formats(STEP);
    let expected = writer(control.path())?;
    assert!(expected.windows(8).any(|bytes| bytes == b":applied"));

    for &point in stops {
        let home = crate::engine::testing::temp_config()?;
        let dir = home.path();
        interrupt(dir, mode, point).await?;
        // Until the ordinary writer restarts, inspect only raw files.
        let copy = dir.join(format!("t.db.format-{}", STEP.oldest));
        let held = fs::File::open(&copy)?;
        let identity = |m: fs::Metadata| (m.dev(), m.ino());
        let initial = identity(held.metadata()?);
        let saved = fs::read(&copy)?;
        for suffix in ["-wal", "-shm", "-journal"] {
            assert!(
                !dir.join(format!("t.db.format-{}{suffix}", STEP.oldest))
                    .try_exists()?
            );
        }
        if mode == "delete" {
            assert!(dir.join("t.db-journal").metadata()?.len() > 0);
            let main = fs::read(dir.join("t.db"))?;
            assert!(main.windows(8).any(|bytes| bytes == b":applied"));
        } else if point != "copy" {
            let log = fs::read(dir.join("t.db-wal"))?;
            assert!(log.windows(8).any(|bytes| bytes == b":applied"), "{point}");
        }
        let actual = writer(dir)?;
        assert_eq!(
            identity(fs::symlink_metadata(&copy)?),
            initial,
            "{point}: copy replaced"
        );
        assert_eq!(identity(held.metadata()?), initial);
        assert_ne!(held.metadata()?.nlink(), 0);
        assert!(actual == expected, "{point}: restarted rows differ");
        assert!(fs::read(&copy)? == saved, "{point}: saved copy changed");
        assert_eq!(saved.get(18..20), Some(&[1, 1][..]));
        assert_eq!(super::tests::format_at(&copy)?, STEP.oldest);
        assert!(rows(&copy)? == before, "{point}: incomplete copy");
    }
    Ok(())
}
