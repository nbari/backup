//! Restart the original catalog after losing a writer.

mod admission;
pub(super) mod boundary;
mod full;
mod hot;
mod stops;
mod trial;

pub(super) use admission::before_retry;
pub(super) use trial::{copied, live_classified, trial_classified};

use super::{admit_writer, tests::refusal};
use crate::{
    db::sqlite::{CATALOG_FORMAT, READ_ONLY, create_metadata_schema, format_number},
    engine::lock::CatalogLock,
};
use anyhow::{Context, Result, anyhow, ensure};
use rusqlite::{Connection, TransactionBehavior};
use std::{
    io::{Read as _, Write as _},
    path::Path,
    process::Stdio,
    time::Duration,
};
use tokio::{
    io::AsyncReadExt as _,
    process::{Child, Command},
    time::timeout,
};

const CHILD: &str = "BACKUP_TEST_RESTART_DIR";
const STOP: &str = "BACKUP_TEST_RESTART_STOP";
const MODE: &str = "BACKUP_TEST_RESTART_MODE";
const STATE: &str = "BACKUP_TEST_RESTART_STATE";
const WRITER: &str = "db::sqlite::admission::restart::catalog_writer_process";
const LIMIT: Duration = Duration::from_secs(30);
pub(super) fn stop_at(point: &str) -> Result<()> {
    if std::env::var(STOP).as_deref() == Ok(point) {
        // The test harness writes to stdout. Use the other pipe for readiness.
        std::io::stderr().write_all(point.as_bytes())?;
        std::io::stdin().read_exact(&mut [0])?;
        return Err(anyhow!("Writer child was not killed"));
    }
    Ok(())
}

fn seed(dir: &Path, mode: &str) -> Result<()> {
    let path = dir.join("t.db");
    create_metadata_schema(&path)?;
    let conn = Connection::open(path)?;
    conn.pragma_update(None, "journal_mode", mode)?;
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
fn catalog_writer_process() -> Result<()> {
    let Some(dir) = std::env::var_os(CHILD) else {
        return Ok(());
    };
    let dir = Path::new(&dir);
    let lock = CatalogLock::try_acquire(dir, "t")?;
    seed(dir, &std::env::var(MODE)?)?;
    if let Some(state) = std::env::var_os(STATE) {
        return spill_committed(dir, state.to_str().context("Invalid committed state")?);
    }
    let path = dir.join("t.db");
    stop_at("before-admission")?;
    admit_writer(&path, &lock)?;
    stop_at("before-write")?;
    let mut conn = Connection::open(path)?;
    if std::env::var_os(TWO).is_some() {
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "UPDATE Config SET value = value || ':once' WHERE name LIKE 'spill-%'",
            [],
        )?;
        tx.commit()?;
        stop_at("first-commit")?;
    }
    write_rows(&mut conn)
}

const TWO: &str = "BACKUP_TEST_RESTART_TWO_WRITES";

fn write_rows(conn: &mut Connection) -> Result<()> {
    conn.execute_batch("PRAGMA cache_size = 5; PRAGMA synchronous = FULL; PRAGMA fullfsync = ON;")?;
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    tx.execute(
        "UPDATE Config SET value = value || ':applied' WHERE name LIKE 'spill-%'",
        [],
    )?;
    stop_at("spill")?;
    tx.execute("INSERT INTO Config VALUES ('restart-write', 'done')", [])?;
    stop_at("before-commit")?;
    tx.commit()?;
    stop_at("commit")
}

/// Set an unsupported committed header before making a hot journal.
fn commit_state(dir: &Path, state: &str) -> Result<()> {
    let conn = Connection::open(dir.join("t.db"))?;
    match state {
        "current" => {}
        "release05" => conn.pragma_update(None, "user_version", 49)?,
        "newer" => conn.pragma_update(None, "user_version", CATALOG_FORMAT + 1)?,
        "below" => conn.pragma_update(None, "user_version", 44)?,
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

fn spill_committed(dir: &Path, state: &str) -> Result<()> {
    commit_state(dir, state)?;
    let mut conn = Connection::open(dir.join("t.db"))?;
    if state == "newer" {
        // Leave the original page one in the journal, then spill a changed one.
        conn.execute_batch("BEGIN IMMEDIATE; PRAGMA user_version = 9876;")?;
        conn.execute_batch(
            "PRAGMA cache_size = 5;
            UPDATE Config SET value = value || ':applied' WHERE name LIKE 'spill-%';",
        )?;
        stop_at("spill")
    } else {
        write_rows(&mut conn)
    }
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
        .envs(
            state
                .filter(|state| *state != "two")
                .map(|state| (STATE, state)),
        )
        .envs(state.filter(|state| *state == "two").map(|_| (TWO, "1")))
        .stdin(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()?)
}

async fn reap(child: &mut Child, limit: Duration) -> Result<std::process::ExitStatus> {
    let failure = match timeout(limit, child.wait()).await {
        Ok(Ok(status)) => return Ok(status),
        Ok(Err(err)) => anyhow!(err),
        Err(_) => anyhow!("Timed out reaping writer child"),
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
async fn restart_reap_timeout_collects_a_live_child() -> Result<()> {
    use std::os::unix::process::ExitStatusExt as _;
    let home = crate::engine::testing::temp_config()?;
    let mut child = spawn(home.path(), "wal", "before-write")?;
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
    assert!(refusal(failed)?.to_string().contains("Timed out"));
    Ok(())
}

fn rows(path: &Path) -> Result<Vec<(String, String)>> {
    let conn = Connection::open_with_flags(path, READ_ONLY)?;
    let mut query = conn.prepare("SELECT name, value FROM Config ORDER BY name")?;
    Ok(query
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?
        .collect::<rusqlite::Result<_>>()?)
}

fn checked_rows(path: &Path) -> Result<Vec<(String, String)>> {
    let conn = Connection::open_with_flags(path, READ_ONLY)?;
    assert_eq!(format_number(&conn)?, CATALOG_FORMAT);
    let integrity: String = conn.query_row("PRAGMA integrity_check", [], |row| row.get(0))?;
    ensure!(integrity == "ok", "Restarted catalog: {integrity}");
    rows(path)
}
