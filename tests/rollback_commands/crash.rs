//! Interrupt the bundled pager, without timing a kill against a filesystem event.
use anyhow::{Context as _, Result, bail, ensure};
use backup::db::sqlite::SqliteCatalog;
use rusqlite::{Connection, OpenFlags, ffi};
use std::{
    ffi::{CStr, c_char, c_int},
    fs,
    os::unix::{ffi::OsStrExt as _, process::ExitStatusExt as _},
    path::Path,
    process::Command,
    sync::OnceLock,
};

const CHILD: &str = "BACKUP_TEST_COMMAND_CRASH";
static JOURNAL: OnceLock<Vec<u8>> = OnceLock::new();

unsafe extern "C" fn interrupt_unlink(name: *const c_char) -> c_int {
    // SAFETY: SQLite's Unix VFS supplies a valid, terminated pathname.
    if JOURNAL.get().map(Vec::as_slice) == Some(unsafe { CStr::from_ptr(name) }.to_bytes()) {
        unsafe { libc::raise(libc::SIGKILL) };
    }
    unsafe { libc::unlink(name) }
}

#[test]
fn writer() -> Result<()> {
    let Some(kind) = std::env::var_os(CHILD) else {
        return Ok(());
    };
    if kind == "switch" {
        let journal = std::env::current_dir()?.join("t.db-journal");
        ensure!(JOURNAL.set(journal.as_os_str().as_bytes().into()).is_ok());
        // SAFETY: the hook has the Unix VFS unlink signature. Only this
        // dedicated child uses the modified VFS, until it is killed.
        unsafe {
            let vfs = ffi::sqlite3_vfs_find(std::ptr::null());
            let set = vfs
                .as_ref()
                .and_then(|v| v.xSetSystemCall)
                .context("Missing Unix VFS syscall hook")?;
            let hook = std::mem::transmute::<
                unsafe extern "C" fn(*const c_char) -> c_int,
                unsafe extern "C" fn(),
            >(interrupt_unlink);
            ensure!(set(vfs, c"unlink".as_ptr(), Some(hook)) == ffi::SQLITE_OK);
        }
        // The ordinary pool's first WAL conversion writes page one using a
        // rollback transaction. Kill after that write, just before its commit.
        SqliteCatalog::open(Path::new("t.db"))?;
    } else {
        ensure!(kind == "spill");
        let conn = Connection::open("t.db")?;
        conn.execute_batch(
            "PRAGMA cache_size=5;
             BEGIN IMMEDIATE;
             UPDATE Config SET value=value || ':uncommitted' WHERE name LIKE 'padding-%';",
        )?;
        unsafe { libc::raise(libc::SIGKILL) };
    }
    bail!("Writer survived the intended crash")
}

pub(super) fn interrupt(cfg: &Path, kind: &str) -> Result<()> {
    let db = cfg.join("t.db");
    let conn = Connection::open(&db)?;
    let mode: String = conn.query_row("PRAGMA journal_mode=DELETE", [], |row| row.get(0))?;
    assert_eq!(mode, "delete");
    if kind == "spill" {
        conn.execute_batch(
            "WITH RECURSIVE n(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM n WHERE i<512)
             INSERT OR IGNORE INTO Config SELECT 'padding-' || i, printf('%0512d', i) FROM n;",
        )?;
    }
    conn.close().map_err(|(_, e)| e)?;
    let out = Command::new(std::env::current_exe()?)
        .args(["--exact", "crash::writer"])
        .current_dir(cfg)
        .env(CHILD, kind)
        .output()?;
    assert_eq!(out.status.signal(), Some(libc::SIGKILL), "{out:?}");
    let raw = fs::read(&db)?;
    if kind == "switch" {
        assert_eq!(raw.get(18..20), Some(&[2, 2][..]));
    } else {
        assert!(raw.windows(12).any(|b| b == b":uncommitted"));
    }
    let ro = Connection::open_with_flags(db, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    let probe = ro.query_row("PRAGMA main.application_id", [], |row| row.get::<_, i32>(0));
    assert!(
        matches!(probe, Err(rusqlite::Error::SqliteFailure(e, _)) if e.extended_code.get() == 776)
    );
    Ok(())
}

/// Play back a separate byte-for-byte copy with ordinary SQLite.
pub(super) fn reference(cfg: &Path, root: &Path) -> Result<Vec<u8>> {
    let db = root.join("independent.db");
    fs::copy(cfg.join("t.db"), &db)?;
    fs::copy(
        cfg.join("t.db-journal"),
        root.join("independent.db-journal"),
    )?;
    let conn = Connection::open_with_flags(&db, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
    let integrity: String = conn.query_row("PRAGMA integrity_check", [], |row| row.get(0))?;
    assert_eq!(integrity, "ok");
    conn.close().map_err(|(_, e)| e)?;
    ensure!(!root.join("independent.db-journal").try_exists()?);
    Ok(fs::read(db)?)
}
