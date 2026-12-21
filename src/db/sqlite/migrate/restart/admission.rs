//! Exercise named admission on the actual interrupted DELETE-mode transaction.

pub(super) mod opens;
mod preflight;

use super::{STEP, interrupt};
use crate::{
    cli::exit,
    db::sqlite::{
        self,
        migrate::{
            bring_forward, test_formats,
            tests::{format_at, refusal},
        },
    },
    engine::{
        lock::{CatalogBusy, CatalogLock, reader_lock},
        testing,
    },
    utils::format::escaped_path,
};
use anyhow::{Context, Result, ensure};
use rusqlite::{Connection, ffi};
use std::{cell::Cell, fs, path::Path};

const CHILD: &str = "BACKUP_TEST_HOT_ADMISSION_DIR";
thread_local! {
    static REPLACE: Cell<bool> = const { Cell::new(false) };
}

pub(in crate::db::sqlite::migrate) fn before_retry(path: &Path) -> Result<()> {
    if REPLACE.replace(false) {
        let dir = path.parent().context("Missing test directory")?;
        for err in [
            refusal(reader_lock(path, false))?,
            refusal(CatalogLock::try_acquire_existing(dir, "t"))?,
        ] {
            assert!(err.is::<CatalogBusy>(), "{err:#}");
            assert_eq!(exit::status(&err), 75);
        }
        // Only this test changes the pair: present a different ordinary result
        // between probes without depending on scheduling or SQLite playback.
        fs::remove_file(dir.join("t.db-journal"))?;
        fs::rename(dir.join("replacement"), path)?;
    }
    Ok(())
}

struct Hot<'a> {
    path: &'a Path,
    journal: &'a Path,
    lock: CatalogLock,
}

impl Hot<'_> {
    fn admit(&self) -> Result<()> {
        bring_forward(self.path, &self.lock)
    }

    fn refused(&self, condition: &str, reads: usize) -> Result<anyhow::Error> {
        let before = (fs::read(self.path)?, fs::read(self.journal)?);
        let err = refusal(self.admit())?;
        let message = format!("{err:#}");
        assert_eq!(opens::take(), (reads, 0), "{condition}: {message}");
        assert!(
            before.0 == fs::read(self.path)?,
            "{condition}: main changed"
        );
        assert!(
            before.1 == fs::read(self.journal)?,
            "{condition}: journal changed"
        );
        assert!(
            message.contains(condition),
            "expected {condition}: {message}"
        );
        if !err.is::<CatalogBusy>() {
            assert_eq!(exit::status(&err), 1);
            assert!(message.contains(&escaped_path(self.path)), "{message}");
        }
        Ok(err)
    }
}

#[tokio::test]
async fn hot_writer_admission() -> Result<()> {
    if let Some(dir) = std::env::var_os(CHILD) {
        let dir = Path::new(&dir);
        exercise(dir).await?;
        return Ok(fs::write(dir.join("admission-checked"), [])?);
    }
    let home = testing::TempRoot::new()?;
    interrupt(home.path(), "delete", "spill").await?;
    // Only this child installs a process-wide VFS hook. Never change the
    // syscall table underneath another test or a live pooled connection.
    let status = std::process::Command::new(std::env::current_exe()?)
        .args([
            "--exact",
            "db::sqlite::migrate::restart::admission::hot_writer_admission",
            "--nocapture",
        ])
        .env(CHILD, home.path())
        .status()?;
    ensure!(status.success(), "Hot admission child failed: {status}");
    ensure!(
        home.path().join("admission-checked").try_exists()?,
        "Named child test did not run"
    );
    Ok(())
}

async fn exercise(dir: &Path) -> Result<()> {
    let path = dir.join("t.db");
    let journal = dir.join("t.db-journal");
    let main = fs::read(&path)?;
    let original = fs::read(&journal)?;
    assert!(main.windows(8).any(|s| s == b":applied"));
    opens::install(&path)?;
    preflight::check(dir, &journal, &original).await?;
    let locked = Hot {
        path: &path,
        journal: &journal,
        lock: CatalogLock::try_acquire_existing(dir, "t")?,
    };
    let _formats = test_formats(STEP);
    assert!(fs::read(&path)? == main && fs::read(&journal)? == original);
    let busy = reader_lock(&path, false)?;
    assert_eq!(exit::status(&locked.refused("in use", 1)?), 75);
    drop(busy);
    {
        let _floor = test_formats(super::Formats {
            oldest: STEP.current,
            ..STEP
        });
        locked.refused("below the supported floor", 2)?;
    }
    restrictions(&locked, dir, &original)?;
    retries(&locked, dir, &main, &original)
}

fn retries(hot: &Hot<'_>, dir: &Path, main: &[u8], journal: &[u8]) -> Result<()> {
    let replacement = dir.join("replacement");
    // Start each retry with a real 776, then present each of the ordinary
    // classifications. A supported result must not try to take the gate again.
    for format in [
        Some(STEP.current),
        Some(STEP.current + 1),
        None,
        Some(STEP.oldest),
    ] {
        fs::write(hot.path, main)?;
        fs::write(hot.journal, journal)?;
        if let Some(format) = format {
            fs::copy(
                dir.join(format!("t.db.format-{}", STEP.oldest)),
                &replacement,
            )?;
            Connection::open(&replacement)?.pragma_update(None, "user_version", format)?;
        } else {
            fs::write(&replacement, [0x5a; 512])?;
        }
        REPLACE.set(true);
        let result = hot.admit();
        assert!(!REPLACE.get(), "missing second probe under both locks");
        let (reads, writes) = opens::take();
        if format == Some(STEP.oldest) {
            result?;
            assert_eq!(format_at(hot.path)?, STEP.current);
            assert!(writes > 0, "ordinary migration did not write");
        } else {
            assert_eq!((reads, writes), (2, 0), "{format:?}");
            match format {
                Some(n) if n == STEP.current => result?,
                Some(_) => assert!(refusal(result)?.is::<sqlite::UnsupportedFormat>()),
                None => {
                    let err = refusal(result)?;
                    assert!(
                        matches!(err.downcast_ref::<rusqlite::Error>(), Some(rusqlite::Error::SqliteFailure(f, _)) if f.extended_code == ffi::SQLITE_NOTADB),
                        "{err:#}"
                    );
                }
            }
        }
    }
    Ok(())
}

fn restrictions(hot: &Hot<'_>, dir: &Path, original: &[u8]) -> Result<()> {
    use std::os::unix::fs::symlink;
    let external = dir.join("other-super-journal");
    for suffix in ["-wal", "-shm"] {
        let sidecar = dir.join(format!("t.db{suffix}"));
        for contents in [Some(&b""[..]), Some(&b"nonempty"[..]), None] {
            if let Some(bytes) = contents {
                fs::write(&sidecar, bytes)?;
            } else {
                symlink(&external, &sidecar)?;
            }
            hot.refused(&format!("Unexpected {suffix}"), 2)?;
            if let Some(bytes) = contents {
                assert_eq!(fs::read(&sidecar)?, bytes);
            } else {
                assert_eq!(fs::read_link(&sidecar)?, external);
            }
            fs::remove_file(&sidecar)?;
        }
    }
    for external in [external, dir.join("t.db-mj000000900")] {
        use std::os::unix::ffi::OsStrExt as _;
        let mut trailer = original.to_vec();
        let name = external.as_os_str().as_bytes();
        trailer.extend_from_slice(name);
        trailer.extend_from_slice(&u32::try_from(name.len())?.to_be_bytes());
        trailer.extend_from_slice(
            &name
                .iter()
                .copied()
                .map(u32::from)
                .sum::<u32>()
                .to_be_bytes(),
        );
        trailer.extend_from_slice(original.get(..8).context("Missing journal magic")?);
        fs::write(hot.journal, trailer)?;
        hot.refused("super-journal", 2)?;
        assert!(!external.try_exists()?);
        fs::write(&external, b"external journal")?;
        hot.refused("super-journal", 2)?;
        assert_eq!(fs::read(&external)?, b"external journal");
    }

    fs::write(
        hot.journal,
        original.get(..511).context("Missing first sector")?,
    )?;
    hot.refused("Short initial journal header", 2)?;
    for (offset, value, observed) in [
        (0, 0xff00_0000u32, "journal magic"),
        (20, 513, "sector size"),
        (24, 1023, "page size"),
        (16, 0, "original catalog size"),
        (8, 0, "first journal batch"),
    ] {
        let mut bytes = original.to_vec();
        bytes
            .get_mut(offset..offset + 4)
            .context("Missing journal field")?
            .copy_from_slice(&value.to_be_bytes());
        fs::write(hot.journal, bytes)?;
        hot.refused(observed, 2)?;
    }
    fs::write(hot.journal, original)?;
    let copy = dir.join(format!("t.db.format-{}", STEP.oldest));
    let saved = dir.join("independent-copy");
    fs::rename(&copy, &saved)?;
    fs::hard_link(hot.path, &copy)?;
    let linked = fs::read(&copy)?;
    hot.refused("another hard link", 2)?;
    assert!(fs::read(&copy)? == linked);
    fs::remove_file(&copy)?;
    fs::rename(saved, &copy)?;

    ordinary_probes(hot, dir, &copy, original.len())
}

fn ordinary_probes(hot: &Hot<'_>, dir: &Path, copy: &Path, journal_len: usize) -> Result<()> {
    // Start from the committed copy, not the spilled main without its journal.
    let clean = dir.join("replacement");
    fs::copy(copy, &clean)?;
    Connection::open(&clean)?.pragma_update(None, "user_version", STEP.current)?;
    fs::rename(clean, hot.path)?;
    fs::write(hot.journal, vec![0; journal_len])?;
    let before = fs::read(hot.path)?;
    let _shared = reader_lock(hot.path, false)?;
    hot.admit()?;
    assert_eq!(opens::take(), (1, 0), "zeroed journal took the hot path");
    assert!(before == fs::read(hot.path)?);
    assert!(fs::read(hot.journal)?.iter().all(|&b| b == 0));
    fs::remove_file(hot.journal)?;
    let wal = Connection::open(hot.path)?;
    let mode: String = wal.query_row("PRAGMA journal_mode=WAL", [], |row| row.get(0))?;
    assert_eq!(mode, "wal");
    wal.close().map_err(|(_, err)| err)?;
    assert_eq!(opens::take().1, 1);
    #[cfg(target_os = "linux")]
    let closed = testing::writable_close(hot.path)?;
    hot.admit()?;
    assert_eq!(
        opens::take(),
        (1, 0),
        "WAL catalog entered rollback admission"
    );
    #[cfg(target_os = "linux")]
    assert!(!closed()?);
    // A first probe with another SQLite failure also keeps its own meaning,
    // rather than failing with CatalogBusy at the exclusive reader gate.
    fs::write(hot.path, [0x5a; 512])?;
    let err = refusal(hot.admit())?;
    assert!(
        matches!(err.downcast_ref::<rusqlite::Error>(), Some(rusqlite::Error::SqliteFailure(f, _)) if f.extended_code == ffi::SQLITE_NOTADB),
        "{err:#}"
    );
    assert_eq!(opens::take(), (1, 0));
    Ok(())
}
