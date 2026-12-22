//! Publish a standalone migration copy once and preserve it across retries.

use crate::db::sqlite;
use crate::utils::format::escaped_path;
use anyhow::{Context, Result};
use rusqlite::{Connection, OpenFlags};
use rustix::fs::{Mode, OFlags};
use std::{
    fs::{self, File},
    io::ErrorKind,
    os::unix::fs::{FileExt as _, MetadataExt as _},
    path::{Path, PathBuf},
};

fn check_copy(source: &Connection, path: &Path, copy: &Path, number: i64) -> Result<()> {
    use anyhow::ensure;
    ensure!(
        fs::symlink_metadata(copy)?.is_file(),
        "not a regular file or is a symbolic link"
    );
    let file = File::from(rustix::fs::open(
        copy,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )?);
    let opened = file.metadata()?;
    let live = fs::metadata(path)?;
    ensure!(opened.is_file(), "not a regular file");
    ensure!(
        (opened.dev(), opened.ino()) != (live.dev(), live.ino()),
        "the copy is a hard link to the live catalog"
    );
    ensure!(
        opened.uid() == live.uid(),
        "the owner differs from the catalog owner"
    );
    // Reject WAL before even a read-only connection can create sidecars.
    let mut versions = [0; 2];
    file.read_exact_at(&mut versions, 18)
        .context("cannot read the journal mode")?;
    ensure!(versions == [1, 1], "not a standalone DELETE-mode copy");
    let dir = copy.parent().context("Copy has no directory")?;
    let canonical = fs::canonicalize(dir)?.join(copy.file_name().context("Copy has no name")?);
    let conn = Connection::open_with_flags(
        canonical,
        sqlite::READ_ONLY | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )?;
    let mode: String = conn.query_row("PRAGMA journal_mode", [], |row| row.get(0))?;
    ensure!(mode.eq_ignore_ascii_case("delete"), "not in DELETE mode");
    ensure!(
        sqlite::application_id(&conn)? == sqlite::APPLICATION_ID,
        "missing backup catalog mark"
    );
    ensure!(
        sqlite::format_number(&conn)? == number,
        "not catalog format {number}"
    );
    let saved = sqlite::recovery_public_key_in(&conn).context("cannot read the saved identity")?;
    let live = sqlite::recovery_public_key_in(source)
        .context("cannot read the catalog's backup identity")?;
    ensure!(
        live.as_bytes() == saved.as_bytes(),
        "the copy belongs to another backup"
    );
    Ok(())
}

#[cfg(test)]
thread_local! {
    pub(super) static FAIL_SYNC: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// The most pages the copy may take, as if its filesystem were full.
    pub(super) static COPY_PAGES: std::cell::Cell<Option<u32>> = const { std::cell::Cell::new(None) };
}

fn sync_directory(dir: &Path) -> Result<()> {
    #[cfg(test)]
    anyhow::ensure!(!FAIL_SYNC.get(), "injected directory sync failure");
    File::open(dir)?.sync_all()?;
    Ok(())
}

pub(super) fn keep_copy(source: &Connection, path: &Path, from: i64) -> Result<PathBuf> {
    let dir = path.parent().context("Catalog has no directory")?;
    let mut name = path.as_os_str().to_owned();
    name.push(format!(".format-{from}"));
    let copy = PathBuf::from(name);
    let exists = |file: &Path| match fs::symlink_metadata(file) {
        Ok(_) => Ok(true),
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(false),
        Err(err) => Err(err),
    };
    for suffix in ["-wal", "-shm", "-journal"] {
        let mut side = copy.as_os_str().to_owned();
        side.push(suffix);
        anyhow::ensure!(
            !exists(Path::new(&side))?,
            "Migration copy {} has a {suffix} sidecar. Check its origin and preserve the \
             conflicting files separately before retrying.",
            escaped_path(&copy)
        );
    }
    if exists(&copy)? {
        check_copy(source, path, &copy, from).with_context(|| {
            format!(
                "Invalid migration copy {}. Check its origin and preserve the conflicting copy \
             separately before retrying.",
                escaped_path(&copy)
            )
        })?;
    } else {
        publish(source, path, &copy, from)?;
    }
    // A previous attempt may have stopped after publication but before sync.
    sync_directory(dir)?;
    Ok(copy)
}

pub(super) const PAGE_COUNT: &str = "PRAGMA main.page_count";

fn publish(source: &Connection, path: &Path, copy: &Path, from: i64) -> Result<()> {
    use rusqlite::backup::{Backup, StepResult};
    use rustix::fs::fchmod;
    let dir = path.parent().context("Catalog has no directory")?;
    let mut name = copy.file_name().context("Copy has no name")?.to_owned();
    name.push("-tmp-");
    let tmp = tempfile::Builder::new().prefix(&name).tempfile_in(dir)?;
    fchmod(tmp.as_file(), Mode::RUSR | Mode::WUSR)?;
    // Like the reader lock: what root makes here is the catalog owner's.
    crate::utils::stat::give_to_catalog_owner(tmp.as_file(), &rustix::fs::stat(path)?)?;
    let pages: i64 = source.query_row(PAGE_COUNT, [], |row| row.get(0))?;
    {
        let mut dest = Connection::open_with_flags(tmp.path(), OpenFlags::SQLITE_OPEN_READ_WRITE)?;
        sqlite::catalog_cache(&dest)?;
        dest.execute_batch("PRAGMA synchronous = FULL; PRAGMA fullfsync = ON;")?;
        #[cfg(test)]
        if let Some(pages) = COPY_PAGES.get() {
            dest.pragma_update(None, "max_page_count", pages)?;
        }
        {
            let backup = Backup::new(source, &mut dest)?;
            loop {
                match backup.step(1024)? {
                    StepResult::Done => break,
                    StepResult::More => {
                        #[cfg(test)]
                        super::restart::stop_at("more")?;
                    }
                    _ => return Err(anyhow::anyhow!("Catalog is busy while making the copy")),
                }
            }
        }
        let mode: String = dest.query_row("PRAGMA journal_mode = DELETE", [], |row| row.get(0))?;
        anyhow::ensure!(
            mode.eq_ignore_ascii_case("delete"),
            "Cannot make the copy a single file"
        );
        dest.close().map_err(|(_, err)| err)?;
    }
    tmp.as_file().sync_all()?;
    {
        let check =
            Connection::open_with_flags(sqlite::unchanging(tmp.path()), sqlite::READ_UNCHANGING)?;
        anyhow::ensure!(
            sqlite::application_id(&check)? == sqlite::APPLICATION_ID
                && sqlite::format_number(&check)? == from
                && check.query_row(PAGE_COUNT, [], |row| row.get::<_, i64>(0))? == pages,
            "The copy does not match the catalog mark, format and page count"
        );
    }
    // The error would keep the temporary copy for as long as it lives.
    tmp.persist_noclobber(copy)
        .map_err(|err| err.error)
        .with_context(|| format!("Cannot publish {}", escaped_path(copy)))?;
    Ok(())
}
