//! Only a checked page-one read on the private writable connection performs playback.
use super::{super::Formats, Inputs};
use crate::db::sqlite::{self, CatalogFormat, READ_ONLY};
use anyhow::{Result, anyhow};
use rusqlite::{Connection, OpenFlags};
use rustix::fd::OwnedFd;
use std::path::Path;

impl Inputs {
    pub(in crate::db::sqlite::migrate) fn trial(
        self,
        parent: &Path,
        directory: &OwnedFd,
        formats: Formats,
    ) -> Result<(i64, String)> {
        self.on_copy(parent, directory, |path| recovered_format(path, formats))
    }
}

// SQLite's message can contain the unescaped path. Report the phase and
// extended code instead; the caller already reports the escaped live path.
fn failure(phase: &str, err: &anyhow::Error) -> anyhow::Error {
    if let Some(rusqlite::Error::SqliteFailure(code, _)) = err.downcast_ref::<rusqlite::Error>() {
        anyhow!("{phase}: SQLite error {}", code.extended_code)
    } else {
        anyhow!("{phase}: no SQLite result code")
    }
}

fn open(path: &Path, access: OpenFlags, phase: &str) -> Result<Connection> {
    Connection::open_with_flags(
        path,
        access | OpenFlags::SQLITE_OPEN_NO_MUTEX | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )
    .map_err(|err| failure(phase, &err.into()))
}

fn close(connection: Connection, phase: &str) -> Result<()> {
    connection
        .close()
        .map_err(|(_, e)| failure(phase, &e.into()))
}

fn reproduce(path: &Path) -> Result<()> {
    let conn = open(path, READ_ONLY, "Cannot open private copy for first read")?;
    let first = sqlite::application_id(&conn);
    let result = match first {
        Err(e) if sqlite::needs_rollback(&e) => Ok(()),
        Err(e) => Err(failure(
            "First read of private copy did not reproduce SQLite error 776",
            &e,
        )),
        Ok(id) => Err(anyhow!(
            "First read of private copy gave application ID {id}, not SQLite error 776"
        )),
    };
    super::scratch::after(result, close(conn, "Cannot close first private read"))
}

pub(super) fn recovered_format(path: &Path, formats: Formats) -> Result<i64> {
    reproduce(path)?;
    let conn = open(
        path,
        OpenFlags::SQLITE_OPEN_READ_WRITE,
        "Cannot open private copy for rollback",
    )?;
    let mark = conn.query_row("PRAGMA main.application_id", [], |row| row.get::<_, i64>(0));
    let mark =
        mark.map_err(|err| failure("Cannot read page one during private rollback", &err.into()));
    let closed = close(conn, "Cannot close private rollback connection");
    #[cfg(test)]
    let closed = closed.and_then(|()| Ok(super::tests::fault("pager-close")?));
    let mark = super::scratch::after(mark, closed)?;
    let fresh = open(
        path,
        READ_ONLY,
        "Cannot reopen private copy for classification",
    )?;
    let found = sqlite::classify(&fresh, formats.oldest, formats.current)
        .map_err(|err| failure("Cannot classify catalog after private rollback", &err));
    let format =
        match super::scratch::after(found, close(fresh, "Cannot close private classification"))? {
            CatalogFormat::Current => formats.current,
            CatalogFormat::Supported(n) => n,
            CatalogFormat::Newer(n) => {
                anyhow::bail!("Private rollback gives a newer catalog of format {n}")
            }
            CatalogFormat::TooOld(n) => {
                anyhow::bail!(
                    "Private rollback gives a catalog below the supported floor (format {n})"
                )
            }
            CatalogFormat::Legacy => {
                anyhow::bail!("Private rollback gives an unmarked legacy catalog")
            }
            CatalogFormat::Foreign if mark == 0 => {
                anyhow::bail!("Private rollback gives an unmarked database (not a backup catalog)")
            }
            CatalogFormat::Foreign => {
                anyhow::bail!("Private rollback gives a foreign database (not a backup catalog)")
            }
        };
    anyhow::ensure!(
        mark == sqlite::APPLICATION_ID,
        "Private rollback gave inconsistent catalog marks"
    );
    #[cfg(test)]
    super::super::restart::trial_classified(path)?;
    Ok(format)
}
