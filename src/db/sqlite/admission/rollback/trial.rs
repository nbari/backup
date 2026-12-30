//! Private and live playback use the same non-creating open and page-one read.
use super::Inputs;
use crate::db::sqlite::{self, CatalogFormat, READ_ONLY};
use anyhow::{Result, anyhow};
use rusqlite::{Connection, OpenFlags};
use rustix::fd::OwnedFd;
use std::path::{Path, PathBuf};

impl Inputs {
    pub(in crate::db::sqlite::admission) fn trial(
        self,
        parent: &Path,
        directory: &OwnedFd,
    ) -> Result<((), PathBuf, String)> {
        self.on_copy(parent, directory, check_recovered_catalog)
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

fn playback(path: &Path, site: &str) -> Result<i64> {
    let conn = open(
        path,
        OpenFlags::SQLITE_OPEN_READ_WRITE,
        &format!("Cannot open {site} catalog for rollback"),
    )?;
    let mark = conn.query_row("PRAGMA main.application_id", [], |row| row.get::<_, i64>(0));
    let mark = mark.map_err(|err| {
        failure(
            &format!("Cannot read page one during {site} rollback"),
            &err.into(),
        )
    });
    let closed = close(conn, &format!("Cannot close {site} rollback connection"));
    #[cfg(test)]
    let closed = closed.and_then(|()| {
        if site == "live" {
            super::super::restart::boundary::live_closed()
        } else {
            Ok(super::tests::fault("pager-close")?)
        }
    });
    super::scratch::after(mark, closed)
}

fn classification(found: &CatalogFormat) -> String {
    match found {
        CatalogFormat::Current => "Current".to_owned(),
        CatalogFormat::Release05 => "Release05".to_owned(),
        CatalogFormat::TooOld(n) => format!("TooOld({n})"),
        CatalogFormat::Newer(n) => format!("Newer({n})"),
        CatalogFormat::Legacy => "Legacy".to_owned(),
        CatalogFormat::Foreign => "Foreign".to_owned(),
    }
}

pub(in crate::db::sqlite::admission) fn finish(path: &Path) -> Result<Connection> {
    playback(path, "live")?;
    let fresh = open(
        path,
        READ_ONLY,
        "Cannot reopen live catalog for classification",
    )?;
    let found = sqlite::classify(&fresh)
        .map_err(|err| failure("Cannot classify catalog after live rollback", &err))?;
    #[cfg(test)]
    let found = super::super::restart::boundary::live_classification(found);
    let expected = CatalogFormat::Current;
    if found != expected {
        anyhow::bail!(
            "Live rollback classification {} differs from private trial {} (format {})",
            classification(&found),
            classification(&expected),
            sqlite::CATALOG_FORMAT,
        );
    }
    Ok(fresh)
}

pub(super) fn check_recovered_catalog(path: &Path) -> Result<()> {
    reproduce(path)?;
    let mark = playback(path, "private")?;
    let fresh = open(
        path,
        READ_ONLY,
        "Cannot reopen private copy for classification",
    )?;
    let found = sqlite::classify(&fresh)
        .map_err(|err| failure("Cannot classify catalog after private rollback", &err));
    match super::scratch::after(found, close(fresh, "Cannot close private classification"))? {
        CatalogFormat::Current => (),
        CatalogFormat::Release05 => anyhow::bail!(crate::RELEASE_05_ADVICE),
        CatalogFormat::Newer(n) => {
            anyhow::bail!("Catalog format {n} needs a newer release of backup.")
        }
        CatalogFormat::TooOld(n) => {
            anyhow::bail!("Private rollback gives an unsupported catalog of format {n}")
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
    }
    anyhow::ensure!(
        mark == sqlite::APPLICATION_ID,
        "Private rollback gave inconsistent catalog marks"
    );
    #[cfg(test)]
    super::super::restart::trial_classified(path)?;
    Ok(())
}
