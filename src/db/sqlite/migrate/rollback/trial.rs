//! Private and live playback use the same non-creating open and page-one read.
use super::{super::Formats, Inputs};
use crate::db::sqlite::{self, CatalogFormat, READ_ONLY};
use anyhow::{Result, anyhow};
use rusqlite::{Connection, OpenFlags};
use rustix::fd::OwnedFd;
use std::path::{Path, PathBuf};

impl Inputs {
    pub(in crate::db::sqlite::migrate) fn trial(
        self,
        parent: &Path,
        directory: &OwnedFd,
        formats: Formats,
    ) -> Result<(i64, PathBuf, String)> {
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

// Keep the original mismatch labels independent of any release report.
fn classification(found: &CatalogFormat) -> String {
    match found {
        CatalogFormat::Current => "Current".to_owned(),
        CatalogFormat::Supported(n) => format!("Supported({n})"),
        CatalogFormat::TooOld(n) => format!("TooOld({n})"),
        CatalogFormat::Newer(n, _) => format!("Newer({n})"),
        CatalogFormat::Legacy => "Legacy".to_owned(),
        CatalogFormat::Foreign => "Foreign".to_owned(),
    }
}

pub(in crate::db::sqlite::migrate) fn finish(
    path: &Path,
    formats: Formats,
    trial: i64,
) -> Result<Connection> {
    playback(path, "live")?;
    let fresh = open(
        path,
        READ_ONLY,
        "Cannot reopen live catalog for classification",
    )?;
    let found = sqlite::classify(&fresh, formats.oldest, formats.current)
        .map_err(|err| failure("Cannot classify catalog after live rollback", &err))?;
    #[cfg(test)]
    let found = super::super::restart::boundary::live_classification(found);
    let expected = if trial == formats.current {
        CatalogFormat::Current
    } else {
        CatalogFormat::Supported(trial)
    };
    if found != expected {
        let note = if let CatalogFormat::Newer(_, Some(report)) = &found {
            format!("; {report}")
        } else {
            String::new()
        };
        anyhow::bail!(
            "Live rollback classification {} differs from private trial {} (format {trial}){note}",
            classification(&found),
            classification(&expected)
        );
    }
    Ok(fresh)
}

pub(super) fn recovered_format(path: &Path, formats: Formats) -> Result<i64> {
    reproduce(path)?;
    let mark = playback(path, "private")?;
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
            CatalogFormat::Newer(n, report) => {
                let note = report.map_or_else(String::new, |text| format!("; {text}"));
                anyhow::bail!("Private rollback gives a newer catalog of format {n}{note}")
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
