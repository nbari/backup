//! Admit a named writer before its first reader, key lookup or pool.

#[cfg(test)]
mod restart;
mod rollback;
#[cfg(test)]
mod tests;

use super::{catalog_file, check_catalog_format, needs_rollback, probe};
use crate::{
    engine::lock::{CatalogLock, exclusive_reader_lock},
    utils::format::escaped_path,
};
use anyhow::{Context, Result, ensure};
use std::{io::Write as _, path::Path};

pub(crate) use super::probe::refuse_unsupported_if_known;

pub(crate) fn admit_writer(db_path: &Path, lock: &CatalogLock) -> Result<()> {
    let path = catalog_file(db_path)?;
    let name = path
        .file_stem()
        .and_then(std::ffi::OsStr::to_str)
        .context("Invalid backup name")?;
    let parent = path.parent().context("Catalog has no directory")?;
    lock.ensure_covers(parent, name)?;
    ensure!(
        path == parent.join(format!("{name}.db")),
        "Not the locked catalog: {}",
        escaped_path(&path)
    );
    let directory = crate::engine::ownership::writer(parent, name)?;
    let probe = || -> Result<()> {
        let conn = probe::open_at(&directory, Path::new(&format!("{name}.db")), &path)?;
        check_catalog_format(&conn, &path)
    };
    match probe() {
        Err(err) if needs_rollback(&err) => {}
        result => return result,
    }
    // The failed connection is already closed. Never upgrade a shared gate.
    let gate = exclusive_reader_lock(&directory, &path)?;
    #[cfg(test)]
    restart::before_retry(&path)?;
    match probe() {
        Err(err) if needs_rollback(&err) => {}
        result => return result,
    }
    let ((), live, space) = rollback::inspect(&path, &directory)
        .and_then(|inputs| inputs.trial(parent, &directory))
        .map_err(|err| {
            if err.is::<super::UnsupportedFormat>() && err.chain().len() == 1 {
                err
            } else {
                err.context(format!(
                    "Cannot recover {}. Leave the catalog and its sidecars together",
                    escaped_path(&path)
                ))
            }
        })?;
    let format = super::CATALOG_FORMAT;
    (|| -> Result<()> {
        let _source = rollback::finish(&live)?;
        #[cfg(test)]
        restart::live_classified(&live)?;
        lock.rollback_gate.get_or_init(|| std::sync::Arc::new(gate));
        let _ = writeln!(
            std::io::stderr(),
            "Finished rollback of {} at format {format}.\n{space}.",
            escaped_path(&path)
        );
        Ok(())
    })()
    .with_context(|| format!(
        "Post-write failure at {}: the live catalog may have been rolled back. Leave the catalog and its sidecars together. Nothing is retried. Private trial: format {format}.\n{space}.",
        escaped_path(&path)
    ))
}
