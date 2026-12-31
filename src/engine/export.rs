//! `backup export`: a browse-only copy of a backup's history.
//!
//! The export is a new SQLite file with a schema and a format number of its
//! own ([`build`]), made from one read-only snapshot of the catalog: the tree
//! and its versions, where each version is held, and nothing else
//! ([`inventory`]). It is sealed to a view key by default ([`seal`]).
//!
//! The catalog is opened as `view` opens it: read-only, sharing its reader
//! lock, without the writer lock, so a run at work goes on and what it has
//! not completed is not exported. The export is built in a private scratch
//! directory, then copied or sealed into the output, which is made new
//! (never replacing what exists), readable by its owner alone, removed again
//! on a failure ([`made`]), and synced before success is told. [`unseal`]
//! gives back the export a sealed one holds.

mod build;
// The classification of every catalog column, which its test holds the
// catalog to: nothing outside the tests reads it.
#[cfg(test)]
mod inventory;
mod key;
mod made;
mod seal;
#[cfg(test)]
pub(crate) mod tests;
mod unseal;

pub use key::ViewKey;
pub use unseal::{Unsealed, unseal};

use crate::{
    db::sqlite::SqliteCatalog,
    engine::scratch::{ScratchDirectory, close_work},
    utils::format::escaped_path,
};
use anyhow::{Context, Result, anyhow, bail};
use made::Made;
use std::{
    io::{self, BufReader, BufWriter, Seek, Write},
    path::PathBuf,
};

/// The name of the export database in its scratch directory.
const WORK_FILE: &str = "export.sqlite";

/// How the export is written.
#[derive(Debug)]
pub enum Sealing {
    /// The SQLite file as it is.
    Plain,
    /// Sealed to a key made for this export, which the caller gives once.
    FreshKey,
    /// Sealed to the key in this key file, which is made when it is missing.
    KeyFile(PathBuf),
}

/// An export to make.
#[derive(Debug)]
pub struct ExportRequest {
    pub config_dir: PathBuf,
    pub name: String,
    /// The completed version to export alone; every completed version when
    /// there is none.
    pub version: Option<i64>,
    /// The file to write. It must not exist.
    pub file: PathBuf,
    pub sealing: Sealing,
    /// Where the scratch directory goes: the configuration directory when
    /// there is none.
    pub temp_dir: Option<PathBuf>,
    /// When the export is made (Unix seconds), as `About.made_at` has it.
    pub made_at: i64,
}

/// What it was sealed to.
#[derive(Debug)]
pub enum Sealed {
    Plain,
    /// The key made for it, given once to the caller's `give_key`.
    FreshKey,
    /// The key in a key file, and whether the file was made now.
    KeyFile {
        path: PathBuf,
        created: bool,
    },
}

/// What an export wrote.
#[derive(Debug)]
pub struct Exported {
    pub first_version: i64,
    pub last_version: i64,
    pub versions: u64,
    pub entries: u64,
    /// The length of the file written.
    pub bytes: u64,
    pub sealed: Sealed,
    /// Why the scratch directory of the export is left behind, if it is.
    pub scratch_left: Option<String>,
}

/// Write the export of backup `request.name` to `request.file`. A key made
/// for it is given to `give_key` once the export is written and synced: it
/// is what opens the export, so the export is removed when it cannot be
/// given.
///
/// # Errors
/// Returns an error if the backup does not exist, its catalog cannot be read
/// in this format, the file exists, there is no completed version to export
/// (or `version` is not one), the export cannot be made or written, or
/// `give_key` fails; the typed
/// [`CatalogBusy`](crate::engine::lock::CatalogBusy) while a writer that finished a rollback holds the catalog. After an error, nothing this export made is left at `file`
/// (what took its name meanwhile is left, and the error says so).
pub fn export(
    request: &ExportRequest,
    give_key: impl FnOnce(&ViewKey) -> Result<()>,
) -> Result<Exported> {
    let db = request.config_dir.join(format!("{}.db", request.name));
    if !db.exists() {
        bail!(
            "No backup named \"{}\" found. Create a new backup first.",
            request.name
        );
    }
    let catalog = SqliteCatalog::open_to_read(&db)?;
    let excluded = (!super::ownership::owns(&db)?).then_some(request.config_dir.as_path());
    let output = Made::create_outside(&request.file, excluded)?;
    match write_export(&catalog, request, &output, excluded, give_key) {
        Ok(exported) => Ok(exported),
        Err(err) => Err(output.discard(err)),
    }
}

fn write_export(
    catalog: &SqliteCatalog,
    request: &ExportRequest,
    output: &Made,
    excluded: Option<&std::path::Path>,
    give_key: impl FnOnce(&ViewKey) -> Result<()>,
) -> Result<Exported> {
    let (key, key_file) = match &request.sealing {
        Sealing::Plain => (None, None),
        Sealing::FreshKey => (Some(ViewKey::random()?), None),
        Sealing::KeyFile(path) => {
            let (key, created) = ViewKey::from_file_outside(path, excluded)?;
            (Some(key), Some((path.clone(), created)))
        }
    };
    let base = super::ownership::reader_base(catalog.db_path(), request.temp_dir.as_deref())?;
    let (mut directory, _) = base.scratch()?;
    let written = in_scratch(catalog, request, output, key.as_ref(), &mut directory);
    let scratch_left = close_work(&directory);
    let built = match (written, &scratch_left) {
        (Err(err), Some(left)) => return Err(err.context(left.clone())),
        (written, _) => written?,
    };
    let sealed = match (key, key_file) {
        (None, _) => Sealed::Plain,
        (Some(_), Some((path, created))) => Sealed::KeyFile { path, created },
        (Some(key), None) => {
            give_key(&key).with_context(|| {
                format!(
                    "Cannot give the view key of {}, and nothing else can open it",
                    escaped_path(&request.file)
                )
            })?;
            Sealed::FreshKey
        }
    };
    Ok(Exported {
        first_version: built.first_version,
        last_version: built.last_version,
        versions: built.versions,
        entries: built.entries,
        bytes: output.file().metadata()?.len(),
        sealed,
        scratch_left,
    })
}

/// Build the export in `directory` and write it to `output`.
fn in_scratch(
    catalog: &SqliteCatalog,
    request: &ExportRequest,
    output: &Made,
    key: Option<&ViewKey>,
    directory: &mut ScratchDirectory,
) -> Result<build::Built> {
    directory.create_database_file(WORK_FILE)?;
    let path = directory.path().canonicalize()?.join(WORK_FILE);
    let Some(built) = build::build(catalog, &path, request.version, request.made_at)? else {
        return Err(match request.version {
            // Why there is none: removed by prune, or never completed.
            Some(version) => match catalog.completed_version(&request.name, version) {
                Err(err) => err,
                Ok(_) => anyhow!("Backup \"{}\" has no version {version}.", request.name),
            },
            None => anyhow!(
                "Backup \"{}\" has no completed version yet: run `backup run {}` first.",
                request.name,
                request.name
            ),
        });
    };
    let mut work = directory.database_file()?;
    if key.is_some() && work.metadata()?.len() > seal::LIMIT {
        bail!("export database exceeds 1 TiB");
    }
    work.rewind()?;
    let work = BufReader::new(work);
    let out = BufWriter::new(output.file());
    let out = match key {
        None => copy(work, out)?,
        Some(key) => seal::seal(work, out, key, catalog.backup_id()?, directory.path())?,
    };
    out.into_inner().map_err(io::IntoInnerError::into_error)?;
    output.sync()?;
    Ok(built)
}

fn copy<W: Write>(mut input: impl io::Read, mut out: W) -> Result<W> {
    io::copy(&mut input, &mut out)?;
    Ok(out)
}
