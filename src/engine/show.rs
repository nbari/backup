use crate::{
    db::sqlite::{SqliteCatalog, UnsupportedFormat},
    engine::{lock::CatalogBusy, prune::open_catalog, walk::volume_gone},
    utils::format::escaped_path,
};
use anyhow::{Context, Result};
use indicatif::BinaryBytes;
use std::{
    collections::HashMap,
    fs,
    path::{Path, PathBuf},
};

pub(crate) struct SourceMounts<'a> {
    pub(crate) above: Vec<(&'a Path, &'static str)>,
    pub(crate) below: Vec<(&'a Path, &'static str)>,
}

pub(crate) struct RecordedMounts(HashMap<PathBuf, &'static str>);

impl RecordedMounts {
    pub(crate) fn of(&self, source: &Path, directory: bool) -> SourceMounts<'_> {
        let above = source
            .ancestors()
            // A configured file is on the mount of the directory it is in.
            .skip(usize::from(!directory))
            .filter_map(|path| {
                self.0
                    .get_key_value(path)
                    .map(|(key, &state)| (key.as_path(), state))
            })
            .collect();
        let mut below = Vec::new();
        if directory {
            below.extend(self.0.iter().filter_map(|(path, &state)| {
                (path != source && path.starts_with(source)).then_some((path.as_path(), state))
            }));
            below.sort_unstable();
        }
        SourceMounts { above, below }
    }
}

/// Show one backup and look at only its relevant recorded mount points.
pub(crate) fn named(config_dir: &Path, name: &str) -> Result<(BackupDefinition, RecordedMounts)> {
    let catalog = open_catalog(config_dir, name)?;
    let backup = definition(name.to_owned(), &catalog)?;
    let mounts = catalog.mount_points()?;
    drop(catalog);
    let mut relevant = HashMap::new();
    for source in backup.directories.iter().chain(&backup.files) {
        relevant.extend(
            source
                .ancestors()
                .filter_map(|path| mounts.get_key_value(path))
                .map(|(path, &recorded)| (path, recorded)),
        );
    }
    for (path, &recorded) in &mounts {
        if backup
            .directories
            .iter()
            .any(|source| path != source && path.starts_with(source))
        {
            relevant.insert(path, recorded);
        }
    }
    let states = relevant
        .into_iter()
        .map(|(path, recorded)| {
            let state = match volume_gone(path, recorded) {
                Some(false) => "mounted",
                Some(true) => "not mounted",
                None => "cannot tell",
            };
            (path.clone(), state)
        })
        .collect();
    Ok((backup, RecordedMounts(states)))
}

pub struct BackupDefinition {
    pub name: String,
    /// Why nothing else of the backup is listed: its catalog is of a format
    /// this release does not open, or another command holds it exclusively
    /// (a writer that finished a rollback).
    pub note: Option<String>,
    pub directories: Vec<PathBuf>,
    pub files: Vec<PathBuf>,
    pub destinations: Vec<String>,
    /// How many recipients it has, the founding one included.
    pub recipients: usize,
    pub latest: Option<crate::db::sqlite::VersionDetails>,
}

/// List configured backups in a config directory. A backup whose catalog is
/// of a format this release does not open is listed with the refusal, as one
/// whose reader lock is busy is, and the others are listed all the same.
///
/// # Errors
/// Returns an error if backup databases cannot be listed or read for another
/// reason than their format.
pub fn list(config_dir: &Path) -> Result<Vec<BackupDefinition>> {
    entries(config_dir)?.collect()
}

pub(crate) fn entries(config_dir: &Path) -> Result<impl Iterator<Item = Result<BackupDefinition>>> {
    Ok(get_db_files(config_dir)?
        .into_iter()
        .map(|path| listed(&path).with_context(|| format!("Cannot read {}", escaped_path(&path)))))
}

fn listed(path: &Path) -> Result<BackupDefinition> {
    let name = escaped_path(Path::new(
        path.file_stem()
            .context("Invalid backup database file name")?,
    ));
    let note = match SqliteCatalog::open_to_read(path) {
        Ok(catalog) => return definition(name, &catalog),
        Err(err) if err.is::<CatalogBusy>() => {
            "Another command is using this catalog. Try again when it has finished.".to_owned()
        }
        Err(err) if err.is::<UnsupportedFormat>() => err.to_string(),
        Err(err) => return Err(err),
    };
    Ok(BackupDefinition {
        name,
        note: Some(note),
        directories: Vec::new(),
        files: Vec::new(),
        destinations: Vec::new(),
        recipients: 0,
        latest: None,
    })
}

fn definition(name: String, catalog: &SqliteCatalog) -> Result<BackupDefinition> {
    let limits: HashMap<_, _> = catalog.size_limits()?.into_iter().collect();
    let mut directories = catalog.configured_directories()?;
    directories.sort();
    Ok(BackupDefinition {
        name,
        note: None,
        directories,
        files: catalog.configured_files()?,
        // By their labels: a stored target is never printed.
        destinations: catalog
            .destinations()?
            .iter()
            .map(|site| match limits.get(&site.id) {
                Some(&limit) => {
                    format!("{} (size limit {})", site.described(), BinaryBytes(limit))
                }
                None => site.described(),
            })
            .collect(),
        recipients: catalog.people()?.len(),
        latest: catalog.latest_details()?,
    })
}

fn get_db_files(dir: &Path) -> Result<Vec<PathBuf>> {
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        // A trailing slash would make even lstat follow a dangling link.
        Err(err)
            if err.kind() == std::io::ErrorKind::NotFound
                && matches!(
                    rustix::fs::lstat(dir.components().collect::<PathBuf>()),
                    Err(rustix::io::Errno::NOENT)
                ) =>
        {
            return Ok(Vec::new());
        }
        Err(err) => return Err(err).with_context(|| format!("Cannot list {}", escaped_path(dir))),
    };
    let mut db_files = Vec::new();

    for entry in entries {
        let entry = entry?;
        let path = entry.path();

        if super::reserved_work_name(entry.file_name().as_encoded_bytes()).is_none()
            && path.is_file()
            && let Some(extension) = path.extension()
            && extension == "db"
        {
            db_files.push(path);
        }
    }

    Ok(db_files)
}

#[cfg(test)]
mod tests {
    use super::*;
    use anyhow::{Result, anyhow};
    use std::fs::File;
    use tempfile::tempdir;

    /// Listing the backups writes nothing to their catalogs.
    #[test]
    fn backups_are_listed_where_nothing_can_be_written() -> Result<()> {
        let dir = crate::engine::testing::temp_config()?;
        crate::engine::create::created(crate::engine::create::CreateBackupRequest {
            retention: Vec::new(),
            name: "demo".to_string(),
            config_dir: dir.path().to_path_buf(),
            directories: vec![PathBuf::from("/srv/data")],
            files: Vec::new(),
            destinations: Vec::new(),
        })?;
        let _unwritable = crate::engine::testing::Unwritable::new(dir.path())?;

        let backups = list(dir.path())?;
        assert_eq!(backups.len(), 1);
        Ok(())
    }

    /// A catalog of a format this release does not open is listed with its
    /// refusal, in the words of the open, and the other backups beside it
    /// are listed in full.
    #[test]
    fn a_catalog_of_another_format_is_listed_with_its_refusal() -> Result<()> {
        let dir = crate::engine::testing::temp_config()?;
        for name in ["old", "fresh"] {
            crate::engine::create::created(crate::engine::create::CreateBackupRequest {
                retention: Vec::new(),
                name: name.to_string(),
                config_dir: dir.path().to_path_buf(),
                directories: vec![PathBuf::from("/srv/data")],
                files: Vec::new(),
                destinations: Vec::new(),
            })?;
        }
        let old = dir.path().join("old.db");
        rusqlite::Connection::open(&old)?.pragma_update(None, "user_version", 97)?;
        let Err(refusal) = SqliteCatalog::open_to_read(&old) else {
            return Err(anyhow!("opened a catalog of format 97"));
        };

        let backups = list(dir.path())?;
        let listed = |name: &str| {
            backups
                .iter()
                .find(|backup| backup.name == name)
                .ok_or_else(|| anyhow!("{name} is not listed"))
        };
        assert_eq!(backups.len(), 2);
        let old = listed("old")?;
        assert_eq!(old.note.as_deref(), Some(refusal.to_string().as_str()));
        assert_eq!(old.directories, Vec::<PathBuf>::new());
        let fresh = listed("fresh")?;
        assert_eq!(fresh.note, None);
        assert_eq!(fresh.directories, vec![PathBuf::from("/srv/data")]);
        Ok(())
    }

    #[test]
    fn test_get_db_files() -> Result<()> {
        let dir = tempdir()?;
        let file = dir.path().join("test.db");
        File::create(&file)?;

        let r = get_db_files(dir.path())?;
        assert_eq!(r.len(), 1);
        Ok(())
    }

    #[test]
    fn show_treats_only_a_missing_directory_as_empty() -> Result<()> {
        let tmp = tempdir()?;
        let dir = tmp.path().join("config");
        assert!(list(&dir)?.is_empty());
        File::create(&dir)?;
        assert!(list(&dir).is_err());
        let link = tmp.path().join("broken\nlink");
        std::os::unix::fs::symlink("missing", &link)?;
        for path in [&link, &link.join("")] {
            let err = list(path).err().context("listed a broken link")?;
            assert_eq!(
                err.to_string(),
                format!("Cannot list {}", escaped_path(path))
            );
        }
        Ok(())
    }

    #[test]
    fn test_get_db_files_no_files() -> Result<()> {
        let dir = tempdir()?;
        let result = get_db_files(dir.path());
        assert!(result.is_ok());
        Ok(())
    }
}
