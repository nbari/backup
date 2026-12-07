//! Edit an existing backup's configured directories and files.
//!
//! Applies additions and removals, then re-establishes the same invariant
//! `create` does: directories are collapsed to non-overlapping parents, and any
//! configured file that falls under a configured directory is dropped.
//!
//! An edit that changes something works under the backup's lock: a run at work
//! reads the sources when it starts and the destinations when it stores, and an
//! edit in between would have it store the old sources in the new destinations.
//! An edit with nothing to add or remove only reads, and takes no lock.

use crate::{
    db::sqlite::SqliteCatalog,
    engine::{
        create::{ensure_absolute_destinations, ensure_absolute_sources, get_unique_dir_parents},
        lock::CatalogLock,
    },
    utils::format::escaped_path,
};
use anyhow::{Result, anyhow};
use std::{fs, path::PathBuf};

pub struct EditBackupRequest {
    pub name: String,
    pub config_dir: PathBuf,
    /// Source directories to add, as absolute paths (canonical from the CLI).
    pub add_directories: Vec<PathBuf>,
    /// Source files to add, as absolute paths (canonical from the CLI).
    pub add_files: Vec<PathBuf>,
    pub add_destinations: Vec<String>,
    pub remove_directories: Vec<PathBuf>,
    pub remove_files: Vec<PathBuf>,
    pub remove_destinations: Vec<String>,
}

pub struct EditBackupResult {
    pub directories: Vec<PathBuf>,
    pub files: Vec<PathBuf>,
    pub destinations: Vec<String>,
    /// Removals that named nothing in the backup, as they were given.
    pub unmatched_removals: Vec<String>,
}

/// Apply edits to a backup's configuration and return the resulting sets.
///
/// # Errors
/// Returns an error if an added source path is relative, if the backup database
/// is missing or cannot be updated, or
/// [`CatalogBusy`](crate::engine::lock::CatalogBusy) if the request changes
/// something while another command is at work on the backup.
pub fn edit(mut request: EditBackupRequest) -> Result<EditBackupResult> {
    ensure_absolute_sources(request.add_directories.iter().chain(&request.add_files))?;
    ensure_absolute_destinations(&request.add_destinations)?;
    // Resolved once: the lock and the catalog are in one directory, wherever the
    // working directory goes meanwhile.
    request.config_dir = std::path::absolute(&request.config_dir)?;

    let db_path = request.config_dir.join(format!("{}.db", request.name));

    let changes = !(request.add_directories.is_empty()
        && request.add_files.is_empty()
        && request.add_destinations.is_empty()
        && request.remove_directories.is_empty()
        && request.remove_files.is_empty()
        && request.remove_destinations.is_empty());
    // Held from before the configuration is read until the new one is written.
    let _lock = if changes {
        Some(CatalogLock::try_acquire_existing(
            &request.config_dir,
            &request.name,
        )?)
    } else if db_path.exists() {
        None
    } else {
        return Err(anyhow!(
            "No backup named \"{}\" found. Create a new backup first.",
            request.name
        ));
    };

    // Without a change the configuration is only read.
    let catalog = if changes {
        SqliteCatalog::open(&db_path)?
    } else {
        SqliteCatalog::open_to_read(&db_path)?
    };

    let mut unmatched_removals = Vec::new();

    // Directories: (existing ∪ added) \ removed, then collapse to unique parents.
    let existing = catalog.configured_directories()?;
    let remove = removal_targets(
        &existing,
        &request.add_directories,
        request.remove_directories,
        &mut unmatched_removals,
    );
    let directories = get_unique_dir_parents(merge(existing, request.add_directories, &remove));

    // Files: (existing ∪ added) \ removed, then drop any now covered by a dir.
    let existing = catalog.configured_files()?;
    let remove = removal_targets(
        &existing,
        &request.add_files,
        request.remove_files,
        &mut unmatched_removals,
    );
    let files = merge(existing, request.add_files, &remove)
        .into_iter()
        .filter(|file| !directories.iter().any(|dir| file.starts_with(dir)))
        .collect::<Vec<_>>();

    // Destinations are independent targets (no parent/child collapsing).
    let existing = catalog.configured_destinations()?;
    unmatched_removals.extend(
        request
            .remove_destinations
            .iter()
            .filter(|target| {
                !existing.contains(target) && !request.add_destinations.contains(target)
            })
            .cloned(),
    );
    let destinations = merge_strings(
        existing,
        request.add_destinations,
        &request.remove_destinations,
    );

    if changes {
        catalog.set_directories(&directories)?;
        catalog.set_files(&files)?;
        catalog.set_destinations(&destinations)?;
    }

    Ok(EditBackupResult {
        directories,
        files,
        destinations,
        unmatched_removals,
    })
}

/// Resolve the paths to remove against what the backup holds (or is about to).
///
/// A removal names a stored path exactly as stored, so an entry can be dropped
/// after it is gone from disk. Sources are stored in canonical form, so a path
/// that matches nothing as typed but still exists is also tried in that form
/// (`--rm-dir ./src`, or the symlink that was given to `-d`). A removal that
/// matches neither way is added to `unmatched`.
fn removal_targets(
    existing: &[PathBuf],
    added: &[PathBuf],
    remove: Vec<PathBuf>,
    unmatched: &mut Vec<String>,
) -> Vec<PathBuf> {
    let is_known = |path: &PathBuf| existing.contains(path) || added.contains(path);

    remove
        .into_iter()
        .filter_map(|path| {
            if is_known(&path) {
                return Some(path);
            }
            if let Ok(canonical) = fs::canonicalize(&path)
                && is_known(&canonical)
            {
                return Some(canonical);
            }
            unmatched.push(escaped_path(&path));
            None
        })
        .collect()
}

/// Combine `existing` with `add`, drop anything in `remove`, and de-duplicate
/// while preserving a stable (sorted) order.
fn merge(existing: Vec<PathBuf>, add: Vec<PathBuf>, remove: &[PathBuf]) -> Vec<PathBuf> {
    let mut result: Vec<PathBuf> = existing
        .into_iter()
        .chain(add)
        .filter(|path| !remove.contains(path))
        .collect();

    result.sort();
    result.dedup();
    result
}

/// String variant of [`merge`] for destinations (which may be paths or S3 targets).
fn merge_strings(existing: Vec<String>, add: Vec<String>, remove: &[String]) -> Vec<String> {
    let mut result: Vec<String> = existing
        .into_iter()
        .chain(add)
        .filter(|target| !remove.contains(target))
        .collect();

    result.sort();
    result.dedup();
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::create::{CreateBackupRequest, create};

    fn setup(dirs: &[&str], files: &[&str]) -> Result<(tempfile::TempDir, String)> {
        let temp_dir = tempfile::tempdir()?;
        let name = "demo".to_string();

        create(CreateBackupRequest {
            name: name.clone(),
            config_dir: temp_dir.path().to_path_buf(),
            directories: dirs.iter().map(PathBuf::from).collect(),
            files: files.iter().map(PathBuf::from).collect(),
            destinations: Vec::new(),
        })?;

        Ok((temp_dir, name))
    }

    fn request(
        dir: &std::path::Path,
        name: &str,
        add_dirs: &[&str],
        add_files: &[&str],
        rm_dirs: &[&str],
        rm_files: &[&str],
    ) -> EditBackupRequest {
        EditBackupRequest {
            name: name.to_string(),
            config_dir: dir.to_path_buf(),
            add_directories: add_dirs.iter().map(PathBuf::from).collect(),
            add_files: add_files.iter().map(PathBuf::from).collect(),
            add_destinations: Vec::new(),
            remove_directories: rm_dirs.iter().map(PathBuf::from).collect(),
            remove_files: rm_files.iter().map(PathBuf::from).collect(),
            remove_destinations: Vec::new(),
        }
    }

    #[test]
    fn add_and_remove_destinations() -> Result<()> {
        let (temp_dir, name) = setup(&[], &[])?;

        let mut req = request(temp_dir.path(), &name, &[], &[], &[], &[]);
        req.add_destinations = vec!["/mnt/a".to_string(), "s3://bucket/x".to_string()];
        let result = edit(req)?;
        assert_eq!(
            result.destinations,
            vec!["/mnt/a".to_string(), "s3://bucket/x".to_string()]
        );

        let mut req = request(temp_dir.path(), &name, &[], &[], &[], &[]);
        req.remove_destinations = vec!["/mnt/a".to_string()];
        let result = edit(req)?;
        assert_eq!(result.destinations, vec!["s3://bucket/x".to_string()]);

        Ok(())
    }

    /// While a run or a repair holds the lock, an edit changes nothing; looking at
    /// the configuration still works.
    #[test]
    fn edit_is_refused_while_the_backup_is_locked() -> Result<()> {
        use crate::engine::lock::CatalogBusy;

        let (temp_dir, name) = setup(&["/a/b"], &[])?;
        let lock = CatalogLock::try_acquire(temp_dir.path(), &name)?;

        let mut req = request(temp_dir.path(), &name, &["/c"], &[], &["/a/b"], &[]);
        req.add_destinations = vec!["/mnt/a".to_string()];
        let Err(err) = edit(req) else {
            return Err(anyhow!("edited a backup that is locked"));
        };
        assert!(err.downcast_ref::<CatalogBusy>().is_some(), "{err:#}");

        let shown = edit(request(temp_dir.path(), &name, &[], &[], &[], &[]))?;
        assert_eq!(shown.directories, vec![PathBuf::from("/a/b")]);
        assert_eq!(shown.destinations, Vec::<String>::new());

        drop(lock);
        let result = edit(request(
            temp_dir.path(),
            &name,
            &["/c"],
            &[],
            &["/a/b"],
            &[],
        ))?;
        assert_eq!(result.directories, vec![PathBuf::from("/c")]);

        Ok(())
    }

    #[test]
    fn add_and_remove_directories() -> Result<()> {
        let (temp_dir, name) = setup(&["/a/b"], &[])?;

        let result = edit(request(temp_dir.path(), &name, &["/c"], &[], &[], &[]))?;
        assert!(result.directories.contains(&PathBuf::from("/a/b")));
        assert!(result.directories.contains(&PathBuf::from("/c")));

        let result = edit(request(temp_dir.path(), &name, &[], &[], &["/a/b"], &[]))?;
        assert_eq!(result.directories, vec![PathBuf::from("/c")]);

        Ok(())
    }

    #[test]
    fn adding_parent_collapses_existing_child() -> Result<()> {
        let (temp_dir, name) = setup(&["/home/user/docs"], &[])?;

        let result = edit(request(
            temp_dir.path(),
            &name,
            &["/home/user"],
            &[],
            &[],
            &[],
        ))?;
        assert_eq!(result.directories, vec![PathBuf::from("/home/user")]);

        Ok(())
    }

    #[test]
    fn file_under_a_dir_is_dropped() -> Result<()> {
        let (temp_dir, name) = setup(&[], &["/data/notes.txt"])?;

        // Adding /data should subsume the standalone file.
        let result = edit(request(temp_dir.path(), &name, &["/data"], &[], &[], &[]))?;
        assert_eq!(result.directories, vec![PathBuf::from("/data")]);
        assert_eq!(result.files, Vec::<PathBuf>::new());

        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn removal_matches_the_canonical_form_of_a_path_that_exists() -> Result<()> {
        let sources = tempfile::tempdir()?;
        let root = fs::canonicalize(sources.path())?;
        let real = root.join("real");
        let file = root.join("file.txt");
        fs::create_dir(&real)?;
        fs::write(&file, b"x")?;
        std::os::unix::fs::symlink(&real, root.join("link"))?;

        // Stored in canonical form, as `new` and `edit` do.
        let stored_dir = real.to_string_lossy().into_owned();
        let stored_file = file.to_string_lossy().into_owned();
        let (temp_dir, name) = setup(&[&stored_dir], &[&stored_file])?;

        // Removed through the symlink and through a `..` spelling.
        let typed_dir = root.join("link").to_string_lossy().into_owned();
        let typed_file = real
            .join("..")
            .join("file.txt")
            .to_string_lossy()
            .into_owned();
        let result = edit(request(
            temp_dir.path(),
            &name,
            &[],
            &[],
            &[&typed_dir],
            &[&typed_file],
        ))?;

        assert_eq!(result.directories, Vec::<PathBuf>::new());
        assert_eq!(result.files, Vec::<PathBuf>::new());
        assert_eq!(result.unmatched_removals, Vec::<String>::new());

        Ok(())
    }

    #[test]
    fn removal_that_matches_nothing_is_reported() -> Result<()> {
        let (temp_dir, name) = setup(&["/data"], &["/etc/hosts"])?;

        let mut req = request(
            temp_dir.path(),
            &name,
            &[],
            &[],
            &["/gone/dir"],
            &["/gone/file"],
        );
        req.remove_destinations = vec!["/nowhere".to_string()];
        let result = edit(req)?;

        assert_eq!(result.directories, vec![PathBuf::from("/data")]);
        assert_eq!(result.files, vec![PathBuf::from("/etc/hosts")]);
        assert_eq!(
            result.unmatched_removals,
            vec![
                "/gone/dir".to_string(),
                "/gone/file".to_string(),
                "/nowhere".to_string()
            ]
        );

        // A stored entry that is gone from disk is still removed by its stored form.
        let result = edit(request(
            temp_dir.path(),
            &name,
            &[],
            &[],
            &["/data"],
            &["/etc/hosts"],
        ))?;
        assert_eq!(result.directories, Vec::<PathBuf>::new());
        assert_eq!(result.files, Vec::<PathBuf>::new());
        assert_eq!(result.unmatched_removals, Vec::<String>::new());

        Ok(())
    }

    #[test]
    fn a_relative_destination_is_refused() -> Result<()> {
        let (temp_dir, name) = setup(&["/data/a"], &[])?;

        let mut req = request(temp_dir.path(), &name, &[], &[], &[], &[]);
        req.add_destinations = vec!["store".to_string()];
        let error = edit(req)
            .err()
            .ok_or_else(|| anyhow!("a relative destination was accepted"))?;
        assert!(error.to_string().contains("must be absolute"), "{error}");

        // A bucket is not a path.
        let mut req = request(temp_dir.path(), &name, &[], &[], &[], &[]);
        req.add_destinations = vec!["s3://bucket/prefix".to_string()];
        assert_eq!(
            edit(req)?.destinations,
            vec!["s3://bucket/prefix".to_string()]
        );

        Ok(())
    }

    #[test]
    fn relative_sources_are_refused() -> Result<()> {
        let (temp_dir, name) = setup(&["/data"], &[])?;

        for (dirs, files) in [(vec!["relative/dir"], vec![]), (vec![], vec!["file.txt"])] {
            let error = edit(request(temp_dir.path(), &name, &dirs, &files, &[], &[]))
                .err()
                .ok_or_else(|| anyhow!("a relative source was accepted"))?;
            assert!(
                error
                    .to_string()
                    .starts_with("Source path must be absolute: ")
            );
        }
        assert!(setup(&["relative/dir"], &[]).is_err());
        assert!(setup(&[], &["file.txt"]).is_err());

        // Nothing was stored.
        let result = edit(request(temp_dir.path(), &name, &[], &[], &[], &[]))?;
        assert_eq!(result.directories, vec![PathBuf::from("/data")]);
        assert_eq!(result.files, Vec::<PathBuf>::new());

        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn sources_that_are_not_utf8_are_added_and_removed_by_their_bytes() -> Result<()> {
        use std::{ffi::OsStr, os::unix::ffi::OsStrExt};

        let (temp_dir, name) = setup(&["/data"], &[])?;
        let raw = |bytes: &[u8]| PathBuf::from(OsStr::from_bytes(bytes));

        let mut add = request(temp_dir.path(), &name, &[], &[], &[], &[]);
        add.add_directories = vec![raw(b"/srv/d\xFE"), raw(b"/srv/d\xFF")];
        add.add_files = vec![raw(b"/etc/caf\xE9.conf")];
        let added = edit(add)?;
        assert_eq!(
            added.directories,
            vec![
                PathBuf::from("/data"),
                raw(b"/srv/d\xFE"),
                raw(b"/srv/d\xFF")
            ]
        );
        assert_eq!(added.files, vec![raw(b"/etc/caf\xE9.conf")]);

        // Removing one leaves the name that differs in a single byte, and a
        // removal that matches nothing is reported with its bytes spelled out.
        let mut remove = request(temp_dir.path(), &name, &[], &[], &[], &[]);
        remove.remove_directories = vec![raw(b"/srv/d\xFE"), raw(b"/srv/d\xFD")];
        remove.remove_files = vec![raw(b"/etc/caf\xE9.conf")];
        let removed = edit(remove)?;
        assert_eq!(
            removed.directories,
            vec![PathBuf::from("/data"), raw(b"/srv/d\xFF")]
        );
        assert_eq!(removed.files, Vec::<PathBuf>::new());
        assert_eq!(removed.unmatched_removals, vec!["/srv/d\\xFD".to_string()]);

        Ok(())
    }

    #[test]
    fn editing_missing_backup_errors() -> Result<()> {
        let temp_dir = tempfile::tempdir()?;
        let result = edit(request(temp_dir.path(), "nope", &["/a"], &[], &[], &[]));
        assert!(result.is_err());
        Ok(())
    }
}
