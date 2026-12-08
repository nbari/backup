use crate::{
    db::sqlite::SqliteCatalog,
    engine::{destination, lock::CatalogLock, wkey},
    storage::{
        DestinationKind, Namespace, Store,
        local::{Existing, LocalStore, existing_part},
    },
    utils::{crypto::backup_keys, format::escaped_path},
};
use anyhow::{Result, anyhow};
use bip39::{Language, Mnemonic};
use std::path::{Path, PathBuf};
use tracing::debug;

pub struct CreateBackupRequest {
    pub name: String,
    pub config_dir: PathBuf,
    /// Source directories, as absolute paths. The CLI passes them in canonical form.
    pub directories: Vec<PathBuf>,
    /// Source files, as absolute paths. The CLI passes them in canonical form.
    pub files: Vec<PathBuf>,
    /// Where the blobs go: absolute directory paths and `s3://` targets.
    pub destinations: Vec<String>,
}

pub struct CreateBackupResult {
    pub recovery_phrase: String,
    pub db_path: PathBuf,
}

/// Refuse a relative source: it would name a different file or directory in every
/// working directory `run` is started from.
///
/// # Errors
/// Returns an error naming the first relative path.
pub(crate) fn ensure_absolute_sources<'a>(
    sources: impl IntoIterator<Item = &'a PathBuf>,
) -> Result<()> {
    match sources.into_iter().find(|path| !path.is_absolute()) {
        Some(path) => Err(anyhow!(
            "Source path must be absolute: {}",
            escaped_path(path)
        )),
        None => Ok(()),
    }
}

/// Refuse a relative destination path: it would name a different directory in
/// every working directory `run` is started from, and the catalog's record of
/// what the destination holds would be about none of them. An `s3://` target is
/// not a path.
///
/// # Errors
/// Returns an error naming the first relative path.
pub(crate) fn ensure_absolute_destinations<'a>(
    destinations: impl IntoIterator<Item = &'a String>,
) -> Result<()> {
    let relative = destinations.into_iter().find(|target| {
        DestinationKind::of_target(target) == DestinationKind::Filesystem
            && !Path::new(target).is_absolute()
    });
    match relative {
        Some(target) => Err(anyhow!("Destination path must be absolute: {target}")),
        None => Ok(()),
    }
}

/// Where a local destination leads: the path it resolves to (the deepest part
/// of it that is there with its links followed, and the rest as it is
/// spelled), and which directory (device and number) is there, if one is.
struct Place {
    path: PathBuf,
    identity: Option<(u64, u64)>,
}

impl Place {
    /// Where `target` leads.
    ///
    /// # Errors
    /// When a part of it cannot be looked at, or leads through a link to what
    /// is not there: whether it is another destination cannot be told then.
    fn of(target: &str) -> Result<(Self, Existing)> {
        let existing = existing_part(Path::new(target))
            .map_err(|err| anyhow!("Cannot look at the destination {target}: {err:#}"))?;
        let place = Self {
            path: existing.resolved_path(),
            identity: existing.identity(),
        };
        Ok((place, existing))
    }

    /// How this place is in the way of `other`, if it is: the same directory,
    /// one inside the other.
    fn in_the_way_of(&self, other: &Self) -> Option<&'static str> {
        if self.path == other.path || (self.identity.is_some() && self.identity == other.identity) {
            Some("is the directory of")
        } else if self.path.starts_with(&other.path) {
            Some("is inside")
        } else if other.path.starts_with(&self.path) {
            Some("holds")
        } else {
            None
        }
    }
}

/// Make the directories of the destinations in `destinations` that are paths,
/// with what leads to them, and the backup's `namespace` in each: a destination
/// is made when it is added, never by a run, which takes a missing one for a
/// disk that is not mounted. The name of each directory that is made is put on
/// disk before the destination is recorded.
///
/// A destination is refused, before anything is made, when it leads to the
/// directory of one in `configured` or of another one that is added (a link
/// to it, another mount of it), or inside it, or holds it: what the catalog
/// records of the one would be taken for what the other holds, and the
/// backup's directory made for it could be the one of a disk that is not
/// mounted, on its empty mount point, under the records of the disk. One that
/// cannot be told apart from the others (a part of a path cannot be looked
/// at) is refused too.
///
/// What is missing is made relative to the directory that was looked at (see
/// [`LocalStore::made_at`]), so a path that is changed meanwhile does not lead
/// it elsewhere. Gives the store of each destination that was made, held to
/// the directories that were made: enrollment writes the marker in them, not
/// wherever the path leads by then.
///
/// # Errors
/// Returns an error naming the first destination that is in the way of
/// another or cannot be looked at, or the first directory that cannot be made.
pub(crate) fn make_destination_directories<'a>(
    destinations: impl IntoIterator<Item = &'a String>,
    configured: &[String],
    namespace: &Namespace,
) -> Result<Vec<(String, Store)>> {
    let local =
        |target: &&String| DestinationKind::of_target(target) == DestinationKind::Filesystem;
    let added: Vec<&String> = destinations.into_iter().filter(local).collect();
    // Nothing is made: nothing has to be told apart (and a configured disk
    // that cannot be looked at can still be removed).
    if added.is_empty() {
        return Ok(Vec::new());
    }
    let mut seen: Vec<(Place, &String)> = Vec::new();
    for target in configured.iter().filter(local) {
        seen.push((Place::of(target)?.0, target));
    }
    let name = std::ffi::OsStr::new(namespace.as_str());
    let mut to_make = Vec::new();
    for target in added {
        let (place, existing) = Place::of(target)?;
        // Whatever leads there (another mount of a destination, a link), a
        // destination is never inside the directory of this backup.
        let inside = |path: &Path| path.iter().any(|component| component == name);
        if inside(Path::new(target)) || inside(&place.path) {
            return Err(anyhow!(
                "Cannot add the destination {target}: it is inside a directory of this backup \
                 ({namespace})"
            ));
        }
        for (other_place, other) in &seen {
            if let Some(how) = place.in_the_way_of(other_place) {
                return Err(anyhow!(
                    "Cannot add the destination {target}: it {how} the destination {other}"
                ));
            }
        }
        seen.push((place, target));
        to_make.push((target, existing));
    }

    let mut made = Vec::new();
    for (target, existing) in to_make {
        let store = LocalStore::made_at(target.as_str(), namespace, existing)
            .map_err(|err| anyhow!("Cannot make the destination directory {target}: {err:#}"))?;
        made.push((target.clone(), Store::Local(store)));
    }
    Ok(made)
}

/// Create a backup definition and initialize its metadata catalog.
///
/// # Errors
/// Returns an error if a source or destination path is relative, if another command is at work
/// on a backup of that name ([`CatalogBusy`](crate::engine::lock::CatalogBusy)),
/// or if the backup database cannot be created or initialized.
pub fn create(mut request: CreateBackupRequest) -> Result<CreateBackupResult> {
    ensure_absolute_sources(request.directories.iter().chain(&request.files))?;
    ensure_absolute_destinations(&request.destinations)?;
    // Resolved once: the lock, the catalog and the key cache are in one directory,
    // wherever the working directory goes meanwhile.
    request.config_dir = std::path::absolute(&request.config_dir)?;

    // Held from before the name is looked up until the definition is complete, so
    // a `run` cannot find a catalog that has no sources or destinations yet, and
    // two `new` of the same name cannot both go ahead.
    let _lock = CatalogLock::try_acquire(&request.config_dir, &request.name)?;

    let db_path = request.config_dir.join(format!("{}.db", request.name));
    let wkey_path = wkey::wkey_path(&request.config_dir, &request.name);

    // Whatever is there under a name this backup would use (a link to a
    // catalog included) is not this `new`'s: it is not taken over, and so a
    // `new` that fails removes only what it made.
    if !is_absent(&db_path)? {
        return Err(anyhow!(
            "A backup with the name '{}' already exists",
            request.name
        ));
    }
    let made = made_paths(&db_path, &wkey_path);
    for left in &made {
        if !is_absent(left)? {
            return Err(anyhow!(
                "{} is left from a backup named '{}' that is not there any more: remove \
                 it to create the backup again",
                escaped_path(left),
                request.name
            ));
        }
    }

    // A backup that could not be made whole is not left half made: a `new`
    // of the same name can be tried again.
    match initialize(&db_path, request) {
        Ok(recovery_phrase) => Ok(CreateBackupResult {
            recovery_phrase,
            db_path,
        }),
        Err(err) => match discard(&made) {
            Ok(()) => Err(err),
            Err(left) => Err(err.context(format!("and it was not removed: {left}"))),
        },
    }
}

/// Make the destinations, the key cache and the catalog of a new backup; the
/// recovery phrase.
///
/// The catalog is made last, with its whole definition in one transaction: a
/// `new` that is stopped before leaves no catalog that a `run` could take for
/// a backup (markers at destinations, under a namespace whose phrase was
/// never given, and maybe a key cache, which the next `new` names), and one
/// that is stopped after leaves the backup whole.
fn initialize(db_path: &Path, request: CreateBackupRequest) -> Result<String> {
    let mnemonic = Mnemonic::generate_in(Language::English, bip39::WordCount::Words12)?;
    let keys = backup_keys(&mnemonic)?;

    debug!("Public Key: {:?}", hex::encode(keys.public_key.as_bytes()));

    let namespace = Namespace::of(&keys.public_key);
    let made = make_destination_directories(&request.destinations, &[], &namespace)?;
    let idents = destination::enroll(made, &keys.catalog_key, &[])?;

    // The catalog keeps the public key only. The naming key and the catalog
    // key are cached in {name}.wkey so cron runs stay unattended; the phrase
    // gives them again.
    wkey::write_keys(
        &request.config_dir,
        &request.name,
        &keys.public_key,
        &keys.naming_key,
        &keys.catalog_key,
    )?;

    let backup_dirs = get_unique_dir_parents(request.directories);
    SqliteCatalog::initialize(db_path)?.save_definition(
        &keys.public_key,
        &backup_dirs,
        &request.files,
        &request.destinations,
        &idents,
    )?;

    Ok(mnemonic.to_string())
}

/// Whether nothing at all is at `path`, not even a link.
///
/// # Errors
/// Returns an error if that cannot be told.
fn is_absent(path: &Path) -> Result<bool> {
    match std::fs::symlink_metadata(path) {
        Ok(_) => Ok(false),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(true),
        Err(err) => Err(anyhow!("Cannot look at {}: {err}", escaped_path(path))),
    }
}

/// What a `new` makes: the catalog, its journal files and the key cache.
/// None of them is there when it starts.
fn made_paths(db_path: &Path, wkey_path: &Path) -> [PathBuf; 5] {
    let journal = |suffix: &str| {
        let mut path = db_path.as_os_str().to_owned();
        path.push(suffix);
        PathBuf::from(path)
    };
    [
        db_path.to_path_buf(),
        journal("-journal"),
        journal("-wal"),
        journal("-shm"),
        wkey_path.to_path_buf(),
    ]
}

/// Remove what a `new` that failed made (see [`made_paths`]).
fn discard(made: &[PathBuf]) -> Result<()> {
    for path in made {
        match std::fs::remove_file(path) {
            Err(err) if err.kind() != std::io::ErrorKind::NotFound => {
                return Err(anyhow!("{}: {err}", escaped_path(path)));
            }
            _ => {}
        }
    }
    Ok(())
}

/// Collapse a set of directories to non-overlapping parents (drops any directory
/// that is nested under another in the set).
pub(crate) fn get_unique_dir_parents(mut dirs: Vec<PathBuf>) -> Vec<PathBuf> {
    dirs.sort();

    let mut result = Vec::new();
    for dir in dirs {
        if !result.iter().any(|parent| dir.starts_with(parent)) {
            result.push(dir);
        }
    }

    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn create_writes_wkey_and_naming_key_recovers_from_mnemonic() -> Result<()> {
        let temp_dir = tempfile::tempdir()?;
        let name = "demo";

        let result = create(CreateBackupRequest {
            name: name.to_string(),
            config_dir: temp_dir.path().to_path_buf(),
            directories: Vec::new(),
            files: Vec::new(),
            destinations: Vec::new(),
        })?;

        // The catalog keeps the public key of the phrase, and the cache the
        // keys the phrase gives: a fresh machine gets them again from it.
        let mnemonic = Mnemonic::parse_in_normalized(Language::English, &result.recovery_phrase)?;
        let keys = backup_keys(&mnemonic)?;
        let catalog = SqliteCatalog::open(&result.db_path)?;
        assert_eq!(catalog.public_key()?, keys.public_key);
        let cached = wkey::load_keys(temp_dir.path(), name, &keys.public_key)?
            .ok_or_else(|| anyhow!("wkey cache should exist after create"))?;
        assert_eq!(*cached.naming_key, *keys.naming_key);
        assert_eq!(cached.catalog_key.as_bytes(), keys.catalog_key.as_bytes());
        // Nothing secret is in the catalog.
        assert_eq!(catalog.recovery_secret_count()?, 0);

        Ok(())
    }

    /// A `new` that fails after it made the catalog removes it, so it can be
    /// tried again.
    #[test]
    fn a_new_that_fails_can_be_tried_again() -> Result<()> {
        let temp_dir = tempfile::tempdir()?;
        let request = || CreateBackupRequest {
            name: "demo".to_string(),
            config_dir: temp_dir.path().to_path_buf(),
            directories: Vec::new(),
            files: Vec::new(),
            destinations: Vec::new(),
        };
        // The cache cannot be written while a directory is where its new file
        // goes.
        let blocking = temp_dir.path().join(".demo.tmp.wkey");
        std::fs::create_dir(&blocking)?;
        assert!(create(request()).is_err());
        std::fs::remove_dir(&blocking)?;
        let names = || -> Result<Vec<std::ffi::OsString>> {
            let mut names = std::fs::read_dir(temp_dir.path())?
                .map(|entry| entry.map(|entry| entry.file_name()))
                .collect::<Result<Vec<_>, _>>()?;
            names.sort();
            Ok(names)
        };
        assert_eq!(names()?, ["demo.lock"].map(std::ffi::OsString::from));

        // What is left of a backup of that name, a link to a catalog that is
        // not there included, is not taken over, and is left as it was.
        for left in [
            "demo.db",
            "demo.db-journal",
            "demo.db-wal",
            "demo.db-shm",
            "demo.wkey",
        ] {
            let path = temp_dir.path().join(left);
            if left == "demo.db" {
                std::os::unix::fs::symlink(temp_dir.path().join("elsewhere"), &path)?;
            } else {
                std::fs::write(&path, b"not this new's")?;
            }
            assert!(create(request()).is_err(), "{left}");
            assert!(std::fs::symlink_metadata(&path).is_ok(), "{left}");
            assert_eq!(names()?.len(), 2, "{left}");
            std::fs::remove_file(&path)?;
        }

        create(request())?;
        assert!(temp_dir.path().join("demo.db").exists());
        Ok(())
    }

    /// Only what is not there at all is absent: a link to nothing is there,
    /// and a path that cannot be looked at is an error, not absent.
    #[test]
    fn only_what_is_not_there_is_absent() -> Result<()> {
        let temp_dir = tempfile::tempdir()?;
        let file = temp_dir.path().join("file");
        std::fs::write(&file, b"")?;
        let link = temp_dir.path().join("link");
        std::os::unix::fs::symlink(temp_dir.path().join("nothing"), &link)?;

        assert!(is_absent(&temp_dir.path().join("missing"))?);
        assert!(!is_absent(&file)?);
        assert!(!is_absent(&link)?);
        assert!(is_absent(&file.join("below")).is_err());
        Ok(())
    }

    /// While another command holds the name's lock, `new` creates nothing.
    #[test]
    fn create_is_refused_while_the_name_is_locked() -> Result<()> {
        use crate::engine::lock::CatalogBusy;

        let temp_dir = tempfile::tempdir()?;
        let request = || CreateBackupRequest {
            name: "demo".to_string(),
            config_dir: temp_dir.path().to_path_buf(),
            directories: Vec::new(),
            files: Vec::new(),
            destinations: Vec::new(),
        };

        let lock = CatalogLock::try_acquire(temp_dir.path(), "demo")?;
        let Err(err) = create(request()) else {
            return Err(anyhow!("created a backup whose name is locked"));
        };
        assert!(err.downcast_ref::<CatalogBusy>().is_some(), "{err:#}");
        assert!(!temp_dir.path().join("demo.db").exists());
        assert!(!wkey::wkey_path(temp_dir.path(), "demo").exists());

        drop(lock);
        create(request())?;
        assert!(temp_dir.path().join("demo.db").exists());

        Ok(())
    }

    #[test]
    fn test_get_unique_dir_parents() {
        let dirs = vec![
            PathBuf::from("/a/b/c"),
            PathBuf::from("/a/b/d"),
            PathBuf::from("/a/b/c/d"),
            PathBuf::from("/a/b"),
            PathBuf::from("/b"),
            PathBuf::from("/b/c"),
            PathBuf::from("/b/cc"),
            PathBuf::from("/b/d"),
        ];

        let result = get_unique_dir_parents(dirs);

        assert_eq!(result.len(), 2);
        assert!(result.contains(&PathBuf::from("/a/b")));
        assert!(result.contains(&PathBuf::from("/b")));
    }

    // test the create_config_directories_table function
    #[test]
    fn test_create_db_config_directoris_and_files_table() -> Result<()> {
        let temp_dir = tempfile::tempdir()?;

        let db_path = temp_dir.path().join("test.db");

        let dirs = vec![
            PathBuf::from("/a/b/c"),
            PathBuf::from("/a/b/d"),
            PathBuf::from("/a/b/c/d"),
            PathBuf::from("/a/b"),
            PathBuf::from("/b"),
            PathBuf::from("/b/c"),
            PathBuf::from("/b/cc"),
            PathBuf::from("/b/d"),
        ];

        let catalog = SqliteCatalog::initialize(&db_path)?;

        let backup_dirs = get_unique_dir_parents(dirs);

        catalog.save_directories(&backup_dirs)?;

        let result = catalog.configured_directories()?;
        assert_eq!(result.len(), 2);
        assert!(result.contains(&PathBuf::from("/a/b")));
        assert!(result.contains(&PathBuf::from("/b")));

        let files = vec![
            PathBuf::from("/a/b/c/file1.txt"),
            PathBuf::from("/a/b/c/d/file2.txt"),
            PathBuf::from("/a/file3.txt"),
            PathBuf::from("/z/file4.txt"),
        ];

        catalog.save_files(&files)?;

        let result = catalog.configured_files()?;
        assert_eq!(result.len(), 2);
        assert!(result.contains(&PathBuf::from("/a/file3.txt")));
        assert!(result.contains(&PathBuf::from("/z/file4.txt")));

        Ok(())
    }
}
