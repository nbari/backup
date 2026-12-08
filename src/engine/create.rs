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
use std::{
    io::Write,
    os::unix::fs::DirBuilderExt,
    path::{Path, PathBuf},
};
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

/// A backup that `new` made and has not finished: its catalog whole, with its
/// destinations, but in a directory of its own (the staging directory) where
/// no command looks for a backup, until [`Created::finish`] puts it in place
/// and writes its key cache, which the caller does once it has given the
/// recovery phrase. It holds the backup's lock and the keys until then: a
/// `new` that stops leaves no key anywhere.
pub struct Created {
    result: CreateBackupResult,
    staging: Staging,
    keys: crate::utils::crypto::BackupKeys,
    _lock: CatalogLock,
}

impl Created {
    /// The recovery phrase, to be given before the backup is finished.
    #[must_use]
    pub fn recovery_phrase(&self) -> &str {
        &self.result.recovery_phrase
    }

    /// Finish the backup: put its catalog in place, then write its key cache.
    /// From then on it is one that commands take. A `new` that stops before
    /// leaves only its staging directory, which the next `new` of the name
    /// removes.
    ///
    /// # Errors
    /// Returns an error if something came to be where the catalog goes, or if
    /// a file cannot be moved. Once the catalog is in place the backup is
    /// one: an error after that leaves only the key cache out, which the
    /// phrase gives again.
    pub fn finish(self) -> Result<CreateBackupResult> {
        let db_path = &self.result.db_path;
        let config_dir = db_path.parent().unwrap_or_else(|| Path::new("/"));
        let name = &self.staging.name;
        // Under the lock, and looked at again: nothing is replaced, and the
        // catalog goes in place only where no file of another is beside it.
        let wkey_path = wkey::wkey_path(config_dir, name);
        ensure_names_free(db_path, &wkey_path, name)?;
        std::fs::rename(self.staging.catalog(), db_path)
            .map_err(|err| anyhow!("Cannot put {} in place: {err}", escaped_path(db_path)))?;
        // The backup is one from here on, whatever fails next.
        let made = |err: anyhow::Error| {
            anyhow!(
                "The backup '{name}' was made, but {err:#}: a run asks for the recovery phrase \
                 if its key cache {} is not there",
                escaped_path(&wkey_path)
            )
        };
        sync_directory(config_dir).map_err(made)?;
        let _ = self.staging.remove();
        // The catalog keeps the public key only. The naming key and the
        // catalog key are cached in {name}.wkey so cron runs stay unattended;
        // the phrase gives them again.
        let installed = if is_absent(&wkey_path)? {
            wkey::write_keys(
                config_dir,
                name,
                &self.keys.public_key,
                &self.keys.naming_key,
                &self.keys.catalog_key,
            )
        } else {
            Err(anyhow!("something is there already"))
        };
        installed
            .map_err(|err| err.context("its key cache could not be written"))
            .map_err(made)?;
        Ok(self.result)
    }
}

/// [`create`] and [`Created::finish`] at once, for a test that has no phrase
/// to give.
///
/// # Errors
/// See [`create`].
#[cfg(test)]
pub(crate) fn created(request: CreateBackupRequest) -> Result<CreateBackupResult> {
    create(request)?.finish()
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

/// Create a backup definition and initialize its metadata catalog, in a
/// staging directory until the caller has given the recovery phrase (see
/// [`Created`]). What a `new` of the same name that stopped left in its
/// staging directory is removed first.
///
/// # Errors
/// Returns an error if a source or destination path is relative, if another command is at work
/// on a backup of that name ([`CatalogBusy`](crate::engine::lock::CatalogBusy)),
/// or if the backup database cannot be created or initialized.
pub fn create(mut request: CreateBackupRequest) -> Result<Created> {
    ensure_absolute_sources(request.directories.iter().chain(&request.files))?;
    ensure_absolute_destinations(&request.destinations)?;
    // Resolved once: the lock, the catalog and the key cache are in one directory,
    // wherever the working directory goes meanwhile.
    request.config_dir = std::path::absolute(&request.config_dir)?;

    // Held from before the name is looked up until the definition is complete, so
    // a `run` cannot find a catalog that has no sources or destinations yet, and
    // two `new` of the same name cannot both go ahead.
    let lock = CatalogLock::try_acquire(&request.config_dir, &request.name)?;

    let db_path = request.config_dir.join(format!("{}.db", request.name));
    let wkey_path = wkey::wkey_path(&request.config_dir, &request.name);

    // What a `new` of this name that stopped left is in staging directories
    // of its own, which nothing else uses (no other is at work, under the
    // lock): they go. What is where a backup is kept is never removed.
    Staging::remove_left(&request.config_dir, &request.name)?;

    // Whatever is there under a name this backup would use (a link to a
    // catalog included) is not this `new`'s: it is not taken over.
    ensure_names_free(&db_path, &wkey_path, &request.name)?;
    // Nor is a destination made where the backup keeps its own files.
    let own = made_paths(&db_path, &wkey_path);
    if let Some(target) = request.destinations.iter().find(|target| {
        DestinationKind::of_target(target) == DestinationKind::Filesystem
            && own.iter().any(|path| Path::new(target).starts_with(path))
    }) {
        return Err(anyhow!(
            "Destination {target} is where the backup '{}' keeps its own files: choose another",
            request.name
        ));
    }

    // A backup that could not be made whole is not left half made: a `new`
    // of the same name can be tried again.
    let staging = Staging::make(&request.config_dir, &request.name)?;
    match initialize(&staging, request) {
        Ok((recovery_phrase, keys)) => Ok(Created {
            result: CreateBackupResult {
                recovery_phrase,
                db_path,
            },
            staging,
            keys,
            _lock: lock,
        }),
        Err(err) => match staging.remove() {
            Ok(()) => Err(err),
            Err(left) => Err(err.context(format!("and it was not removed: {left:#}"))),
        },
    }
}

/// Make the catalog and the destinations of a new backup, the catalog in
/// `staging`; the recovery phrase and the keys. The catalog is left as one
/// file, closed.
fn initialize(
    staging: &Staging,
    request: CreateBackupRequest,
) -> Result<(String, crate::utils::crypto::BackupKeys)> {
    let mnemonic = Mnemonic::generate_in(Language::English, bip39::WordCount::Words12)?;
    let keys = backup_keys(&mnemonic)?;

    debug!("Public Key: {:?}", hex::encode(keys.public_key.as_bytes()));

    let db_path = staging.catalog();
    let catalog = SqliteCatalog::initialize(&db_path)?;
    let namespace = Namespace::of(&keys.public_key);
    let made = make_destination_directories(&request.destinations, &[], &namespace)?;
    let idents = destination::enroll(made, &keys.catalog_key, &[])?;

    let backup_dirs = get_unique_dir_parents(request.directories);
    catalog.save_definition(
        &keys.public_key,
        &backup_dirs,
        &request.files,
        &request.destinations,
        &idents,
    )?;
    drop(catalog);
    SqliteCatalog::fold_into_file(&db_path)?;

    Ok((mnemonic.to_string(), keys))
}

/// Where a `new` makes a backup until it is finished: a directory of its own
/// in the configuration directory, `.new-` and 16 hex digits, that names the
/// backup in its file `backup`. No command looks for a backup there, not even
/// one pointed at it (`--config`): its catalog is `catalog`, which is no
/// backup's name. It holds no key.
struct Staging {
    dir: PathBuf,
    name: String,
}

/// The beginning of the name of a staging directory.
const STAGING_PREFIX: &str = ".new-";

impl Staging {
    /// Make a staging directory for the backup `name` in `config_dir`, with
    /// the file that names the backup in it, on disk.
    fn make(config_dir: &Path, name: &str) -> Result<Self> {
        let dir = config_dir.join(format!("{STAGING_PREFIX}{:016x}", rand::random::<u64>()));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&dir)
            .map_err(|err| anyhow!("Cannot make {}: {err}", escaped_path(&dir)))?;
        let staging = Self {
            dir,
            name: name.to_string(),
        };
        let named = (|| -> Result<()> {
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(staging.dir.join("backup"))?;
            file.write_all(name.as_bytes())?;
            file.sync_all()?;
            sync_directory(&staging.dir)?;
            sync_directory(config_dir)
        })();
        if let Err(err) = named {
            let _ = staging.remove();
            return Err(err.context(format!("Cannot make {}", escaped_path(&staging.dir))));
        }
        Ok(staging)
    }

    /// Remove the staging directories of the backup `name` in `config_dir`
    /// that a `new` left: directories (not links) with a staging name whose
    /// file `backup` names it.
    fn remove_left(config_dir: &Path, name: &str) -> Result<()> {
        let entries = match std::fs::read_dir(config_dir) {
            Ok(entries) => entries,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(err) => {
                return Err(anyhow!("Cannot list {}: {err}", escaped_path(config_dir)));
            }
        };
        for entry in entries {
            let entry = entry?;
            let is_staging = entry
                .file_name()
                .to_str()
                .and_then(|file_name| file_name.strip_prefix(STAGING_PREFIX))
                .is_some_and(|digits| {
                    digits.len() == 16 && digits.bytes().all(|byte| byte.is_ascii_hexdigit())
                });
            if !is_staging || !entry.file_type()?.is_dir() {
                continue;
            }
            let dir = entry.path();
            if names(&dir.join("backup"), name) {
                Self {
                    dir,
                    name: name.to_string(),
                }
                .remove()?;
            }
        }
        Ok(())
    }

    /// The catalog in the staging directory.
    #[must_use]
    fn catalog(&self) -> PathBuf {
        self.dir.join("catalog")
    }

    /// Remove what a `new` makes in the staging directory, then the directory.
    /// A directory that holds anything else is left.
    fn remove(&self) -> Result<()> {
        let catalog = self.catalog();
        let beside = |suffix: &str| {
            let mut path = catalog.as_os_str().to_owned();
            path.push(suffix);
            PathBuf::from(path)
        };
        for path in [
            catalog.clone(),
            beside("-journal"),
            beside("-wal"),
            beside("-shm"),
            self.dir.join("backup"),
        ] {
            match std::fs::remove_file(&path) {
                Err(err) if err.kind() != std::io::ErrorKind::NotFound => {
                    return Err(anyhow!("Cannot remove {}: {err}", escaped_path(&path)));
                }
                _ => {}
            }
        }
        let _ = std::fs::remove_dir(&self.dir);
        Ok(())
    }
}

/// Whether the file `named` is a regular file (not a link, nor anything that
/// could hold the reader up) that holds exactly `name`.
fn names(named: &Path, name: &str) -> bool {
    use std::{io::Read, os::unix::fs::OpenOptionsExt};

    let Ok(file) = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(named)
    else {
        return false;
    };
    if !file.metadata().is_ok_and(|metadata| metadata.is_file()) {
        return false;
    }
    let mut bytes = Vec::new();
    let Ok(limit) = u64::try_from(name.len() + 1) else {
        return false;
    };
    file.take(limit).read_to_end(&mut bytes).is_ok() && bytes == name.as_bytes()
}

/// Put the entries of `directory` on disk.
fn sync_directory(directory: &Path) -> Result<()> {
    std::fs::File::open(directory)
        .and_then(|directory| directory.sync_all())
        .map_err(|err| anyhow!("Cannot sync {}: {err}", escaped_path(directory)))
}

/// Refuse to make the backup `name` where anything is under one of the names
/// it keeps its files at (see [`made_paths`]): none of it is taken over.
///
/// # Errors
/// Returns an error that names what is there, or says that it cannot be told.
fn ensure_names_free(db_path: &Path, wkey_path: &Path, name: &str) -> Result<()> {
    if !is_absent(db_path)? {
        return Err(anyhow!("A backup with the name '{name}' already exists"));
    }
    for left in made_paths(db_path, wkey_path) {
        if !is_absent(&left)? {
            return Err(anyhow!(
                "{} is left from a backup named '{name}' that is not there any more: remove \
                 it to create the backup again",
                escaped_path(&left)
            ));
        }
    }
    Ok(())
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

    /// The entries of `dir`, by name, sorted.
    fn entries(dir: &Path) -> Result<Vec<String>> {
        let mut names = std::fs::read_dir(dir)?
            .map(|entry| Ok(entry?.file_name().to_string_lossy().into_owned()))
            .collect::<Result<Vec<_>>>()?;
        names.sort();
        Ok(names)
    }

    /// A backup that `new` made and did not finish (it stopped before the
    /// phrase was surely given) is nowhere a command looks for one: not run,
    /// not opened. A `new` of the same name removes what it left and makes
    /// the backup anew; only the phrase of the `new` that finished applies.
    #[tokio::test]
    async fn a_backup_is_there_only_once_it_is_finished() -> Result<()> {
        use crate::engine::run::{IgnoreRules, RunBackupRequest, run};

        let tmp = crate::engine::testing::TempRoot::new()?;
        let (cfg, src, dest) = (
            tmp.path().join("cfg"),
            tmp.path().join("src"),
            tmp.path().join("dest"),
        );
        std::fs::create_dir_all(&cfg)?;
        std::fs::create_dir_all(&src)?;
        std::fs::write(src.join("a.txt"), b"hello")?;
        let request = || CreateBackupRequest {
            name: "t".to_string(),
            config_dir: cfg.clone(),
            directories: vec![src.clone()],
            files: Vec::new(),
            destinations: vec![dest.to_string_lossy().into_owned()],
        };
        let db_path = cfg.join("t.db");

        let stopped = create(request())?;
        let first = stopped.recovery_phrase().to_string();
        let staged = entries(&cfg)?;
        assert!(
            !db_path.exists() && !cfg.join("t.wkey").exists(),
            "{staged:?}"
        );
        // A `new` that stops: what it made stays in its staging directory,
        // which holds no key cache, and no catalog that a command pointed at
        // it would take for a backup.
        drop(stopped);
        let mut found = Vec::new();
        let mut dirs = vec![cfg.clone()];
        while let Some(dir) = dirs.pop() {
            for entry in std::fs::read_dir(&dir)? {
                let entry = entry?;
                if entry.file_type()?.is_dir() {
                    dirs.push(entry.path());
                } else {
                    found.push(entry.file_name().to_string_lossy().into_owned());
                }
            }
        }
        found.sort();
        assert_eq!(found, ["backup", "catalog", "t.lock"]);
        assert!(SqliteCatalog::open(&db_path).is_err());
        let keys = backup_keys(&Mnemonic::parse_in_normalized(Language::English, &first)?)?;
        let ran = run(RunBackupRequest {
            name: "t".to_string(),
            config_dir: cfg.clone(),
            ignore_rules: IgnoreRules::backupignore_only(),
            dry_run: false,
            temp_dir: None,
            lock: CatalogLock::try_acquire(&cfg, "t")?,
            progress: None,
            naming_key: std::sync::Arc::new(keys.naming_key),
            catalog_key: std::sync::Arc::new(keys.catalog_key),
        })
        .await;
        assert!(ran.is_err());

        let made = created(request())?;
        assert_ne!(made.recovery_phrase, first);
        SqliteCatalog::open(&db_path)?;
        // But for what SQLite keeps beside the catalog that was just opened.
        let kept: Vec<String> = entries(&cfg)?
            .into_iter()
            .filter(|entry| !entry.starts_with("t.db-"))
            .collect();
        assert_eq!(kept, ["t.db", "t.lock", "t.wkey"]);

        // A finished backup is never made anew.
        let Err(err) = created(request()) else {
            return Err(anyhow!("a finished backup was made anew"));
        };
        assert!(err.to_string().contains("already exists"), "{err:#}");

        Ok(())
    }

    /// A `new` removes only staging directories that a `new` of its name
    /// left, and in them only what a `new` makes there: never what is where a
    /// backup is kept, nor another backup's staging, nor what else is there.
    #[test]
    fn a_new_removes_only_what_a_new_of_its_name_left() -> Result<()> {
        let tmp = crate::engine::testing::TempRoot::new()?;
        let cfg = tmp.path().to_path_buf();
        let request = |name: &str| CreateBackupRequest {
            name: name.to_string(),
            config_dir: cfg.clone(),
            directories: Vec::new(),
            files: Vec::new(),
            destinations: Vec::new(),
        };
        // Stopped `new`s of `t` and of `u`; the one of `t` with a file of the
        // user's in it.
        drop(create(request("t"))?);
        drop(create(request("u"))?);
        let staging_of = |name: &str| -> Result<Vec<PathBuf>> {
            Ok(entries(&cfg)?
                .into_iter()
                .filter(|entry| entry.starts_with(".new-"))
                .map(|entry| cfg.join(entry))
                .filter(|dir| names(&dir.join("backup"), name))
                .collect())
        };
        let [of_t] = staging_of("t")?
            .try_into()
            .map_err(|_| anyhow!("one staging of t"))?;
        std::fs::write(of_t.join("notes"), b"mine")?;
        // A directory named like a staging one that names no backup.
        let other = cfg.join(".new-0123456789abcdef");
        std::fs::create_dir(&other)?;
        std::fs::write(other.join("notes"), b"mine")?;

        // Staging directories whose name file is a link to a file that
        // names `t`, or a pipe that nobody writes to: neither names it.
        let outside = tmp.path().join("..").join("outside-name");
        std::fs::write(&outside, b"t")?;
        let linked = cfg.join(".new-00000000000000aa");
        std::fs::create_dir(&linked)?;
        std::os::unix::fs::symlink(&outside, linked.join("backup"))?;
        std::fs::write(linked.join("catalog"), b"mine")?;
        let piped = cfg.join(".new-00000000000000bb");
        std::fs::create_dir(&piped)?;
        mkfifo(&piped.join("backup"))?;
        std::fs::write(piped.join("catalog"), b"mine")?;

        created(request("t"))?;
        assert_eq!(entries(&of_t)?, ["notes"]);
        assert_eq!(entries(&linked)?, ["backup", "catalog"]);
        assert_eq!(entries(&piped)?, ["backup", "catalog"]);
        std::fs::remove_file(&outside)?;
        assert_eq!(staging_of("u")?.len(), 1);
        assert_eq!(entries(&other)?, ["notes"]);

        // Files where a backup is kept, without its catalog, are left as
        // they are.
        std::fs::write(cfg.join("v.wkey"), b"left")?;
        let Err(err) = created(request("v")) else {
            return Err(anyhow!("a key cache in the way was taken over"));
        };
        assert!(err.to_string().contains("is left from a backup"), "{err:#}");
        assert_eq!(std::fs::read(cfg.join("v.wkey"))?, b"left");

        // Nor is a destination made where a backup keeps its own files.
        for own in ["w.db", "w.db-journal", "w.db-wal", "w.db-shm", "w.wkey"] {
            let Err(err) = created(CreateBackupRequest {
                destinations: vec![cfg.join(own).join("disk").to_string_lossy().into_owned()],
                ..request("w")
            }) else {
                return Err(anyhow!("a destination at {own} was made"));
            };
            assert!(
                err.to_string().contains("keeps its own files"),
                "{own}: {err:#}"
            );
            assert!(!cfg.join(own).exists(), "{own}");
        }

        Ok(())
    }

    /// Make a named pipe at `path`.
    fn mkfifo(path: &Path) -> Result<()> {
        let status = std::process::Command::new("mkfifo").arg(path).status()?;
        if !status.success() {
            return Err(anyhow!("mkfifo failed: {status}"));
        }
        Ok(())
    }

    #[test]
    fn create_writes_wkey_and_naming_key_recovers_from_mnemonic() -> Result<()> {
        let temp_dir = tempfile::tempdir()?;
        let name = "demo";

        let result = created(CreateBackupRequest {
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

    /// A `new` that fails after it made the catalog removes what it made, so
    /// it can be tried again.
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
        // A destination cannot be made below a file.
        let blocking = temp_dir.path().join("file");
        std::fs::write(&blocking, b"")?;
        assert!(
            create(CreateBackupRequest {
                destinations: vec![blocking.join("dest").to_string_lossy().into_owned()],
                ..request()
            })
            .is_err()
        );
        std::fs::remove_file(&blocking)?;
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

        created(request())?;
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
        created(request())?;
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
