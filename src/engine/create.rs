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

/// A backup that `new` made and has not finished: whole, with its
/// destinations and key cache, but no command takes it for a backup until
/// [`Created::finish`], which the caller calls once it has given the
/// recovery phrase. It holds the backup's lock until then.
pub struct Created {
    result: CreateBackupResult,
    catalog: SqliteCatalog,
    record: PathBuf,
    _lock: CatalogLock,
}

impl Created {
    /// The recovery phrase, to be given before the backup is finished.
    #[must_use]
    pub fn recovery_phrase(&self) -> &str {
        &self.result.recovery_phrase
    }

    /// Finish the backup: from now on it is one that commands take. A `new`
    /// that stops before leaves it unfinished, and a `new` of the same name
    /// makes it anew.
    ///
    /// # Errors
    /// Returns an error if the catalog cannot be written.
    pub fn finish(self) -> Result<CreateBackupResult> {
        self.catalog.finish()?;
        // The backup is whole now; a record that is left (this could not
        // remove it) is removed by the next `new` of the name, which finds the
        // backup finished.
        let _ = remove_record(&self.record);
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

/// Create a backup definition and initialize its metadata catalog, which is
/// unfinished until the caller has given the recovery phrase (see
/// [`Created`]). An unfinished catalog of the same name, which a `new` that
/// stopped left, is made anew.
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
    let made = made_paths(&db_path, &wkey_path);

    // A `new` of this name that stopped left its record (no other is at
    // work, under the lock): what it made is removed, the record last, where
    // it is proven not to have finished the backup.
    let record = request
        .config_dir
        .join(format!("{}.creating", request.name));
    if !is_absent(&record)? {
        resume_after(&record, &db_path, &made, &request.name)?;
    }

    // Whatever else is there under a name this backup would use (a link to a
    // catalog included) is not this `new`'s: it is not taken over, and so a
    // `new` that fails removes only what it made.
    if !is_absent(&db_path)? {
        return Err(anyhow!(
            "A backup with the name '{}' already exists",
            request.name
        ));
    }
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
    // On disk before anything else is made, so that whatever this `new` makes
    // is known for its own by the next one, wherever this one stops.
    write_record(&record)?;

    // A backup that could not be made whole is not left half made: a `new`
    // of the same name can be tried again.
    match initialize(&db_path, request) {
        Ok((recovery_phrase, catalog)) => Ok(Created {
            result: CreateBackupResult {
                recovery_phrase,
                db_path,
            },
            catalog,
            record,
            _lock: lock,
        }),
        Err(err) => match discard(&made)
            .and_then(|()| sync_parent(&record))
            .and_then(|()| remove_record(&record))
        {
            Ok(()) => Err(err),
            Err(left) => Err(err.context(format!("and it was not removed: {left}"))),
        },
    }
}

/// Make the catalog, the destinations and the key cache of a new backup; the
/// recovery phrase and the catalog, unfinished.
///
/// The catalog is made first, marked unfinished in the transaction that makes
/// it, and its whole definition is saved in one transaction at the end: a
/// `new` that is stopped at any point leaves a catalog that no command but
/// `new` takes for a backup, and no `run` stores anything under keys whose
/// phrase was never given.
fn initialize(db_path: &Path, request: CreateBackupRequest) -> Result<(String, SqliteCatalog)> {
    let mnemonic = Mnemonic::generate_in(Language::English, bip39::WordCount::Words12)?;
    let keys = backup_keys(&mnemonic)?;

    debug!("Public Key: {:?}", hex::encode(keys.public_key.as_bytes()));

    let catalog = SqliteCatalog::initialize_unfinished(db_path)?;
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
    catalog.save_definition(
        &keys.public_key,
        &backup_dirs,
        &request.files,
        &request.destinations,
        &idents,
    )?;

    Ok((mnemonic.to_string(), catalog))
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

/// What the record of a `new` holds, and nothing else: a file of another
/// content under its name is not one, and is never removed.
const RECORD: &[u8] = b"backup new: at work, or stopped before the backup was finished\n";

/// Take up from the `new` whose record is `record`: remove what it made
/// (`made`, with the catalog `db_path`) where it surely did not finish the
/// backup, and then the record; only the record where it did.
///
/// # Errors
/// Returns an error, and removes nothing, where `record` is not a record
/// that a `new` wrote, or where the catalog is there and cannot be told
/// finished or unfinished (it cannot be read, or is of another format).
fn resume_after(record: &Path, db_path: &Path, made: &[PathBuf], name: &str) -> Result<()> {
    if !is_record(record)? {
        return Err(anyhow!(
            "{} is in the way of the backup named '{name}' (it is not what `backup new` \
             writes there): move it elsewhere",
            escaped_path(record)
        ));
    }
    let finished = match std::fs::symlink_metadata(db_path) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => false,
        Err(err) => return Err(anyhow!("Cannot look at {}: {err}", escaped_path(db_path))),
        Ok(meta) if meta.is_file() && meta.len() == 0 => false,
        Ok(meta) if meta.is_file() => match SqliteCatalog::is_unfinished(db_path) {
            Ok(unfinished) => !unfinished,
            Err(err) => {
                return Err(err.context(format!(
                    "A `backup new` of '{name}' stopped, and {} cannot be told finished or \
                     not: it is left as it is",
                    escaped_path(db_path)
                )));
            }
        },
        Ok(_) => {
            return Err(anyhow!(
                "A `backup new` of '{name}' stopped, and {} is not a file: it is left as it is",
                escaped_path(db_path)
            ));
        }
    };
    if !finished {
        discard(made).map_err(|left| {
            anyhow!("The unfinished backup '{name}' cannot be removed to make it anew: {left}")
        })?;
        // What it made is gone before the record is, also after a loss of power.
        sync_parent(record)?;
    }
    remove_record(record)
}

/// Whether `record` is a file with exactly what a record holds.
fn is_record(record: &Path) -> Result<bool> {
    use std::io::Read;

    if !std::fs::symlink_metadata(record)?.is_file() {
        return Ok(false);
    }
    let mut bytes = Vec::new();
    std::fs::File::open(record)?
        .take(u64::try_from(RECORD.len())? + 1)
        .read_to_end(&mut bytes)?;
    Ok(bytes == RECORD)
}

/// Write the record of a `new` that is at work, `record`, whole: under a name
/// of its own first, then linked to its name, which is put on disk. A record
/// is never seen in part.
fn write_record(record: &Path) -> Result<()> {
    use std::io::Write;

    let directory = record.parent().unwrap_or_else(|| Path::new("/"));
    let mut name = record.file_name().unwrap_or_default().to_owned();
    name.push(format!(
        ".{}.{}.tmp",
        std::process::id(),
        rand::random::<u64>()
    ));
    let staged = directory.join(name);
    let written = (|| -> Result<()> {
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&staged)?;
        file.write_all(RECORD)?;
        file.sync_all()?;
        std::fs::hard_link(&staged, record)?;
        Ok(())
    })();
    let _ = std::fs::remove_file(&staged);
    written.map_err(|err| anyhow!("Cannot make {}: {err:#}", escaped_path(record)))?;
    sync_parent(record)
}

/// Remove the record of a `new`, and put that on disk.
fn remove_record(record: &Path) -> Result<()> {
    match std::fs::remove_file(record) {
        Err(err) if err.kind() != std::io::ErrorKind::NotFound => {
            return Err(anyhow!("Cannot remove {}: {err}", escaped_path(record)));
        }
        _ => {}
    }
    sync_parent(record)
}

fn sync_parent(path: &Path) -> Result<()> {
    let parent = path.parent().unwrap_or_else(|| Path::new("/"));
    std::fs::File::open(parent)
        .and_then(|directory| directory.sync_all())
        .map_err(|err| anyhow!("Cannot sync {}: {err}", escaped_path(parent)))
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

    /// A backup that `new` made and did not finish (it stopped before the
    /// phrase was surely given) is no backup to any command: it is not opened,
    /// to read or to write, nor run. A `new` of the same name makes it anew,
    /// wherever the one before stopped: the record it wrote first says what
    /// is its own. A finished backup is never made anew, nor a catalog that
    /// no record says is a `new`'s.
    #[tokio::test]
    async fn an_unfinished_backup_is_made_anew() -> Result<()> {
        use crate::engine::run::{RunBackupRequest, run};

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
        drop(stopped);
        for opened in [
            SqliteCatalog::open(&db_path).map(|_| ()),
            SqliteCatalog::open_to_read(&db_path).map(|_| ()),
            crate::db::sqlite::get_public_key(&db_path).map(|_| ()),
        ] {
            let err = opened
                .err()
                .ok_or_else(|| anyhow!("an unfinished backup was opened"))?;
            assert!(err.to_string().contains("was not finished"), "{err:#}");
        }
        // Not even with the keys of its phrase, which was never given.
        let Err(err) = wkey::unlock(&cfg, "t", || Ok(zeroize::Zeroizing::new(first.clone())))
        else {
            return Err(anyhow!("the keys of an unfinished backup were given"));
        };
        assert!(err.to_string().contains("was not finished"), "{err:#}");
        let keys = backup_keys(&Mnemonic::parse_in_normalized(Language::English, &first)?)?;
        let Err(err) = run(RunBackupRequest {
            name: "t".to_string(),
            config_dir: cfg.clone(),
            ignore_rules: crate::engine::run::IgnoreRules::backupignore_only(),
            dry_run: false,
            temp_dir: None,
            lock: CatalogLock::try_acquire(&cfg, "t")?,
            progress: None,
            naming_key: std::sync::Arc::new(keys.naming_key),
            catalog_key: std::sync::Arc::new(keys.catalog_key),
        })
        .await
        else {
            return Err(anyhow!("an unfinished backup was run"));
        };
        assert!(err.to_string().contains("was not finished"), "{err:#}");
        assert!(
            std::fs::read_dir(crate::engine::testing::namespace_dir(&dest)?)?
                .filter_map(Result::ok)
                .all(|entry| [".tmp", "destination"]
                    .contains(&&*entry.file_name().to_string_lossy()))
        );

        // The mark is one that an earlier version of the program does not
        // take for a catalog at all.
        let id = |db: &Path| -> Result<i64> {
            Ok(rusqlite::Connection::open(db)?
                .query_row("PRAGMA application_id", [], |row| row.get(0))?)
        };
        assert_ne!(id(&db_path)?, 0x6263_6B70);

        let made = created(request())?;
        assert_ne!(made.recovery_phrase, first);
        SqliteCatalog::open(&db_path)?;
        assert_eq!(id(&db_path)?, 0x6263_6B70);
        assert!(!cfg.join("t.creating").exists());

        // A `new` that stopped once it had finished: its backup stays.
        std::fs::write(cfg.join("t.creating"), RECORD)?;
        let Err(err) = created(request()) else {
            return Err(anyhow!("a finished backup was made anew"));
        };
        assert!(err.to_string().contains("already exists"), "{err:#}");
        assert!(!cfg.join("t.creating").exists());
        assert_eq!(
            SqliteCatalog::open(&db_path)?.public_key()?.as_bytes(),
            backup_keys(&Mnemonic::parse_in_normalized(
                Language::English,
                &made.recovery_phrase
            )?)?
            .public_key
            .as_bytes()
        );

        // Without a record, an unfinished catalog is not taken for one that a
        // `new` left: it is left as it is.
        drop(SqliteCatalog::initialize_unfinished(&cfg.join("x.db"))?);
        let Err(err) = created(CreateBackupRequest {
            name: "x".to_string(),
            destinations: Vec::new(),
            ..request()
        }) else {
            return Err(anyhow!("a catalog without a record was made anew"));
        };
        assert!(err.to_string().contains("already exists"), "{err:#}");
        assert!(SqliteCatalog::is_unfinished(&cfg.join("x.db"))?);

        Ok(())
    }

    /// What a `new` that stopped leaves is made anew by the next one,
    /// wherever it stopped: an empty catalog file, a catalog made and nothing
    /// more, or what was left when the removal of all it made was stopped.
    #[test]
    fn a_new_that_stopped_is_made_anew_wherever_it_stopped() -> Result<()> {
        let tmp = crate::engine::testing::TempRoot::new()?;
        let (cfg, src) = (tmp.path().join("cfg"), tmp.path().join("src"));
        std::fs::create_dir_all(&cfg)?;
        std::fs::create_dir_all(&src)?;
        let other = |name: &str| CreateBackupRequest {
            name: name.to_string(),
            config_dir: cfg.clone(),
            directories: vec![src.clone()],
            files: Vec::new(),
            destinations: Vec::new(),
        };
        std::fs::write(cfg.join("u.creating"), RECORD)?;
        std::fs::write(cfg.join("u.db"), b"")?;
        created(other("u"))?;
        std::fs::write(cfg.join("v.creating"), RECORD)?;
        drop(SqliteCatalog::initialize_unfinished(&cfg.join("v.db"))?);
        created(other("v"))?;
        std::fs::write(cfg.join("w.creating"), RECORD)?;
        std::fs::write(cfg.join("w.db-wal"), b"left")?;
        std::fs::write(cfg.join("w.wkey"), b"left")?;
        created(other("w"))?;
        for name in ["u", "v", "w"] {
            SqliteCatalog::open(&cfg.join(format!("{name}.db")))?;
            assert!(!cfg.join(format!("{name}.creating")).exists());
        }

        Ok(())
    }

    /// Nothing is removed that is not surely what a `new` that stopped made:
    /// not a catalog that cannot be told finished or not (one that cannot be
    /// read, or of another format), and not a file in the place of the record
    /// that a `new` never wrote, here one that is a source of the backup.
    #[test]
    fn what_a_new_cannot_tell_its_own_is_left_alone() -> Result<()> {
        use std::os::unix::fs::PermissionsExt;

        let tmp = crate::engine::testing::TempRoot::new()?;
        let (cfg, src) = (tmp.path().join("cfg"), tmp.path().join("src"));
        std::fs::create_dir_all(&cfg)?;
        std::fs::create_dir_all(&src)?;
        let request = |name: &str, files: Vec<PathBuf>| CreateBackupRequest {
            name: name.to_string(),
            config_dir: cfg.clone(),
            directories: vec![src.clone()],
            files,
            destinations: Vec::new(),
        };

        // A finished backup whose `new` stopped before it removed its record,
        // and whose catalog cannot be read now.
        let made = created(request("t", Vec::new()))?;
        std::fs::write(cfg.join("t.creating"), RECORD)?;
        let db = cfg.join("t.db");
        std::fs::set_permissions(&db, std::fs::Permissions::from_mode(0o000))?;
        let unreadable = std::fs::File::open(&db).is_err();
        let result = created(request("t", Vec::new()));
        std::fs::set_permissions(&db, std::fs::Permissions::from_mode(0o600))?;
        if unreadable {
            let Err(err) = result else {
                return Err(anyhow!("a catalog that could not be read was made anew"));
            };
            assert!(format!("{err:#}").contains("left as it is"), "{err:#}");
            assert!(cfg.join("t.creating").exists());
            assert!(cfg.join("t.wkey").exists());
        }
        // Of another format.
        rusqlite::Connection::open(&db)?.pragma_update(None, "user_version", 1)?;
        let Err(err) = created(request("t", Vec::new())) else {
            return Err(anyhow!("a catalog of another format was made anew"));
        };
        assert!(format!("{err:#}").contains("left as it is"), "{err:#}");
        rusqlite::Connection::open(&db)?.pragma_update(
            None,
            "user_version",
            crate::db::sqlite::CATALOG_FORMAT,
        )?;
        assert_eq!(
            SqliteCatalog::open(&db)?.public_key()?.as_bytes(),
            backup_keys(&Mnemonic::parse_in_normalized(
                Language::English,
                &made.recovery_phrase
            )?)?
            .public_key
            .as_bytes()
        );

        // A file of the user's where the record of `u` would be, given as a
        // source of the backup `u`.
        let theirs = cfg.join("u.creating");
        std::fs::write(&theirs, b"notes")?;
        let Err(err) = created(request("u", vec![theirs.clone()])) else {
            return Err(anyhow!(
                "a file in the place of the record was taken for one"
            ));
        };
        assert!(err.to_string().contains("in the way"), "{err:#}");
        assert_eq!(std::fs::read(&theirs)?, b"notes");
        assert!(!cfg.join("u.db").exists());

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
