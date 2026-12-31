use crate::{
    db::sqlite::{Destination, SqliteCatalog, validate_source},
    engine::{destination, lock::CatalogLock, wkey},
    format1::{
        random,
        text::{KeyFile, WriterCredential},
        tree::{FounderRoot, Generation, Term},
        words::Words,
    },
    storage::{
        DestinationKind, Namespace, Store,
        local::{Existing, LocalStore, existing_part},
        retention::Retention,
    },
    utils::{durability, format::escaped_path},
};
use anyhow::{Context, Result, anyhow, bail};
use rustix::{
    fd::OwnedFd,
    fs::{Mode, OFlags, open},
    io::Errno,
};
use std::{
    io::Write,
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
};

/// Make the configuration directory `config_dir` (and what is missing above
/// it) the owner's alone, whatever the umask: the catalog in it holds every
/// path in plain text. One that is there is left as it is.
pub(crate) fn make_config_dir(config_dir: &Path) -> Result<()> {
    make_config_dir_synced(config_dir, open_config_parent, flush_config_parent)
}

fn make_config_dir_synced(
    config_dir: &Path,
    mut open_parent: impl FnMut(&Path) -> Result<Option<OwnedFd>>,
    mut sync: impl FnMut(&Path, &OwnedFd) -> Result<()>,
) -> Result<()> {
    let absolute = std::path::absolute(config_dir)?;
    let mut missing = Vec::new();
    let mut ancestor = absolute.as_path();
    while !ancestor.try_exists()? {
        missing.push(ancestor);
        ancestor = ancestor
            .parent()
            .context("Configuration path has no existing parent")?;
    }
    if missing.is_empty() {
        anyhow::ensure!(
            ancestor.is_dir(),
            "{} is not a directory",
            escaped_path(ancestor)
        );
        return Ok(());
    }

    // Open the existing parent before making anything. Each new parent can
    // then be opened as soon as it is made, before anything is made in it.
    let mut parents = vec![(ancestor, open_parent(ancestor)?)];
    let mut made = Vec::new();
    let result = (|| -> Result<()> {
        for path in missing.iter().rev().copied() {
            match std::fs::DirBuilder::new().mode(0o700).create(path) {
                Ok(()) => {
                    let stat = std::fs::symlink_metadata(path)?;
                    made.push((path, (stat.dev(), stat.ino())));
                }
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists && path.is_dir() => {}
                Err(err) => {
                    return Err(err).with_context(|| format!("Cannot make {}", escaped_path(path)));
                }
            }
            if path != absolute {
                parents.push((path, open_parent(path)?));
            }
        }
        for (path, fd) in parents.iter().rev() {
            if let Some(fd) = fd {
                sync(path, fd)?;
            }
        }
        Ok(())
    })();
    if let Err(err) = result {
        for (path, identity) in made.into_iter().rev() {
            if std::fs::symlink_metadata(path)
                .is_ok_and(|stat| stat.is_dir() && (stat.dev(), stat.ino()) == identity)
                && let Err(cleanup) = std::fs::remove_dir(path)
                && cleanup.kind() != std::io::ErrorKind::NotFound
            {
                tracing::warn!(path = %escaped_path(path), error = %cleanup, "cannot remove incomplete configuration directory");
            }
        }
        return Err(err);
    }
    Ok(())
}

fn open_config_parent(directory: &Path) -> Result<Option<OwnedFd>> {
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC;
    match open(directory, flags, Mode::empty()) {
        Ok(fd) => Ok(Some(fd)),
        Err(Errno::ACCESS | Errno::PERM) => Ok(None),
        Err(err) => {
            Err(err).with_context(|| format!("Cannot open {} to sync it", escaped_path(directory)))
        }
    }
}

fn flush_config_parent(directory: &Path, fd: &OwnedFd) -> Result<()> {
    durability::sync_directory(fd)
        .with_context(|| format!("Cannot sync {}", escaped_path(directory)))
}

/// What `new`, `run` and `recover` tell, once, when the catalog of the backup
/// `name` in `config_dir` can be read by other users than its owner: it holds
/// every path in plain text. A catalog the tool makes is not, but one made
/// before, or by hand, may be; it is left as it is, as its owner may have
/// chosen its mode. Nothing when it cannot be looked at: the command tells
/// that itself.
#[must_use]
pub fn exposed_catalog(config_dir: &Path, name: &str) -> Option<String> {
    use std::os::unix::fs::PermissionsExt as _;
    let mode = std::fs::metadata(config_dir.join(format!("{name}.db")))
        .ok()?
        .permissions()
        .mode();
    (mode & 0o044 != 0).then(|| {
        format!(
            "{name}.db is readable by other users (mode {:04o}) and holds every path in plain \
             text: chmod 600 it, and chmod 700 its directory.",
            mode & 0o7777
        )
    })
}

pub struct CreateBackupRequest {
    pub name: String,
    pub config_dir: PathBuf,
    /// Source directories, as absolute paths. The CLI passes them in canonical form.
    pub directories: Vec<PathBuf>,
    /// Source files, as absolute paths. The CLI passes them in canonical form.
    pub files: Vec<PathBuf>,
    /// Where the packs go: absolute directory paths and `s3://` targets.
    pub destinations: Vec<String>,
    /// The explicit Object Lock retention of S3 destinations among
    /// `destinations`, by target.
    pub retention: Vec<(String, Retention)>,
}

pub struct CreateBackupResult {
    pub reference: String,
    pub recovery_phrase: String,
    pub db_path: PathBuf,
    pub warnings: Vec<String>,
}

/// A backup that `new` made and has not finished: its catalog whole, with its
/// destinations, but in a directory of its own (the staging directory) where
/// no command looks for a backup, until [`Created::finish`] puts it in place
/// and writes its writer file, which the caller does once it has given the
/// recovery phrase. It holds the backup's lock and the keys until then: a
/// `new` that stops leaves no key anywhere.
pub struct Created {
    result: CreateBackupResult,
    staging: Staging,
    writer: WriterCredential,
    /// The markers written at the destinations: of no backup until the
    /// catalog is in place.
    written: destination::Written,
    _lock: CatalogLock,
}

impl Created {
    /// The public reference to keep with the founding words.
    #[must_use]
    pub fn reference(&self) -> &str {
        &self.result.reference
    }

    /// The recovery phrase, to be given before the backup is finished.
    #[must_use]
    pub fn recovery_phrase(&self) -> &str {
        &self.result.recovery_phrase
    }

    /// Finish the backup: put its catalog in place, then write its writer file.
    /// From then on it is one that commands take. A `new` that stops before
    /// leaves only its staging directory, which the next `new` of the name
    /// removes.
    ///
    /// # Errors
    /// Returns an error if something came to be where the catalog goes, or if
    /// a file cannot be moved. Once the catalog is in place the backup is
    /// one: an error after that leaves only the writer file out, which the
    /// phrase gives again.
    pub fn finish(self) -> Result<CreateBackupResult> {
        match put_in_place(
            &self.staging,
            &self.result.db_path,
            Some(self.writer),
            PlaceFor::New,
        ) {
            Ok(()) => Ok(self.result),
            // Not in place: the markers are of no backup.
            Err(err) if err.is::<NotPlaced>() => Err(self.written.taken_back(err)),
            Err(err) => Err(err),
        }
    }

    /// Give the backup up before it is finished, for `err`: the markers
    /// written at its destinations are taken back (nobody has the phrase of
    /// the backup they are of) and its staging directory is removed.
    #[must_use]
    pub fn abandon(self, err: anyhow::Error) -> anyhow::Error {
        let err = self.written.taken_back(err);
        match self.staging.remove() {
            Ok(()) => err,
            Err(left) => err.context(format!("and it was not removed: {left:#}")),
        }
    }
}

/// The catalog of a backup was not put in place: nothing of it is a backup.
#[derive(Debug)]
pub(crate) struct NotPlaced(anyhow::Error);

impl std::fmt::Display for NotPlaced {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:#}", self.0)
    }
}

impl std::error::Error for NotPlaced {}

/// Put the catalog in `staging` in place as the catalog of its backup, at
/// `db_path`, then install its writer when provided, under the backup's lock.
/// From then on it is a backup that commands take. A command that stops
/// before leaves only its staging directory, which the next `new` or
/// `recover` of the name removes; one that fails before removes it.
///
/// # Errors
/// Returns an error if something came to be where the catalog goes, or if a
/// file cannot be moved: nothing is in place then. Once the catalog is in
/// place the backup is one: an error after that says so, and leaves only the
/// writer file out, which the phrase gives again.
pub(crate) fn put_in_place(
    staging: &Staging,
    db_path: &Path,
    writer: Option<WriterCredential>,
    command: PlaceFor,
) -> Result<()> {
    let config_dir = db_path.parent().unwrap_or_else(|| Path::new("/"));
    let name = &staging.name;
    // Under the lock, and looked at again: nothing is replaced, and the
    // catalog goes in place only where no file of another is beside it.
    let writer_path = wkey::writer_path(config_dir, name);
    let placed = ensure_names_free(db_path, &writer_path, name, command).and_then(|()| {
        super::lock::prepare_reader_lock(db_path, &staging.catalog())?;
        std::fs::rename(staging.catalog(), db_path)
            .map_err(|err| anyhow!("Cannot put {} in place: {err}", escaped_path(db_path)))
    });
    if let Err(err) = placed {
        let err = anyhow::Error::new(NotPlaced(err));
        return match staging.remove() {
            Ok(()) => Err(err),
            Err(left) => Err(err.context(format!("and it was not removed: {left:#}"))),
        };
    }
    // The backup is one from here on, whatever fails next; its staging
    // directory is let go at once.
    let _ = staging.remove();
    let made = |err: anyhow::Error| {
        anyhow!(
            "The backup '{name}' is in place, but {err:#}: a run asks for the recovery phrase \
             if its writer file {} is not there",
            escaped_path(&writer_path)
        )
    };
    sync_directory(config_dir).map_err(made)?;
    if let Some(writer) = writer {
        let install = || -> Result<()> {
            anyhow::ensure!(is_absent(&writer_path)?, "something is there already");
            KeyFile::new(writer, None)?.save(&writer_path)?;
            Ok(())
        };
        install()
            .context("its writer file could not be written")
            .map_err(made)?;
    }
    Ok(())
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

/// Leave room for both the skipped-files log and the private publication staging directory.
pub const NAME_MAX_LEN: usize = {
    let log = "-skipped_files.log".len();
    let stage = crate::engine::format1::stage::PREFIX.len() + ".db".len();
    255 - if stage > log { stage } else { log }
};

/// Accept a backup name of ASCII alphanumerics and underscores (but not a lone
/// underscore, nor nothing), of at most [`NAME_MAX_LEN`] bytes: every command
/// names its files in the configuration directory after it, and such a name
/// cannot lead out of it.
///
/// # Errors
/// Returns what is wrong with the name.
pub fn check_name(name: &str) -> std::result::Result<(), String> {
    if name.is_empty() {
        return Err("The name cannot be empty".to_string());
    }
    if name == "_" {
        return Err("The name cannot be just an underscore".to_string());
    }
    if !name
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
    {
        return Err("Only alphanumeric characters and underscore are allowed".to_string());
    }
    if name.len() > NAME_MAX_LEN {
        return Err(format!(
            "The name cannot be longer than {NAME_MAX_LEN} characters"
        ));
    }
    Ok(())
}

/// Refuse a relative destination path: it would name a different directory in
/// every working directory `run` is started from, and the catalog's record of
/// what the destination holds would be about none of them. An `s3://` target is
/// not a path. A detached target is refused too: only a recovery makes one.
///
/// # Errors
/// Returns an error naming the first relative path or detached target.
pub(crate) fn ensure_absolute_destinations<'a>(
    destinations: impl IntoIterator<Item = &'a String>,
) -> Result<()> {
    for target in destinations {
        match DestinationKind::of_target(target) {
            DestinationKind::Filesystem if !Path::new(target).is_absolute() => {
                return Err(anyhow!("Destination path must be absolute: {target}"));
            }
            // Only a recovery detaches a destination: none is added so.
            DestinationKind::Detached => {
                return Err(anyhow!(
                    "Cannot add {target}: a destination is detached only by a recovery"
                ));
            }
            DestinationKind::Filesystem | DestinationKind::S3 => {}
        }
    }
    Ok(())
}

/// The destinations as they are stored: an S3 target in its canonical
/// spelling (see [`S3Target`](crate::storage::s3::target::S3Target)), a local
/// path as it is, each once.
///
/// # Errors
/// Returns an error for a value that may name S3 and is not an S3 target,
/// which says what is wrong and never shows it: it may carry keys.
pub(crate) fn stored_targets(given: Vec<String>) -> Result<Vec<String>> {
    let mut stored: Vec<String> = Vec::new();
    for value in given {
        let target = if DestinationKind::may_name_s3(value.as_bytes()) {
            crate::storage::s3::target::S3Target::parse(&value)
                .map_err(|err| {
                    anyhow!(
                        "A destination is not a valid S3 target: {err} (it is not shown: it \
                         may carry keys)"
                    )
                })?
                .to_string()
        } else {
            value
        };
        if !stored.contains(&target) {
            stored.push(target);
        }
    }
    Ok(stored)
}

/// The retention requests of a command with their targets as they are stored:
/// each names an S3 destination, once.
///
/// # Errors
/// Returns an error for a target that is not an S3 target, or is given twice
/// (in any spelling).
pub(crate) fn stored_retention<T>(given: Vec<(String, T)>) -> Result<Vec<(String, T)>> {
    let mut stored: Vec<(String, T)> = Vec::new();
    for (target, value) in given {
        let target = stored_targets(vec![target])?
            .pop()
            .ok_or_else(|| anyhow!("A retention names no destination"))?;
        let label = crate::storage::label(DestinationKind::S3, 0, &target);
        if DestinationKind::of_target(&target) != DestinationKind::S3 {
            bail!("A retention is set at an S3 destination, and {label} is not one");
        }
        if stored.iter().any(|(known, _)| *known == target) {
            bail!("The retention of {label} is given more than once");
        }
        stored.push((target, value));
    }
    Ok(stored)
}

/// The store of each S3 destination among `added`, once none of them is in
/// another of `added` or of `configured`, or has one in it (their places,
/// see [`Place`](crate::storage::s3::Place)), whatever their hosts are
/// called. Nothing is sent: a store is only made.
///
/// # Errors
/// Returns an error naming the first destination whose host gives no client
/// (one that is configured included: whether it is in the way cannot be
/// told) or that is in the way of another.
pub(crate) fn open_s3_destinations<'a>(
    added: impl IntoIterator<Item = &'a String>,
    configured: &[Destination],
    namespace: &Namespace,
) -> Result<Vec<(String, Store)>> {
    use crate::storage::s3::{Place, open, target::S3Target};

    let s3 = |target: &&String| DestinationKind::of_target(target) == DestinationKind::S3;
    let added: Vec<&String> = added.into_iter().filter(s3).collect();
    if added.is_empty() {
        return Ok(Vec::new());
    }
    let config = open::config_file();
    let place = |target: &str| -> Result<(String, Place)> {
        let parsed = S3Target::parse(target)
            .map_err(|err| anyhow!("A destination is not a valid S3 target: {err}"))?;
        let label = parsed.to_string();
        let place = Place::of(&parsed, &config)
            .map_err(|err| anyhow!("Cannot add the destination {label}: {err}"))?;
        Ok((label, place))
    };
    let mut seen: Vec<(String, Place)> = Vec::new();
    // By the kind on record, and named by their labels.
    for dest in configured
        .iter()
        .filter(|dest| dest.kind == DestinationKind::S3)
    {
        let label = dest.label();
        let there = S3Target::parse(&dest.target)
            .map_err(|err| anyhow!("its target is not a valid S3 target: {err}"))
            .and_then(|parsed| Place::of(&parsed, &config).map_err(|err| anyhow!("{err}")))
            .map_err(|err| {
                anyhow!(
                    "Cannot tell whether an S3 destination added is in the way of the \
                     destination {label}: {err:#} (`backup edit --rm-id {}` removes it)",
                    dest.id
                )
            })?;
        seen.push((label, there));
    }
    let mut made = Vec::new();
    for target in added {
        let (label, here) = place(target)?;
        // Whatever host reaches it, and wherever in the path (the
        // endpoint's included), a destination is never inside the objects
        // of this backup.
        if here.has_segment(namespace.as_str()) {
            return Err(anyhow!(
                "Cannot add the destination {label}: it is inside the objects of this backup \
                 ({namespace})"
            ));
        }
        if let Some((other, _)) = seen.iter().find(|(_, there)| here.nests(there)) {
            return Err(anyhow!(
                "Cannot add the destination {label}: it is in the destination {other}, or that \
                 one is in it (they are at the same bucket of the same endpoint)"
            ));
        }
        if let Some((other, _)) = seen
            .iter()
            .find(|(_, there)| here.staging_contains(there) || there.staging_contains(&here))
        {
            bail!(
                "Cannot add the destination {label}: it overlaps the R2 temporary prefix of \
                 {other}, or that destination overlaps its temporary prefix"
            );
        }
        let store = Store::open(DestinationKind::S3, target, namespace)?
            .ok_or_else(|| anyhow!("Cannot add the destination {label}: it has no store"))?;
        seen.push((label, here));
        made.push((target.clone(), store));
    }
    Ok(made)
}

/// Where a local destination leads: the path it resolves to (the deepest part
/// of it that is there with its links followed, and the rest as it is
/// spelled), and which directory (device and number) is there, if one is.
struct Place {
    path: PathBuf,
    identity: Option<(u64, u64)>,
}

impl Place {
    /// Where `target` leads; `shown` is what it is called in an error.
    ///
    /// # Errors
    /// When a part of it cannot be looked at, or leads through a link to what
    /// is not there: whether it is another destination cannot be told then.
    fn of(target: &str, shown: &str) -> Result<(Self, Existing)> {
        let existing = existing_part(Path::new(target)).map_err(|err| {
            // What went wrong names the path: not shown when it may carry
            // keys.
            if DestinationKind::may_name_s3(target.as_bytes()) {
                anyhow!("Cannot look at the destination {shown}")
            } else {
                anyhow!("Cannot look at the destination {shown}: {err:#}")
            }
        })?;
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

/// Which directory (device and number) the local destination `target` leads
/// to now, if it leads to one that is there and can be looked at.
pub(crate) fn directory_of(target: &str) -> Option<(u64, u64)> {
    Place::of(target, "")
        .ok()
        .and_then(|(place, _)| place.identity)
}

/// Report a local destination inside a source, including a destination reached
/// through a symlink or another mount of a source directory.
pub(crate) fn source_destination_warnings<'a>(
    sources: &[PathBuf],
    destinations: impl IntoIterator<Item = (DestinationKind, &'a str)>,
) -> Vec<String> {
    use crate::engine::walk::directory_identity;

    if sources.is_empty() {
        return Vec::new();
    }
    let identities: std::collections::HashSet<_> = sources
        .iter()
        .filter_map(|source| rustix::fs::stat(source).ok())
        .map(|stat| directory_identity(&stat))
        .collect();
    destinations
        .into_iter()
        .filter(|(kind, _)| *kind == DestinationKind::Filesystem)
        .filter_map(|(_, target)| {
            let path = Path::new(target);
            if !path.is_absolute() || DestinationKind::may_name_s3(target.as_bytes()) {
                return None;
            }
            let resolved = std::fs::canonicalize(path).ok();
            let actual = resolved.as_deref().unwrap_or(path);
            let inside = sources
                .iter()
                .any(|source| path.starts_with(source) || actual.starts_with(source))
                || actual
                    .ancestors()
                    .filter_map(|ancestor| rustix::fs::stat(ancestor).ok())
                    .any(|stat| identities.contains(&directory_identity(&stat)));
            inside.then(|| {
                format!(
                    "Destination {} is inside a source directory. Its directory for this backup \
                     is excluded from the scan. A copy on the same disk cannot survive the \
                     loss of that disk.",
                    escaped_path(path)
                )
            })
        })
        .collect()
}

/// Make the directories of the destinations in `destinations` that are paths,
/// with what leads to them, and the backup's `namespace` in each: a destination
/// is made when it is added, never by a run, which takes a missing one for a
/// disk that is not mounted. The name of each directory that is made is put on
/// disk before the destination is recorded.
///
/// A destination is refused, before anything is made, when it is at or below
/// a name that `config_dir` keeps a backup's files at (however it leads
/// there, see [`is_kept_by_a_backup`]), or when it leads to the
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
    config_dir: &Path,
    destinations: impl IntoIterator<Item = &'a String>,
    configured: &[Destination],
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
    // The configuration directory holds the catalogs, the writer files and what
    // goes with them: no destination is made at one of their names, however
    // it is reached.
    let config = {
        use std::os::unix::fs::MetadataExt;

        let metadata = std::fs::metadata(config_dir)
            .map_err(|err| anyhow!("Cannot look at {}: {err}", escaped_path(config_dir)))?;
        (metadata.dev(), metadata.ino())
    };
    // By the kind on record, and named by their labels.
    let mut seen: Vec<(Place, String)> = Vec::new();
    for dest in configured
        .iter()
        .filter(|dest| dest.kind == DestinationKind::Filesystem)
    {
        let label = dest.display_label();
        seen.push((Place::of(&dest.target, &label)?.0, label));
    }
    let name = std::ffi::OsStr::new(namespace.as_str());
    let mut to_make = Vec::new();
    for target in added {
        let (place, existing) = Place::of(target, target)?;
        // Whatever leads there (another mount of a destination, a link), a
        // destination is never inside the directory of this backup.
        let inside = |path: &Path| path.iter().any(|component| component == name);
        if inside(Path::new(target)) || inside(&place.path) {
            return Err(anyhow!(
                "Cannot add the destination {target}: it is inside a directory of this backup \
                 ({namespace})"
            ));
        }
        if is_kept_by_a_backup(Path::new(target), config_dir)
            || is_kept_through(&place.path, config)
        {
            return Err(anyhow!(
                "Cannot add the destination {target}: it is where the configuration directory \
                 {} keeps the files of a backup",
                escaped_path(config_dir)
            ));
        }
        for (other_place, other) in &seen {
            if let Some(how) = place.in_the_way_of(other_place) {
                return Err(anyhow!(
                    "Cannot add the destination {target}: it {how} the destination {other}"
                ));
            }
        }
        seen.push((place, target.clone()));
        to_make.push((target, existing));
    }

    let mut made = Vec::new();
    for (target, existing) in to_make {
        let store = LocalStore::made_at(target.as_str(), namespace, existing)
            .map_err(|err| anyhow!("Cannot make the destination directory {target}: {err:#}"))?;
        made.push((
            target.clone(),
            Store::Local(store.for_owner(rustix::process::geteuid().as_raw())),
        ));
    }
    Ok(made)
}

/// Whether `path`, resolved, leads through the configuration directory,
/// known by its device and file number `config` (however it is reached:
/// another mount of it included), to a name of a backup's files there (see
/// [`is_kept_by_a_backup`]).
fn is_kept_through(path: &Path, config: (u64, u64)) -> bool {
    use std::os::unix::fs::MetadataExt;

    path.ancestors().skip(1).any(|ancestor| {
        std::fs::metadata(ancestor).is_ok_and(|metadata| (metadata.dev(), metadata.ino()) == config)
            && is_kept_by_a_backup(path, ancestor)
    })
}

/// Whether `path` is at or below a name in `config_dir` that the files of a
/// backup have, whatever the case of its letters (a file system can take one
/// for another): its catalog and journal files, its writer file and the one
/// being written, its lock, its list of skipped files, or a staging directory.
fn is_kept_by_a_backup(path: &Path, config_dir: &Path) -> bool {
    path.strip_prefix(config_dir)
        .ok()
        .and_then(|below| below.iter().next())
        .map(|first| first.as_encoded_bytes().to_ascii_lowercase())
        .is_some_and(|first| {
            first.starts_with(STAGING_PREFIX.as_bytes())
                || super::reserved_work_name(&first).is_some()
                || [
                    ".db",
                    ".db-journal",
                    ".db-wal",
                    ".db-shm",
                    ".writer",
                    ".images",
                    ".lock",
                    "-skipped_files.log",
                ]
                .iter()
                .any(|suffix| first.ends_with(suffix.as_bytes()))
        })
}

/// Create a backup definition and initialize its metadata catalog, in a
/// staging directory until the caller has given the recovery phrase (see
/// [`Created`]). What a `new` of the same name that stopped left in its
/// staging directory is removed first.
///
/// # Errors
/// Returns an error if a source path is invalid or a destination path is relative, if another command is at work
/// on a backup of that name ([`CatalogBusy`](crate::engine::lock::CatalogBusy)),
/// or if the backup database cannot be created or initialized.
pub fn create(request: CreateBackupRequest) -> Result<Created> {
    create_with_probes(request, |_| {})
}

pub(crate) fn create_with_probes(
    request: CreateBackupRequest,
    probes: impl FnOnce(&[String]),
) -> Result<Created> {
    create_with_words(request, probes, || Ok(Words::generate()?))
}

fn create_with_words(
    mut request: CreateBackupRequest,
    probes: impl FnOnce(&[String]),
    words: impl FnOnce() -> Result<Words>,
) -> Result<Created> {
    check_name(&request.name).map_err(|err| anyhow!("{err}"))?;
    for path in request.directories.iter().chain(&request.files) {
        validate_source(path)?;
    }
    request.destinations = stored_targets(std::mem::take(&mut request.destinations))?;
    ensure_absolute_destinations(&request.destinations)?;
    request.retention = stored_retention(std::mem::take(&mut request.retention))?;
    if let Some((target, _)) = request
        .retention
        .iter()
        .find(|(target, _)| !request.destinations.contains(target))
    {
        bail!(
            "The retention of {} is set, and it is not a destination of this backup (--to)",
            crate::storage::label(DestinationKind::S3, 0, target)
        );
    }
    // Resolved once: the lock, the catalog and the writer file are in one directory,
    // wherever the working directory goes meanwhile.
    request.config_dir = std::path::absolute(&request.config_dir)?;
    let db_path = request.config_dir.join(format!("{}.db", request.name));
    let writer_path = wkey::writer_path(&request.config_dir, &request.name);
    ensure_names_free(&db_path, &writer_path, &request.name, PlaceFor::New)?;

    // Held from before the name is checked again until the definition is complete, so
    // a `run` cannot find a catalog that has no sources or destinations yet, and
    // two `new` of the same name cannot both go ahead.
    let lock = CatalogLock::try_acquire(&request.config_dir, &request.name)?;

    // What a `new` of this name that stopped left is in staging directories
    // of its own, which nothing else uses (no other is at work, under the
    // lock): they go. What is where a backup is kept is never removed.
    Staging::remove_left(&request.config_dir, &request.name)?;

    // Whatever is there under a name this backup would use (a link to a
    // catalog included) is not this `new`'s: it is not taken over.
    ensure_names_free(&db_path, &writer_path, &request.name, PlaceFor::New)?;

    // A backup that could not be made whole is not left half made: a `new`
    // of the same name can be tried again.
    let staging = Staging::make(&request.config_dir, &request.name)?;
    match words().and_then(|phrase| initialize(&staging, request, db_path, probes, phrase)) {
        Ok((result, writer, written)) => Ok(Created {
            result,
            staging,
            writer,
            written,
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
    mut request: CreateBackupRequest,
    final_path: PathBuf,
    probes: impl FnOnce(&[String]),
    words: Words,
) -> Result<(CreateBackupResult, WriterCredential, destination::Written)> {
    let phrase = words.to_text()?;
    let founder = FounderRoot::from_words(words)?;
    let writer = founder.issue_writer(Term::new(1)?, random::term_salt()?, Generation::new(1)?)?;
    let identity = writer.certificate().identity();
    let namespace = Namespace::format1(identity.backup());
    let reference = identity.backup().to_reference_text()?;
    let db_path = staging.catalog();
    let catalog = SqliteCatalog::initialize(&db_path)?;
    // Nothing is sent to open them: before a directory is made.
    let remote = open_s3_destinations(&request.destinations, &[], &namespace)?;
    let mut made =
        make_destination_directories(&request.config_dir, &request.destinations, &[], &namespace)?;
    made.extend(remote);
    // A marker written for a backup that is not made is of no backup.
    let retention = destination::Retentions {
        by_target: request
            .retention
            .iter()
            .map(|(target, wanted)| (target.clone(), Some(*wanted)))
            .collect(),
        ..Default::default()
    };
    let (mut enrolled, written) = destination::enroll_written(
        made,
        identity,
        &[],
        &retention,
        destination::OnFailure::Remove,
    )?;
    enrolled.warnings.extend(source_destination_warnings(
        &request.directories,
        request
            .destinations
            .iter()
            .map(|target| (DestinationKind::of_target(target), target.as_str())),
    ));
    probes(&enrolled.warnings);
    let requests: Vec<(String, Option<Retention>)> = request
        .retention
        .iter()
        .map(|(target, wanted)| (target.clone(), Some(*wanted)))
        .collect();

    request.directories.sort();
    let recorded = catalog
        .save_definition(
            &writer,
            &request.directories,
            &request.files,
            &request.destinations,
            &enrolled.idents,
            &requests,
        )
        .and_then(|()| {
            drop(catalog);
            SqliteCatalog::finish_install(&db_path)
        });
    if let Err(err) = recorded {
        return Err(written.taken_back(err));
    }

    let result = CreateBackupResult {
        reference,
        recovery_phrase: phrase.expose().to_owned(),
        db_path: final_path,
        warnings: enrolled.warnings,
    };
    Ok((result, writer, written))
}

/// Where a `new` makes a backup until it is finished: a directory of its own
/// in the configuration directory, `.new-` and 16 hex digits, that names the
/// backup in its file `backup`. No command looks for a backup there, not even
/// one pointed at it (`--config`): its catalog is `catalog`, which is no
/// backup's name. It holds no key.
pub(crate) struct Staging {
    dir: PathBuf,
    name: String,
}

/// The beginning of the name of a staging directory.
const STAGING_PREFIX: &str = ".new-";

impl Staging {
    /// Make a staging directory for the backup `name` in `config_dir`, with
    /// the file that names the backup in it, on disk.
    pub(crate) fn make(config_dir: &Path, name: &str) -> Result<Self> {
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
                .mode(0o600)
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
    /// that a `new` left: directories (not links) of this user with a staging
    /// name whose file `backup` names it. Each is held open from when it is
    /// looked at, so what is removed is in it, wherever a path leads by then.
    pub(crate) fn remove_left(config_dir: &Path, name: &str) -> Result<()> {
        let config = match open_directory(rustix::fs::CWD, config_dir, false) {
            Ok(Some(config)) => config,
            Ok(None) => return Ok(()),
            Err(err) => {
                return Err(anyhow!("Cannot open {}: {err}", escaped_path(config_dir)));
            }
        };
        let entries = std::fs::read_dir(config_dir)
            .map_err(|err| anyhow!("Cannot list {}: {err}", escaped_path(config_dir)))?;
        for entry in entries {
            let entry = match entry {
                Ok(entry) => entry,
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
                Err(err) => {
                    return Err(anyhow!("Cannot list {}: {err}", escaped_path(config_dir)));
                }
            };
            let file_name = entry.file_name();
            let is_staging = file_name
                .to_str()
                .and_then(|file_name| file_name.strip_prefix(STAGING_PREFIX))
                .is_some_and(|digits| {
                    digits.len() == 16 && digits.bytes().all(|byte| byte.is_ascii_hexdigit())
                });
            if !is_staging {
                continue;
            }
            let path = entry.path();
            let cannot =
                |err: rustix::io::Errno| anyhow!("Cannot open {}: {err}", escaped_path(&path));
            // Another user's staging directory, in a configuration directory
            // that is shared, cannot be opened: it is not this user's.
            let dir = match open_directory(&config, &file_name, true) {
                Ok(Some(dir)) => dir,
                Ok(None) | Err(rustix::io::Errno::ACCESS | rustix::io::Errno::PERM) => continue,
                Err(err) => return Err(cannot(err)),
            };
            let owner = rustix::fs::fstat(&dir).map_err(cannot)?.st_uid;
            if owner != rustix::process::geteuid().as_raw() || !names_in(&dir, name) {
                continue;
            }
            remove_staged(&dir, &path)?;
            let _ = rustix::fs::unlinkat(&config, &file_name, rustix::fs::AtFlags::REMOVEDIR);
        }
        Ok(())
    }

    /// The catalog in the staging directory.
    pub(crate) fn catalog(&self) -> PathBuf {
        self.dir.join(STAGED_CATALOG)
    }

    /// Remove what a `new` makes in the staging directory, then the directory.
    /// A directory that holds anything else is left.
    pub(crate) fn remove(&self) -> Result<()> {
        let cannot =
            |err: rustix::io::Errno| anyhow!("Cannot open {}: {err}", escaped_path(&self.dir));
        let Some(dir) = open_directory(rustix::fs::CWD, &self.dir, true).map_err(cannot)? else {
            return Ok(());
        };
        remove_staged(&dir, &self.dir)?;
        let _ = std::fs::remove_dir(&self.dir);
        Ok(())
    }
}

/// The name of the catalog in a staging directory: no backup's name.
const STAGED_CATALOG: &str = "catalog";

/// Open the directory `path` in `at`; `None` where there is none of that name
/// (nothing, something else, or, with `no_link`, a link).
fn open_directory<Fd: rustix::fd::AsFd>(
    at: Fd,
    path: impl rustix::path::Arg,
    no_link: bool,
) -> rustix::io::Result<Option<rustix::fd::OwnedFd>> {
    use rustix::{
        fs::{Mode, OFlags},
        io::Errno,
    };

    let mut flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC;
    if no_link {
        flags |= OFlags::NOFOLLOW;
    }
    match rustix::fs::openat(at, path, flags, Mode::empty()) {
        Ok(dir) => Ok(Some(dir)),
        Err(Errno::NOENT | Errno::NOTDIR | Errno::LOOP | Errno::MLINK) => Ok(None),
        Err(err) => Err(err),
    }
}

/// Remove, in the staging directory held open as `dir` (at `path`), what a
/// `new` makes there: its catalog and journal files, and its file `backup`,
/// last.
fn remove_staged(dir: &rustix::fd::OwnedFd, path: &Path) -> Result<()> {
    for file in [
        "catalog",
        "catalog-journal",
        "catalog-wal",
        "catalog-shm",
        "backup",
    ] {
        match rustix::fs::unlinkat(dir, file, rustix::fs::AtFlags::empty()) {
            Ok(()) | Err(rustix::io::Errno::NOENT) => {}
            Err(err) => {
                return Err(anyhow!(
                    "Cannot remove {}: {err}",
                    escaped_path(&path.join(file))
                ));
            }
        }
    }
    Ok(())
}

/// Whether the file `backup` in the directory held open as `dir` names the
/// backup `name` (see [`names`]).
fn names_in(dir: &rustix::fd::OwnedFd, name: &str) -> bool {
    use rustix::fs::{Mode, OFlags};

    rustix::fs::openat(
        dir,
        "backup",
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .is_ok_and(|file| holds_name(std::fs::File::from(file), name))
}

/// Whether the file `named` is a regular file (not a link, nor anything that
/// could hold the reader up) that holds exactly `name`.
#[cfg(test)]
fn names(named: &Path, name: &str) -> bool {
    use std::os::unix::fs::OpenOptionsExt;

    std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(named)
        .is_ok_and(|file| holds_name(file, name))
}

/// Whether `file`, opened without following a link or waiting, is a regular
/// file that holds exactly `name`.
fn holds_name(file: std::fs::File, name: &str) -> bool {
    use std::io::Read;

    if !file.metadata().is_ok_and(|metadata| metadata.is_file()) {
        return false;
    }
    let mut bytes = Vec::new();
    file.take(
        u64::try_from(name.len())
            .unwrap_or(u64::MAX)
            .saturating_add(1),
    )
    .read_to_end(&mut bytes)
    .is_ok()
        && bytes == name.as_bytes()
}

/// Put the entries of `directory` on disk.
fn sync_directory(directory: &Path) -> Result<()> {
    if let Some(fd) = open_config_parent(directory)? {
        flush_config_parent(directory, &fd)?;
    }
    Ok(())
}

#[derive(Clone, Copy)]
pub(crate) enum PlaceFor {
    New,
    Recover,
}

/// Refuse to make the backup `name` where anything is under one of the names
/// it keeps its files at (see [`made_paths`]): none of it is taken over.
///
/// # Errors
/// Returns an error that names what is there, or says that it cannot be told.
pub(crate) fn ensure_names_free(
    db_path: &Path,
    writer_path: &Path,
    name: &str,
    command: PlaceFor,
) -> Result<()> {
    let retry = match command {
        PlaceFor::New => "Rerun `new` with a different name.",
        PlaceFor::Recover => "Rerun `recover` with `--config` pointing to a new, empty directory.",
    };
    let dir = db_path
        .parent()
        .ok_or_else(|| anyhow!("Catalog has no directory"))?;
    if !is_absent(db_path)? {
        let config = escaped_path(dir);
        let advice = match command {
            PlaceFor::New => format!(
                "To inspect it, run `backup --config <directory> show {name}` with the same \
                 configuration directory ({config}). {retry}"
            ),
            PlaceFor::Recover => format!("It is in the configuration directory {config}. {retry}"),
        };
        return Err(anyhow!(
            "A backup with the name '{name}' already exists. {advice}"
        ));
    }
    // What a backup of the name published from is not this one's either.
    let publication = crate::engine::format1::stage::directory(db_path)?;
    let image =
        matches!(command, PlaceFor::New).then(|| crate::engine::format1::image_directory(db_path));
    for left in made_paths(db_path, writer_path)
        .into_iter()
        .chain([KeyFile::temporary_path(writer_path)?, publication])
        .chain(image)
    {
        if !is_absent(&left)? {
            return Err(anyhow!(
                "{} is left from a backup named '{name}'. {retry}",
                escaped_path(&left)
            ));
        }
    }
    let mut prefix = db_path
        .file_name()
        .ok_or_else(|| anyhow!("Catalog has no file name"))?
        .as_encoded_bytes()
        .to_ascii_lowercase();
    prefix.extend_from_slice(b".format-");
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        if entry
            .file_name()
            .as_encoded_bytes()
            .get(..prefix.len())
            .is_some_and(|name| name.eq_ignore_ascii_case(&prefix))
        {
            return Err(anyhow!(
                "{} is left from a backup named '{name}'. {retry}",
                escaped_path(&entry.path())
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

/// What a `new` makes: the catalog, its journal files and the writer file.
/// None of them is there when it starts.
fn made_paths(db_path: &Path, writer_path: &Path) -> [PathBuf; 6] {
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
        crate::db::sqlite::pack_reads::journal_path(db_path),
        writer_path.to_path_buf(),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn new_and_recover_leave_an_occupied_reads_path_in_place() -> Result<()> {
        let config = crate::engine::testing::temp_config()?;
        let path = config.path().join("t.reads");
        let bytes = b"unrelated file\n";
        fs::write(&path, bytes)?;
        let new = create(in_namespace(config.path(), Vec::new()))
            .err()
            .context("new took the reads path")?;
        let recover = crate::engine::recover::Recovery::begin(config.path(), "t")
            .err()
            .context("recover took the reads path")?;
        for error in [new, recover] {
            assert!(
                error.to_string().contains(&escaped_path(&path)),
                "{error:#}"
            );
        }
        assert_eq!(fs::read(path)?, bytes);
        assert!(!config.path().join("t.db").try_exists()?);
        Ok(())
    }

    const UNSUPPORTED_MARKER: &str = "The destination marker format is unsupported.";

    fn test_words() -> Result<Words> {
        super::super::recipients::parse_phrase(crate::engine::recipients::tests::PHRASE_B)
    }

    fn test_identity() -> Result<crate::format1::sign::FounderIdentity> {
        Ok(FounderRoot::from_words(test_words()?)?.identity()?)
    }

    fn unsupported_marker() -> Result<Vec<u8>> {
        let mut bytes =
            crate::format1::marker::Marker::new(random::destination_id()?, test_identity()?)
                .encode()
                .to_vec();
        *bytes.get_mut(b"backupd\0".len()).context("marker format")? = 97;
        Ok(bytes)
    }

    fn in_namespace(config: &Path, destinations: Vec<String>) -> CreateBackupRequest {
        CreateBackupRequest {
            name: "t".to_owned(),
            config_dir: config.to_path_buf(),
            directories: Vec::new(),
            files: Vec::new(),
            destinations,
            retention: Vec::new(),
        }
    }

    #[test]
    fn new_and_edit_refuse_an_unsupported_marker() -> Result<()> {
        use super::super::edit::{EditBackupRequest, edit};
        let tmp = crate::engine::testing::TempRoot::new()?;
        let cfg = tmp.path().join("cfg");
        make_config_dir(&cfg)?;
        let disk = tmp.path().join("disk");
        let namespace = disk.join(Namespace::format1(test_identity()?.backup()).as_str());
        fs::create_dir_all(namespace.join("heads"))?;
        fs::write(namespace.join("destination"), unsupported_marker()?)?;
        fs::write(namespace.join("heads/1"), b"head stays in place")?;
        let before = super::super::testing::tree(&disk)?;
        let target = disk.to_str().context("Test path")?.to_owned();
        let new = create_with_words(in_namespace(&cfg, vec![target.clone()]), |_| {}, test_words);
        let err = new
            .err()
            .context("new enrolled a destination with an unsupported marker")?;
        assert!(format!("{err:#}").contains(UNSUPPORTED_MARKER), "{err:#}");
        assert!(!cfg.join("t.db").exists());
        assert_eq!(super::super::testing::tree(&disk)?, before);

        create_with_words(in_namespace(&cfg, Vec::new()), |_| {}, test_words)?.finish()?;
        let edit = edit(EditBackupRequest {
            name: "t".into(),
            config_dir: cfg.clone(),
            add_directories: Vec::new(),
            add_files: Vec::new(),
            add_destinations: vec![target],
            remove_directories: Vec::new(),
            remove_files: Vec::new(),
            remove_destinations: Vec::new(),
            remove_destination_ids: Vec::new(),
            size_limits: Vec::new(),
            version_edits: Vec::new(),
            retention: Vec::new(),
            ask_phrase: None,
        });
        let err = edit
            .err()
            .context("edit enrolled a destination with an unsupported marker")?;
        assert!(format!("{err:#}").contains(UNSUPPORTED_MARKER), "{err:#}");
        assert_eq!(
            SqliteCatalog::open_to_read(&cfg.join("t.db"))?.destinations()?,
            []
        );
        assert_eq!(super::super::testing::tree(&disk)?, before);
        Ok(())
    }

    #[test]
    fn new_enrolls_another_namespace_beside_an_unsupported_marker() -> Result<()> {
        use crate::storage::{ObjectKey, s3::mock};

        let tmp = crate::engine::testing::TempRoot::new()?;
        make_config_dir(tmp.path())?;
        let remote = format!("s3://mock/bucket/refusal-{:016x}", rand::random::<u64>());
        let namespace = Namespace::format1(test_identity()?.backup());
        let stores = open_s3_destinations(std::slice::from_ref(&remote), &[], &namespace)?;
        let (_, store) = stores.first().context("Expected one bucket")?;
        let before = [
            (
                store.object_name(&ObjectKey::Format1Marker),
                unsupported_marker()?,
            ),
            (
                store.object_name(&ObjectKey::Format1Head(
                    crate::format1::object_name::HeadName::new(
                        Term::new(1)?,
                        &random::term_salt()?,
                        Generation::new(1)?,
                    )
                    .into(),
                )),
                b"head stays in place".to_vec(),
            ),
        ];
        let mock = &mock::shared().0;
        for (name, bytes) in &before {
            mock.state().objects.insert(name.clone(), bytes.clone());
        }
        let err = create_with_words(
            in_namespace(tmp.path(), vec![remote.clone()]),
            |_| {},
            test_words,
        )
        .err()
        .context("new enrolled the existing namespace")?;
        assert!(format!("{err:#}").contains(UNSUPPORTED_MARKER), "{err:#}");

        create(in_namespace(tmp.path(), vec![remote.clone()]))?.finish()?;
        let fresh_key = SqliteCatalog::open_to_read(&tmp.path().join("t.db"))?.backup_id()?;
        let fresh = Namespace::format1(&fresh_key);
        assert_ne!(fresh.as_str(), namespace.as_str());
        let stores = open_s3_destinations(&[remote], &[], &fresh)?;
        let (_, fresh_store) = stores.first().context("Expected fresh store")?;
        let state = mock.state();
        for (key, bytes) in &before {
            assert_eq!(state.objects.get(key), Some(bytes), "{key}");
        }
        assert!(
            state
                .objects
                .contains_key(&fresh_store.object_name(&ObjectKey::Format1Marker))
        );
        Ok(())
    }

    #[test]
    fn new_and_recover_leave_an_occupied_name_in_place() -> Result<()> {
        let config = crate::engine::testing::temp_config()?;
        let path = config.path().join("t.db");
        crate::db::sqlite::create_metadata_schema(&path)?;
        rusqlite::Connection::open(&path)?.pragma_update(None, "user_version", 97)?;
        let sidecar = config.path().join("t.db-wal");
        fs::write(&sidecar, b"keep this file")?;
        let before = fs::read(&path)?;

        let new = create(in_namespace(config.path(), Vec::new()))
            .err()
            .context("new took the occupied name")?;
        let recover = crate::engine::recover::Recovery::begin(config.path(), "t")
            .err()
            .context("recover took the occupied name")?;
        for err in [new, recover] {
            assert!(
                err.to_string()
                    .starts_with("A backup with the name 't' already exists."),
                "{err:#}"
            );
        }
        assert_eq!(fs::read(&path)?, before);
        assert_eq!(fs::read(&sidecar)?, b"keep this file");
        assert!(!config.path().join("t.db-shm").try_exists()?);
        assert!(!config.path().join("t.writer").try_exists()?);
        Ok(())
    }

    fn refuses_leftover(file: &str) -> Result<()> {
        let tmp = crate::engine::testing::TempRoot::new()?;
        let cfg = tmp.path().join("cfg\nhere");
        let src = tmp.path().join("src");
        make_config_dir(&cfg)?;
        std::fs::create_dir(&src)?;
        let left = cfg.join(file);
        std::fs::write(&left, b"leftover")?;
        let Err(err) = create(CreateBackupRequest {
            retention: Vec::new(),
            name: "t".to_string(),
            config_dir: cfg,
            directories: vec![src],
            files: Vec::new(),
            destinations: Vec::new(),
        }) else {
            bail!("new accepted a leftover name");
        };
        let shown = format!("{err:#}");
        assert!(shown.contains(&escaped_path(&left)), "{shown}");
        assert!(
            shown.contains("Rerun `new` with a different name"),
            "{shown}"
        );
        assert_eq!(std::fs::read(left)?, b"leftover");
        Ok(())
    }

    #[test]
    fn a_new_config_syncs_each_parent_of_a_created_directory() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let parent = temp.path().join("new");
        let config = parent.join("config");
        let mut synced = Vec::new();
        make_config_dir_synced(&config, open_config_parent, |path, _| {
            assert!(config.is_dir());
            synced.push(path.to_path_buf());
            Ok(())
        })?;
        assert_eq!(synced, [parent, temp.path().to_path_buf()]);
        make_config_dir_synced(&config, open_config_parent, |_, _| {
            anyhow::bail!("sync unexpectedly called for an existing configuration directory")
        })?;
        Ok(())
    }

    #[test]
    fn configuration_creation_preflights_the_parent_and_rolls_back_on_sync_error() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let parent = temp.path().join("new");
        let config = parent.join("config");
        let refused = make_config_dir_synced(
            &config,
            |path| {
                assert_eq!(path, temp.path());
                assert!(!parent.exists());
                anyhow::bail!("parent failed to open")
            },
            flush_config_parent,
        );
        assert!(refused.is_err());
        assert!(!parent.exists());

        let failed = make_config_dir_synced(&config, open_config_parent, |path, _| {
            assert_eq!(path, parent);
            assert!(config.is_dir());
            anyhow::bail!("sync failed")
        });
        assert!(failed.is_err());
        assert!(!parent.exists());

        make_config_dir_synced(
            &config,
            |path| {
                if path == temp.path() {
                    Ok(None)
                } else {
                    open_config_parent(path)
                }
            },
            |path, _| {
                assert_eq!(path, parent);
                Ok(())
            },
        )?;
        assert!(config.is_dir());
        Ok(())
    }

    #[test]
    fn a_configuration_can_be_created_below_a_parent_that_cannot_be_read() -> Result<()> {
        use std::os::unix::fs::PermissionsExt;

        if rustix::process::geteuid().is_root() {
            return Ok(());
        }
        let temp = tempfile::tempdir()?;
        std::fs::set_permissions(temp.path(), std::fs::Permissions::from_mode(0o300))?;
        let config = temp.path().join("new").join("config");
        let made = make_config_dir(&config);
        std::fs::set_permissions(temp.path(), std::fs::Permissions::from_mode(0o700))?;
        made?;
        assert!(config.is_dir());
        Ok(())
    }

    #[test]
    fn new_refuses_leftover_journal() -> Result<()> {
        refuses_leftover("t.db-journal")
    }

    #[test]
    fn new_refuses_leftover_wal() -> Result<()> {
        refuses_leftover("t.db-wal")
    }

    #[test]
    fn new_refuses_leftover_shm() -> Result<()> {
        refuses_leftover("t.db-shm")
    }

    #[test]
    fn new_refuses_leftover_writer() -> Result<()> {
        refuses_leftover("t.writer")?;
        refuses_leftover(".t.tmp.writer")
    }

    #[test]
    fn new_refuses_leftover_publication() -> Result<()> {
        refuses_leftover(&format!("{}t.db", crate::engine::format1::stage::PREFIX))
    }

    #[test]
    fn new_refuses_leftover_old_format() -> Result<()> {
        refuses_leftover("T.DB.FORMAT-48")
    }

    #[test]
    fn destination_names_reserve_publications_and_scratch_with_names() {
        let config = Path::new("/config");
        let stage = format!("{}t.db", crate::engine::format1::stage::PREFIX);
        let upper = stage.to_ascii_uppercase();
        for name in [&stage, &upper, ".backup-scratch-job", ".BACKUP-SCRATCH-job"] {
            assert!(is_kept_by_a_backup(
                &config.join(name).join("child"),
                config
            ));
        }
        for name in [".publish", "..publish", ".backup-scratch-", "t.publish"] {
            assert!(!is_kept_by_a_backup(
                &config.join(name).join("child"),
                config
            ));
        }
        assert!(!is_kept_by_a_backup(
            &config.join("other").join(stage),
            config
        ));
    }

    /// The entries of `dir`, by name, sorted.
    fn entries(dir: &Path) -> Result<Vec<String>> {
        let mut names = std::fs::read_dir(dir)?
            .map(|entry| Ok(entry?.file_name().to_string_lossy().into_owned()))
            .collect::<Result<Vec<_>>>()?;
        names.sort();
        Ok(names)
    }

    /// A catalog that cannot be put in place leaves nothing: its staging
    /// directory goes, the markers it wrote go, and what was in the way
    /// stays as it was.
    #[test]
    fn a_catalog_that_cannot_be_put_in_place_leaves_nothing() -> Result<()> {
        let tmp = crate::engine::testing::TempRoot::new()?;
        let (cfg, src) = (tmp.path().join("cfg"), tmp.path().join("src"));
        make_config_dir(&cfg)?;
        std::fs::create_dir_all(&src)?;
        let made = create(CreateBackupRequest {
            retention: Vec::new(),
            name: "t".to_string(),
            config_dir: cfg.clone(),
            directories: vec![src],
            files: Vec::new(),
            destinations: vec![tmp.path().join("dest").to_string_lossy().into_owned()],
        })?;
        std::fs::write(cfg.join("t.db"), b"in the way")?;
        let markers: Vec<PathBuf> = std::fs::read_dir(tmp.path().join("dest"))?
            .map(|entry| Ok(entry?.path().join("destination")))
            .collect::<Result<_>>()?;
        assert!(!markers.is_empty() && markers.iter().all(|marker| marker.exists()));
        assert!(made.finish().is_err());
        assert_eq!(entries(&cfg)?, ["t.db", "t.lock"]);
        assert_eq!(std::fs::read(cfg.join("t.db"))?, b"in the way");
        assert!(markers.iter().all(|marker| !marker.exists()), "{markers:?}");
        Ok(())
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
        make_config_dir(&cfg)?;
        std::fs::create_dir_all(&src)?;
        std::fs::write(src.join("a.txt"), b"hello")?;
        let request = || CreateBackupRequest {
            retention: Vec::new(),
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
            !db_path.exists() && !cfg.join("t.writer").exists(),
            "{staged:?}"
        );
        // A `new` that stops: what it made stays in its staging directory,
        // which holds no writer file, and no catalog that a command pointed at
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

        let ran = run(RunBackupRequest {
            label: None,
            name: "t".to_string(),
            config_dir: cfg.clone(),
            ignore_rules: IgnoreRules::backupignore_only(),
            dry_run: false,
            rehash: false,
            unchecked: crate::utils::stat::Unchecked::NONE,
            accept_unmounted: Vec::new(),
            carry_unmounted: None,
            allow_absent: false,
            temp_dir: None,
            lock: CatalogLock::try_acquire(&cfg, "t")?,
            progress: None,
        })
        .await;
        assert!(ran.is_err());

        let made = created(request())?;
        assert!(
            made.recovery_phrase != first,
            "a second new reused the first phrase"
        );
        SqliteCatalog::open(&db_path)?;
        // But for what SQLite keeps beside the catalog that was just opened.
        let kept: Vec<String> = entries(&cfg)?
            .into_iter()
            .filter(|entry| !entry.starts_with("t.db-"))
            .collect();
        assert_eq!(kept, ["t.db", "t.lock", "t.read", "t.writer"]);

        // A finished backup is never made anew.
        let Err(err) = created(request()) else {
            return Err(anyhow!("a finished backup was made anew"));
        };
        let shown = err.to_string();
        assert!(
            shown.starts_with("A backup with the name 't' already exists.")
                && shown
                    .lines()
                    .next()
                    .is_some_and(|line| line.contains("`backup --config <directory> show t`")
                        && line.contains(&escaped_path(&cfg))),
            "{shown}"
        );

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
            retention: Vec::new(),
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
        std::fs::write(cfg.join("v.writer"), b"left")?;
        let Err(err) = created(request("v")) else {
            return Err(anyhow!("a writer file in the way was taken over"));
        };
        assert!(err.to_string().contains("is left from a backup"), "{err:#}");
        assert_eq!(std::fs::read(cfg.join("v.writer"))?, b"left");

        // Nor is a destination made in the configuration directory, however
        // it leads there: through `..`, or through a link.
        let linked = tmp.path().join("linked");
        std::os::unix::fs::symlink(&cfg, &linked)?;
        let cfg_name = cfg.file_name().unwrap_or_default().to_owned();
        for target in [
            cfg.join("w.db"),
            cfg.join("w.db-wal").join("disk"),
            cfg.join(".w.tmp.writer"),
            cfg.join("w-skipped_files.log"),
            cfg.join("W.DB"),
            cfg.join(".NEW-0123456789abcdef"),
            cfg.join("..").join(&cfg_name).join("w.db"),
            linked.join("w.db-journal"),
        ] {
            let Err(err) = created(CreateBackupRequest {
                destinations: vec![target.to_string_lossy().into_owned()],
                ..request("w")
            }) else {
                return Err(anyhow!(
                    "a destination at {} was made",
                    escaped_path(&target)
                ));
            };
            assert!(
                err.to_string().contains("keeps the files of a backup"),
                "{}: {err:#}",
                escaped_path(&target)
            );
        }
        let left: Vec<String> = entries(&cfg)?
            .into_iter()
            .filter(|entry| entry.starts_with('w') || entry.starts_with(".w"))
            .collect();
        assert_eq!(left, ["w.lock"]);

        Ok(())
    }

    /// A name is what a backup can name its files after: not empty, of
    /// alphanumerics and underscores, and short enough for its longest file.
    #[test]
    fn a_backup_name_is_one_its_files_can_be_named_after() -> Result<()> {
        let tmp = crate::engine::testing::TempRoot::new()?;
        let request = |name: String| CreateBackupRequest {
            retention: Vec::new(),
            name,
            config_dir: tmp.path().to_path_buf(),
            directories: Vec::new(),
            files: Vec::new(),
            destinations: Vec::new(),
        };
        for name in [
            String::new(),
            "_".to_string(),
            "../t".to_string(),
            "a.b".to_string(),
            "n".repeat(NAME_MAX_LEN + 1),
        ] {
            assert!(check_name(&name).is_err(), "{name}");
            assert!(create(request(name.clone())).is_err(), "{name}");
        }
        assert_eq!(entries(tmp.path())?, Vec::<String>::new());

        let longest = "n".repeat(NAME_MAX_LEN);
        let created = created(request(longest.clone()))?;
        std::fs::create_dir(crate::engine::format1::stage::directory(&created.db_path)?)?;
        std::fs::write(tmp.path().join(format!("{longest}-skipped_files.log")), b"")?;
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
    fn create_installs_the_writer_certified_by_its_words() -> Result<()> {
        let temp_dir = crate::engine::testing::temp_config()?;
        let name = "demo";

        let result = created(CreateBackupRequest {
            retention: Vec::new(),
            name: name.to_string(),
            config_dir: temp_dir.path().to_path_buf(),
            directories: Vec::new(),
            files: Vec::new(),
            destinations: Vec::new(),
        })?;

        let catalog = SqliteCatalog::open(&result.db_path)?;
        let words = super::super::recipients::parse_phrase(&result.recovery_phrase)?;
        let founder = FounderRoot::from_words(words)?;
        assert!(founder.identity()?.backup().matches(&catalog.backup_id()?));
        let installed = KeyFile::load(&catalog.format1_key_path())?.into_current();
        let (cert, epoch) = catalog.certificate()?;
        let derived = founder.recover_writer(&cert)?;
        assert_eq!(epoch.get(), 1);
        assert!(
            derived
                .to_text()?
                .expose()
                .eq(installed.to_text()?.expose())
        );
        assert_eq!(catalog.recovery_secret_count()?, 0);
        Ok(())
    }

    /// A `new` that fails after it made the catalog removes what it made, so
    /// it can be tried again.
    #[test]
    fn a_new_that_fails_can_be_tried_again() -> Result<()> {
        let temp_dir = crate::engine::testing::temp_config()?;
        let request = || CreateBackupRequest {
            retention: Vec::new(),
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
            "demo.writer",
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

        let temp_dir = crate::engine::testing::temp_config()?;
        let request = || CreateBackupRequest {
            retention: Vec::new(),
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
        assert!(!wkey::writer_path(temp_dir.path(), "demo").exists());

        drop(lock);
        created(request())?;
        assert!(temp_dir.path().join("demo.db").exists());

        Ok(())
    }

    #[test]
    fn new_keeps_nested_sources_and_warns_about_a_destination_inside_them() -> Result<()> {
        let tmp = crate::engine::testing::TempRoot::new()?;
        let cfg = tmp.path().join("cfg");
        let source = tmp.path().join("source");
        let nested = source.join("nested");
        let file = nested.join("file");
        let dest = source.join("archive");
        make_config_dir(&cfg)?;
        std::fs::create_dir_all(&nested)?;
        std::fs::write(&file, b"explicitly named")?;
        let result = created(CreateBackupRequest {
            name: "t".into(),
            config_dir: cfg.clone(),
            directories: vec![nested.clone(), source.clone(), nested.clone()],
            files: vec![file.clone(), file.clone()],
            destinations: vec![
                dest.to_str()
                    .ok_or_else(|| anyhow!("destination is not text"))?
                    .into(),
            ],
            retention: Vec::new(),
        })?;
        let (shown, _) = crate::engine::show::named(&cfg, "t")?;
        assert_eq!(shown.directories, [source, nested]);
        assert_eq!(shown.files, [file]);
        let [warning] = result.warnings.as_slice() else {
            bail!("expected a destination warning, got {:?}", result.warnings);
        };
        assert_eq!(
            warning,
            &format!(
                "Destination {} is inside a source directory. Its directory for this backup \
                 is excluded from the scan. A copy on the same disk cannot survive the \
                 loss of that disk.",
                escaped_path(&dest)
            )
        );

        Ok(())
    }
}
