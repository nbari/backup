//! Restore: write files of a version back from the destinations.
//!
//! A restore reads: it shares the reader lock while it has the catalog open,
//! and records nothing, in the catalog or at a destination. What it writes is
//! under the directory it is given.
//!
//! The work is in two parts, so that nothing is asked of the user for a
//! restore that cannot begin: [`select`] finds the version and the files, and
//! [`restore`] takes the mnemonic and writes them. The mnemonic is checked
//! against the public key of the catalog before any content is fetched or
//! anything is created.
//!
//! Restore plans reads by pack, trying recorded copies first. It checks each encoding and the keyed digest of the staged
//! file before publishing it. Other names with the same content are copied
//! from a restored file and checked again before publishing.

mod durability;
mod existing;
mod metadata;
mod output;
mod packs;
mod plan;
mod planned;
mod stream;
pub(crate) use stream::restore_to_writer;
#[cfg(test)]
mod stop;

use crate::{
    db::sqlite::{
        Destination, DestinationSeal, RestoreAttributes, RestoreEntry, ScannedEntry, SqliteCatalog,
    },
    engine::{
        progress::{Phase, Progress},
        recover::ReadBackup,
        view::{Reading, parse_target},
    },
    storage::{DestinationKind, Namespace, Store},
    utils::{
        crypto::Identity,
        format::escaped_path,
        hash::ContentId,
        stat::{Attributes, Special},
    },
};
use anyhow::{Context as _, Result, anyhow};
use bip39::Mnemonic;
use output::{
    Found, Given, Inode, Linked, Made, OpenFile, Origin, Output, OutputOptions, Settled, Stage,
    Staged, Taken, Written, directory_names_of, names_of,
};
use std::{
    collections::{HashMap, HashSet},
    ffi::{OsStr, OsString},
    fs::File,
    io::ErrorKind,
    os::unix::fs::FileExt,
    path::{Component, Path, PathBuf},
    sync::Arc,
    sync::Mutex,
};
use x25519_dalek::StaticSecret;
use zeroize::Zeroizing;

/// The files of a version that a restore is to write: found before the
/// mnemonic is asked for.
pub struct Selection {
    exact_file: bool,
    catalog: SqliteCatalog,
    config_dir: PathBuf,
    name: String,
    version: i64,
    files: Vec<RestoreEntry>,
    /// The directories, links, pipes, sockets and devices, by path.
    others: Vec<ScannedEntry>,
    /// The directories of the backup above the path selected: made, or
    /// checked, with what is selected, and only then.
    above: Vec<ScannedEntry>,
    directory_attributes: HashMap<PathBuf, RestoreAttributes>,
    attribute_hashes: HashMap<i64, ContentId>,
}

impl Selection {
    /// The version the files are taken from.
    #[must_use]
    pub fn version(&self) -> i64 {
        self.version
    }

    /// How many entries are selected: files, directories, links and the
    /// others.
    #[must_use]
    pub fn entry_count(&self) -> usize {
        self.files.len() + self.others.len() + self.above.len()
    }

    pub(crate) fn carried_files(&self) -> usize {
        self.files.iter().filter(|file| file.state >= 2).count()
    }

    pub(crate) fn torn_paths(&self) -> crate::engine::verify::Sample<PathBuf> {
        self.files
            .iter()
            .filter(|file| file.torn)
            .map(|file| file.path.clone())
            .collect()
    }

    /// Scratch entries already present in the temporary base.
    pub(crate) fn existing_scratch(
        &self,
        temp_dir: Option<&Path>,
        mut warn: impl FnMut(String),
    ) -> Vec<PathBuf> {
        match super::ownership::reader_base(self.catalog.db_path(), temp_dir) {
            Ok(base) => {
                crate::engine::scratch::temporary_directories(&self.config_dir, &base.path, warn)
            }
            Err(err) => {
                warn(format!("Cannot locate restore scratch: {err:#}"));
                Vec::new()
            }
        }
    }

    /// What a restore tells, once, of the scratch entries already present in
    /// its temporary base, if there are any (see
    /// [`Selection::existing_scratch`]).
    pub(crate) fn scratch_left_behind(
        &self,
        temp_dir: Option<&Path>,
        warn: impl FnMut(String),
    ) -> Option<String> {
        crate::engine::scratch::left_behind(&self.existing_scratch(temp_dir, warn))
    }

    /// For each configured destination, whether it holds the version in full.
    ///
    /// # Errors
    /// Returns an error if the catalog cannot be read.
    pub fn seals(&self) -> Result<Vec<DestinationSeal>> {
        self.catalog.version_seals(self.version)
    }
}

/// Find what a restore of backup `name` is to write: the files of `version`
/// (the latest completed one when `None`) that `target` names. A target is a
/// file id (`7`, `#7`), or an absolute path: of a file, or of a directory, for
/// every file below it. Without a target it is every file of the version.
///
/// Returns `Ok(None)` when the backup has no completed version yet.
///
/// # Errors
/// Returns an error if the backup or the version does not exist, if the
/// catalog cannot be read, or if the target names no file of the version.
pub fn select(
    config_dir: &Path,
    name: &str,
    target: Option<&OsStr>,
    version: Option<i64>,
) -> Result<Option<Selection>> {
    select_as(config_dir, name, target, version, Reading::AsListed)
}

/// [`select`], with the path of `target` read as `reading` says.
///
/// # Errors
/// As [`select`].
pub fn select_as(
    config_dir: &Path,
    name: &str,
    target: Option<&OsStr>,
    version: Option<i64>,
    reading: Reading,
) -> Result<Option<Selection>> {
    let db_file = config_dir.join(format!("{name}.db"));
    if !db_file.exists() {
        return Err(anyhow!(
            "No backup named \"{name}\" found. Create a new backup first."
        ));
    }
    let catalog = SqliteCatalog::open_to_read(&db_file)?;
    select_in(catalog, config_dir, name, target, version, reading)
}

pub(crate) fn select_in(
    catalog: SqliteCatalog,
    config_dir: &Path,
    name: &str,
    target: Option<&OsStr>,
    version: Option<i64>,
    reading: Reading,
) -> Result<Option<Selection>> {
    let target = target.map(parse_target).transpose()?;
    let Some(snapshot) = catalog.restore_snapshot(
        name,
        version,
        target.as_ref().map(|target| (target, reading)),
    )?
    else {
        return Ok(None);
    };
    Ok(Some(Selection {
        exact_file: snapshot.exact_file,
        catalog,
        config_dir: config_dir.to_path_buf(),
        name: name.to_string(),
        version: snapshot.version,
        files: snapshot.files,
        others: snapshot.others,
        above: snapshot.above,
        directory_attributes: snapshot.directory_attributes,
        attribute_hashes: snapshot.attribute_hashes,
    }))
}

/// Where and how a restore writes.
pub struct RestoreOptions {
    /// Where the plan and spilled pack reads are kept.
    pub temp_dir: Option<PathBuf>,
    /// The directory to restore into. A file is written below it at its whole
    /// original path.
    pub into: PathBuf,
    /// Replace a file or a link that has the name of a restored file. Without
    /// it, what exists is left alone, and the file is not restored.
    pub overwrite: bool,
    /// Restore onto a volume that gives what is made more access than asked
    /// (one without modes, such as FAT). Without it, such a volume is
    /// refused before anything is written there.
    pub wider_modes: bool,
}

/// What a restore did.
#[derive(Debug, Default)]
pub struct RestoreReport {
    pub version: i64,
    /// The files that were to be restored.
    pub selected: usize,
    /// The files that are in place now.
    pub restored: usize,
    /// Those of them that were there already: a file as a restore leaves it
    /// (its length, attributes and names), whose content was read and found
    /// to be the content on record. Nothing was fetched or written for them,
    /// and they were left as they are.
    pub already: usize,
    /// The bytes read to compare those files with the backup.
    pub checked: u64,
    /// Those of them that are another name of a file restored before them
    /// (a hard link), as they were in the backup.
    pub linked: usize,
    /// Those of them that are a name of a file of several names (hard
    /// links) in the backup, and were there already as a file of their own
    /// with its content: in place as content, not as one file.
    pub apart: usize,
    /// The bytes written to those files: once for the names of one file.
    pub bytes: u64,
    /// The other entries that were to be restored: directories, links,
    /// pipes, sockets and devices.
    pub others_selected: usize,
    /// Those of them that are in place now, with their attributes.
    pub others_made: usize,
    /// Those of them that were there already: a directory, a link with the
    /// bytes on record, a pipe. A link or a pipe is one only with the
    /// attributes a restore gives it, and is left as it is.
    pub others_already: usize,
    /// Those of them that are directories of the restorer's own (or any,
    /// with `--overwrite`) that were there with another mode, time or
    /// owner, and were given those on record again.
    pub others_given: usize,
    /// The temporary directories of another restore found in a directory
    /// that was there: one that was stopped left them, or one still running
    /// into the same directory has them. They are left as they are.
    pub stale: Vec<PathBuf>,
    /// The entries in place that were not given all that is on record: their
    /// owner or group (a restore that is not root's, or that the system did
    /// not let give them), or a set-id or sticky bit the system refused. They
    /// have no set-id bit of another, and their group no more access than
    /// everyone else.
    pub not_owned: Vec<(PathBuf, String)>,
    /// Bounded summaries of metadata not given or found different.
    pub metadata_warnings: Vec<String>,
    /// The entries in place with more access than on record: the volume
    /// restored into did not keep the mode they were given (one without
    /// modes, such as FAT).
    pub wider: Vec<(PathBuf, String)>,
    /// What the restore made for its own use and could not remove, or could
    /// not tell it removed: the directory it is in, below the directory
    /// restored into, and why.
    pub left_behind: Vec<(PathBuf, String)>,
    /// The entries that were not written because something has their name.
    pub existing: Vec<PathBuf>,
    /// The entries that could not be restored, each with the reason.
    pub failed: Vec<(PathBuf, String)>,
    /// The entries that a restore does not make, each with the reason:
    /// sockets (a program makes its own), devices, and pipes where this
    /// restore makes none. They are recorded, and do not make it incomplete.
    pub left_out: Vec<(PathBuf, String)>,
    /// How many contents used a chunk from a pack copy off record.
    pub unrecorded: usize,
    /// The destinations that were not read from, each with the reason (by
    /// its label): its store could not be opened, or it was never enrolled.
    pub unread: Vec<String>,
}

impl RestoreReport {
    fn sort_paths(&mut self) {
        self.existing.sort();
        self.failed.sort();
        self.left_out.sort();
        self.not_owned.sort();
        self.wider.sort();
        self.stale.sort();
    }

    /// Whether every selected entry is in place, but those left out.
    #[must_use]
    pub fn is_complete(&self) -> bool {
        self.existing.is_empty() && self.failed.is_empty() && self.left_behind.is_empty()
    }
}

/// A destination that content can be read from.
struct Source {
    id: i64,
    name: String,
    store: Store,
}

/// What restoring a content needs.
struct Context<'a> {
    catalog: Mutex<SqliteCatalog>,
    metadata_catalog: SqliteCatalog,
    directory_attributes: HashMap<PathBuf, RestoreAttributes>,
    attribute_hashes: HashMap<i64, ContentId>,
    notices: metadata::Notices,
    /// The backup's identity, and the recipient's own private key: the
    /// phrase may be any active recipient's.
    identity: Arc<Identity>,
    temp_dir: super::ownership::ReaderBase,
    private_key: StaticSecret,
    naming_key: Arc<Zeroizing<[u8; 32]>>,
    sources: &'a [Source],
    fixed_publication: bool,
    keys: packs::PackKeys,
    output: Arc<Output>,
    /// The directory restored into, as the system resolves it.
    root: &'a Path,
    /// The directories of the backup itself, where no file is restored to.
    kept_out: &'a [PathBuf],
    /// Whether entries get their owner and group: only when the restore is
    /// run by root, who alone may give them.
    owner: bool,
    progress: Option<&'a Progress>,
}

impl Context<'_> {
    fn metadata(&self, record: RestoreAttributes, attrs: &Attributes) -> metadata::Metadata {
        let hash = record
            .id
            .and_then(|id| self.attribute_hashes.get(&id))
            .copied();
        metadata::Metadata::load(record, &self.metadata_catalog, hash, attrs.mode)
    }

    fn directory_metadata(&self, directory: &ScannedEntry) -> metadata::Metadata {
        self.metadata(
            self.directory_attributes
                .get(&directory.path)
                .copied()
                .unwrap_or_default(),
            &directory.attributes,
        )
    }
}

/// What restoring one content did for the files that have it.
#[derive(Default)]
struct ContentOutcome {
    restored: usize,
    already: usize,
    checked: u64,
    linked: usize,
    apart: usize,
    bytes: u64,
    not_owned: Vec<(PathBuf, String)>,
    wider: Vec<(PathBuf, String)>,
    existing: Vec<PathBuf>,
    failed: Vec<(PathBuf, String)>,
    unrecorded: bool,
}

impl RestoreReport {
    /// Tell the entry at `path`, in place, by what it was `given` of its
    /// attributes.
    fn tally(&mut self, path: &Path, given: Given, recorded: &Attributes) {
        tally(&mut self.not_owned, &mut self.wider, path, given, recorded);
    }
}

impl ContentOutcome {
    fn placed(&mut self, progress: Option<&Progress>, size: u64) {
        if let Some(progress) = progress {
            progress.advance(1, size);
        }
        self.restored += 1;
    }

    /// Tell the file at `path`, in place, by what it was `given` of its
    /// attributes.
    fn tally(&mut self, path: &Path, given: Given, recorded: &Attributes) {
        tally(&mut self.not_owned, &mut self.wider, path, given, recorded);
    }
}

/// Put `path` in `less` or `wider` by what it was `given`, with how it
/// differs from what is `recorded`.
fn tally(
    less: &mut Vec<(PathBuf, String)>,
    wider: &mut Vec<(PathBuf, String)>,
    path: &Path,
    given: Given,
    recorded: &Attributes,
) {
    match given {
        Given::Whole => {}
        Given::Less(taken) => less.push((path.to_path_buf(), difference(taken, recorded))),
        Given::Wider(taken) => wider.push((path.to_path_buf(), difference(taken, recorded))),
    }
}

/// How what an entry has, `taken`, differs from what is `recorded`.
fn difference(taken: Taken, recorded: &Attributes) -> String {
    let mut parts = Vec::new();
    if taken.mode != recorded.mode & 0o7777 {
        parts.push(format!(
            "mode {:04o}, on record {:04o}",
            taken.mode,
            recorded.mode & 0o7777
        ));
    }
    if taken.owner != (recorded.uid, recorded.gid) {
        parts.push(format!(
            "owner {}:{}, on record {}:{}",
            taken.owner.0, taken.owner.1, recorded.uid, recorded.gid
        ));
    }
    parts.join("; ")
}

/// Write the files of `selection` below `options.into`.
///
/// A file that cannot be restored (no destination gives its content, the
/// content does not open or is not what the catalog has, the file cannot be
/// written) is in the report, and does not keep the others from being
/// restored.
///
/// # Errors
/// Returns an error, before anything is fetched or created, if the mnemonic
/// is not the one of the backup; and if the catalog cannot be read, no
/// destination can be read from, or the directory to restore into cannot be
/// used.
pub async fn restore(
    selection: Selection,
    mnemonic: &Mnemonic,
    options: &RestoreOptions,
) -> Result<RestoreReport> {
    restore_reporting(selection, mnemonic, options, None).await
}

pub(crate) async fn restore_reporting(
    selection: Selection,
    mnemonic: &Mnemonic,
    options: &RestoreOptions,
    progress: Option<&Progress>,
) -> Result<RestoreReport> {
    let (identity, private_key, own) = keys_of(&selection.catalog, mnemonic, &selection.name)?;
    restore_selected(
        selection,
        (Arc::new(identity), private_key, own),
        None,
        options,
        progress,
    )
    .await
}

pub(crate) async fn restore_from_publication(
    backup: &ReadBackup,
    selection: Selection,
    options: &RestoreOptions,
    progress: Option<&Progress>,
) -> Result<RestoreReport> {
    restore_selected(
        selection,
        (
            backup.identity.clone(),
            backup.private_key.clone(),
            x25519_dalek::PublicKey::from(&backup.private_key),
        ),
        Some(backup),
        options,
        progress,
    )
    .await
}

async fn restore_selected(
    selection: Selection,
    (identity, private_key, own): (Arc<Identity>, StaticSecret, x25519_dalek::PublicKey),
    publication: Option<&ReadBackup>,
    options: &RestoreOptions,
    progress: Option<&Progress>,
) -> Result<RestoreReport> {
    let Selection {
        catalog,
        config_dir,
        name,
        version,
        mut files,
        mut others,
        above,
        directory_attributes,
        attribute_hashes,
        ..
    } = selection;

    // Each hard-link set can hold a file and directory open on each volume.
    crate::engine::walk::raise_descriptor_limit();

    let naming_key = Arc::new(identity.naming_key.clone());
    let temp_dir = super::ownership::reader_base(catalog.db_path(), options.temp_dir.as_deref())?;
    let mut report = RestoreReport {
        version,
        selected: files.len(),
        others_selected: others.len() + above.len(),
        ..RestoreReport::default()
    };
    if files.is_empty() && others.is_empty() {
        return Ok(report);
    }

    let (sources, unread) = restore_sources(&catalog, &identity, publication)?;
    report.unread = unread;
    let destinations = catalog.destinations()?;
    if sources.is_empty() {
        // Each file is told, like one whose content no destination gives;
        // the other entries need none. Nothing is made for a restore that
        // makes nothing.
        report.failed = std::mem::take(&mut files)
            .into_iter()
            .map(|file| (file.path, NO_DESTINATION.to_string()))
            .collect();
    }
    let Some(above_paths) = with_the_directories_above(&files, &mut others, above, &mut report)
    else {
        return Ok(report);
    };
    let (mut scratch, queue) = restore_work(
        &temp_dir,
        &files,
        &others,
        publication.is_some(),
        &mut report,
    )?;
    let place = open_output(
        &Backup {
            config_dir: &config_dir,
            name: &name,
            catalog: catalog.db_path(),
            publication,
        },
        &destinations,
        options,
        queue,
    );
    let Place {
        output,
        root,
        kept_out,
    } = match place {
        Ok(place) => place,
        Err(err) => {
            return if let Some((directory, _)) = &mut scratch {
                finish_scratch(directory, Err(err), &mut report)
            } else {
                Err(err)
            };
        }
    };

    let context = Context {
        metadata_catalog: catalog.clone(),
        catalog: Mutex::new(catalog),
        directory_attributes,
        attribute_hashes,
        notices: metadata::Notices::default(),
        identity,
        temp_dir,
        private_key,
        naming_key,
        sources: &sources,
        fixed_publication: publication.is_some(),
        keys: packs::PackKeys::new(own),
        output,
        root: &root,
        kept_out: &kept_out,
        owner: rustix::process::geteuid().is_root(),
        progress,
    };
    restore_selection(&context, files, others, &above_paths, scratch, &mut report).await?;
    report.metadata_warnings = context.notices.warnings();
    report.sort_paths();
    Ok(report)
}

type RestoreScratch = (
    super::scratch::ScratchDirectory,
    crate::storage::spool::Scratch,
);

fn restore_work(
    temp_dir: &super::ownership::ReaderBase,
    files: &[RestoreEntry],
    others: &[ScannedEntry],
    from_publication: bool,
    report: &mut RestoreReport,
) -> Result<(Option<RestoreScratch>, durability::Directories)> {
    // Preserve scratch-free directory-only restores for small selections.
    // Counting every component bounds the number of parents they can reach.
    let small = files.is_empty()
        && others
            .iter()
            .flat_map(|entry| entry.path.components())
            .nth(128)
            .is_none();
    if small {
        Ok((None, durability::Directories::in_memory()?))
    } else {
        let (mut directory, scratch) = temp_dir.scratch()?;
        directory.remove_on_drop = from_publication;
        let queue = directory
            .create_database_file(durability::QUEUE_FILE)
            .with_context(|| {
                format!(
                    "Cannot create the restore directory sync queue in {}",
                    escaped_path(directory.path())
                )
            })
            .and_then(|()| durability::Directories::open(directory.path()));
        match queue {
            Ok(queue) => Ok((Some((directory, scratch)), queue)),
            Err(err) => finish_scratch(&mut directory, Err(err), report),
        }
    }
}

async fn restore_selection(
    context: &Context<'_>,
    files: Vec<RestoreEntry>,
    others: Vec<ScannedEntry>,
    above_paths: &HashMap<PathBuf, OsString>,
    mut scratch: Option<RestoreScratch>,
    report: &mut RestoreReport,
) -> Result<()> {
    // Prepare directories by path, with parents before their children.
    let (mut directories, specials): (Vec<_>, Vec<_>) = others
        .into_iter()
        .partition(|other| other.special == Special::Directory);
    directories.sort_by(|a, b| a.path.cmp(&b.path));
    let made = make_directories(context, &directories, above_paths, report).await;
    let (files, specials) = below_the_unprepared(&made.unprepared, files, specials, report);
    start_progress(context.progress, &files);
    let restored = if let Some((directory, spool)) = &mut scratch {
        Box::pin(planned::restore_files(
            context, files, directory, spool, report,
        ))
        .await
    } else {
        Ok(())
    };
    if let Some(progress) = context.progress {
        progress.show(Phase::Idle);
    }

    #[cfg(test)]
    stop::before_settle().await;
    make_specials(context, &specials, report).await;
    // Remove staging names before syncing the directories that held them.
    for (so_far, why) in context.output.remove_stagings() {
        report.left_behind.push((context.root.join(so_far), why));
    }
    let output = context.output.clone();
    let synced = tokio::task::spawn_blocking(move || output.sync_directories()).await;
    let (restored, scratch_sync) = if let Some((mut directory, _)) = scratch {
        let restored = finish_scratch(&mut directory, restored, report);
        // Scratch may have shared an output directory. Flush its removal
        // before any final directory modes can take away access to it.
        let synced = if follow(&context.temp_dir.path)
            .is_ok_and(|base| base.reached.starts_with(context.root))
        {
            directory.sync_parent()
        } else {
            Ok(())
        };
        (restored, synced)
    } else {
        (restored, Ok(()))
    };
    settle_directories(context, made, report).await;
    let lost = synced?;
    if !lost.is_empty() {
        let paths: HashSet<_> = report.failed.iter().map(|(path, _)| path).collect();
        let lost: Vec<_> = lost
            .into_iter()
            .filter(|(path, _)| !paths.contains(path))
            .collect();
        report.failed.extend(lost);
    }
    let output = context.output.clone();
    tokio::task::spawn_blocking(move || output.sync_result())
        .await?
        .and(scratch_sync)
        .and(restored)
}

fn start_progress(progress: Option<&Progress>, files: &[RestoreEntry]) {
    if let Some(progress) = progress.filter(|_| !files.is_empty()) {
        let bytes = files
            .iter()
            .fold(0_u64, |total, file| total.saturating_add(file.size));
        progress.start(Phase::Restore, Some(files.len() as u64), Some(bytes));
    }
}

#[cfg(test)]
async fn restore_with_scratch(
    context: &Context<'_>,
    files: Vec<RestoreEntry>,
    (mut directory, scratch): (
        crate::engine::scratch::ScratchDirectory,
        crate::storage::spool::Scratch,
    ),
    report: &mut RestoreReport,
) -> Result<()> {
    let restored = planned::restore_files(context, files, &mut directory, &scratch, report).await;
    finish_scratch(&mut directory, restored, report)
}

fn finish_scratch<T>(
    directory: &mut crate::engine::scratch::ScratchDirectory,
    restored: Result<T>,
    report: &mut RestoreReport,
) -> Result<T> {
    directory.remove_on_drop = false;
    if let Err(err) = directory.close() {
        let path = directory.path().to_path_buf();
        let message = format!("cannot remove restore scratch: {err:#}");
        if let Err(restoring) = restored {
            return Err(restoring.context(format!("{}: {message}", escaped_path(&path))));
        }
        report.left_behind.push((path, message));
    }
    restored
}

/// The keys a restore of backup `name` reads with: the backup's identity, the
/// private key of the phrase and the recipient it is of. The phrase is the
/// founding one, or that of an active recipient, whose slot it opens.
fn keys_of(
    catalog: &SqliteCatalog,
    mnemonic: &Mnemonic,
    name: &str,
) -> Result<(Identity, StaticSecret, x25519_dalek::PublicKey)> {
    let unlocked = crate::engine::recipients::unlock(catalog, mnemonic, name)?;
    Ok((
        unlocked.keys.identity,
        unlocked.keys.private_key,
        unlocked.own,
    ))
}

fn restore_sources(
    catalog: &SqliteCatalog,
    identity: &Identity,
    publication: Option<&ReadBackup>,
) -> Result<(Vec<Source>, Vec<String>)> {
    if let Some(backup) = publication {
        return Ok((
            vec![Source {
                id: backup.dest_id,
                name: escaped_path(Path::new(&backup.at)),
                store: backup.store.clone(),
            }],
            Vec::new(),
        ));
    }
    let owner = rustix::fs::stat(catalog.db_path())?.st_uid;
    Ok(sources(
        &catalog.destinations()?,
        &Namespace::of(&identity.public_key),
        owner,
    ))
}

/// The `files` and `specials` that are not below a directory that could not
/// be made (`unprepared`): what is below one is not written, since the
/// directory may be one that keeps it from whom it is to be kept from, and
/// is told.
fn below_the_unprepared(
    unprepared: &HashMap<PathBuf, String>,
    files: Vec<RestoreEntry>,
    specials: Vec<ScannedEntry>,
    report: &mut RestoreReport,
) -> (Vec<RestoreEntry>, Vec<ScannedEntry>) {
    let (files, below) = files
        .into_iter()
        .partition::<Vec<_>, _>(|file| below_one_of(unprepared, &file.path).is_none());
    let (specials, below_too) = specials
        .into_iter()
        .partition::<Vec<_>, _>(|special| below_one_of(unprepared, &special.path).is_none());
    report.failed.extend(
        below
            .iter()
            .map(|file| &file.path)
            .chain(below_too.iter().map(|special| &special.path))
            .filter_map(|path| Some((path.clone(), below_one_of(unprepared, path)?))),
    );
    (files, specials)
}

/// Why `path` is not written, when it is below one of the `directories`
/// that could not be made (each with what is said of what is below it).
fn below_one_of(directories: &HashMap<PathBuf, String>, path: &Path) -> Option<String> {
    if directories.is_empty() {
        return None;
    }
    path.ancestors()
        .skip(1)
        .find_map(|ancestor| directories.get(ancestor))
        .cloned()
}

/// Make each of `directories`, sorted by path: with what each one that is
/// there is, to settle it as that, and the paths of those that are not. One
/// that cannot be made is told, and is not settled, and neither is one
/// below it.
///
/// A directory of `above` (above what is selected, not selected itself) that
/// exists is checked and left as it is.
async fn make_directories<'a>(
    context: &Context<'_>,
    directories: &'a [ScannedEntry],
    above: &HashMap<PathBuf, OsString>,
    report: &mut RestoreReport,
) -> Directories<'a> {
    let mut prepared = Vec::with_capacity(directories.len());
    let mut opened_ones = Vec::new();
    let mut unprepared = HashMap::new();
    for directory in directories {
        if let Some(reason) = below_one_of(&unprepared, &directory.path) {
            report.failed.push((directory.path.clone(), reason.clone()));
            unprepared.insert(directory.path.clone(), reason);
            continue;
        }
        // A source of `/` is the directory restored into: one that was there
        // is the restorer's choice, left as it is, neither checked nor given
        // the attributes on record.
        if directory.path == Path::new("/") && !context.output.made_root() {
            report.others_made += 1;
            continue;
        }
        let made = match directory_names_of(&directory.path)
            .and_then(|names| checked_place(context, names))
        {
            Ok(names) => {
                let (output, attributes) = (context.output.clone(), directory.attributes);
                let next = above.get(&directory.path).cloned();
                let selected = next.is_none();
                let metadata = context.directory_metadata(directory);
                match tokio::task::spawn_blocking(move || {
                    output.prepare_directory(&names, &attributes, next.as_deref(), &metadata)
                })
                .await
                {
                    Ok(Ok((inode, Found::Existing { wider, opened }))) if !selected => {
                        if let Some(taken) = wider {
                            report.tally(
                                &directory.path,
                                Given::Wider(taken),
                                &directory.attributes,
                            );
                        }
                        match opened {
                            Some(before) => {
                                opened_ones.push((directory.path.as_path(), inode, before));
                            }
                            None => report.others_made += 1,
                        }
                        continue;
                    }
                    Ok(Ok((inode, _))) => Ok(inode),
                    Ok(Err(err)) => Err(format!("{err:#}")),
                    Err(err) => Err(format!("{err:#}")),
                }
            }
            Err(err) => Err(format!("{err:#}")),
        };
        match made {
            Ok(inode) => prepared.push((directory, inode)),
            Err(reason) => {
                unprepared.insert(
                    directory.path.clone(),
                    format!(
                        "its directory {} could not be made: {reason}",
                        escaped_path(&directory.path)
                    ),
                );
                report.failed.push((directory.path.clone(), reason));
            }
        }
    }
    Directories {
        prepared,
        opened: opened_ones,
        unprepared,
    }
}

/// What [`make_directories`] made of the directories of a restore.
struct Directories<'a> {
    /// Those to settle: each with its inode.
    prepared: Vec<(&'a ScannedEntry, Inode)>,
    /// Those above what is selected that were opened to their owner, with
    /// the mode to give them back.
    opened: Vec<(&'a Path, Inode, u32)>,
    /// Those that could not be made, with why.
    unprepared: HashMap<PathBuf, String>,
}

/// Give each directory that was `opened` to its owner the mode it had, the
/// deepest first.
async fn put_back_modes(
    context: &Context<'_>,
    opened: Vec<(&Path, Inode, u32)>,
    report: &mut RestoreReport,
) {
    for (path, made, before) in opened.into_iter().rev() {
        let output = context.output.clone();
        let names = match directory_names_of(path) {
            Ok(names) => names,
            Err(err) => {
                report.failed.push((path.to_path_buf(), format!("{err:#}")));
                continue;
            }
        };
        let put_back =
            tokio::task::spawn_blocking(move || output.put_back_mode(&names, made, before)).await;
        let failed = match put_back {
            Ok(Ok(())) => {
                report.others_made += 1;
                continue;
            }
            Ok(Err(err)) => format!("{err:#}"),
            Err(err) => format!("{err:#}"),
        };
        report.failed.push((path.to_path_buf(), failed));
    }
}

/// Add to `others` the directories `above` what is selected, and give their
/// paths, each with the name below it on the way to what is selected; or, when nothing is written (`no_files`, and every one of
/// `others`, if any, is left out), tell what is left out and give `None`:
/// nothing is made, the directory restored into included.
fn with_the_directories_above(
    files: &[RestoreEntry],
    others: &mut Vec<ScannedEntry>,
    above: Vec<ScannedEntry>,
    report: &mut RestoreReport,
) -> Option<HashMap<PathBuf, OsString>> {
    let left: Vec<(PathBuf, String)> = others
        .iter()
        .filter_map(|other| {
            left_out(&other.special).map(|why| (other.path.clone(), why.to_string()))
        })
        .collect();
    if files.is_empty() && left.len() == others.len() {
        report.others_selected -= above.len();
        report.left_out = left;
        report.left_out.sort();
        report.failed.sort();
        return None;
    }
    // Each is above everything selected: the name below it on the way to
    // any one of them is the one on the way to all.
    let below = files
        .first()
        .map(|file| &file.path)
        .or_else(|| others.first().map(|other| &other.path))
        .cloned();
    let paths = above
        .iter()
        .filter_map(|entry| {
            let next = below
                .as_ref()?
                .strip_prefix(&entry.path)
                .ok()?
                .iter()
                .next()?;
            Some((entry.path.clone(), next.to_os_string()))
        })
        .collect();
    others.extend(above);
    Some(paths)
}

/// Why an entry of the kind `special` is left out of a restore, if it is.
fn left_out(special: &Special) -> Option<&'static str> {
    match special {
        Special::Socket => Some("a socket is made by the program that listens on it"),
        Special::CharDevice { .. } | Special::BlockDevice { .. } => {
            Some("devices are recorded, not restored")
        }
        Special::Fifo if cfg!(target_vendor = "apple") => Some("pipes are not restored on macOS"),
        _ => None,
    }
}

/// Make each of the links and pipes of `specials`; leave out the sockets and
/// the devices.
async fn make_specials(
    context: &Context<'_>,
    specials: &[ScannedEntry],
    report: &mut RestoreReport,
) {
    for special in specials {
        if let Some(why) = left_out(&special.special) {
            report
                .left_out
                .push((special.path.clone(), why.to_string()));
            continue;
        }
        let names = match place_of(context, &special.path) {
            Ok(names) => names,
            Err(err) => {
                report
                    .failed
                    .push((special.path.clone(), format!("{err:#}")));
                continue;
            }
        };
        let output = context.output.clone();
        let (made, attributes, owner) =
            (special.special.clone(), special.attributes, context.owner);
        let outcome = tokio::task::spawn_blocking(move || {
            output.make_special(&names, &made, &attributes, owner)
        })
        .await;
        match outcome {
            Ok(Ok((made @ (Made::Restored | Made::InPlace), as_recorded))) => {
                report.others_made += 1;
                report.others_already += usize::from(made == Made::InPlace);
                report.tally(&special.path, as_recorded, &special.attributes);
            }
            Ok(Ok((Made::Exists, _))) => report.existing.push(special.path.clone()),
            Ok(Err(err)) => report
                .failed
                .push((special.path.clone(), format!("{err:#}"))),
            Err(err) => report
                .failed
                .push((special.path.clone(), format!("{err:#}"))),
        }
    }
}

/// Give each prepared directory its attributes, children before parents,
/// then give each directory opened to its owner the mode it had.
async fn settle_directories(
    context: &Context<'_>,
    made: Directories<'_>,
    report: &mut RestoreReport,
) {
    let Directories {
        prepared, opened, ..
    } = made;
    for (directory, made) in prepared.into_iter().rev() {
        let names = match directory_names_of(&directory.path) {
            Ok(names) => names,
            Err(err) => {
                report
                    .failed
                    .push((directory.path.clone(), format!("{err:#}")));
                continue;
            }
        };
        let output = context.output.clone();
        let (attributes, owner) = (directory.attributes, context.owner);
        let metadata = context.directory_metadata(directory);
        let settled = tokio::task::spawn_blocking(move || {
            output.settle_directory_metadata(&names, made, &attributes, owner, &metadata)
        })
        .await;
        match settled {
            Ok(Ok((settled, stale, problems))) => {
                context.notices.note(&directory.path, problems);
                if !stale.is_empty() {
                    let mut at = context.root.to_path_buf();
                    at.extend(directory.path.iter().skip(1));
                    report
                        .stale
                        .extend(stale.into_iter().map(|name| at.join(name)));
                }
                let given = match settled {
                    Settled::Applied(given) => given,
                    Settled::Found { given, changed } => {
                        report.others_given += usize::from(changed);
                        report.others_already += 1;
                        given
                    }
                    Settled::Kept(given) => {
                        report.others_already += 1;
                        given
                    }
                    Settled::Differs => {
                        report.existing.push(directory.path.clone());
                        continue;
                    }
                };
                report.others_made += 1;
                report.tally(&directory.path, given, &directory.attributes);
                #[cfg(test)]
                stop::after_settled().await;
            }
            Ok(Err(err)) => report
                .failed
                .push((directory.path.clone(), format!("{err:#}"))),
            Err(err) => report
                .failed
                .push((directory.path.clone(), format!("{err:#}"))),
        }
    }
    put_back_modes(context, opened, report).await;
}

/// A store for each destination at a place, in configured order, and why
/// each of the others that is not detached is not read from: its store
/// could not be opened, or it is an S3 destination that was never enrolled
/// (what is there is not known to be the backup's).
fn sources(
    destinations: &[Destination],
    namespace: &Namespace,
    owner: u32,
) -> (Vec<Source>, Vec<String>) {
    let mut sources = Vec::new();
    let mut unread = Vec::new();
    for destination in destinations {
        if destination.kind == DestinationKind::S3 && destination.ident.is_none() {
            unread.push(format!(
                "{}: it was never enrolled (`backup edit` removes it and adds it again)",
                destination.label()
            ));
            continue;
        }
        match Store::open(destination.kind, &destination.target, namespace) {
            Ok(Some(store)) => sources.push(Source {
                id: destination.id,
                name: destination.display_label(),
                store: store.for_owner(owner),
            }),
            Ok(None) => {}
            Err(err) => unread.push(format!("{}: {err:#}", destination.display_label())),
        }
    }
    (sources, unread)
}

/// Why no file is restored from a backup that has nowhere to read from.
const NO_DESTINATION: &str = "the backup has no destination that can be read from";

/// Where a restore writes, and where it does not.
struct Place {
    output: Arc<Output>,
    /// The directory restored into, as the system resolves it.
    root: PathBuf,
    /// The directories of the backup itself, by their resolved paths.
    kept_out: Vec<PathBuf>,
}

/// The backup that is restored from, as far as it is on this machine.
struct Backup<'a> {
    config_dir: &'a Path,
    name: &'a str,
    /// The file of the catalog that is open.
    catalog: &'a Path,
    publication: Option<&'a ReadBackup>,
}

/// Open the directory to restore into.
///
/// What holds the backup itself is kept out of: its configuration directory,
/// the configured catalog (which may be a link to somewhere else) with
/// what SQLite keeps next to it, and its destinations that are
/// directories. A file restored there could take the place of what the
/// restore works from; and so could one that replaces a link on the way to
/// one of them. They are told in two ways: by what they are
/// (the writer compares every directory it opens, and whatever has the name of
/// a file, with them), and by their paths, for what does not exist now and
/// that a restored file would make: a destination whose disk is not mounted.
fn open_output(
    backup: &Backup<'_>,
    destinations: &[Destination],
    options: &RestoreOptions,
    queue: durability::Directories,
) -> Result<Place> {
    // The directories, and the files of the configuration one by one: each
    // of them can be a link to somewhere else.
    let recorded = backup
        .publication
        .into_iter()
        .flat_map(|backup| &backup.on_record);
    let directories = std::iter::once(backup.config_dir.to_path_buf())
        .chain(
            destinations
                .iter()
                .chain(recorded)
                .filter(|destination| destination.kind == DestinationKind::Filesystem)
                .map(|destination| PathBuf::from(&destination.target)),
        )
        .chain(
            backup
                .publication
                .into_iter()
                .filter(|backup| matches!(backup.store, Store::Local(_)))
                .map(|backup| backup.from.clone()),
        )
        .chain(
            backup
                .publication
                .and_then(|_| backup.catalog.parent())
                .map(Path::to_path_buf),
        );
    let [catalog, wkey, lock, read] = ["db", "wkey", "lock", "read"]
        .map(|kind| backup.config_dir.join(format!("{}.{kind}", backup.name)));
    let resolve = |path: &Path| {
        follow(path).map_err(|err| {
            anyhow!(
                "Cannot tell where {} is, which belongs to the backup: {err:#}. \
                 Use --stdout for one regular file, or restore under an account that can look up this path.",
                escaped_path(path)
            )
        })
    };
    // Resolve names only, even when the catalog read by this restore is
    // the private publication.
    let Way {
        reached: catalog,
        links: mut kept_out,
    } = resolve(&catalog)?;
    kept_out.push(catalog.clone());
    for path in directories.chain([wkey, lock, read]) {
        let way = resolve(&path)?;
        kept_out.push(way.reached);
        kept_out.extend(way.links);
    }
    // What SQLite keeps next to the catalog, where the catalog itself is,
    // and the lock its readers share there.
    let mut kept_free = Vec::new();
    let beside = ["-wal", "-shm", "-journal"].map(|sidecar| {
        let mut path = catalog.clone().into_os_string();
        path.push(sidecar);
        PathBuf::from(path)
    });
    for path in beside.into_iter().chain([catalog.with_extension("read")]) {
        kept_out.push(path.clone());
        kept_free.push(path);
    }

    let root = follow(&options.into)?.reached;
    if let Some(inside) = kept_out.iter().find(|kept| root.starts_with(kept)) {
        return Err(anyhow!(
            "Cannot restore into {}: {} belongs to the backup (its configuration or a \
             destination).",
            escaped_path(&options.into),
            escaped_path(inside)
        ));
    }
    let mut held = Vec::new();
    if let Some(publication) = backup.publication {
        held.extend(
            [
                publication.store.held_identity()?,
                publication.store.held_namespace()?,
            ]
            .into_iter()
            .flatten()
            .map(|(dev, ino)| (i128::from(dev), i128::from(ino))),
        );
    }
    let output = Output::open_with_queue(
        &options.into,
        OutputOptions {
            overwrite: options.overwrite,
            wider_modes: options.wider_modes,
            kept_out: kept_out.clone(),
            held,
            kept_free,
        },
        queue,
    )?;

    Ok(Place {
        output,
        root,
        kept_out,
    })
}

/// Where a path leads.
#[derive(Debug, Eq, PartialEq)]
struct Way {
    /// The path without its links. What does not exist of it is as it is
    /// written: the path of what would be made there.
    reached: PathBuf,
    /// Where each link is that the path goes through.
    links: Vec<PathBuf>,
}

/// How many links a path may go through, as the systems have it.
const LINKS_FOLLOWED: usize = 40;

/// Follow `path` name by name, as the system would, and keep where its links
/// are. The system's own answer would not do: it gives up on a link that leads
/// to what does not exist, where this says what the link leads to.
///
/// # Errors
/// Returns an error if a name of the path cannot be looked at, or if the path
/// goes through too many links.
fn follow(path: &Path) -> Result<Way> {
    let path = std::path::absolute(path)?;
    // The names still to go, the next one last.
    let mut pending: Vec<OsString> = Vec::new();
    let push = |pending: &mut Vec<OsString>, path: &Path| {
        for component in path.components().rev() {
            match component {
                Component::Normal(name) => pending.push(name.to_os_string()),
                Component::ParentDir => pending.push(OsString::from("..")),
                Component::RootDir | Component::CurDir | Component::Prefix(_) => {}
            }
        }
    };
    push(&mut pending, &path);

    let mut way = Way {
        reached: PathBuf::from("/"),
        links: Vec::new(),
    };
    while let Some(name) = pending.pop() {
        if name == ".." {
            way.reached.pop();
            continue;
        }
        let next = way.reached.join(&name);
        match std::fs::symlink_metadata(&next) {
            Ok(metadata) if metadata.file_type().is_symlink() => {
                if way.links.len() == LINKS_FOLLOWED {
                    return Err(anyhow!(
                        "{} goes through too many links",
                        escaped_path(&path)
                    ));
                }
                let target = std::fs::read_link(&next).map_err(|err| {
                    anyhow!("cannot read the link {}: {err}", escaped_path(&next))
                })?;
                way.links.push(next);
                if target.is_absolute() {
                    way.reached = PathBuf::from("/");
                }
                push(&mut pending, &target);
            }
            Ok(_) => way.reached = next,
            // What is not there is no link: the rest of the path is what it says.
            Err(err) if matches!(err.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => {
                way.reached = next;
            }
            Err(err) => return Err(anyhow!("cannot look at {}: {err}", escaped_path(&next))),
        }
    }

    Ok(way)
}

/// How much of a restored file is read at a time to copy it.
const COPY_LEN: usize = 64 * 1024;

/// A content that is at hand: the file it was written to, which is in place
/// or was removed, and how long it is.
struct Kept {
    plan: Arc<plan::Plan>,
    work: i64,
    file: Arc<OpenFile>,
    len: u64,
}

/// Report the names of a content that could not be read or checked.
async fn unavailable(
    context: &Context<'_>,
    paths: &[RestoreEntry],
    reason: &str,
) -> ContentOutcome {
    let mut outcome = ContentOutcome::default();
    for RestoreEntry { path, .. } in paths {
        match taken(context, path).await {
            Ok(true) => outcome.existing.push(path.clone()),
            Ok(false) => outcome.failed.push((path.clone(), reason.to_owned())),
            Err(err) => outcome.failed.push((path.clone(), format!("{err:#}"))),
        }
    }
    outcome
}

/// Put the verified file in place, then give the other names its content.
async fn restore_content(
    context: &Context<'_>,
    id: &ContentId,
    paths: &[RestoreEntry],
    staged: Staged,
    len: u64,
    unrecorded: bool,
    (plan, work): (Arc<plan::Plan>, i64),
) -> ContentOutcome {
    let mut outcome = ContentOutcome {
        unrecorded,
        ..ContentOutcome::default()
    };
    let kept = Kept {
        plan,
        work,
        file: staged.file(),
        len,
    };
    let mut seed = Some(staged);
    // A link can use only another name of the same set on the same volume.
    let mut set = (None, Vec::new());
    for entry in paths {
        let RestoreEntry {
            path, link_group, ..
        } = entry;
        if *link_group != set.0 {
            set = (*link_group, Vec::new());
        }
        if linked_to_one_of(context, entry, &set.1, &mut outcome).await {
            continue;
        }
        let staged = if let Some(seed) = seed.take() {
            seed
        } else {
            let staged = match stage(context, path).await {
                Ok(Stage::At(staged)) => staged,
                Ok(Stage::Exists) => {
                    outcome.existing.push(path.clone());
                    continue;
                }
                Err(err) => {
                    outcome.failed.push((path.clone(), format!("{err:#}")));
                    continue;
                }
            };
            if let Err(err) = copy(context, id, &kept, &staged).await {
                let reason = discarded(staged, format!("{err:#}")).await;
                outcome.failed.push((path.clone(), reason));
                continue;
            }
            if let Some(progress) = context.progress {
                progress.advance(0, len);
            }
            staged
        };
        publish(context, staged, len, entry, &mut set.1, &mut outcome).await;
    }
    close(kept.file).await;
    outcome
}

async fn publish(
    context: &Context<'_>,
    staged: Staged,
    len: u64,
    entry: &RestoreEntry,
    placed: &mut Vec<Placed>,
    outcome: &mut ContentOutcome,
) {
    let path = &entry.path;
    let origin = entry
        .link_group
        .and_then(|_| staged.origin().ok().map(Arc::new));
    let (attributes, owner) = (entry.attributes, context.owner);
    let metadata = context.metadata(entry.extended, &attributes);
    let published = tokio::task::spawn_blocking(move || {
        let applied = staged.apply_metadata(&attributes, owner, &metadata);
        let (given, problems) = match applied {
            Ok(given) => given,
            Err(err) => {
                return Err(match staged.discard() {
                    Ok(()) => err,
                    Err(left) => anyhow!("{err:#} (and {left:#})"),
                });
            }
        };
        Ok::<_, anyhow::Error>((staged.publish(len)?, given, problems))
    });
    match published.await {
        Ok(Ok((Written::Restored(bytes), given, problems))) => {
            outcome.placed(context.progress, 0);
            outcome.bytes += bytes;
            outcome.tally(path, given, &attributes);
            context.notices.note(path, problems);
            if let Some(origin) = origin.filter(|_| !problems.set_unavailable()) {
                placed.retain(|placed| {
                    placed.origin.device() != origin.device() || !placed.matches(entry)
                });
                placed.push(Placed {
                    origin,
                    attributes,
                    metadata: metadata::link_metadata(entry),
                    given,
                    problems,
                });
            }
            #[cfg(test)]
            stop::after_placed().await;
        }
        Ok(Ok((Written::Exists, _, _))) => outcome.existing.push(path.clone()),
        Ok(Err(err)) => outcome.failed.push((path.clone(), format!("{err:#}"))),
        Err(err) => outcome.failed.push((path.clone(), format!("{err:#}"))),
    }
}

/// A file in place that the other names of its file are given.
struct Placed {
    origin: Arc<Origin>,
    attributes: Attributes,
    metadata: metadata::InodeMetadata,
    given: Given,
    problems: metadata::Problems,
}

impl Placed {
    fn matches(&self, entry: &RestoreEntry) -> bool {
        self.metadata == metadata::link_metadata(entry)
    }
}

/// Give the file at `path` its place as another name of the first of
/// `placed` that has its `attributes` and that it can be linked to: whether
/// that told what became of it.
async fn linked_to_one_of(
    context: &Context<'_>,
    entry: &RestoreEntry,
    placed: &[Placed],
    outcome: &mut ContentOutcome,
) -> bool {
    for placed in placed.iter().filter(|placed| placed.matches(entry)) {
        if another_name(context, entry, placed, outcome).await {
            return true;
        }
    }
    false
}

/// Give the file at `path` its place as another name of `placed`: whether
/// that told what became of it. One that could not be linked is not: it is
/// written apart.
async fn another_name(
    context: &Context<'_>,
    entry: &RestoreEntry,
    placed: &Placed,
    outcome: &mut ContentOutcome,
) -> bool {
    let path = &entry.path;
    let linked = match place_of(context, path) {
        Ok(names) => {
            let (output, origin) = (context.output.clone(), placed.origin.clone());
            tokio::task::spawn_blocking(move || output.link(&names, &origin))
                .await
                .map_err(anyhow::Error::from)
                .and_then(|linked| linked)
        }
        Err(err) => Err(err),
    };
    match linked {
        Ok(Linked::Restored) => {
            outcome.placed(context.progress, entry.size);
            outcome.linked += 1;
            outcome.tally(path, placed.given, &placed.attributes);
            context.notices.note(path, placed.problems);
        }
        Ok(Linked::Exists) => outcome.existing.push(path.clone()),
        Ok(Linked::Apart(_)) => return false,
        Err(err) => outcome.failed.push((path.clone(), format!("{err:#}"))),
    }
    true
}

/// Close `file`, a handle to a temporary file, off the threads that run the
/// restore: the last one leaves its staging, which is removed then.
async fn close(file: Arc<OpenFile>) {
    let _ = tokio::task::spawn_blocking(move || drop(file)).await;
}

/// Why a file was not restored, `reason`, once its temporary file is removed:
/// with where that file is, when it could not be.
async fn discarded(staged: Staged, reason: String) -> String {
    match tokio::task::spawn_blocking(move || staged.discard()).await {
        Ok(Ok(())) => reason,
        Ok(Err(err)) => format!("{reason} (and {err:#})"),
        Err(err) => format!("{reason} (and its temporary file was not removed: {err})"),
    }
}

/// The names that lead to the file that was at `path` from the directory
/// that is restored into, when its place is not one of the backup's.
fn place_of(context: &Context<'_>, path: &Path) -> Result<Vec<OsString>> {
    checked_place(context, names_of(path)?)
}

/// `names`, when the place they lead to from the directory that is restored
/// into is not one of the backup's.
fn checked_place(context: &Context<'_>, names: Vec<OsString>) -> Result<Vec<OsString>> {
    let mut place = context.root.to_path_buf();
    place.extend(&names);
    if let Some(inside) = context.kept_out.iter().find(|kept| place.starts_with(kept)) {
        return Err(anyhow!(
            "its place is {}, or inside it, which belongs to the backup",
            escaped_path(inside)
        ));
    }

    Ok(names)
}

/// Make the temporary file of the file that was at `path`, below the
/// directory that is restored into.
async fn stage(context: &Context<'_>, path: &Path) -> Result<Stage> {
    let names = place_of(context, path)?;
    let output = context.output.clone();
    tokio::task::spawn_blocking(move || output.stage(&names)).await?
}

/// Whether the file that was at `path` has a place that is left alone,
/// found without making anything (see [`Output::is_taken`]).
async fn taken(context: &Context<'_>, path: &Path) -> Result<bool> {
    let names = place_of(context, path)?;
    let output = context.output.clone();
    tokio::task::spawn_blocking(move || output.is_taken(&names)).await?
}

/// Fill `staged` with the content `id` from a file of this restore that has
/// it. What is read is compared with the id again: the file was in the
/// directory that is restored into since it was written.
async fn copy(context: &Context<'_>, id: &ContentId, kept: &Kept, staged: &Staged) -> Result<()> {
    let (from, to, len) = (kept.file.clone(), staged.file(), kept.len);
    let (id, naming_key) = (*id, context.naming_key.clone());
    let (plan, work) = (kept.plan.clone(), kept.work);
    tokio::task::spawn_blocking(move || {
        copy_content(&from, &to, len, &id, &naming_key, |scan| {
            plan.for_data_extent(work, scan)
        })
    })
    .await?
}

/// Copy only manifest extents that were filled with nonzero chunks.
fn copy_extents(plan: &plan::Plan, work: i64, from: &File, to: &File) -> Result<()> {
    let mut buffer = Zeroizing::new(vec![0; COPY_LEN]);
    plan.for_data_extent(work, |range| {
        let mut offset = range.start;
        while offset < range.end {
            let len = usize::try_from((range.end - offset).min(COPY_LEN as u64))?;
            let part = buffer.get_mut(..len).unwrap_or_default();
            from.read_exact_at(part, offset)?;
            to.write_all_at(part, offset)?;
            offset += len as u64;
        }
        Ok(())
    })
}

fn copy_content(
    from: &File,
    to: &File,
    len: u64,
    id: &ContentId,
    naming_key: &[u8; 32],
    extents: impl FnOnce(&mut dyn FnMut(std::ops::Range<u64>) -> Result<()>) -> Result<()>,
) -> Result<()> {
    let mut hasher = blake3::Hasher::new_keyed(naming_key);
    let mut buffer = Zeroizing::new(vec![0; COPY_LEN]);
    let mut read = 0;
    to.set_len(len)?;
    let mut scan = |end: u64, copy: bool| -> Result<()> {
        while read < end {
            let count = usize::try_from((end - read).min(COPY_LEN as u64))?;
            let part = buffer.get_mut(..count).unwrap_or_default();
            from.read_exact_at(part, read).map_err(|err| {
                anyhow!("the file it is a copy of was changed during the restore: {err}")
            })?;
            hasher.update(part);
            if copy {
                to.write_all_at(part, read)?;
            } else {
                anyhow::ensure!(
                    part.iter().all(|byte| *byte == 0),
                    "the file it is a copy of was changed during the restore"
                );
            }
            read += count as u64;
        }
        Ok(())
    };
    extents(&mut |range| {
        scan(range.start, false)?;
        scan(range.end, true)
    })?;
    scan(len, false)?;
    anyhow::ensure!(
        from.metadata()?.len() == len
            && ContentId::from_bytes(*hasher.finalize().as_bytes()) == *id,
        "the file it is a copy of was changed during the restore"
    );
    Ok(())
}

/// Check the length and keyed digest in one sequential pass.
fn check_content(from: &File, len: u64, id: &ContentId, naming_key: &[u8; 32]) -> Result<bool> {
    let mut hasher = blake3::Hasher::new_keyed(naming_key);
    let exact = read_staged(from, len, |_, part| {
        hasher.update(part);
        Ok(())
    })?;
    Ok(exact && ContentId::from_bytes(*hasher.finalize().as_bytes()) == *id)
}

fn read_staged(
    from: &File,
    len: u64,
    mut take: impl FnMut(u64, &[u8]) -> Result<()>,
) -> Result<bool> {
    let mut buffer = Zeroizing::new(vec![0_u8; COPY_LEN]);
    let mut offset = 0_u64;
    loop {
        let size = match from.read_at(&mut buffer, offset) {
            Ok(0) => break,
            Ok(size) => size,
            Err(err) if err.kind() == ErrorKind::Interrupted => continue,
            Err(err) => return Err(anyhow!("cannot read the staged content: {err}")),
        };
        let end = offset + size as u64;
        if end > len {
            return Ok(false);
        }
        take(offset, buffer.get(..size).unwrap_or_default())?;
        offset = end;
    }
    Ok(offset == len)
}

#[cfg(test)]
mod tests {
    mod again;
    #[cfg(target_os = "linux")]
    pub(super) mod extended;
    mod ownership;
    pub(super) mod packs;

    use super::*;
    use crate::{
        engine::{
            create::{CreateBackupRequest, created},
            lock::CatalogLock,
            run::{IgnoreRules, NamingKey, RunBackupRequest, run, run_metadata_only},
            testing::TempRoot,
            wkey,
        },
        utils::{
            hash::blake3_keyed_bytes,
            stat::{RACY_MARGIN, Unchecked},
        },
    };
    use bip39::Language;
    use std::{
        collections::BTreeMap,
        fs,
        os::unix::fs::{MetadataExt, PermissionsExt},
    };

    pub(super) struct Fixture {
        tmp: TempRoot,
        cfg: PathBuf,
        src: PathBuf,
        dests: Vec<PathBuf>,
        mnemonic: Mnemonic,
        naming_key: NamingKey,
    }

    /// A backup of the directory `src` with `dest_count` directories as
    /// destinations. Nothing is in the source yet, and no run was made.
    pub(super) fn backup(dest_count: usize) -> Result<Fixture> {
        let tmp = TempRoot::new()?;
        let cfg = tmp.path().join("cfg");
        let src = tmp.path().join("src");
        crate::engine::create::make_config_dir(&cfg)?;
        fs::create_dir_all(&src)?;
        let dests: Vec<PathBuf> = (0..dest_count)
            .map(|index| tmp.path().join(format!("dest{index}")))
            .collect();

        let created = created(CreateBackupRequest {
            retention: Vec::new(),
            name: "t".to_string(),
            config_dir: cfg.clone(),
            directories: vec![src.clone()],
            files: Vec::new(),
            destinations: dests
                .iter()
                .map(|dest| dest.to_string_lossy().into_owned())
                .collect(),
        })?;
        let mnemonic = Mnemonic::parse_in_normalized(Language::English, &created.recovery_phrase)?;
        let naming_key: NamingKey =
            Arc::new(wkey::cached_naming_key(&cfg, "t")?.ok_or_else(|| anyhow!("missing wkey"))?);

        Ok(Fixture {
            tmp,
            cfg,
            src,
            dests,
            mnemonic,
            naming_key,
        })
    }

    /// A backup whose source has `files` (names below the source, with their
    /// content), run once.
    pub(super) async fn backed_up(files: &[(&str, &[u8])], dest_count: usize) -> Result<Fixture> {
        let fx = backup(dest_count)?;
        for (name, content) in files {
            fx.put(name, content)?;
        }
        fx.run().await?;
        Ok(fx)
    }

    // A run per file lets a test remove a whole pack while keeping other files.
    async fn backed_up_in_separate_packs(
        files: &[(&str, &[u8])],
        dest_count: usize,
    ) -> Result<Fixture> {
        let fx = backup(dest_count)?;
        for (name, content) in files {
            fx.put(name, content)?;
            fx.run().await?;
        }
        Ok(fx)
    }

    impl Fixture {
        /// Write a file below the source.
        /// A spelling of `name` that the volume of the source keeps apart from
        /// it, and that another volume may take for it: another case, or,
        /// where this one does not tell case apart, a character it does not
        /// see as well.
        fn name_kept_apart_from(&self, name: &str) -> Result<String> {
            let probe = self.tmp.path().join("probe");
            fs::create_dir_all(&probe)?;
            fs::write(probe.join(name), b"")?;
            let candidates = [
                name.to_uppercase(),
                format!("{}\u{200C}", name.to_uppercase()),
                format!("{name}\u{200C}"),
            ];
            let apart = candidates
                .into_iter()
                .find(|candidate| !probe.join(candidate).exists());
            fs::remove_dir_all(&probe)?;
            apart.ok_or_else(|| anyhow!("this volume takes every spelling of {name} for it"))
        }

        fn put(&self, name: &str, content: &[u8]) -> Result<()> {
            let path = self.src.join(name);
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::write(path, content)?;
            Ok(())
        }

        async fn run(&self) -> Result<()> {
            self.run_leaving_out(Unchecked::NONE).await
        }

        /// A run that leaves `unchecked` out of the comparison with the
        /// stat cache.
        async fn run_leaving_out(&self, unchecked: Unchecked) -> Result<()> {
            let request = RunBackupRequest {
                name: "t".to_string(),
                config_dir: self.cfg.clone(),
                ignore_rules: IgnoreRules::backupignore_only(),
                dry_run: false,
                rehash: false,
                unchecked,
                accept_unmounted: Vec::new(),
                carry_unmounted: None,
                allow_absent: false,
                temp_dir: None,
                progress: None,
                naming_key: self.naming_key.clone(),
                catalog_key: wkey::cached_keys(&self.cfg, "t")?.catalog_key,
                lock: CatalogLock::try_acquire(&self.cfg, "t")?,
            };
            if self.dests.is_empty() {
                run_metadata_only(request).await?;
            } else {
                run(request).await?;
            }
            Ok(())
        }

        fn catalog(&self) -> Result<SqliteCatalog> {
            SqliteCatalog::open(&self.cfg.join("t.db"))
        }

        /// A directory to restore into, which is not there yet.
        pub(super) fn out(&self, name: &str) -> PathBuf {
            self.tmp.path().join(name)
        }

        /// Where a file of the source is below a directory restored into.
        fn restored(&self, out: &Path, name: &str) -> PathBuf {
            let source = self.src.join(name);
            let below = source.strip_prefix("/").unwrap_or(&source);
            out.join(below)
        }

        /// Restore `target` of `version` into `out`.
        async fn restore(
            &self,
            out: &Path,
            target: Option<&OsStr>,
            version: Option<i64>,
            overwrite: bool,
        ) -> Result<RestoreReport> {
            let selection = select(&self.cfg, "t", target, version)?
                .ok_or_else(|| anyhow!("no completed version"))?;
            let options = RestoreOptions {
                temp_dir: None,
                into: out.to_path_buf(),
                overwrite,
                wider_modes: false,
            };
            restore(selection, &self.mnemonic, &options).await
        }

        /// Restore everything of the latest version into `out`.
        async fn restore_all(&self, out: &Path) -> Result<RestoreReport> {
            self.restore(out, None, None, false).await
        }

        /// The content id of `content` in this backup.
        fn id(&self, content: &[u8]) -> ContentId {
            blake3_keyed_bytes(content, &self.naming_key)
        }

        fn pack(&self, index: usize, content: &[u8]) -> Result<PathBuf> {
            packs::pack_path(self, index, &packs::encoding(self, content, 0)?)
        }

        pub(super) fn damage(&self, index: usize, content: &[u8], seq: u64) -> Result<()> {
            let entry = packs::encoding(self, content, seq)?;
            packs::damage_encoding(&packs::pack_path(self, index, &entry)?, &entry)
        }

        /// The destination ids, in configured order.
        fn destination_ids(&self) -> Result<Vec<i64>> {
            Ok(self
                .catalog()?
                .destinations()?
                .iter()
                .map(|destination| destination.id)
                .collect())
        }

        /// Every row of the copies on record, to tell that none changed.
        fn copy_records(&self) -> Result<Vec<(i64, i64, String)>> {
            let conn = rusqlite::Connection::open(self.cfg.join("t.db"))?;
            let rows = conn
                .prepare(
                    "SELECT pack_id, dest_id, state FROM PackCopies ORDER BY pack_id, dest_id",
                )?
                .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            Ok(rows)
        }
    }

    /// Every file below `root` with its content, by its path from `root`.
    fn tree(root: &Path) -> Result<BTreeMap<PathBuf, Vec<u8>>> {
        let mut files = BTreeMap::new();
        let mut directories = vec![root.to_path_buf()];
        while let Some(directory) = directories.pop() {
            for entry in fs::read_dir(directory)? {
                let entry = entry?;
                let path = entry.path();
                if entry.file_type()?.is_dir() {
                    directories.push(path);
                } else {
                    let below = path.strip_prefix(root)?.to_path_buf();
                    files.insert(below, fs::read(&path)?);
                }
            }
        }
        Ok(files)
    }

    /// A run, then a restore into a directory that is not there yet, gives the
    /// tree of the source byte for byte: nested directories, an empty file,
    /// bytes that are no text, a name that is no text, files with one content.
    /// A version recorded by a run that leaves the change time out restores
    /// what that run saw of a file it did not read (the mode of a chmod),
    /// and the content on record for a file rewritten with its size and
    /// mtime kept: the weaker guarantee. The next run that compares change
    /// times reads that file, and its version restores the new bytes. Where
    /// the volume tells no identity, the run that leaves the change time out
    /// reads every file, and restores the new bytes already.
    #[tokio::test]
    async fn a_version_recorded_without_change_times_restores_what_it_saw() -> Result<()> {
        use crate::engine::walk::{Mounts, volume_of};

        let settle = || std::thread::sleep(RACY_MARGIN + std::time::Duration::from_millis(50));
        let backup = backup(1)?;
        backup.put("a.txt", b"alpha")?;
        backup.put("b.txt", b"bravo")?;
        let (a, b) = (backup.src.join("a.txt"), backup.src.join("b.txt"));
        fs::set_permissions(&a, fs::Permissions::from_mode(0o644))?;
        settle();
        backup.run().await?;
        let (.., volume) =
            volume_of(&backup.src, &Mounts::default()).ok_or_else(|| anyhow!("no volume"))?;
        let seen: &[u8] = if volume.id.is_some() {
            b"bravo"
        } else {
            b"BRAVO"
        };

        fs::set_permissions(&a, fs::Permissions::from_mode(0o600))?;
        let mtime = fs::metadata(&b)?.modified()?;
        fs::write(&b, b"BRAVO")?;
        fs::File::options()
            .write(true)
            .open(&b)?
            .set_modified(mtime)?;
        settle();
        backup.run_leaving_out(Unchecked::CTIME).await?;
        let out = backup.out("without-ctime");
        backup.restore_all(&out).await?;
        let restored_a = backup.restored(&out, "a.txt");
        assert_eq!(fs::read(&restored_a)?, b"alpha");
        assert_eq!(
            fs::metadata(&restored_a)?.permissions().mode() & 0o7777,
            0o600
        );
        assert_eq!(fs::read(backup.restored(&out, "b.txt"))?, seen);

        backup.run().await?;
        let out = backup.out("with-ctime");
        backup.restore_all(&out).await?;
        assert_eq!(fs::read(backup.restored(&out, "a.txt"))?, b"alpha");
        assert_eq!(fs::read(backup.restored(&out, "b.txt"))?, b"BRAVO");
        Ok(())
    }

    #[tokio::test]
    async fn a_restore_gives_the_tree_that_was_backed_up() -> Result<()> {
        let binary: Vec<u8> = (0..=u8::MAX).cycle().take(100_000).collect();
        let fx = backed_up(
            &[
                ("a.txt", b"hello world"),
                ("empty", b""),
                ("deep/er/and/deeper/file.bin", &binary),
                ("deep/twin-of-a.txt", b"hello world"),
                ("spaces and\ttabs", b"odd name"),
            ],
            1,
        )
        .await?;

        let out = fx.out("not").join("there").join("yet");
        let report = fx.restore_all(&out).await?;

        assert!(report.is_complete(), "{report:?}");
        assert_eq!((report.selected, report.restored), (5, 5));
        assert_eq!(report.bytes, 11 + 100_000 + 11 + 8);
        assert_eq!(report.unrecorded, 0);
        let restored = fx.restored(&out, "");
        assert_eq!(tree(&restored)?, tree(&fx.src)?);
        // Nothing else is below the directory: no temporary file, no other tree.
        assert_eq!(tree(&out)?.len(), 5);

        // Each file and each directory of the backup has the mode and the
        // modification time it had; a directory made on the way to them is
        // its owner's alone.
        let attributes = |path: &Path| -> Result<(u32, std::time::SystemTime)> {
            let metadata = fs::symlink_metadata(path)?;
            Ok((metadata.permissions().mode() & 0o7777, metadata.modified()?))
        };
        let mut entries: Vec<PathBuf> = tree(&restored)?.into_keys().collect();
        entries.extend([
            PathBuf::new(),
            PathBuf::from("deep"),
            PathBuf::from("deep/er/and/deeper"),
        ]);
        for entry in entries {
            assert_eq!(
                attributes(&restored.join(&entry))?,
                attributes(&fx.src.join(&entry))?,
                "{entry:?}"
            );
        }
        let mode =
            |path: &Path| -> Result<u32> { Ok(fs::metadata(path)?.permissions().mode() & 0o7777) };
        assert_eq!(mode(&out)?, 0o700);
        assert_eq!(mode(restored.parent().unwrap_or(&out))?, 0o700);

        Ok(())
    }

    /// What `path` is, as a restore is to give it back: its kind (and a
    /// link's bytes), its mode (a link's is not compared: most systems give
    /// a link none of its own) and its modification time to the nanosecond.
    fn look(path: &Path) -> Result<(String, u32, i64, u32)> {
        use std::os::unix::fs::MetadataExt;
        let metadata = fs::symlink_metadata(path)?;
        let kind = if metadata.is_symlink() {
            format!("link to {}", escaped_path(&fs::read_link(path)?))
        } else if metadata.is_dir() {
            "directory".to_string()
        } else if metadata.is_file() {
            "file".to_string()
        } else {
            "other".to_string()
        };
        let mode = if metadata.is_symlink() {
            0
        } else {
            metadata.mode() & 0o7777
        };
        Ok((
            kind,
            mode,
            metadata.mtime(),
            u32::try_from(metadata.mtime_nsec())?,
        ))
    }

    /// Set the modification time of `path`, a link itself and not what it
    /// leads to, to `seconds` and `nanoseconds` past the epoch.
    fn date(path: &Path, seconds: i64, nanoseconds: i64) -> Result<()> {
        rustix::fs::utimensat(
            rustix::fs::CWD,
            path,
            &rustix::fs::Timestamps {
                last_access: rustix::fs::Timespec {
                    tv_sec: seconds,
                    tv_nsec: nanoseconds,
                },
                last_modification: rustix::fs::Timespec {
                    tv_sec: seconds,
                    tv_nsec: nanoseconds,
                },
            },
            rustix::fs::AtFlags::SYMLINK_NOFOLLOW,
        )?;
        Ok(())
    }

    /// A file selected alone, deep below the source, comes with the source
    /// directory itself: made with its mode and its modification time, after
    /// what is in it.
    #[tokio::test]
    async fn a_file_alone_comes_with_the_source_and_its_attributes() -> Result<()> {
        let fx = backup(1)?;
        fx.put("sub/notes.txt", b"mine")?;
        fs::set_permissions(&fx.src, fs::Permissions::from_mode(0o750))?;
        fx.run().await?;
        let target = fx.src.join("sub/notes.txt");

        let out = fx.out("out");
        let report = fx
            .restore(&out, Some(target.as_os_str()), None, false)
            .await?;
        assert!(report.is_complete(), "{report:?}");
        assert_eq!(report.restored, 1);
        let attributes = |path: &Path| -> Result<(u32, std::time::SystemTime)> {
            let metadata = fs::symlink_metadata(path)?;
            Ok((metadata.permissions().mode() & 0o7777, metadata.modified()?))
        };
        let root = fx.restored(&out, "");
        assert_eq!(attributes(&root)?, attributes(&fx.src)?);
        assert_eq!(attributes(&root)?.0, 0o750);
        assert_eq!(fs::read(fx.restored(&out, "sub/notes.txt"))?, b"mine");
        Ok(())
    }

    /// A file selected alone comes with the directories of the backup above
    /// it: made with their attributes, and one that exists checked, so a
    /// directory that would open the file to others is not restored into.
    #[tokio::test]
    async fn the_directories_above_a_file_come_with_it() -> Result<()> {
        use std::os::unix::fs::PermissionsExt;

        let fx = backup(1)?;
        fx.put("private/notes.txt", b"mine")?;
        fs::set_permissions(fx.src.join("private"), fs::Permissions::from_mode(0o750))?;
        let socket = std::os::unix::net::UnixListener::bind(fx.src.join("private/socket"))?;
        fx.run().await?;
        drop(socket);
        let target = fx.src.join("private/notes.txt");

        // Nothing is written for a socket, and nothing is made for it.
        let none = fx.out("none");
        let report = fx
            .restore(
                &none,
                Some(fx.src.join("private/socket").as_os_str()),
                None,
                false,
            )
            .await?;
        assert_eq!(report.left_out.len(), 1, "{report:?}");
        assert_eq!(report.others_selected, 1);
        assert!(!none.exists());

        let out = fx.out("out");
        let report = fx
            .restore(&out, Some(target.as_os_str()), None, false)
            .await?;
        assert!(report.is_complete(), "{report:?}");
        let mode =
            |path: &Path| -> Result<u32> { Ok(fs::metadata(path)?.permissions().mode() & 0o7777) };
        assert_eq!(mode(&fx.restored(&out, "private"))?, 0o750);

        let open = fx.out("open");
        let private = fx.restored(&open, "private");
        fs::create_dir_all(&private)?;
        fs::set_permissions(&private, fs::Permissions::from_mode(0o777))?;
        let report = fx
            .restore(&open, Some(target.as_os_str()), None, false)
            .await?;
        let failed: Vec<&Path> = report
            .failed
            .iter()
            .map(|(path, _)| path.as_path())
            .collect();
        assert_eq!(
            failed,
            vec![fx.src.join("private").as_path(), target.as_path()]
        );
        assert!(!private.join("notes.txt").exists());

        // One made narrower since is left as it is, with --overwrite too,
        // and the restore is complete.
        for overwrite in [false, true] {
            let kept = fx.out(if overwrite { "kept-overwrite" } else { "kept" });
            let private = fx.restored(&kept, "private");
            fs::create_dir_all(&private)?;
            fs::set_permissions(&private, fs::Permissions::from_mode(0o700))?;
            let report = fx
                .restore(&kept, Some(target.as_os_str()), None, overwrite)
                .await?;
            assert!(report.is_complete(), "{report:?}");
            assert!(report.existing.is_empty(), "{report:?}");
            assert_eq!(mode(&private)?, 0o700);
            assert_eq!(fs::read(private.join("notes.txt"))?, b"mine");
        }

        // One its owner may not write in takes the file with --overwrite,
        // and keeps the mode it had.
        let shut = fx.out("shut");
        let private = fx.restored(&shut, "private");
        fs::create_dir_all(&private)?;
        fs::set_permissions(&private, fs::Permissions::from_mode(0o500))?;
        let report = fx
            .restore(&shut, Some(target.as_os_str()), None, true)
            .await?;
        assert!(report.is_complete(), "{report:?}");
        assert_eq!(mode(&private)?, 0o500);
        assert_eq!(fs::read(private.join("notes.txt"))?, b"mine");
        fs::set_permissions(&private, fs::Permissions::from_mode(0o700))?;

        Ok(())
    }

    /// Assert that nothing in `directories` has the name of a temporary
    /// file or directory of a restore.
    fn no_temporary_names(directories: &[&Path]) -> Result<()> {
        for directory in directories {
            for entry in fs::read_dir(directory)? {
                let name = entry?.file_name();
                assert!(
                    !name.as_encoded_bytes().starts_with(b".backup-restore."),
                    "{name:?}"
                );
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn scratch_inside_the_output_is_removed_before_settling_directories() -> Result<()> {
        let fx = backup(1)?;
        fx.put("locked/file", b"restored")?;
        let source = fx.src.join("locked");
        fs::set_permissions(&source, fs::Permissions::from_mode(0o555))?;
        date(&source, 1_600_000_000, 123_456_789)?;
        fx.run().await?;

        let out = fx.out("scratch-inside-output");
        let temp_dir = fx.restored(&out, "locked");
        fs::create_dir_all(&temp_dir)?;
        let selection =
            select(&fx.cfg, "t", None, None)?.ok_or_else(|| anyhow!("no completed version"))?;
        let report = restore(
            selection,
            &fx.mnemonic,
            &RestoreOptions {
                temp_dir: Some(temp_dir.clone()),
                into: out,
                overwrite: true,
                wider_modes: false,
            },
        )
        .await?;

        assert!(report.is_complete(), "{report:?}");
        assert_eq!(look(&temp_dir)?, look(&source)?);
        assert_eq!(fs::read(temp_dir.join("file"))?, b"restored");
        assert_eq!(fs::read_dir(&temp_dir)?.count(), 1);
        fs::set_permissions(&temp_dir, fs::Permissions::from_mode(0o700))?;
        fs::set_permissions(source, fs::Permissions::from_mode(0o700))?;
        Ok(())
    }

    #[test]
    fn a_stray_scratch_file_is_kept_and_reported() -> Result<()> {
        let base = tempfile::tempdir()?;
        let (mut directory, _) = crate::engine::scratch::scratch(base.path())?;
        let notes = directory.path().join("notes");
        fs::write(&notes, b"keep these")?;

        let mut report = RestoreReport::default();
        finish_scratch(&mut directory, Ok(()), &mut report)?;

        assert_eq!(fs::read(notes)?, b"keep these");
        let [(reported, reason)] = report.left_behind.as_slice() else {
            return Err(anyhow!("expected scratch to be reported as left behind"));
        };
        assert_eq!(reported, directory.path());
        assert!(
            reason.contains("unexpected entry in scratch: notes"),
            "{reason}"
        );
        Ok(())
    }

    #[test]
    fn renamed_scratch_and_its_replacement_are_kept_and_reported() -> Result<()> {
        let base = tempfile::tempdir()?;
        let (mut directory, _) = crate::engine::scratch::scratch(base.path())?;
        let path = directory.path().to_path_buf();
        let renamed = base.path().join("renamed");
        fs::write(path.join("plan.sqlite"), b"plan")?;
        fs::rename(&path, &renamed)?;
        fs::create_dir_all(path.join("nested"))?;
        fs::write(path.join("nested/data"), b"replacement data")?;

        let mut report = RestoreReport::default();
        finish_scratch(&mut directory, Ok(()), &mut report)?;

        assert_eq!(fs::read(renamed.join("plan.sqlite"))?, b"plan");
        assert_eq!(fs::read(path.join("nested/data"))?, b"replacement data");
        let [(reported, reason)] = report.left_behind.as_slice() else {
            return Err(anyhow!("expected scratch to be reported as left behind"));
        };
        assert_eq!(reported, &path);
        assert!(reason.contains("no longer names the directory"), "{reason}");
        Ok(())
    }

    #[tokio::test]
    async fn missing_scratch_base_fails_before_opening_output() -> Result<()> {
        let fx = backup(1)?;
        fx.put("nested/file", b"restored")?;
        fx.run().await?;

        let into = fx.out("must-stay-missing");
        let temp_dir = fx.out("missing-temporary-base");
        let selection =
            select(&fx.cfg, "t", None, None)?.ok_or_else(|| anyhow!("no completed version"))?;
        let Err(err) = restore(
            selection,
            &fx.mnemonic,
            &RestoreOptions {
                temp_dir: Some(temp_dir.clone()),
                into: into.clone(),
                overwrite: false,
                wider_modes: false,
            },
        )
        .await
        else {
            return Err(anyhow!("restore succeeded with a missing scratch base"));
        };
        assert!(format!("{err:#}").contains(&escaped_path(&temp_dir)));
        assert!(!into.exists());
        assert!(!temp_dir.exists());
        Ok(())
    }

    #[tokio::test]
    async fn a_restore_can_use_a_scratch_base_it_cannot_list() -> Result<()> {
        if rustix::process::geteuid().is_root() {
            return Ok(());
        }
        let fx = backup(1)?;
        fx.put("file", b"restored")?;
        fx.run().await?;

        let temp_dir = fx.out("write-only-scratch-base");
        fs::create_dir(&temp_dir)?;
        let selection =
            select(&fx.cfg, "t", None, None)?.ok_or_else(|| anyhow!("no completed version"))?;
        let out = fx.out("output-from-unlistable-base");
        fs::set_permissions(&temp_dir, fs::Permissions::from_mode(0o300))?;
        let mut warnings = Vec::new();
        let existing =
            selection.existing_scratch(Some(&temp_dir), |warning| warnings.push(warning));
        let result = restore(
            selection,
            &fx.mnemonic,
            &RestoreOptions {
                temp_dir: Some(temp_dir.clone()),
                into: out.clone(),
                overwrite: false,
                wider_modes: false,
            },
        )
        .await;
        fs::set_permissions(&temp_dir, fs::Permissions::from_mode(0o700))?;

        assert_eq!(existing, [] as [PathBuf; 0]);
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        let report = result?;
        assert!(report.is_complete(), "{report:?}");
        assert_eq!(fs::read(fx.restored(&out, "file"))?, b"restored");
        assert_eq!(fs::read_dir(&temp_dir)?.count(), 0);
        Ok(())
    }

    #[tokio::test]
    async fn a_directory_only_restore_needs_no_temporary_directory() -> Result<()> {
        let fx = backup(1)?;
        fs::create_dir(fx.src.join("empty"))?;
        fx.run().await?;

        let out = fx.out("directory-only");
        let temp_dir = fx.out("missing-temporary-base");
        let selection =
            select(&fx.cfg, "t", None, None)?.ok_or_else(|| anyhow!("no completed version"))?;
        let mut warnings = Vec::new();
        assert_eq!(
            selection.existing_scratch(Some(&temp_dir), |warning| warnings.push(warning)),
            [] as [PathBuf; 0]
        );
        let [warning] = warnings.as_slice() else {
            return Err(anyhow!("expected a warning for the missing scratch base"));
        };
        assert!(
            warning.contains("Cannot list existing scratch"),
            "{warning}"
        );
        assert!(warning.contains(&escaped_path(&temp_dir)), "{warning}");
        let report = restore(
            selection,
            &fx.mnemonic,
            &RestoreOptions {
                temp_dir: Some(temp_dir.clone()),
                into: out.clone(),
                overwrite: false,
                wider_modes: false,
            },
        )
        .await?;
        assert!(report.is_complete(), "{report:?}");
        assert_eq!(report.selected, 0);
        assert!(fx.restored(&out, "empty").is_dir());
        assert!(!temp_dir.exists());

        fs::create_dir(&temp_dir)?;
        let stale = temp_dir.join(".backup-scratch-earlier");
        fs::create_dir(&stale)?;
        fs::write(stale.join("plan.sqlite"), b"left behind")?;
        let selection =
            select(&fx.cfg, "t", None, None)?.ok_or_else(|| anyhow!("no completed version"))?;
        assert_eq!(
            selection.existing_scratch(Some(&temp_dir), |_| {}),
            std::slice::from_ref(&stale)
        );
        let report = restore(
            selection,
            &fx.mnemonic,
            &RestoreOptions {
                temp_dir: Some(temp_dir.clone()),
                into: out,
                overwrite: true,
                wider_modes: false,
            },
        )
        .await?;
        assert!(report.is_complete(), "{report:?}");
        assert_eq!(fs::read_dir(&temp_dir)?.count(), 1);
        assert_eq!(fs::read(stale.join("plan.sqlite"))?, b"left behind");
        Ok(())
    }

    /// A restore gives back what was backed up as it was: empty directories,
    /// links (never followed, whatever they lead to), pipes, and the mode and
    /// the modification time of each, to the nanosecond, a read-only
    /// directory included (given its mode after what is in it is made).
    #[tokio::test]
    async fn a_restore_gives_back_entries_and_their_attributes() -> Result<()> {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let fx = backup(1)?;
        fx.put("run.sh", b"#!/bin/sh\n")?;
        fx.put("secret", b"only mine")?;
        fx.put("locked/inside.txt", b"in a read-only directory")?;
        fs::create_dir_all(fx.src.join("empty/and/deeper"))?;
        symlink("run.sh", fx.src.join("relative-link"))?;
        symlink("/nowhere/at/all", fx.src.join("dangling-link"))?;
        let fifo = fx.src.join("pipe");
        assert!(
            std::process::Command::new("mkfifo")
                .arg(&fifo)
                .status()?
                .success()
        );
        for (name, mode) in [
            ("run.sh", 0o755),
            ("secret", 0o600),
            ("pipe", 0o640),
            ("empty", 0o750),
            ("empty/and", 0o711),
            ("locked", 0o555),
        ] {
            fs::set_permissions(fx.src.join(name), fs::Permissions::from_mode(mode))?;
        }
        // Dated, deepest first: making an entry dates its directory.
        let names = [
            "locked/inside.txt",
            "locked",
            "empty/and/deeper",
            "empty/and",
            "empty",
            "run.sh",
            "secret",
            "relative-link",
            "dangling-link",
            "pipe",
        ];
        for (n, name) in names.iter().enumerate() {
            date(
                &fx.src.join(name),
                1_600_000_000 + i64::try_from(n)?,
                123_456_789,
            )?;
        }
        // A time past 2262, which nanoseconds alone do not hold, where the
        // filesystem keeps it.
        let late = 10_413_792_000;
        date(&fx.src.join("secret"), late, 5)?;
        date(&fx.src, 1_500_000_000, 1)?;
        fx.run().await?;

        let out = fx.out("out");
        let report = fx.restore_all(&out).await?;
        assert!(report.is_complete(), "{report:?}");
        assert_eq!((report.selected, report.restored), (3, 3));
        let pipes = usize::from(!cfg!(target_vendor = "apple"));
        // The source, `empty` and the two in it, `locked`, the two links, and
        // the pipe where pipes are made.
        assert_eq!(report.others_made, 7 + pipes);
        assert_eq!(report.left_out.len(), 1 - pipes);

        let restored = fx.restored(&out, "");
        let mut all: Vec<&str> = names.to_vec();
        all.push("");
        for name in all {
            if name == "pipe" && pipes == 0 {
                continue;
            }
            assert_eq!(
                look(&restored.join(name))?,
                look(&fx.src.join(name))?,
                "{name:?}"
            );
        }
        assert_eq!(look(&restored.join("relative-link"))?.0, "link to run.sh");
        assert_eq!(
            fs::read(restored.join("locked/inside.txt"))?,
            b"in a read-only directory"
        );
        assert_eq!(fs::read_dir(restored.join("empty/and/deeper"))?.count(), 0);

        // Without `--overwrite`, a directory that is there is used and takes
        // its attributes; a link with other bytes stays the link it was, and
        // is told.
        let again = fx.out("again");
        let there = fx.restored(&again, "empty");
        fs::create_dir_all(&there)?;
        fs::set_permissions(&there, fs::Permissions::from_mode(0o700))?;
        let link = fx.restored(&again, "relative-link");
        symlink("elsewhere", &link)?;
        let report = fx.restore_all(&again).await?;
        assert_eq!(report.existing, vec![fx.src.join("relative-link")]);
        assert_eq!(look(&there)?, look(&fx.src.join("empty"))?);
        assert_eq!(look(&link)?.0, "link to elsewhere");
        // With it, both are as they were backed up.
        let report = fx.restore(&again, None, None, true).await?;
        assert!(report.is_complete(), "{report:?}");
        assert_eq!(look(&there)?, look(&fx.src.join("empty"))?);
        assert_eq!(look(&link)?.0, "link to run.sh");
        // Their own: what the restorer is given back is its own.
        assert_eq!(report.not_owned, Vec::<(PathBuf, String)>::new());
        // Nothing is left of the directories that links and pipes were
        // made in.
        no_temporary_names(&[&restored, &fx.restored(&again, "")])?;

        for directory in [&restored, &fx.restored(&again, "")] {
            fs::set_permissions(directory.join("locked"), fs::Permissions::from_mode(0o755))?;
        }
        fs::set_permissions(fx.src.join("locked"), fs::Permissions::from_mode(0o755))?;
        Ok(())
    }

    /// A name that is no text is restored under its bytes, and selected by
    /// them. (Only Linux filesystems take such a name.)
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_name_that_is_not_text_is_restored_under_its_bytes() -> Result<()> {
        use std::os::unix::ffi::OsStringExt;

        let fx = backed_up(&[("a.txt", b"hello world")], 1).await?;
        let odd = fx.src.join(OsString::from_vec(b"caf\xe9".to_vec()));
        let below = fx.src.join(OsString::from_vec(b"d\xff".to_vec()));
        fs::write(&odd, b"not text")?;
        fs::create_dir(&below)?;
        fs::write(below.join("inner"), b"below a name that is no text")?;
        fx.run().await?;

        let out = fx.out("all");
        let report = fx.restore_all(&out).await?;
        assert!(report.is_complete(), "{report:?}");
        assert_eq!(report.restored, 3);
        assert_eq!(tree(&fx.restored(&out, ""))?, tree(&fx.src)?);

        // By the path of the file, and by the path of the directory.
        for (out, target, content) in [
            ("file", &odd, &b"not text"[..]),
            ("directory", &below, &b"below a name that is no text"[..]),
        ] {
            let out = fx.out(out);
            let report = fx
                .restore(&out, Some(target.as_os_str()), None, false)
                .await?;
            assert_eq!((report.selected, report.restored), (1, 1));
            let restored: Vec<Vec<u8>> = tree(&out)?.into_values().collect();
            assert_eq!(restored, vec![content.to_vec()]);
        }

        Ok(())
    }

    /// A path that a listing printed is given back as it was printed: a name
    /// that is no text with its bytes as `\xNN`, a backslash of a name
    /// doubled. A path typed with a backslash of a name still selects it; when
    /// both readings name something, nothing is chosen. (Only Linux
    /// filesystems take a name that is no text.)
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_path_is_given_back_as_a_listing_printed_it() -> Result<()> {
        use std::os::unix::ffi::{OsStrExt, OsStringExt};

        let fx = backed_up(&[("a\\b.txt", b"a backslash")], 1).await?;
        let below = fx.src.join(OsString::from_vec(b"d\xff".to_vec()));
        fs::create_dir(&below)?;
        fs::write(
            below.join(OsString::from_vec(b"caf\xe9".to_vec())),
            b"not text",
        )?;
        fs::write(below.join("line\nbreak"), b"a newline")?;
        // Two names that one spelling can be read as: `x\x41` as typed, and
        // the `xA` that its escape spells.
        fs::write(fx.src.join("x\\x41"), b"typed")?;
        fs::write(fx.src.join("xA"), b"spelled")?;
        fx.run().await?;

        let printed = |path: &Path| OsString::from(escaped_path(path));
        let selected = |target: &OsStr| -> Result<Vec<Vec<u8>>> {
            let selection = select(&fx.cfg, "t", Some(target), None)?
                .ok_or_else(|| anyhow!("no completed version"))?;
            let mut paths: Vec<Vec<u8>> = selection
                .files
                .iter()
                .map(|file| file.path.as_os_str().as_bytes().to_vec())
                .collect();
            paths.sort();
            Ok(paths)
        };
        let bytes = |path: &Path| path.as_os_str().as_bytes().to_vec();
        let odd = below.join(OsString::from_vec(b"caf\xe9".to_vec()));
        let broken = below.join("line\nbreak");

        // As a listing prints them: the file, and the directory.
        assert_eq!(selected(&printed(&odd))?, vec![bytes(&odd)]);
        let mut both = vec![bytes(&odd), bytes(&broken)];
        both.sort();
        assert_eq!(selected(&printed(&below))?, both);
        assert_eq!(selected(&printed(&broken))?, vec![bytes(&broken)]);
        // A backslash of a name, as typed and as printed.
        let backslash = fx.src.join("a\\b.txt");
        assert_eq!(selected(backslash.as_os_str())?, vec![bytes(&backslash)]);
        assert_eq!(selected(&printed(&backslash))?, vec![bytes(&backslash)]);
        // And by its bytes, as before.
        assert_eq!(selected(odd.as_os_str())?, vec![bytes(&odd)]);

        // One spelling, two entries: none is chosen, and both are shown.
        let typed = fx.src.join("x\\x41");
        let Err(err) = select(&fx.cfg, "t", Some(typed.as_os_str()), None) else {
            return Err(anyhow!("one of two entries was chosen"));
        };
        let told = err.to_string();
        assert!(told.contains("Two entries answer"), "{told}");
        assert!(told.contains(&escaped_path(&typed)), "{told}");
        assert!(told.contains(&escaped_path(&fx.src.join("xA"))), "{told}");
        assert!(told.contains("raw bytes"), "{told}");
        // The first as it is listed, the second by its bytes.
        assert_eq!(selected(&printed(&typed))?, vec![bytes(&typed)]);
        let spelled = fx.src.join("xA");
        assert_eq!(selected(spelled.as_os_str())?, vec![bytes(&spelled)]);

        // Three directories that two spellings each answer for: `t` and a tab,
        // `t\x09` and `t\\x09` as typed. The middle one is reached by its
        // bytes, read literally; each reading is the one asked for.
        for name in ["t\t", "t\\x09", "t\\\\x09"] {
            fs::create_dir(fx.src.join(name))?;
            fs::write(fx.src.join(name).join("in"), name)?;
        }
        fx.run().await?;
        let middle = fx.src.join("t\\x09");
        for spelling in [middle.clone(), PathBuf::from(printed(&middle))] {
            let Err(err) = select(&fx.cfg, "t", Some(spelling.as_os_str()), None) else {
                return Err(anyhow!("one of two entries was chosen"));
            };
            assert!(err.to_string().contains("--literal"), "{err:#}");
        }
        let literally = |target: &Path| -> Result<Vec<Vec<u8>>> {
            let selection = select_as(
                &fx.cfg,
                "t",
                Some(target.as_os_str()),
                None,
                Reading::Literal,
            )?
            .ok_or_else(|| anyhow!("no completed version"))?;
            Ok(selection
                .files
                .iter()
                .map(|file| file.path.as_os_str().as_bytes().to_vec())
                .collect())
        };
        assert_eq!(literally(&middle)?, vec![bytes(&middle.join("in"))]);
        let tab = fx.src.join("t\t");
        assert_eq!(literally(&tab)?, vec![bytes(&tab.join("in"))]);
        // Literal, a printed spelling is only its characters.
        assert!(literally(&fx.src.join("t\\x09\\x09")).is_err());

        // An escaped `/` is no `/`: it does not reach below a directory.
        let Err(err) = select(
            &fx.cfg,
            "t",
            Some(fx.src.join("d\\xFF\\x2Fline").as_os_str()),
            None,
        ) else {
            return Err(anyhow!("an escaped slash selected something"));
        };
        assert!(err.to_string().contains("is a `/`"), "{err:#}");

        // A malformed escape that names nothing as typed says what is wrong.
        let Err(err) = select(&fx.cfg, "t", Some(fx.src.join("caf\\x4").as_os_str()), None) else {
            return Err(anyhow!("a malformed escape selected something"));
        };
        assert!(err.to_string().contains("two hex digits"), "{err:#}");
        Ok(())
    }

    /// A file id is the file it names and no other: also in a version that has
    /// both a file and files below a directory of its name, which a scan that
    /// could not read everything leaves when a file became a directory.
    #[test]
    fn a_file_id_selects_that_file_alone() -> Result<()> {
        use crate::db::sqlite::{ScanRecord, ScannedFile};
        use x25519_dalek::PublicKey;

        let tmp = TempRoot::new()?;
        let catalog = SqliteCatalog::initialize(&tmp.path().join("t.db"))?;
        let public_key = PublicKey::from(&StaticSecret::from([7u8; 32]));
        catalog.save_public_key(&public_key)?;
        let scanned = |path, hash| -> Result<ScannedFile> {
            let file = ScannedFile::of(PathBuf::from(path), ContentId::named(hash));
            crate::engine::testing::record_test_contents(&catalog, std::slice::from_ref(&file))?;
            Ok(file)
        };
        let first = catalog.create_version()?;
        catalog.record_scan(
            &ScanRecord {
                version: first,
                scanned_files: &[scanned("/src/x", "h1")?, scanned("/src/y", "h2")?],
                others: &[],
                unread: &[],
                mounts: &[],
                let_go: &[],
                read_again: &[],
                admitted: None,
            },
            None,
        )?;
        // `x` is a directory now, and the scan could not read everything: the
        // file stays in the version next to what is below the directory.
        let second = catalog.create_version()?;
        catalog.record_scan(
            &ScanRecord {
                version: second,
                scanned_files: &[scanned("/src/x/child", "h3")?],
                others: &[],
                unread: &[crate::db::sqlite::UnreadRoot {
                    path: PathBuf::from("/src"),
                    subtree: true,
                    reason: "not read".to_string(),
                    reason_code: 0,
                    kind: crate::db::sqlite::UnreadKind::Other,
                }],
                mounts: &[],
                let_go: &[],
                read_again: &[],
                admitted: None,
            },
            None,
        )?;
        let id = catalog
            .view_entries(second, None)?
            .into_iter()
            .find(|entry| entry.path == Path::new("/src/x"))
            .map(|entry| entry.id)
            .ok_or_else(|| anyhow!("the file is not in the version"))?;
        drop(catalog);

        let paths = |target: &str| -> Result<Vec<PathBuf>> {
            let selection = select(tmp.path(), "t", Some(OsStr::new(target)), None)?
                .ok_or_else(|| anyhow!("no completed version"))?;
            Ok(selection.files.into_iter().map(|file| file.path).collect())
        };
        assert_eq!(paths(&id.to_string())?, vec![PathBuf::from("/src/x")]);
        // Its path is the file as well; the directory is reached by what is
        // below it, and everything by what is above.
        assert_eq!(paths("/src/x")?, vec![PathBuf::from("/src/x")]);
        assert_eq!(paths("/src/x/child")?, vec![PathBuf::from("/src/x/child")]);
        assert_eq!(paths("/src")?.len(), 3);

        Ok(())
    }

    /// A backup without a destination to read from restores nothing: each
    /// file is told, and nothing is made.
    #[tokio::test]
    async fn a_backup_without_a_destination_fails_each_file() -> Result<()> {
        let fx = backed_up(&[("a.txt", b"hello world"), ("sub/b.txt", b"second")], 0).await?;

        let out = fx.out("out");
        let report = fx.restore_all(&out).await?;

        assert!(!report.is_complete());
        assert_eq!((report.selected, report.restored), (2, 0));
        assert_eq!(
            report.failed,
            vec![
                (fx.src.join("a.txt"), NO_DESTINATION.to_string()),
                (fx.src.join("sub/b.txt"), NO_DESTINATION.to_string()),
            ]
        );
        // The directories need no destination, and are made.
        assert_eq!((report.others_selected, report.others_made), (2, 2));
        assert_eq!(tree(&fx.restored(&out, ""))?.len(), 0);
        assert!(fx.restored(&out, "sub").is_dir());

        // A file alone makes nothing.
        let alone = fx.out("alone");
        let target = fx.src.join("a.txt");
        let report = fx
            .restore(&alone, Some(target.as_os_str()), None, false)
            .await?;
        assert_eq!(report.failed.len(), 1);
        assert!(!alone.exists());

        Ok(())
    }

    /// A file with a name like that of a temporary file of a restore (one that
    /// a restore which was killed left, and that was backed up since) is
    /// restored like any other.
    #[tokio::test]
    async fn a_file_named_like_a_temporary_one_is_restored() -> Result<()> {
        let first = format!(".backup-restore.{:032x}.0.tmp", 7);
        let second = format!("sub/.backup-restore.{:032x}.1.tmp", u128::MAX);
        let fx = backed_up(
            &[
                (first.as_str(), b"left behind"),
                (second.as_str(), b"left behind as well"),
                ("sub/plain", b"plain"),
            ],
            1,
        )
        .await?;

        for (out, overwrite) in [("kept", false), ("replaced", true)] {
            let out = fx.out(out);
            let report = fx.restore(&out, None, None, overwrite).await?;
            assert!(report.is_complete(), "{report:?}");
            assert_eq!(tree(&fx.restored(&out, ""))?, tree(&fx.src)?);
        }

        Ok(())
    }

    /// An older version is restored as it was: a file with the content it had
    /// then, a file that was deleted since, and not a file that came later.
    #[tokio::test]
    async fn an_older_version_is_restored_as_it_was() -> Result<()> {
        let fx = backup(1)?;
        fx.put("changed", b"one")?;
        fx.put("deleted", b"gone later")?;
        fx.put("unchanged", b"same throughout")?;
        fx.run().await?;
        let first = fx.catalog()?.latest_version()?;
        fx.put("changed", b"two, and longer")?;
        fx.put("added", b"new")?;
        fs::remove_file(fx.src.join("deleted"))?;
        fx.run().await?;
        let second = fx.catalog()?.latest_version()?;
        assert_ne!(first, second);

        let old = fx.out("old");
        let report = fx.restore(&old, None, first, false).await?;
        assert!(report.is_complete(), "{report:?}");
        assert_eq!(report.version, first.unwrap_or_default());
        assert_eq!(
            tree(&fx.restored(&old, ""))?,
            BTreeMap::from([
                (PathBuf::from("changed"), b"one".to_vec()),
                (PathBuf::from("deleted"), b"gone later".to_vec()),
                (PathBuf::from("unchanged"), b"same throughout".to_vec()),
            ])
        );

        // The latest one, when no version is named.
        let new = fx.out("new");
        let report = fx.restore_all(&new).await?;
        assert!(report.is_complete(), "{report:?}");
        assert_eq!(report.version, second.unwrap_or_default());
        assert_eq!(tree(&fx.restored(&new, ""))?, tree(&fx.src)?);

        Ok(())
    }

    /// Files with the same content are stored once and restored each.
    #[tokio::test]
    async fn files_with_the_same_content_are_each_restored() -> Result<()> {
        let fx = backed_up(
            &[
                ("one", b"the same"),
                ("two", b"the same"),
                ("sub/three", b"the same"),
                ("other", b"different"),
            ],
            1,
        )
        .await?;
        // The three identical files share a content manifest and a chunk.
        let catalog = fx.catalog()?;
        assert_eq!(catalog.count_rows("Contents")?, 2);
        assert_eq!(catalog.count_rows("Chunks")?, 2);

        let out = fx.out("out");
        let report = fx.restore_all(&out).await?;
        assert!(report.is_complete(), "{report:?}");
        assert_eq!((report.restored, report.bytes), (4, 3 * 8 + 9));
        assert_eq!(tree(&fx.restored(&out, ""))?, tree(&fx.src)?);
        // Files of their own, not links to one.
        let inode = |name: &str| fs::metadata(fx.restored(&out, name)).map(|file| file.ino());
        assert_ne!(inode("one")?, inode("two")?);

        Ok(())
    }

    /// The names of one file in the source (hard links) are one file again
    /// when restored, also over what a restore before left; a file with the
    /// same content that was a file of its own stays one.
    #[tokio::test]
    async fn the_names_of_one_file_are_restored_as_one_file() -> Result<()> {
        use std::os::unix::fs::MetadataExt;

        let fx = backup(1)?;
        fx.put("one", b"linked")?;
        fx.put("apart", b"linked")?;
        fs::create_dir_all(fx.src.join("sub"))?;
        fs::hard_link(fx.src.join("one"), fx.src.join("sub/two"))?;
        fs::hard_link(fx.src.join("one"), fx.src.join("three"))?;
        fx.run().await?;

        let out = fx.out("out");
        let inode = |name: &str| fs::metadata(fx.restored(&out, name)).map(|file| file.ino());
        for overwrite in [false, true] {
            let report = fx.restore(&out, None, None, overwrite).await?;
            assert!(report.is_complete(), "{report:?}");
            assert_eq!(
                (report.restored, report.linked, report.bytes),
                (4, 2, 2 * 6)
            );
            assert_eq!(tree(&fx.restored(&out, ""))?, tree(&fx.src)?);
            assert_eq!(inode("one")?, inode("sub/two")?);
            assert_eq!(inode("one")?, inode("three")?);
            assert_ne!(inode("one")?, inode("apart")?);
            assert_eq!(fs::metadata(fx.restored(&out, "one"))?.nlink(), 3);
            no_temporary_names(&[&fx.restored(&out, ""), &fx.restored(&out, "sub")])?;
        }
        Ok(())
    }

    /// The rows of the names of one file stay as they are while the file
    /// keeps them; a name that leaves the file starts a row of its own, and
    /// one name left alone is no set.
    #[tokio::test]
    async fn the_names_of_one_file_keep_their_rows_while_they_are_one() -> Result<()> {
        // A file's name, entry and set of names.
        type Row = (Vec<u8>, i64, Option<i64>);

        let fx = backup(1)?;
        fx.put("one", b"linked")?;
        fx.put("apart", b"other")?;
        for name in ["two", "three"] {
            fs::hard_link(fx.src.join("one"), fx.src.join(name))?;
        }
        let rows = || -> Result<Vec<Row>> {
            let conn = rusqlite::Connection::open(fx.cfg.join("t.db"))?;
            let rows = conn
                .prepare(
                    "SELECT name, entry_id, link_group FROM Entries
                     WHERE is_active = 1 AND kind = 'file' ORDER BY name",
                )?
                .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            Ok(rows)
        };
        let group_of = |rows: &[Row], name: &str| {
            rows.iter()
                .find(|(row, ..)| row.as_slice() == name.as_bytes())
                .and_then(|(_, _, group)| *group)
        };

        fx.run().await?;
        let first = rows()?;
        let group = group_of(&first, "one");
        assert!(group.is_some());
        assert_eq!(group_of(&first, "two"), group);
        assert_eq!(group_of(&first, "three"), group);
        assert_eq!(group_of(&first, "apart"), None);

        fx.run().await?;
        assert_eq!(rows()?, first);

        // Two names are still one file: the same set, and their rows.
        fs::remove_file(fx.src.join("three"))?;
        fx.run().await?;
        let second = rows()?;
        assert_eq!(group_of(&second, "one"), group);
        assert_eq!(group_of(&second, "two"), group);
        assert_eq!(
            second
                .iter()
                .filter(|(name, ..)| name.as_slice() != b"three")
                .count(),
            3
        );
        assert!(
            first
                .iter()
                .all(|row| second.contains(row) || row.0 == b"three")
        );

        // One name alone is no set; the name that was given another file is
        // in a set with its new name, under the number it had (no other set
        // of the version claims it).
        fs::remove_file(fx.src.join("two"))?;
        fs::write(fx.src.join("two"), b"linked")?;
        fs::hard_link(fx.src.join("two"), fx.src.join("four"))?;
        fx.run().await?;
        let third = rows()?;
        assert_eq!(group_of(&third, "one"), None);
        let other = group_of(&third, "two");
        assert_eq!(other, group);
        assert_eq!(group_of(&third, "four"), other);
        Ok(())
    }

    /// Many sets of names of one content are each one file again: a set is
    /// restored after the other, each with its own file.
    #[tokio::test]
    async fn many_sets_of_one_content_are_each_one_file() -> Result<()> {
        use std::os::unix::fs::MetadataExt;

        let fx = backup(1)?;
        for index in 0..50 {
            fx.put(&format!("{index}/a"), b"")?;
            fs::hard_link(
                fx.src.join(format!("{index}/a")),
                fx.src.join(format!("{index}/b")),
            )?;
        }
        fx.run().await?;
        let out = fx.out("out");
        let report = fx.restore_all(&out).await?;
        assert!(report.is_complete(), "{report:?}");
        assert_eq!((report.restored, report.linked), (100, 50));
        let inode = |name: String| fs::metadata(fx.restored(&out, &name)).map(|file| file.ino());
        let mut files = std::collections::HashSet::new();
        for index in 0..50 {
            let a = inode(format!("{index}/a"))?;
            assert_eq!(a, inode(format!("{index}/b"))?);
            files.insert(a);
        }
        assert_eq!(files.len(), 50);
        Ok(())
    }

    /// A name that is carried, in a directory that cannot be read, is a name
    /// of the file it was last seen as: with it, the name read stays in its
    /// set, and its row as it is; another file read under the other names
    /// does not take the set's number.
    #[tokio::test]
    async fn a_carried_name_is_one_of_the_file_it_was_seen_as() -> Result<()> {
        use std::os::unix::fs::PermissionsExt;

        let fx = backup(1)?;
        fx.put("a", b"linked")?;
        fs::create_dir_all(fx.src.join("d"))?;
        fs::hard_link(fx.src.join("a"), fx.src.join("d/c"))?;
        fx.run().await?;
        let row = |name: &str| -> Result<(i64, Option<i64>)> {
            let conn = rusqlite::Connection::open(fx.cfg.join("t.db"))?;
            Ok(conn.query_row(
                "SELECT entry_id, link_group FROM Entries
                 WHERE name = ?1 AND is_active = 1",
                [name.as_bytes()],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )?)
        };
        let (a, group) = row("a")?;
        assert!(group.is_some());
        assert_eq!(row("c")?.1, group);
        // No mode keeps root out of a directory.
        if rustix::process::geteuid().is_root() {
            return Ok(());
        }

        let closed = |mode| fs::set_permissions(fx.src.join("d"), fs::Permissions::from_mode(mode));
        closed(0o000)?;
        let unread = fx.run().await;
        closed(0o755)?;
        unread?;
        assert_eq!(row("a")?, (a, group));

        // Another file under the names read: a set of its own.
        fs::remove_file(fx.src.join("a"))?;
        fx.put("a", b"another")?;
        fs::hard_link(fx.src.join("a"), fx.src.join("b"))?;
        closed(0o000)?;
        let unread = fx.run().await;
        closed(0o755)?;
        unread?;
        let other = row("a")?.1;
        assert!(other.is_some() && other != group, "{other:?}");
        assert_eq!(row("b")?.1, other);
        assert_eq!(row("c")?.1, group);
        Ok(())
    }

    /// A source of `/` is the directory restored into: one this restore
    /// makes takes the attributes of `/`; one that was there is left as it
    /// is, neither checked nor changed, with `--overwrite` too, and nothing
    /// is refused for it.
    #[tokio::test]
    async fn a_source_of_the_root_is_the_directory_restored_into() -> Result<()> {
        use std::os::unix::fs::PermissionsExt;

        let fx = backed_up(&[("f", b"content")], 1).await?;
        let version = fx
            .catalog()?
            .latest_version()?
            .ok_or_else(|| anyhow!("no version"))?;
        let conn = rusqlite::Connection::open(fx.cfg.join("t.db"))?;
        conn.execute("INSERT OR IGNORE INTO Paths (path) VALUES (x'2f')", [])?;
        conn.execute(
            "INSERT INTO Entries (path_id, name, kind, first_version, mode, uid, gid,
                                  mtime_sec, mtime_nsec, state)
             SELECT path_id, x'', 'dir', ?1, ?2, ?3, ?4, 1700000000, 0, 0
             FROM Paths WHERE path = x'2f'",
            rusqlite::params![
                version,
                0o751,
                rustix::process::getuid().as_raw(),
                rustix::process::getgid().as_raw()
            ],
        )?;
        drop(conn);
        let mode =
            |path: &Path| -> Result<u32> { Ok(fs::metadata(path)?.permissions().mode() & 0o7777) };

        let fresh = fx.out("fresh");
        let report = fx.restore_all(&fresh).await?;
        assert!(report.is_complete(), "{report:?}");
        assert_eq!(mode(&fresh)?, 0o751);

        for (name, before, overwrite) in [("open", 0o775, false), ("shared", 0o1777, true)] {
            let there = fx.out(name);
            fs::create_dir(&there)?;
            fs::set_permissions(&there, fs::Permissions::from_mode(before))?;
            let report = fx.restore(&there, None, None, overwrite).await?;
            assert!(report.is_complete(), "{name}: {report:?}");
            assert_eq!(mode(&there)?, before, "{name}");
            assert_eq!(fs::read(fx.restored(&there, "f"))?, b"content");
        }

        // One file alone, below `/` too.
        let alone = fx.out("alone");
        fs::create_dir(&alone)?;
        fs::set_permissions(&alone, fs::Permissions::from_mode(0o775))?;
        let target = fx.src.join("f");
        let report = fx
            .restore(&alone, Some(target.as_os_str()), None, false)
            .await?;
        assert!(report.is_complete(), "{report:?}");
        assert_eq!(mode(&alone)?, 0o775);
        Ok(())
    }

    /// A mnemonic that is not the backup's is refused before content is read
    /// and before anything is created.
    #[tokio::test]
    async fn a_wrong_mnemonic_fails_before_anything_is_read_or_written() -> Result<()> {
        let fx = backup(1)?;
        fx.put("a.txt", b"hello world")?;
        fx.run().await?;
        let other = Mnemonic::generate_in(Language::English, bip39::WordCount::Words12)?;
        // No copy can be read: an attempt would be another error.
        for dest in &fx.dests {
            fs::remove_dir_all(dest)?;
        }

        let out = fx.out("out");
        let selection =
            select(&fx.cfg, "t", None, None)?.ok_or_else(|| anyhow!("no completed version"))?;
        let options = RestoreOptions {
            temp_dir: None,
            into: out.clone(),
            overwrite: true,
            wider_modes: false,
        };
        let Err(err) = restore(selection, &other, &options).await else {
            return Err(anyhow!("restored with a mnemonic of another backup"));
        };

        assert!(err.to_string().contains("Incorrect mnemonic"), "{err:#}");
        assert!(!out.exists());
        assert!(!fx.tmp.path().join("dest0").exists());

        Ok(())
    }

    /// A chunk that was changed is refused and its file reported; the other
    /// files are restored, and nothing is written for the one that failed.
    #[tokio::test]
    async fn a_tampered_chunk_fails_its_file_and_no_other() -> Result<()> {
        let fx = backed_up(
            &[
                ("good", b"intact"),
                ("bad", b"tampered with"),
                ("sub/good", b"also intact"),
            ],
            1,
        )
        .await?;
        fx.damage(0, b"tampered with", 0)?;

        let out = fx.out("out");
        let report = fx.restore_all(&out).await?;

        assert!(!report.is_complete());
        assert_eq!((report.selected, report.restored), (3, 2));
        let failed: Vec<&Path> = report
            .failed
            .iter()
            .map(|(path, _)| path.as_path())
            .collect();
        assert_eq!(failed, vec![fx.src.join("bad")]);
        let reason = report.failed.first().map(|(_, reason)| reason.as_str());
        assert!(
            reason.is_some_and(|reason| reason.contains("dest0")),
            "{reason:?}"
        );
        assert_eq!(
            tree(&fx.restored(&out, ""))?,
            BTreeMap::from([
                (PathBuf::from("good"), b"intact".to_vec()),
                (PathBuf::from("sub/good"), b"also intact".to_vec()),
            ])
        );

        Ok(())
    }

    /// A file is chosen by its id or by its path, and a directory by its
    /// path: every file below it, by whole names.
    #[tokio::test]
    async fn a_file_or_a_directory_is_chosen_by_id_or_by_path() -> Result<()> {
        let fx = backed_up(
            &[
                ("a.txt", b"a"),
                ("sub/b.txt", b"b"),
                ("sub/deep/c.txt", b"c"),
                ("subway/d.txt", b"d"),
            ],
            1,
        )
        .await?;
        let version = fx.catalog()?.latest_version()?.unwrap_or_default();
        let id_of = |name: &str| -> Result<i64> {
            let path = fx.src.join(name);
            fx.catalog()?
                .view_entries(version, None)?
                .into_iter()
                .find(|entry| entry.path == path)
                .map(|entry| entry.id)
                .ok_or_else(|| anyhow!("no id for {name}"))
        };
        let names = |report: &RestoreReport, out: &Path| -> Result<Vec<PathBuf>> {
            assert!(report.is_complete(), "{report:?}");
            Ok(tree(&fx.restored(out, ""))?.into_keys().collect())
        };

        // By id, plain and with a `#`.
        let id = id_of("sub/b.txt")?;
        for (out, target) in [("id", id.to_string()), ("hash", format!("#{id}"))] {
            let out = fx.out(out);
            let report = fx
                .restore(&out, Some(OsStr::new(&target)), None, false)
                .await?;
            assert_eq!(names(&report, &out)?, vec![PathBuf::from("sub/b.txt")]);
        }

        // By the path of a file.
        let out = fx.out("file");
        let target = fx.src.join("sub/deep/c.txt");
        let report = fx
            .restore(&out, Some(target.as_os_str()), None, false)
            .await?;
        assert_eq!(names(&report, &out)?, vec![PathBuf::from("sub/deep/c.txt")]);

        // By the path of a directory: `sub`, and not `subway`.
        let out = fx.out("directory");
        let mut target = fx.src.join("sub").into_os_string();
        let report = fx.restore(&out, Some(&target), None, false).await?;
        assert_eq!(
            names(&report, &out)?,
            vec![PathBuf::from("sub/b.txt"), PathBuf::from("sub/deep/c.txt")]
        );
        // With a slash at its end as well.
        target.push("/");
        let out = fx.out("slash");
        let report = fx.restore(&out, Some(&target), None, false).await?;
        assert_eq!(report.restored, 2);

        // What names nothing is an error, and nothing is asked or made for it.
        let nothing = fx.src.join("su");
        for target in [OsStr::new("999999"), nothing.as_os_str(), OsStr::new("/")] {
            let selected = select(&fx.cfg, "t", Some(target), None);
            if target == "/" {
                // Everything is below the root: four files and the four
                // directories they are in.
                assert_eq!(selected?.map(|selection| selection.entry_count()), Some(8));
            } else {
                assert!(selected.is_err(), "{target:?}");
            }
        }
        assert!(select(&fx.cfg, "t", Some(OsStr::new("relative/path")), None).is_err());

        Ok(())
    }

    #[tokio::test]
    async fn issue_70_restore_meter_only_spans_regular_files() -> Result<()> {
        use anyhow::Context as _;
        for has_file in [false, true] {
            let fx = backup(1)?;
            std::os::unix::fs::symlink("file", fx.src.join("link"))?;
            if has_file {
                fx.put("file", b"regular file")?;
            }
            fx.run().await?;
            let selection = select(&fx.cfg, "t", None, None)?.context("missing version")?;
            let options = RestoreOptions {
                into: fx.out("before-settle"),
                temp_dir: None,
                overwrite: false,
                wider_modes: false,
            };
            let progress = Progress::default();
            let stop = stop::Stop::at(stop::Point::Settle);
            let mut restore = Box::pin(stop::STOP.scope(
                stop.clone(),
                restore_reporting(selection, &fx.mnemonic, &options, Some(&progress)),
            ));
            tokio::select! {
                () = stop.reached.notified() => {}
                result = &mut restore => anyhow::bail!("did not pause before settling: {result:?}"),
            }
            assert!(progress.snapshot().is_none());
            assert_eq!(progress.counting_snapshot().is_some(), has_file);
            assert!(!fx.restored(&options.into, "link").is_symlink());
        }
        Ok(())
    }

    #[tokio::test]
    async fn issue_70b_restore_counts_the_seed_before_placing_its_twin() -> Result<()> {
        use crate::engine::progress::Count;
        use anyhow::Context as _;
        let fx = backup(1)?;
        let data = b"same data, independent files";
        fx.put("a", data)?;
        fx.put("b", data)?;
        fx.run().await?;
        let selection = select(&fx.cfg, "t", None, None)?.context("missing version")?;
        let out = fx.out("one-twin");
        let options = RestoreOptions {
            into: out.clone(),
            temp_dir: None,
            overwrite: false,
            wider_modes: false,
        };
        let progress = Progress::default();
        let stop = stop::Stop::at(stop::Point::Placed(0));
        let mut restore = Box::pin(stop::STOP.scope(
            stop.clone(),
            restore_reporting(selection, &fx.mnemonic, &options, Some(&progress)),
        ));
        tokio::select! {
            () = stop.reached.notified() => {}
            result = &mut restore => anyhow::bail!("did not pause after the first name: {result:?}"),
        }
        assert_eq!(fs::read(fx.restored(&out, "a"))?, data);
        assert!(!fx.restored(&out, "b").exists());
        let sample = progress.snapshot().context("missing restore progress")?;
        assert_eq!(
            (sample.items, sample.bytes),
            (Some(2), Some(2 * data.len() as u64))
        );
        assert_eq!(
            sample.done,
            Count {
                items: 1,
                bytes: data.len() as u64
            }
        );
        Ok(())
    }

    #[tokio::test]
    async fn issue_70_restore_counts_each_name_once_after_fallback_and_when_resumed() -> Result<()>
    {
        use crate::engine::progress::Count;
        let fx = backup(2)?;
        let same = b"twins";
        fx.put("a", same)?;
        fx.put("b", same)?;
        fx.run().await?;
        fx.damage(0, same, 0)?;
        let options = RestoreOptions {
            temp_dir: None,
            into: fx.out("progress"),
            overwrite: false,
            wider_modes: false,
        };
        for expected_already in [0, 2] {
            if expected_already == 2 {
                // A second run must count the files even without a usable
                // pack: both names already contain the right data.
                fs::remove_file(fx.pack(1, same)?)?;
            }
            let selection =
                select(&fx.cfg, "t", None, None)?.ok_or_else(|| anyhow!("no version"))?;
            let progress = Progress::default();
            let report =
                restore_reporting(selection, &fx.mnemonic, &options, Some(&progress)).await?;
            assert!(report.is_complete(), "{report:?}");
            assert_eq!(report.already, expected_already);
            let sample = progress
                .counting_snapshot()
                .ok_or_else(|| anyhow!("missing restore progress"))?;
            assert_eq!((sample.items, sample.bytes), (Some(2), Some(10)));
            assert_eq!(
                sample.done,
                Count {
                    items: 2,
                    bytes: 10
                }
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn issue_70_restore_counts_a_missing_twin_given_the_content_in_place() -> Result<()> {
        use crate::engine::progress::Count;
        let fx = backup(1)?;
        let same = b"twins";
        fx.put("a", same)?;
        fx.put("b", same)?;
        fx.run().await?;
        let options = RestoreOptions {
            temp_dir: None,
            into: fx.out("twin"),
            overwrite: false,
            wider_modes: false,
        };
        let selected = || select(&fx.cfg, "t", None, None)?.ok_or_else(|| anyhow!("no version"));
        restore(selected()?, &fx.mnemonic, &options).await?;
        fs::remove_file(fx.restored(&options.into, "b"))?;
        let progress = Progress::default();
        let report =
            restore_reporting(selected()?, &fx.mnemonic, &options, Some(&progress)).await?;
        assert!(report.is_complete(), "{report:?}");
        assert_eq!(report.already, 1);
        let sample = progress
            .counting_snapshot()
            .ok_or_else(|| anyhow!("missing restore progress"))?;
        assert_eq!(
            sample.done,
            Count {
                items: 2,
                bytes: 10
            }
        );
        Ok(())
    }

    #[tokio::test]
    async fn issue_70_restore_counts_empty_and_linked_names_not_a_failed_peer() -> Result<()> {
        use std::os::unix::fs::MetadataExt;
        let fx = backup(1)?;
        let data = b"shared";
        fx.put("a", data)?;
        fs::hard_link(fx.src.join("a"), fx.src.join("b"))?;
        fx.put("empty", b"")?;
        fx.put("reject", data)?;
        fx.run().await?;

        let out = fx.out("mixed");
        fs::create_dir_all(fx.restored(&out, ""))?;
        fs::write(fx.restored(&out, "reject"), b"original")?;
        let options = RestoreOptions {
            into: out.clone(),
            temp_dir: None,
            overwrite: false,
            wider_modes: false,
        };
        let selection = select(&fx.cfg, "t", None, None)?.ok_or_else(|| anyhow!("no version"))?;
        let progress = Progress::default();
        let report = restore_reporting(selection, &fx.mnemonic, &options, Some(&progress)).await?;
        assert!(!report.is_complete());
        assert_eq!(fs::read(fx.restored(&out, "reject"))?, b"original");
        assert_eq!(
            fs::metadata(fx.restored(&out, "a"))?.ino(),
            fs::metadata(fx.restored(&out, "b"))?.ino()
        );
        assert_eq!(fs::metadata(fx.restored(&out, "empty"))?.len(), 0);
        let sample = progress
            .counting_snapshot()
            .ok_or_else(|| anyhow!("no restore counts"))?;
        let bytes = 2 * data.len() as u64;
        assert_eq!(
            (
                sample.done.items,
                sample.done.bytes,
                sample.items,
                sample.bytes
            ),
            (3, bytes, Some(4), Some(3 * data.len() as u64))
        );
        Ok(())
    }

    /// When the first destination has no blob, or one that was changed, the
    /// content comes from the next one that is recorded to hold it.
    #[tokio::test]
    async fn the_next_destination_gives_what_the_first_does_not() -> Result<()> {
        let fx = backed_up_in_separate_packs(
            &[("lost", b"lost at the first"), ("bad", b"bad at the first")],
            2,
        )
        .await?;
        fs::remove_file(fx.pack(0, b"lost at the first")?)?;
        fx.damage(0, b"bad at the first", 0)?;

        let out = fx.out("out");
        let report = fx.restore_all(&out).await?;

        assert!(report.is_complete(), "{report:?}");
        assert_eq!(report.unrecorded, 0);
        assert_eq!(tree(&fx.restored(&out, ""))?, tree(&fx.src)?);

        Ok(())
    }

    /// A version that no destination holds in full is restored when each of
    /// its blobs is somewhere: each content from a destination that has it.
    #[tokio::test]
    async fn a_version_is_restored_from_several_destinations() -> Result<()> {
        let fx = backed_up_in_separate_packs(
            &[
                ("first", b"only at the first"),
                ("second", b"only at the second"),
            ],
            2,
        )
        .await?;
        let ids = fx.destination_ids()?;
        let (Some(first), Some(second)) = (ids.first().copied(), ids.get(1).copied()) else {
            return Err(anyhow!("expected two destinations"));
        };
        for (index, dest, content) in [
            (1, second, &b"only at the first"[..]),
            (0, first, b"only at the second"),
        ] {
            let entry = packs::encoding(&fx, content, 0)?;
            fs::remove_file(packs::pack_path(&fx, index, &entry)?)?;
            fx.catalog()?.record_pack_lost(entry.pack, dest)?;
        }
        let version = fx.catalog()?.latest_version()?.unwrap_or_default();
        let held = fx.catalog()?.version_seals(version)?;
        assert!(held.iter().all(|seal| seal.held_at.is_none()), "{held:?}");

        let out = fx.out("out");
        let report = fx.restore_all(&out).await?;

        assert!(report.is_complete(), "{report:?}");
        assert_eq!(report.unrecorded, 0);
        assert_eq!(tree(&fx.restored(&out, ""))?, tree(&fx.src)?);

        Ok(())
    }

    /// A blob at a destination that is not recorded to hold it is used when
    /// no recorded copy gives the content, and is said to be: it is the content
    /// all the same. The records stay as they were.
    #[tokio::test]
    async fn a_copy_that_is_not_on_record_is_used_last() -> Result<()> {
        let fx = backed_up_in_separate_packs(&[("a.txt", b"hello world"), ("b.txt", b"second")], 2)
            .await?;
        let entry = packs::encoding(&fx, b"hello world", 0)?;
        let ids = fx.destination_ids()?;
        let first = *ids.first().ok_or_else(|| anyhow!("no destination"))?;
        // On record at the second destination only, where it is gone; the
        // first still has the blob.
        fx.catalog()?.record_pack_lost(entry.pack, first)?;
        fs::remove_file(packs::pack_path(&fx, 1, &entry)?)?;
        let records = fx.copy_records()?;

        let out = fx.out("out");
        let report = fx.restore_all(&out).await?;

        assert!(report.is_complete(), "{report:?}");
        assert_eq!(report.unrecorded, 1);
        assert_eq!(tree(&fx.restored(&out, ""))?, tree(&fx.src)?);
        assert_eq!(fx.copy_records()?, records);

        Ok(())
    }

    /// A file that is many frames long comes back as it was, to each of the
    /// places that have its content. A blob that is damaged far into it gives
    /// way to the next destination, and when no destination gives the
    /// content, nothing is left of what the damaged blobs gave before they
    /// failed: no file, whole or in part, and no temporary one.
    #[tokio::test]
    async fn a_long_file_is_restored_whole_or_not_at_all() -> Result<()> {
        use crate::storage::spool::SPOOL_MEMORY;
        use rand::Rng;

        let mut long = vec![0_u8; SPOOL_MEMORY + 300_000];
        rand::rng().fill_bytes(&mut long);
        let files: [(&str, &[u8]); 3] = [
            ("long.bin", &long),
            ("twin/of/long.bin", &long),
            ("short", b"hello world"),
        ];
        let fx = backed_up(&files, 2).await?;
        let expected = |names: &[&str]| -> BTreeMap<PathBuf, Vec<u8>> {
            files
                .iter()
                .filter(|(name, _)| names.contains(name))
                .map(|(name, content)| {
                    let source = fx.src.join(name);
                    let below = source.strip_prefix("/").unwrap_or(&source).to_path_buf();
                    (below, content.to_vec())
                })
                .collect()
        };
        let all = ["long.bin", "twin/of/long.bin", "short"];

        let out = fx.out("out");
        let report = fx.restore_all(&out).await?;
        assert!(report.is_complete(), "{report:?}");
        assert_eq!(report.bytes, u64::try_from(2 * long.len() + 11)?);
        assert_eq!(tree(&out)?, expected(&all));

        // Damaged after its beginning at the first destination: the second
        // gives it. A chunk is at most 4 MiB, so this content always has a
        // chunk 1 after chunk 0; a chunk 2 depends on where the cuts fall.
        fx.damage(0, &long, 1)?;
        let out = fx.out("from-the-second");
        let report = fx.restore_all(&out).await?;
        assert!(report.is_complete(), "{report:?}");
        assert_eq!(report.unrecorded, 0);
        assert_eq!(tree(&out)?, expected(&all));

        // Damaged at both: the files that have the content fail, and the
        // beginning that opened before the damage is nowhere.
        fx.damage(1, &long, 1)?;
        let out = fx.out("from-neither");
        let report = fx.restore_all(&out).await?;
        assert_eq!((report.selected, report.restored), (3, 1));
        assert_eq!(report.failed.len(), 2);
        for (_, reason) in &report.failed {
            assert!(reason.contains("encoding hash does not match"), "{reason}");
        }
        assert_eq!(tree(&out)?, expected(&["short"]));

        Ok(())
    }

    /// A copy is made of what the first file holds when it is copied, and
    /// counts only when that is still the content.
    #[test]
    fn a_copy_of_a_file_that_was_changed_is_refused() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let key = [3_u8; 32];
        let content = vec![5_u8; 3 * COPY_LEN + 17];
        let id = blake3_keyed_bytes(&content, &key);
        let len = u64::try_from(content.len())?;
        let from = dir.path().join("from");
        let copy = |held: &[u8]| -> Result<Result<Vec<u8>>> {
            fs::write(&from, held)?;
            let to = dir.path().join("to");
            let target = File::create(&to)?;
            let copied = copy_content(&File::open(&from)?, &target, len, &id, &key, |scan| {
                scan(0..len)
            });
            Ok(copied.and_then(|()| Ok(fs::read(&to)?)))
        };

        assert_eq!(copy(&content)??, content);

        let mut other = content.clone();
        if let Some(byte) = other.last_mut() {
            *byte ^= 1;
        }
        let (shorter, _) = content.split_at(content.len() - 1);
        let longer = [content.as_slice(), b"!"].concat();
        for changed in [other.as_slice(), shorter, longer.as_slice(), b""] {
            let Err(err) = copy(changed)? else {
                return Err(anyhow!("{} other bytes were taken", changed.len()));
            };
            assert!(format!("{err:#}").contains("was changed"), "{err:#}");
        }

        Ok(())
    }

    /// When no destination has a content, a later file with it that exists
    /// is told as existing, not as failed.
    #[tokio::test]
    async fn a_twin_that_exists_is_told_when_the_content_is_missing() -> Result<()> {
        let fx = backed_up(
            &[
                ("a.txt", b"twins"),
                ("b.txt", b"twins"),
                ("c/d/e.txt", b"twins"),
            ],
            1,
        )
        .await?;
        let out = fx.out("out");
        let existing = fx.restored(&out, "b.txt");
        fs::create_dir_all(existing.parent().ok_or_else(|| anyhow!("no parent"))?)?;
        fs::write(&existing, b"already here")?;
        fs::remove_file(fx.pack(0, b"twins")?)?;

        let report = fx.restore_all(&out).await?;

        assert_eq!(report.existing, vec![fx.src.join("b.txt")]);
        let failed: Vec<&PathBuf> = report.failed.iter().map(|(path, _)| path).collect();
        assert_eq!(
            failed,
            vec![&fx.src.join("a.txt"), &fx.src.join("c/d/e.txt")]
        );
        assert_eq!(fs::read(&existing)?, b"already here");
        assert!(!fx.restored(&out, "a.txt").exists());
        // Nothing was made for a file that could not be restored; its
        // directories are entries of their own.
        assert_eq!(fs::read_dir(fx.restored(&out, "c/d"))?.count(), 0);

        Ok(())
    }

    /// A file that exists is left alone before its content is fetched: it is
    /// reported as existing also when no destination has the content any more.
    #[tokio::test]
    async fn a_file_that_exists_needs_no_content() -> Result<()> {
        let fx = backup(1)?;
        let missing = b"from the backup";
        fx.put("a.txt", missing)?;
        fx.run().await?;
        fx.put("b.txt", b"second")?;
        fx.run().await?;
        let out = fx.out("out");
        let existing = fx.restored(&out, "a.txt");
        fs::create_dir_all(existing.parent().ok_or_else(|| anyhow!("no parent"))?)?;
        fs::write(&existing, b"already here")?;
        fs::remove_file(fx.pack(0, missing)?)?;

        let report = fx.restore_all(&out).await?;

        assert_eq!(report.existing, vec![fx.src.join("a.txt")]);
        assert_eq!(report.failed, Vec::new());
        assert_eq!(report.restored, 1);
        assert_eq!(fs::read(&existing)?, b"already here");

        Ok(())
    }

    /// What exists where a file is restored is left alone and the file is
    /// reported, unless `overwrite` is given.
    #[tokio::test]
    async fn an_existing_file_is_replaced_only_when_asked() -> Result<()> {
        let fx = backup(1)?;
        fx.put("a.txt", b"from the backup")?;
        fx.put("b.txt", b"second")?;
        fx.run().await?;
        let out = fx.out("out");
        let existing = fx.restored(&out, "a.txt");
        fs::create_dir_all(existing.parent().unwrap_or(&out))?;
        fs::write(&existing, b"mine")?;

        let report = fx.restore_all(&out).await?;
        assert!(!report.is_complete());
        assert_eq!((report.selected, report.restored), (2, 1));
        assert_eq!(report.existing, vec![fx.src.join("a.txt")]);
        assert_eq!(report.failed, Vec::new());
        assert_eq!(fs::read(&existing)?, b"mine");

        // Again: the file restored is in place, the other is still told.
        let report = fx.restore_all(&out).await?;
        assert_eq!(
            (report.restored, report.already, report.existing.len()),
            (1, 1, 1)
        );
        assert_eq!(report.existing, vec![fx.src.join("a.txt")]);

        let report = fx.restore(&out, None, None, true).await?;
        assert!(report.is_complete(), "{report:?}");
        assert_eq!(report.restored, 2);
        assert_eq!(fs::read(&existing)?, b"from the backup");

        Ok(())
    }

    /// A link below the directory restored into is not followed: the files
    /// that would go through it fail, and nothing is written where it leads.
    #[tokio::test]
    async fn nothing_is_written_through_a_link() -> Result<()> {
        let fx = backed_up(&[("a.txt", b"a"), ("sub/b.txt", b"b")], 1).await?;
        let out = fx.out("out");
        let outside = fx.out("outside");
        fs::create_dir_all(&outside)?;
        // The first name of every restored path leads outside.
        let first = fx
            .src
            .components()
            .nth(1)
            .ok_or_else(|| anyhow!("the source has no name"))?;
        fs::create_dir_all(&out)?;
        std::os::unix::fs::symlink(&outside, out.join(first))?;

        for overwrite in [false, true] {
            let report = fx.restore(&out, None, None, overwrite).await?;
            // Two files, and the two directories they are in.
            assert_eq!((report.restored, report.failed.len()), (0, 4));
            for (_, reason) in &report.failed {
                assert!(reason.contains("a link is not followed"), "{reason}");
            }
            assert_eq!(fs::read_dir(&outside)?.count(), 0);
        }

        Ok(())
    }

    /// A file that cannot be written does not keep a file with the same
    /// content from being restored.
    #[tokio::test]
    async fn one_of_two_files_with_one_content_can_fail() -> Result<()> {
        // The one that fails is between the two others.
        let fx = backed_up(
            &[
                ("a.txt", b"the same"),
                ("sub/b.txt", b"the same"),
                ("z.txt", b"the same"),
            ],
            1,
        )
        .await?;
        let out = fx.out("out");
        // A file where the directory `sub` has to be.
        let in_the_way = fx.restored(&out, "sub");
        fs::create_dir_all(in_the_way.parent().unwrap_or(&out))?;
        fs::write(&in_the_way, b"not a directory")?;

        let report = fx.restore_all(&out).await?;

        assert_eq!((report.selected, report.restored, report.bytes), (3, 2, 16));
        let failed: Vec<&Path> = report
            .failed
            .iter()
            .map(|(path, _)| path.as_path())
            .collect();
        // The directory `sub` fails as well, where the file is in its way,
        // and what is below it is not tried.
        assert_eq!(failed, vec![fx.src.join("sub"), fx.src.join("sub/b.txt")]);
        let below = report
            .failed
            .get(1)
            .map_or("", |(_, reason)| reason.as_str());
        assert!(
            below.contains("its directory") && below.contains("could not be made"),
            "{below}"
        );
        let unprepared = HashMap::from([(fx.src.join("sub"), "why".to_string())]);
        assert_eq!(
            below_one_of(&unprepared, &fx.src.join("sub/b.txt")).as_deref(),
            Some("why")
        );
        assert_eq!(below_one_of(&unprepared, &fx.src.join("subway")), None);

        Ok(())
    }

    /// When no destination gives a content, every file that has it is
    /// reported with what each destination answered, and the rest is restored.
    #[tokio::test]
    async fn a_content_that_no_destination_gives_fails_its_files() -> Result<()> {
        let fx = backed_up_in_separate_packs(
            &[("one", b"gone"), ("two", b"gone"), ("kept", b"still there")],
            2,
        )
        .await?;
        fs::remove_file(fx.pack(0, b"gone")?)?;
        fs::remove_file(fx.pack(1, b"gone")?)?;

        let out = fx.out("out");
        let report = fx.restore_all(&out).await?;

        assert_eq!((report.selected, report.restored), (3, 1));
        let failed: Vec<&Path> = report
            .failed
            .iter()
            .map(|(path, _)| path.as_path())
            .collect();
        assert_eq!(failed, vec![fx.src.join("one"), fx.src.join("two")]);
        for (_, reason) in &report.failed {
            assert!(
                reason.contains("dest0") && reason.contains("dest1"),
                "{reason}"
            );
        }
        assert_eq!(fs::read(fx.restored(&out, "kept"))?, b"still there");

        Ok(())
    }

    /// A content whose key cannot be unwrapped fails its files, and the others
    /// are restored.
    #[tokio::test]
    async fn a_key_that_cannot_be_unwrapped_fails_its_files() -> Result<()> {
        let fx = backed_up_in_separate_packs(&[("a.txt", b"hello world"), ("b.txt", b"second")], 1)
            .await?;
        let conn = rusqlite::Connection::open(fx.cfg.join("t.db"))?;
        conn.execute(
            "UPDATE KeyWraps SET wrapped = zeroblob(length(wrapped)) WHERE key_id = ?1",
            [packs::encoding(&fx, b"hello world", 0)?.key_id],
        )?;
        drop(conn);

        let out = fx.out("out");
        let report = fx.restore_all(&out).await?;

        assert_eq!((report.selected, report.restored), (2, 1));
        let reason = report.failed.first().map(|(_, reason)| reason.as_str());
        assert!(
            reason.is_some_and(|reason| reason.contains("cannot unwrap pack key")),
            "{reason:?}"
        );
        assert_eq!(fs::read(fx.restored(&out, "b.txt"))?, b"second");

        Ok(())
    }

    /// There is nothing to select before a run has completed; a version that
    /// was not completed is refused; and a version without files is restored
    /// by doing nothing.
    #[tokio::test]
    async fn only_a_completed_version_is_restored() -> Result<()> {
        let fx = backup(1)?;
        assert!(select(&fx.cfg, "t", None, None)?.is_none());
        assert!(select(&fx.cfg, "missing", None, None).is_err());

        // A version with no file in it.
        fx.run().await?;
        let version = fx.catalog()?.latest_version()?;
        assert!(version.is_some());
        assert!(select(&fx.cfg, "t", None, version.map(|version| version + 1)).is_err());
        let out = fx.out("out");
        let report = fx.restore_all(&out).await?;
        assert!(report.is_complete());
        assert_eq!((report.selected, report.restored), (0, 0));
        // Its directory, empty, is.
        assert_eq!((report.others_selected, report.others_made), (1, 1));
        assert_eq!(fs::read_dir(fx.restored(&out, ""))?.count(), 0);
        let source = select(&fx.cfg, "t", Some(fx.src.as_os_str()), None)?;
        assert_eq!(source.map(|selection| selection.entry_count()), Some(1));
        // A target is not in it.
        let elsewhere = fx.src.join("nothing");
        assert!(select(&fx.cfg, "t", Some(elsewhere.as_os_str()), None).is_err());

        // A version that a run began and did not complete is no version: the
        // files under its number would be those of the one before it.
        fx.put("a.txt", b"hello world")?;
        fx.run().await?;
        let completed = fx.catalog()?.latest_version()?;
        let begun = fx.catalog()?.create_version()?;
        let Err(err) = select(&fx.cfg, "t", None, Some(begun)).map(|_| ()) else {
            return Err(anyhow!("selected a version that was not completed"));
        };
        assert!(err.to_string().contains("has no version"), "{err:#}");
        let latest = select(&fx.cfg, "t", None, None)?.map(|selection| selection.version());
        assert_eq!(latest, completed);

        Ok(())
    }

    /// Nothing is restored into the directories of the backup itself: not
    /// when the directory given is one of them or inside one, and not a file
    /// whose path leads there from the directory given.
    #[tokio::test]
    async fn the_directories_of_the_backup_are_not_restored_into() -> Result<()> {
        let fx = backed_up(&[("a.txt", b"hello world")], 1).await?;
        let dest = fx.tmp.path().join("dest0");

        for into in [
            fx.cfg.clone(),
            fx.cfg.join("below"),
            dest.clone(),
            dest.join("ab").join("cd"),
        ] {
            let Err(err) = fx.restore_all(&into).await else {
                return Err(anyhow!("restored into {into:?}"));
            };
            assert!(err.to_string().contains("belongs to the backup"), "{err:#}");
        }
        assert!(!fx.cfg.join("below").exists());

        // Through a link to it as well.
        let link = fx.out("link");
        std::os::unix::fs::symlink(&fx.cfg, &link)?;
        assert!(fx.restore_all(&link).await.is_err());

        Ok(())
    }

    /// A file that would land inside a directory of the backup is refused,
    /// whatever the directory given: here files that were backed up from where
    /// destinations are now, restored to where they were. One of the two
    /// destinations is there, and one is not (a disk that is not mounted): no
    /// file is written into the first, and the second is not made.
    #[tokio::test]
    async fn a_file_is_not_restored_over_the_backup() -> Result<()> {
        let fx = backup(1)?;
        fx.put("there/note.txt", b"a note")?;
        fx.put("gone/note.txt", b"another note")?;
        fx.put("plain.txt", b"plain")?;
        fx.run().await?;
        // Two directories of the source become destinations after the run.
        let (there, gone) = (fx.src.join("there"), fx.src.join("gone"));
        let conn = rusqlite::Connection::open(fx.cfg.join("t.db"))?;
        for destination in [&there, &gone] {
            conn.execute(
                "INSERT INTO Destinations (kind, target, ident)
                 VALUES ('filesystem', ?1, randomblob(16))",
                [destination.to_string_lossy()],
            )?;
        }
        drop(conn);
        fs::remove_dir_all(&gone)?;
        fs::write(there.join("note.txt"), b"changed since")?;
        fs::remove_file(fx.src.join("plain.txt"))?;

        // To the original paths.
        let report = fx.restore(Path::new("/"), None, None, true).await?;

        assert_eq!((report.selected, report.restored), (3, 1));
        let failed: Vec<&Path> = report
            .failed
            .iter()
            .map(|(path, _)| path.as_path())
            .collect();
        // The two directories are refused with what is in them.
        assert_eq!(
            failed,
            vec![
                gone.as_path(),
                &gone.join("note.txt"),
                there.as_path(),
                &there.join("note.txt")
            ]
        );
        for (_, reason) in &report.failed {
            assert!(reason.contains("belongs to the backup"), "{reason}");
        }
        assert_eq!(fs::read(there.join("note.txt"))?, b"changed since");
        assert!(!gone.exists());
        assert_eq!(fs::read(fx.src.join("plain.txt"))?, b"plain");

        Ok(())
    }

    /// The directories of the backup are kept out of also where they do not
    /// exist: a file is not restored where a destination that is not there
    /// would be, and neither is the directory given below one.
    #[tokio::test]
    async fn a_destination_that_is_not_there_is_not_restored_into() -> Result<()> {
        let fx = backed_up(&[("a.txt", b"hello world")], 1).await?;
        let gone = fx.tmp.path().join("not-mounted");
        let conn = rusqlite::Connection::open(fx.cfg.join("t.db"))?;
        conn.execute(
            "INSERT INTO Destinations (kind, target, ident)
                 VALUES ('filesystem', ?1, randomblob(16))",
            [gone.to_string_lossy()],
        )?;
        drop(conn);

        for into in [gone.clone(), gone.join("below").join("it")] {
            let Err(err) = fx.restore_all(&into).await else {
                return Err(anyhow!("restored into {into:?}"));
            };
            assert!(err.to_string().contains("belongs to the backup"), "{err:#}");
        }
        assert!(!gone.exists());

        Ok(())
    }

    /// A destination that is reached through a link is kept out of at both
    /// ends: the link is not replaced by a file that was once where it is, and
    /// nothing is restored where it leads, also when that is not there.
    #[tokio::test]
    async fn a_destination_behind_a_link_is_kept_out_of() -> Result<()> {
        let fx = backup(1)?;
        fx.put("link-later", b"a file, once")?;
        fx.put("unmounted/store/note.txt", b"a note")?;
        fx.put("plain.txt", b"plain")?;
        fx.run().await?;

        // Where a file was, a link to a destination is now; and another
        // destination is a link to a directory that is not there.
        let store = fx.tmp.path().join("store");
        fs::create_dir(&store)?;
        let link = fx.src.join("link-later");
        fs::remove_file(&link)?;
        std::os::unix::fs::symlink(&store, &link)?;
        let unmounted = fx.src.join("unmounted");
        fs::remove_dir_all(&unmounted)?;
        let dangling = fx.tmp.path().join("dangling");
        std::os::unix::fs::symlink(unmounted.join("store"), &dangling)?;
        let conn = rusqlite::Connection::open(fx.cfg.join("t.db"))?;
        for destination in [&link, &dangling] {
            conn.execute(
                "INSERT INTO Destinations (kind, target, ident)
                 VALUES ('filesystem', ?1, randomblob(16))",
                [destination.to_string_lossy()],
            )?;
        }
        drop(conn);
        fs::remove_file(fx.src.join("plain.txt"))?;

        // To the original paths, replacing what is there.
        let report = fx.restore(Path::new("/"), None, None, true).await?;

        assert_eq!((report.selected, report.restored), (3, 1));
        let failed: Vec<&Path> = report
            .failed
            .iter()
            .map(|(path, _)| path.as_path())
            .collect();
        assert_eq!(
            failed,
            vec![
                link.as_path(),
                unmounted.join("store").as_path(),
                unmounted.join("store/note.txt").as_path()
            ]
        );
        for (_, reason) in &report.failed {
            assert!(reason.contains("belongs to the backup"), "{reason}");
        }
        assert!(fs::symlink_metadata(&link)?.is_symlink());
        assert_eq!(fs::read_dir(&store)?.count(), 0);
        // The directory `unmounted` is made again, and nothing in it.
        assert_eq!(fs::read_dir(&unmounted)?.count(), 0);
        assert_eq!(fs::read(fx.src.join("plain.txt"))?, b"plain");

        // And not as the directory given.
        for into in [
            link.clone(),
            dangling.clone(),
            unmounted.join("store").join("x"),
        ] {
            let Err(err) = fx.restore_all(&into).await else {
                return Err(anyhow!("restored into {into:?}"));
            };
            assert!(err.to_string().contains("belongs to the backup"), "{err:#}");
        }
        assert!(!unmounted.join("store").exists());

        Ok(())
    }

    /// A catalog that the configuration reaches through a link is kept as it
    /// is, where it really is, with what SQLite keeps next to it: a file that
    /// was once there does not take its place, nor one whose name another
    /// volume may take for the name of one of them (here, one this volume
    /// keeps apart: another case where it tells case apart, a character it
    /// does not see where it does not).
    #[tokio::test]
    async fn a_catalog_behind_a_link_is_not_replaced() -> Result<()> {
        let fx = backup(1)?;
        let alike = fx.name_kept_apart_from("t.db-journal")?;
        fx.put("catalogs/t.db", b"a file, once")?;
        fx.put("catalogs/t.db-wal", b"another, once")?;
        fx.put(
            "catalogs/t.read",
            b"a file that is the lock of its readers now",
        )?;
        fx.put(&format!("catalogs/{alike}"), b"a journal, once")?;
        fx.put("plain.txt", b"plain")?;
        fx.run().await?;

        // The catalog moves to where those files were, and the configuration
        // has a link to it.
        let moved = fx.src.join("catalogs").join("t.db");
        {
            let conn = rusqlite::Connection::open(fx.cfg.join("t.db"))?;
            conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()))?;
        }
        fs::remove_file(fx.src.join("catalogs").join("t.db-wal"))?;
        fs::rename(fx.cfg.join("t.db"), &moved)?;
        for sidecar in ["t.db-wal", "t.db-shm"] {
            match fs::remove_file(fx.cfg.join(sidecar)) {
                Ok(()) => {}
                Err(err) if err.kind() == ErrorKind::NotFound => {}
                Err(err) => return Err(err.into()),
            }
        }
        std::os::unix::fs::symlink(&moved, fx.cfg.join("t.db"))?;
        fs::remove_file(fx.src.join("plain.txt"))?;
        let journal = fx.src.join("catalogs").join(&alike);
        fs::write(&journal, b"as it is now")?;
        let catalog = fs::metadata(&moved)?.ino();
        // Readers of the catalog share the lock beside the file itself.
        let lock = fx.src.join("catalogs/t.read");
        let readers = fs::metadata(&lock)?.ino();

        // To the original paths, replacing what is there.
        let report = fx.restore(Path::new("/"), None, None, true).await?;

        assert_eq!((report.selected, report.restored), (5, 1));
        let mut failed: Vec<&Path> = report
            .failed
            .iter()
            .map(|(path, _)| path.as_path())
            .collect();
        failed.sort();
        let log = fx.src.join("catalogs/t.db-wal");
        let mut expected = vec![
            journal.as_path(),
            moved.as_path(),
            log.as_path(),
            lock.as_path(),
        ];
        expected.sort();
        assert_eq!(failed, expected);
        for (path, reason) in &report.failed {
            let why = if *path == journal {
                "the catalog of the backup needs"
            } else {
                "belongs to the backup"
            };
            assert!(reason.contains(why), "{reason}");
        }
        assert_eq!(fs::read(&journal)?, b"as it is now");
        // Still the catalog, where it was, and still what the link leads to.
        assert_eq!(fs::metadata(&moved)?.ino(), catalog);
        assert_eq!(fs::metadata(&lock)?.ino(), readers);
        assert!(fs::symlink_metadata(fx.cfg.join("t.db"))?.is_symlink());
        assert!(fx.catalog()?.latest_version()?.is_some());
        assert_eq!(fs::read(fx.src.join("plain.txt"))?, b"plain");

        Ok(())
    }

    /// A directory of the backup is known under another spelling of its name,
    /// where the filesystem takes the two for one name (as the usual volume of
    /// macOS does). Where it does not, the other spelling is another
    /// directory, and is restored into.
    #[tokio::test]
    async fn a_directory_of_the_backup_is_known_under_another_spelling() -> Result<()> {
        let fx = backed_up(&[("a.txt", b"hello world")], 1).await?;
        let spelled = fx.tmp.path().join("CFG");
        let one_name = fs::metadata(&spelled).is_ok();

        let restored = fx.restore_all(&spelled.join("out")).await;

        if one_name {
            let Err(err) = restored else {
                return Err(anyhow!("restored into the configuration directory"));
            };
            assert!(err.to_string().contains("belongs to the backup"), "{err:#}");
            assert!(!fx.cfg.join("out").exists());
        } else {
            assert!(restored?.is_complete());
            assert!(spelled.join("out").is_dir());
        }

        Ok(())
    }

    #[test]
    fn a_path_is_followed_link_by_link() -> Result<()> {
        let tmp = TempRoot::new()?;
        let base = tmp.path();
        let real = base.join("real");
        fs::create_dir_all(real.join("inner"))?;
        let way = |reached: PathBuf, links: &[PathBuf]| Way {
            reached,
            links: links.to_vec(),
        };

        // What has no link is itself, there or not.
        assert_eq!(follow(&real)?, way(real.clone(), &[]));
        assert_eq!(
            follow(&real.join("not").join("yet"))?,
            way(real.join("not").join("yet"), &[])
        );
        assert_eq!(follow(Path::new("/"))?, way(PathBuf::from("/"), &[]));
        assert_eq!(
            follow(&real.join("inner").join("..").join("x"))?,
            way(real.join("x"), &[])
        );
        // Below a file there is nothing, and so no link.
        fs::write(real.join("file"), b"x")?;
        assert_eq!(
            follow(&real.join("file").join("below"))?,
            way(real.join("file").join("below"), &[])
        );

        // A link at the end, in the middle, and one that leads to another.
        let link = base.join("link");
        std::os::unix::fs::symlink(&real, &link)?;
        assert_eq!(
            follow(&link)?,
            way(real.clone(), std::slice::from_ref(&link))
        );
        assert_eq!(
            follow(&link.join("not").join("yet"))?,
            way(real.join("not").join("yet"), std::slice::from_ref(&link))
        );
        let relative = real.join("inner").join("up");
        std::os::unix::fs::symlink("../../link/inner", &relative)?;
        assert_eq!(
            follow(&relative.join("x"))?,
            way(
                real.join("inner").join("x"),
                &[relative.clone(), link.clone()]
            )
        );

        // A link to what is not there says where that would be.
        let dangling = base.join("dangling");
        std::os::unix::fs::symlink(base.join("not-mounted").join("store"), &dangling)?;
        assert_eq!(
            follow(&dangling.join("ab"))?,
            way(
                base.join("not-mounted").join("store").join("ab"),
                std::slice::from_ref(&dangling)
            )
        );

        // Links that lead to each other lead nowhere.
        let (one, other) = (base.join("one"), base.join("other"));
        std::os::unix::fs::symlink(&other, &one)?;
        std::os::unix::fs::symlink(&one, &other)?;
        assert!(follow(&one).is_err());

        Ok(())
    }
}
