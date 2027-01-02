//! Restore: write files of a version back from the destinations.
//!
//! A restore reads: it shares the reader lock while it has the catalog open,
//! and records nothing, in the catalog or at a destination. What it writes is
//! under the directory it is given.
//!
//! The work is in two parts, so that nothing is asked of the user for a
//! restore that cannot begin: [`select`] finds the version and the files, and
//! [`restore`] takes the recovery words and writes them. The words must be
//! those of an active recipient of the catalog, checked before any content is
//! fetched or anything is created. Each pack key is opened through the
//! session wrap of that recipient.
//!
//! Restore plans reads by pack, trying recorded copies first. It checks each encoding and the keyed digest of the staged
//! file before publishing it. Other names with the same content are copied
//! from a restored file and checked again before publishing.

mod durability;
mod existing;
mod flags;
mod metadata;
mod output;
mod packs;
pub(super) use packs::{PackKeys, Sealed};
mod plan;
mod planned;
mod stream;
pub(crate) use stream::restore_to_writer;
#[cfg(test)]
mod stop;

use crate::{
    db::sqlite::{
        Destination, DestinationSeal, RestoreAttributes, RestoreEntry, ScannedEntry, SqliteCatalog,
        contents::ContentLoss,
    },
    engine::{format1::ReadCredential, recipients::Unlocked, seal::SealKeys},
    engine::{
        progress::{Phase, Progress},
        recover::ReadBackup,
        view::{Reading, parse_target},
    },
    format1::{hpke::BackupKeys, tree::Root, words::Words},
    storage::{DestinationKind, Namespace, Store},
    utils::{
        format::escaped_path,
        hash::ContentId,
        stat::{Attributes, Special},
    },
};
use anyhow::{Context as _, Result, anyhow};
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
    sync::{Arc, Mutex, PoisonError},
};
use zeroize::Zeroizing;

/// What a restore reads with: the words of one recipient, the keys of the
/// backup they unlock, the credential that opens a catalog at a destination,
/// and the recipient row whose session wraps the words open.
#[derive(Clone, Copy)]
pub(crate) struct Reader<'a> {
    pub root: &'a Root,
    pub keys: &'a BackupKeys,
    pub credential: ReadCredential<'a>,
    pub recipient: i64,
}

/// The reader of the words a local restore was given.
pub(super) fn reader_of(unlocked: &Unlocked) -> Reader<'_> {
    Reader {
        root: &unlocked.root,
        keys: unlocked.backup_keys(),
        credential: unlocked.credential(),
        recipient: unlocked.recipient,
    }
}

/// The files of a version that a restore is to write: found before the
/// recovery words are asked for.
pub struct Selection {
    exact_file: bool,
    catalog: SqliteCatalog,
    config_dir: PathBuf,
    name: String,
    version: i64,
    system: crate::utils::file_flags::System,
    files: Vec<RestoreEntry>,
    /// The directories, links, pipes, sockets and devices, by path.
    others: Vec<ScannedEntry>,
    /// The directories of the backup above the path selected: made, or
    /// checked, with what is selected, and only then.
    above: Vec<ScannedEntry>,
    directory_attributes: HashMap<PathBuf, RestoreAttributes>,
    attribute_hashes: HashMap<i64, [u8; 32]>,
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
    version: impl Into<crate::db::sqlite::history::VersionRequest>,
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
    version: impl Into<crate::db::sqlite::history::VersionRequest>,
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
        system: snapshot.system,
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
    /// to be the content on record. Their bodies are read locally. Comparing
    /// their attributes can fetch stored values. They were left as they are.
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
    /// Paths whose stored attribute set could not be loaded.
    pub unread_attribute_sets: Vec<PathBuf>,
    /// Every unavailable or unapplied stored attribute, with its path, type and raw name.
    pub unread_attribute_values: Vec<(PathBuf, u8, Vec<u8>, AttributeFailure)>,
    /// Failed paths for which every missing chunk was an accepted loss.
    pub files_with_accepted_loss: usize,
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

/// Why a stored attribute value could not be restored.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AttributeFailure {
    Missing,
    AcceptedLoss,
    AcceptedLossAndMissing,
    Unapplied,
    InlineUnapplied,
}

impl RestoreReport {
    pub(crate) fn has_unread_attributes(&self) -> bool {
        !self.unread_attribute_sets.is_empty() || self.unread_attribute_count() != 0
    }

    pub(crate) fn unread_attribute_count(&self) -> usize {
        self.unread_attribute_values
            .iter()
            .filter(|(_, _, _, failure)| *failure != AttributeFailure::InlineUnapplied)
            .count()
    }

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
        self.existing.is_empty()
            && self.failed.is_empty()
            && self.left_behind.is_empty()
            && !self.has_unread_attributes()
    }
}

/// A destination that content can be read from.
struct Source {
    id: i64,
    name: String,
    store: Store,
}

#[derive(Default)]
struct SourceHealth {
    /// Down sources and whether they have had their ordinary retries since answering.
    down: Mutex<HashMap<i64, bool>>,
}

impl SourceHealth {
    fn down(&self) -> HashSet<i64> {
        self.down
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .keys()
            .copied()
            .collect()
    }

    fn mark_down(&self, id: i64) {
        self.down
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .entry(id)
            .or_insert(false);
    }

    fn answered(&self, id: i64) {
        self.down
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&id);
    }

    fn take_patient_round(&self, id: i64) -> bool {
        self.down
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get_mut(&id)
            .is_some_and(|tried| !std::mem::replace(tried, true))
    }
}

/// What restoring a content needs.
struct Context<'a> {
    catalog: Mutex<SqliteCatalog>,
    metadata_catalog: SqliteCatalog,
    metadata_keys: packs::PackKeys,
    advance: tokio::sync::Mutex<planned::Advance>,
    reader_generation: u64,
    source_destinations: Vec<crate::db::sqlite::Destination>,
    directory_attributes: HashMap<PathBuf, RestoreAttributes>,
    attribute_hashes: HashMap<i64, [u8; 32]>,
    notices: metadata::Notices,
    source_health: SourceHealth,
    directory_scratch: stream::SharedAttributeScratch,
    /// The words of an active recipient and the backup keys they unlock.
    reader: Reader<'a>,
    temp_dir: super::ownership::ReaderBase,
    /// The keys that name chunks and contents.
    naming_key: Arc<SealKeys>,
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

struct MetadataReplacement {
    image: crate::engine::recover::ReaderImage,
    bindings: Vec<(i64, i64)>,
    keys: packs::PackKeys,
}

impl Context<'_> {
    async fn metadata(
        &self,
        path: &Path,
        record: RestoreAttributes,
        attrs: &Attributes,
    ) -> Result<metadata::Metadata> {
        self.load_metadata(path, record, attrs, None, None).await
    }

    async fn existing_metadata(
        &self,
        entry: &RestoreEntry,
        file: &std::fs::File,
    ) -> Result<metadata::Metadata> {
        self.load_metadata(
            &entry.path,
            entry.extended,
            &entry.attributes,
            None,
            Some(file),
        )
        .await
    }

    async fn load_metadata(
        &self,
        path: &Path,
        record: RestoreAttributes,
        attrs: &Attributes,
        scratch: Option<&stream::SharedAttributeScratch>,
        existing: Option<&std::fs::File>,
    ) -> Result<metadata::Metadata> {
        let hash = record
            .id
            .and_then(|id| self.attribute_hashes.get(&id))
            .copied();
        let reader = stream::ChunkReader {
            catalog: &self.metadata_catalog,
            key_material: (self.reader, &self.naming_key),
            sources: self.sources,
            unread: &[],
            keys: &self.metadata_keys,
            bindings: None,
            scratch: Some((&self.temp_dir, scratch)),
            health: &self.source_health,
            existing,
        };
        let load = metadata::Metadata::load(record, &reader, Some(self), hash, attrs.mode);
        let metadata = Box::pin(load).await?;
        self.notices.note_unread(path, &metadata);
        Ok(metadata)
    }

    async fn directory_metadata(&self, directory: &ScannedEntry) -> Result<metadata::Metadata> {
        self.load_metadata(
            &directory.path,
            self.directory_attributes
                .get(&directory.path)
                .copied()
                .unwrap_or_default(),
            &directory.attributes,
            Some(&self.directory_scratch),
            None,
        )
        .await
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
    accepted_paths: usize,
}

impl RestoreReport {
    /// Tell the entry at `path`, in place, by what it was `given` of its
    /// attributes.
    fn tally(&mut self, path: &Path, given: Given, recorded: &Attributes) {
        tally(&mut self.not_owned, &mut self.wider, path, given, recorded);
    }
}

impl ContentOutcome {
    fn unplaced(&self) -> usize {
        self.failed.len() + self.existing.len()
    }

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
/// Returns an error, before anything is fetched or created, if the words
/// are not those of an active recipient of the backup; and if the catalog
/// cannot be read, no destination can be read from, or the directory to
/// restore into cannot be used.
pub async fn restore(
    selection: Selection,
    words: Words,
    options: &RestoreOptions,
) -> Result<RestoreReport> {
    restore_reporting(selection, words, options, None).await
}

pub(crate) async fn restore_reporting(
    selection: Selection,
    words: Words,
    options: &RestoreOptions,
    progress: Option<&Progress>,
) -> Result<RestoreReport> {
    let unlocked = crate::engine::recipients::unlock(&selection.catalog, words, &selection.name)?;
    restore_selected(selection, reader_of(&unlocked), None, options, progress).await
}

pub(crate) async fn restore_from_publication(
    backup: &ReadBackup,
    selection: Selection,
    options: &RestoreOptions,
    progress: Option<&Progress>,
) -> Result<RestoreReport> {
    restore_selected(selection, backup.reader(), Some(backup), options, progress).await
}

async fn restore_selected(
    selection: Selection,
    reader: Reader<'_>,
    publication: Option<&ReadBackup>,
    options: &RestoreOptions,
    progress: Option<&Progress>,
) -> Result<RestoreReport> {
    let Selection {
        catalog,
        config_dir,
        name,
        version,
        system,
        mut files,
        mut others,
        above,
        directory_attributes,
        attribute_hashes,
        ..
    } = selection;

    // Each hard-link set can hold a file and directory open on each volume.
    crate::engine::walk::raise_descriptor_limit();

    let naming_key = SealKeys::new(reader.keys)?;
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

    let (sources, unread) = restore_sources(&catalog, publication)?;
    report.unread = unread;
    let destinations = catalog.destinations()?;
    if sources.is_empty() {
        keep_files_without_pack_reads(&catalog, &mut files, &mut report);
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
        system,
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
        metadata_keys: packs::PackKeys::new(reader.recipient),
        advance: tokio::sync::Mutex::default(),
        reader_generation: catalog.restore_generation()?,
        source_destinations: destinations,
        catalog: Mutex::new(catalog),
        directory_attributes,
        attribute_hashes,
        notices: metadata::Notices::default(),
        source_health: SourceHealth::default(),
        directory_scratch: stream::SharedAttributeScratch::default(),
        reader,
        temp_dir,
        naming_key,
        sources: &sources,
        fixed_publication: publication.is_some(),
        keys: packs::PackKeys::new(reader.recipient),
        output,
        root: &root,
        kept_out: &kept_out,
        owner: rustix::process::geteuid().is_root(),
        progress,
    };
    restore_selection(&context, files, others, &above_paths, scratch, &mut report).await?;
    Ok(finish_report(&context, report))
}

fn finish_report(context: &Context<'_>, mut report: RestoreReport) -> RestoreReport {
    report.metadata_warnings = context.notices.warnings();
    report
        .metadata_warnings
        .extend(context.output.flags.warnings());
    context.notices.report_unread(&mut report);
    report.sort_paths();
    report
}

fn keep_files_without_pack_reads(
    catalog: &SqliteCatalog,
    files: &mut Vec<RestoreEntry>,
    report: &mut RestoreReport,
) {
    // Empty bodies and other entries need no packs. Keep them in the
    // selection so restore can write them and report missing attributes.
    let mut losses = HashMap::new();
    files.retain(|file| {
        if file.hash == ContentId::Empty {
            return true;
        }
        let loss = losses.entry(file.hash).or_insert_with(|| {
            catalog.content_loss(&file.hash).unwrap_or_else(|error| {
                tracing::warn!(%error, "Could not check for accepted loss");
                ContentLoss::Unaccepted
            })
        });
        let reason = match loss {
            ContentLoss::Accepted => {
                report.files_with_accepted_loss += 1;
                format!("{NO_DESTINATION} (accepted loss)")
            }
            ContentLoss::Mixed => {
                format!("{NO_DESTINATION} (accepted loss and newly missing data)")
            }
            ContentLoss::Unaccepted => NO_DESTINATION.to_owned(),
        };
        report.failed.push((file.path.clone(), reason));
        false
    });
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
    #[cfg(test)]
    if let Ok(result) = tests::BEFORE_SETTLE.try_with(|resume| resume()) {
        result?;
    }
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
    settle_directories(
        context,
        made,
        restored.is_ok() && scratch_sync.is_ok(),
        report,
    )
    .await;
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

fn restore_sources(
    catalog: &SqliteCatalog,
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
        &Namespace::format1(&catalog.backup_id()?),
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
        let mut metadata_failure = None;
        let made = match directory_names_of(&directory.path)
            .and_then(|names| checked_place(context, names))
        {
            Ok(names) => {
                let (output, attributes) = (context.output.clone(), directory.attributes);
                let next = above.get(&directory.path).cloned();
                let selected = next.is_none();
                let metadata = match context.directory_metadata(directory).await {
                    Ok(metadata) => Some(metadata),
                    Err(err) => {
                        metadata_failure = Some(format!("{err:#}"));
                        None
                    }
                };
                let prepared = tokio::task::spawn_blocking(move || {
                    output.prepare_directory(
                        &names,
                        &attributes,
                        next.as_deref(),
                        metadata.as_ref(),
                    )
                })
                .await;
                match prepared {
                    Ok(Ok((inode, Found::Existing { wider, opened }))) if !selected => {
                        if let Some(reason) = metadata_failure {
                            report.failed.push((directory.path.clone(), reason));
                        }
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
            Ok(inode) => match metadata_failure {
                Some(reason) => report.failed.push((directory.path.clone(), reason)),
                None => prepared.push((directory, inode)),
            },
            Err(reason) => {
                unprepared.insert(
                    directory.path.clone(),
                    format!(
                        "its directory {} could not be made: {reason}",
                        escaped_path(&directory.path)
                    ),
                );
                let reason = match metadata_failure {
                    Some(failure) => {
                        format!("{failure} (and the directory could not be prepared: {reason})")
                    }
                    None => reason,
                };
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
            context
                .output
                .flags
                .withheld(&special.path, special.attributes.flags);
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
    files_tried: bool,
    report: &mut RestoreReport,
) {
    let Directories {
        prepared, opened, ..
    } = made;
    // Prepare the anonymous scratch file before final directory timestamps
    // are applied, even when an earlier metadata read could not use it.
    if prepared.iter().any(|(directory, _)| {
        context
            .directory_attributes
            .get(&directory.path)
            .is_some_and(|record| record.id.is_some())
    }) {
        let _ = context.directory_scratch.prepare(&context.temp_dir);
    }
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
        let metadata = match context.directory_metadata(directory).await {
            Ok(metadata) => metadata,
            Err(err) => {
                let private = tokio::task::spawn_blocking(move || {
                    output.keep_directory_private(&names, made)
                })
                .await
                .map_err(anyhow::Error::from)
                .and_then(std::convert::identity);
                let reason = match private {
                    Ok(()) => format!("{err:#}"),
                    Err(private) => {
                        format!("{err:#} (and it could not be made private: {private:#})")
                    }
                };
                report.failed.push((directory.path.clone(), reason));
                continue;
            }
        };
        let cleared_below = !output.flags.wants_blocking(attributes.flags)
            || files_tried && cleared_under(context.root, &directory.path, report);
        let settled = tokio::task::spawn_blocking(move || {
            let settled = output.settle_directory_metadata(
                &names,
                made,
                &attributes,
                owner,
                &metadata,
                cleared_below,
            );
            settled.map(|result| {
                let unapplied = metadata.unapplied(result.2);
                (result, unapplied)
            })
        })
        .await;
        match settled {
            Ok(Ok(((settled, stale, problems), unapplied))) => {
                context.notices.note(&directory.path, problems);
                context.notices.note_unapplied(&directory.path, unapplied);
                if !stale.is_empty() {
                    let mut at = context.root.to_path_buf();
                    at.extend(directory.path.iter().skip(1));
                    report
                        .stale
                        .extend(stale.into_iter().map(|name| at.join(name)));
                }
                let counted = count_settled(directory, settled, report);
                #[cfg(test)]
                if counted {
                    stop::after_settled().await;
                }
                #[cfg(not(test))]
                let _ = counted;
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

fn cleared_under(root: &Path, recorded: &Path, report: &RestoreReport) -> bool {
    let at = root.join(recorded.strip_prefix("/").unwrap_or(recorded));
    !report
        .left_behind
        .iter()
        .any(|(path, _)| path.starts_with(&at))
        && !report
            .failed
            .iter()
            .any(|(path, _)| path.starts_with(recorded))
        && !report
            .existing
            .iter()
            .any(|path| path.starts_with(recorded))
}

fn count_settled(directory: &ScannedEntry, settled: Settled, report: &mut RestoreReport) -> bool {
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
            return false;
        }
    };
    report.others_made += 1;
    report.tally(&directory.path, given, &directory.attributes);
    true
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
    system: crate::utils::file_flags::System,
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
    let [catalog, lock, read] = ["db", "lock", "read"]
        .map(|kind| backup.config_dir.join(format!("{}.{kind}", backup.name)));
    let writer = catalog.with_extension("writer");
    let temporary = crate::format1::text::KeyFile::temporary_path(&writer)?;
    let images = crate::engine::format1::image_directory(&catalog);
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
    for path in directories.chain([images, writer, temporary, lock, read]) {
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
        system,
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
    accepted_loss: bool,
) -> ContentOutcome {
    let mut outcome = ContentOutcome::default();
    for RestoreEntry { path, .. } in paths {
        match taken(context, path).await {
            Ok(true) => outcome.existing.push(path.clone()),
            Ok(false) => {
                outcome.failed.push((path.clone(), reason.to_owned()));
                outcome.accepted_paths += usize::from(accepted_loss);
            }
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
    let mut unplaced = 0;
    for entry in paths {
        let RestoreEntry {
            path, link_group, ..
        } = entry;
        if *link_group != set.0 {
            finish_placed(context, set.1, outcome.unplaced() == unplaced).await;
            set = (*link_group, Vec::new());
            unplaced = outcome.unplaced();
        }
        if linked_to_one_of(context, entry, &mut set.1, &mut outcome).await {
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
    finish_placed(context, set.1, outcome.unplaced() == unplaced).await;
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
    let metadata = match context.metadata(path, entry.extended, &attributes).await {
        Ok(metadata) => metadata,
        Err(err) => {
            let reason = discarded(staged, format!("{err:#}")).await;
            outcome.failed.push((path.clone(), reason));
            return;
        }
    };
    let split = metadata.late_file_acl() && entry.link_group.is_some();
    let held = staged.file();
    let published = tokio::task::spawn_blocking(move || {
        let (written, given, mut problems, cleared) =
            staged.publish_metadata(len, &attributes, owner, &metadata)?;
        if split {
            problems.kept_apart();
        }
        Ok::<_, anyhow::Error>((
            written,
            given,
            problems,
            metadata.unapplied(problems),
            cleared,
        ))
    });
    match published.await {
        Ok(Ok((Written::Restored(bytes), given, problems, unapplied, cleared))) => {
            outcome.placed(context.progress, 0);
            outcome.bytes += bytes;
            outcome.tally(path, given, &attributes);
            context.notices.note(path, problems);
            context.notices.note_unapplied(path, unapplied);
            if let Some(origin) =
                origin.filter(|_| cleared && !problems.set_unavailable() && !problems.split())
            {
                if let Some(previous) = placed.iter().position(|placed| {
                    placed.origin.device() == origin.device() && placed.matches(context, entry)
                }) {
                    finish_placed(context, vec![placed.remove(previous)], false).await;
                }
                placed.push(Placed {
                    origin,
                    path: path.clone(),
                    extended: entry.extended,
                    attributes,
                    metadata: metadata::link_metadata(entry, context.output.flags.system),
                    given,
                    problems,
                    new_links: Some(1),
                });
            } else if attributes.flags != crate::utils::file_flags::Observation::Omitted {
                let output = context.output.clone();
                let path = path.clone();
                let _ = tokio::task::spawn_blocking(move || {
                    output.flags.give_file(
                        &path,
                        rustix::fd::AsFd::as_fd(&**held),
                        attributes.flags,
                        cleared.then_some(1),
                    );
                })
                .await;
            }
            #[cfg(test)]
            stop::after_placed().await;
        }
        Ok(Ok((Written::Exists, _, _, _, _))) => outcome.existing.push(path.clone()),
        Ok(Err(err)) => outcome.failed.push((path.clone(), format!("{err:#}"))),
        Err(err) => outcome.failed.push((path.clone(), format!("{err:#}"))),
    }
}

/// A file in place that the other names of its file are given.
struct Placed {
    origin: Arc<Origin>,
    path: PathBuf,
    extended: RestoreAttributes,
    attributes: Attributes,
    metadata: metadata::InodeMetadata,
    given: Given,
    problems: metadata::Problems,
    // Only inodes placed by this restore may be given flags.
    new_links: Option<u64>,
}

async fn finish_placed(context: &Context<'_>, placed: Vec<Placed>, settled: bool) {
    if placed.iter().any(|file| {
        file.new_links.is_some()
            && file.attributes.flags != crate::utils::file_flags::Observation::Omitted
    }) {
        let output = context.output.clone();
        let _ = tokio::task::spawn_blocking(move || {
            for file in placed {
                if let Some(links) = file.new_links
                    && file.attributes.flags != crate::utils::file_flags::Observation::Omitted
                {
                    file.origin.finish_flags(
                        &output.flags,
                        &file.path,
                        file.attributes.flags,
                        settled.then_some(links),
                    );
                }
            }
        })
        .await;
    }
}

impl Placed {
    fn matches(&self, context: &Context<'_>, entry: &RestoreEntry) -> bool {
        self.metadata == metadata::link_metadata(entry, context.output.flags.system)
    }
}

/// Give the file at `path` its place as another name of the first of
/// `placed` that has its `attributes` and that it can be linked to: whether
/// that told what became of it.
async fn linked_to_one_of(
    context: &Context<'_>,
    entry: &RestoreEntry,
    placed: &mut [Placed],
    outcome: &mut ContentOutcome,
) -> bool {
    for placed in placed
        .iter_mut()
        .filter(|placed| placed.matches(context, entry))
    {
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
    placed: &mut Placed,
    outcome: &mut ContentOutcome,
) -> bool {
    let path = &entry.path;
    let same_set =
        (entry.extended.id, entry.extended.system) == (placed.extended.id, placed.extended.system);
    if !same_set
        && let Err(err) = context
            .metadata(path, entry.extended, &entry.attributes)
            .await
    {
        outcome.failed.push((path.clone(), format!("{err:#}")));
        return true;
    }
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
            if let Some(links) = &mut placed.new_links {
                *links += 1;
            }
            outcome.placed(context.progress, entry.size);
            outcome.linked += 1;
            outcome.tally(path, placed.given, &placed.attributes);
            context
                .notices
                .note(path, placed.problems.with_capture(entry.extended));
            if same_set {
                context.notices.copy_unread(&placed.path, path);
            }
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
    naming_key: &SealKeys,
    extents: impl FnOnce(&mut dyn FnMut(std::ops::Range<u64>) -> Result<()>) -> Result<()>,
) -> Result<()> {
    let mut hasher = naming_key.hasher(*id);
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
            if let Some(hasher) = &mut hasher {
                hasher.update(part);
            }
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
        from.metadata()?.len() == len && identified(*id, hasher),
        "the file it is a copy of was changed during the restore"
    );
    Ok(())
}

/// Whether the logical bytes fed to `hasher` are the content `id`: the one
/// chunk of form 1, the keyed content hash of form 2, nothing for form 0.
fn identified(id: ContentId, hasher: Option<crate::engine::seal::IdHasher>) -> bool {
    hasher.map_or(id == ContentId::Empty, |hasher| hasher.matches(id))
}

/// Check the length and keyed digest in one sequential pass.
fn check_content(from: &File, len: u64, id: &ContentId, naming_key: &SealKeys) -> Result<bool> {
    let mut hasher = naming_key.hasher(*id);
    let exact = read_staged(from, len, |_, part| {
        if let Some(hasher) = &mut hasher {
            hasher.update(part);
        }
        Ok(())
    })?;
    Ok(exact && identified(*id, hasher))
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
    mod file_flags;
    #[cfg(target_os = "freebsd")]
    mod native_acls;
    mod ownership;
    pub(super) mod packs;
    #[cfg(any(target_os = "freebsd", target_os = "macos"))]
    mod whole_acls;

    use super::*;
    use crate::{
        engine::{
            create::{CreateBackupRequest, created},
            lock::CatalogLock,
            recipients::parse_phrase,
            run::{IgnoreRules, RunBackupRequest, run},
            testing::TempRoot,
        },
        format1::tree::FounderRoot,
        utils::{
            hash::blake3_keyed_bytes,
            stat::{RACY_MARGIN, Unchecked},
        },
    };
    use std::{
        collections::BTreeMap,
        fs,
        os::unix::fs::{MetadataExt, PermissionsExt},
    };

    tokio::task_local! {
        pub(super) static BEFORE_SETTLE: Box<dyn Fn() -> Result<()> + Send>;
    }

    pub(super) struct Fixture {
        tmp: TempRoot,
        cfg: PathBuf,
        src: PathBuf,
        dests: Vec<PathBuf>,
        /// The founding words, as `new` showed them.
        phrase: String,
        naming_key: Arc<SealKeys>,
        pack_manifests: std::sync::Mutex<std::collections::BTreeMap<PathBuf, ContentId>>,
    }

    /// A backup of the directory `src` with `dest_count` directories as
    /// destinations. Nothing is in the source yet, and no run was made.
    pub(super) fn backup(dest_count: usize) -> Result<Fixture> {
        backup_in(TempRoot::new()?, dest_count)
    }

    fn backup_in(tmp: TempRoot, dest_count: usize) -> Result<Fixture> {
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
        let phrase = created.recovery_phrase.clone();
        let naming_key =
            SealKeys::new(&FounderRoot::from_words(parse_phrase(&phrase)?)?.backup_keys()?)?;

        Ok(Fixture {
            tmp,
            cfg,
            src,
            dests,
            phrase,
            naming_key,
            pack_manifests: std::sync::Mutex::default(),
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

    #[tokio::test]
    async fn streaming_restore_skips_a_page_of_absent_packs() -> Result<()> {
        let content = b"the only readable copy";
        let fx = backed_up(&[("file", content)], 1).await?;
        let catalog = fx.catalog()?;
        let db = rusqlite::Connection::open(catalog.db_path())?;
        db.execute_batch(
            "PRAGMA foreign_keys = OFF;
             UPDATE Packs SET pack_id = 17;
             UPDATE PackCopies SET pack_id = 17;
             UPDATE PackEntries SET pack_id = 17;
             UPDATE sqlite_sequence SET seq = 17 WHERE name = 'Packs';
             WITH RECURSIVE expired(id) AS (VALUES (1) UNION ALL SELECT id + 1 FROM expired WHERE id < 16)
             INSERT INTO PackEntries
             SELECT id, offset, enc_id FROM expired CROSS JOIN PackEntries WHERE pack_id = 17;",
        )?;
        catalog.check()?;
        let path = fx.src.join("file");
        let selection =
            select(&fx.cfg, "t", Some(path.as_os_str()), Some(1))?.context("selected file")?;
        assert_eq!(
            restore_to_writer(&selection, Some(fx.words()?), None, Vec::new()).await?,
            content,
        );
        Ok(())
    }

    fn disconnected_source() -> anyhow::Error {
        use crate::storage::s3::error::{Kind, Op, S3Error};
        S3Error {
            op: Op::Get,
            kind: Kind::Unreachable,
            destination: "temporarily unreachable".into(),
            object: String::new(),
            clock_skew: None,
            clock_refused: false,
            admin: false,
        }
        .into()
    }

    #[tokio::test]
    async fn streaming_restore_tries_a_disconnected_source_once_before_using_a_healthy_copy()
    -> Result<()> {
        let fx = backup(2)?;
        let mut content = vec![0; crate::utils::chunk::MAX_CHUNK_LEN + 1];
        rand::Rng::fill_bytes(&mut rand::rng(), &mut content);
        fx.put("stream", &content)?;
        fx.run().await?;
        assert!(fx.catalog()?.content_manifest(&fx.id(&content))?.chunks > 1);
        let first = *fx.destination_ids()?.first().context("First destination")?;
        let attempts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let count = attempts.clone();
        let path = fx.src.join("stream");
        let selection =
            select(&fx.cfg, "t", Some(path.as_os_str()), None)?.context("Missing file")?;
        let output = stream::BEFORE_CHUNK_READ
            .scope(
                Box::new(move |id| {
                    if id == first {
                        count.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        return Err(disconnected_source());
                    }
                    Ok(())
                }),
                restore_to_writer(&selection, Some(fx.words()?), None, Vec::new()),
            )
            .await?;
        assert_eq!(output, content);
        assert_eq!(attempts.load(std::sync::atomic::Ordering::Relaxed), 1);
        Ok(())
    }

    #[tokio::test]
    async fn directory_attribute_reads_share_source_health_and_retry_a_reachable_fallback()
    -> Result<()> {
        use crate::engine::run::pack_testing::{HOOKS, Hooks};
        use crate::utils::attributes::{SYSTEM, encoding::test_snapshot};
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        let fx = backup(2)?;
        for name in ["a", "b"] {
            fs::create_dir(fx.src.join(name))?;
        }
        let value = vec![0x46; 65_537];
        let name: &[u8] = if SYSTEM == 3 { b"note" } else { b"user.note" };
        let snapshot = test_snapshot(name, &value);
        HOOKS
            .scope(
                Hooks {
                    attribute_capture: Some(Arc::new(move |path| {
                        matches!(path.file_name().and_then(OsStr::to_str), Some("a" | "b"))
                            .then(|| snapshot.clone())
                    })),
                    ..Hooks::default()
                },
                fx.run(),
            )
            .await?;
        let first = *fx.destination_ids()?.first().context("First destination")?;
        let fallback = fx.pack(1, &value)?;
        let settling = Arc::new(AtomicBool::new(false));
        let prep_attempts = Arc::new(AtomicUsize::new(0));
        let fallback_attempts = Arc::new(AtomicUsize::new(0));
        let before = {
            let (settling, prep, fallback) = (
                settling.clone(),
                prep_attempts.clone(),
                fallback_attempts.clone(),
            );
            move |id| {
                if id == first {
                    if !settling.load(Ordering::Relaxed) {
                        prep.fetch_add(1, Ordering::Relaxed);
                        return Err(disconnected_source());
                    }
                    fallback.fetch_add(1, Ordering::Relaxed);
                }
                Ok(())
            }
        };
        let settle = move || {
            settling.store(true, Ordering::Relaxed);
            fs::remove_file(&fallback)?;
            Ok(())
        };
        let out = fx.out("attribute-source-order");
        let report = stream::BEFORE_CHUNK_READ
            .scope(
                Box::new(before),
                BEFORE_SETTLE.scope(Box::new(settle), fx.restore_all(&out)),
            )
            .await?;
        assert_eq!(prep_attempts.load(Ordering::Relaxed), 1);
        assert_eq!(fallback_attempts.load(Ordering::Relaxed), 2);
        assert!(
            report
                .unread_attribute_values
                .iter()
                .all(|(_, _, _, failure)| *failure == AttributeFailure::Unapplied),
            "{report:?}"
        );
        Ok(())
    }

    #[tokio::test]
    async fn streaming_restore_reports_accepted_loss_and_preserves_output_errors() -> Result<()> {
        struct ClosedOutput;
        impl std::io::Write for ClosedOutput {
            fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
                Err(std::io::ErrorKind::BrokenPipe.into())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        let fx = backup(1)?;
        let content = b"original file";
        fx.put("file", content)?;
        fx.run().await?;
        let path = fx.src.join("file");
        let pick = || select(&fx.cfg, "t", Some(path.as_os_str()), Some(1));
        let selection = pick()?.context("selected file")?;
        let catalog = fx.catalog()?;
        let db = rusqlite::Connection::open(catalog.db_path())?;
        db.execute(
            "INSERT INTO LostChunks SELECT chunk_id, 0,1 FROM Chunks",
            [],
        )?;
        assert_eq!(
            restore_to_writer(&selection, Some(fx.words()?), None, Vec::new()).await?,
            content,
        );
        let output_error = restore_to_writer(&selection, Some(fx.words()?), None, ClosedOutput)
            .await
            .err()
            .context("closed output was accepted")?;
        assert_eq!(crate::cli::exit::status(&output_error), 1);
        fs::remove_file(fx.pack(0, content)?)?;
        let lost = restore_to_writer(&selection, Some(fx.words()?), None, Vec::new())
            .await
            .err()
            .context("lost chunk was read")?;
        assert_eq!(crate::cli::exit::status(&lost), 4, "{lost:#}");
        db.execute("DELETE FROM LostChunks", [])?;
        let gap = restore_to_writer(&selection, Some(fx.words()?), None, Vec::new())
            .await
            .err()
            .context("missing chunk was read")?;
        assert_eq!(crate::cli::exit::status(&gap), 1, "{gap:#}");
        drop(selection);

        let encoding = packs::encoding(&fx, content, 0)?;
        let dest = *fx.destination_ids()?.first().context("destination id")?;
        catalog.record_pack_lost(encoding.pack, dest)?;
        db.execute(
            "INSERT INTO LostChunks SELECT chunk_id, 0,1 FROM Chunks",
            [],
        )?;
        fs::remove_file(&path)?;
        fx.run().await?;
        let read = crate::engine::recover::ReadFrom {
            destination: escaped_path(fx.dests.first().context("destination path")?),
            selection: crate::engine::recover::Selection::default(),
            reference: None,
        }
        .read(
            &fx.cfg,
            Some(fx.tmp.path()),
            None,
            || Ok(Zeroizing::new(fx.phrase.clone())),
            async |_| Ok(true),
            |_| {},
        )
        .await?;
        let selected = select_in(
            read.catalog.clone(),
            &fx.cfg,
            "t",
            Some(path.as_os_str()),
            Some(1),
            Reading::from_literal(false),
        )?
        .context("published version")?;
        let lost = restore_to_writer(&selected, None, Some(&read), Vec::new())
            .await
            .err()
            .context("published accepted loss was read")?;
        assert_eq!(crate::cli::exit::status(&lost), 4, "{lost:#}");
        drop(selected);
        read.finish(Ok(()))?;

        Ok(())
    }

    #[tokio::test]
    async fn scan_stages_a_snapshot_with_only_an_indirect_value() -> Result<()> {
        use crate::engine::run::pack_testing::{HOOKS, Hooks};
        use crate::utils::attributes::{SYSTEM, encoding, resource};

        let fx = backup(1)?;
        fx.put("file", b"body")?;
        let value = vec![5; 65_537];
        let (name, catalog_name): (&[u8], &[u8]) = if SYSTEM == 3 {
            (b"large", b"user.large")
        } else if SYSTEM == 2 {
            (resource::NAME, resource::NAME)
        } else {
            (b"user.large", b"user.large")
        };
        let mut snapshot = encoding::test_snapshot(name, b"");
        snapshot.data = None;
        snapshot.indirect.insert(
            name.to_vec(),
            resource::Staged::capture(
                tempfile::tempfile_in(fx.tmp.path())?,
                value.as_slice(),
                value.len() as u64,
            )?,
        );
        HOOKS
            .scope(
                Hooks {
                    attribute_capture: Some(Arc::new(move |path| {
                        (path.file_name()? == "file").then(|| snapshot.clone())
                    })),
                    ..Hooks::default()
                },
                fx.run(),
            )
            .await?;

        let selected = select(&fx.cfg, "t", None, None)?.context("Selected version")?;
        selected.catalog.check()?;
        let id = selected
            .files
            .first()
            .and_then(|file| file.extended.id)
            .context("Missing indirect set")?;
        let hash = *selected.attribute_hashes.get(&id).context("Set hash")?;
        let set = selected.catalog.restore_attribute_set(id, hash)?;
        let items = encoding::catalog::read(&set.data)?;
        assert!(
            matches!(items.as_slice(), [item] if item.name == catalog_name
            && item.size == value.len() as u64 && item.value.is_none())
        );
        assert_eq!(set.bindings.len(), 1);
        assert!(fx.pack(0, &value)?.is_file());
        Ok(())
    }

    #[tokio::test]
    async fn a_stored_set_missing_after_selection_makes_file_restore_incomplete() -> Result<()> {
        file_restore_with_damaged_set(false).await
    }

    #[tokio::test]
    async fn a_wrong_binding_hash_makes_file_restore_incomplete() -> Result<()> {
        file_restore_with_damaged_set(true).await
    }

    async fn file_restore_with_damaged_set(binding: bool) -> Result<()> {
        let fx = backup(1)?;
        fx.put("file", b"body")?;
        let value = vec![0x46; 65_537];
        capture_indirect_attribute(&fx, "file", &value).await?;
        let selection = select(&fx.cfg, "t", None, None)?.context("Selected version")?;
        let db = rusqlite::Connection::open(selection.catalog.db_path())?;
        if binding {
            db.execute_batch(
                "UPDATE Chunks SET hash = zeroblob(32)
                 WHERE chunk_id IN (SELECT chunk_id FROM Contents JOIN AttributeContents USING (content_id));
                 UPDATE Contents SET hash = zeroblob(32)
                 WHERE form = 2 AND content_id IN (SELECT content_id FROM AttributeContents);",
            )?;
            let (&id, &hash) = selection
                .attribute_hashes
                .iter()
                .next()
                .context("Attribute hash")?;
            let error = selection
                .catalog
                .restore_attribute_set(id, hash)
                .err()
                .context("Invalid binding accepted")?;
            assert!(format!("{error:#}").contains("Wrong attribute set hash"));
        } else {
            assert_eq!(
                db.execute("UPDATE AttributeSets SET hash = zeroblob(32)", [])?,
                1
            );
        }

        let out = fx.out("damaged-set");
        let report = restore(
            selection,
            fx.words()?,
            &RestoreOptions {
                into: out.clone(),
                temp_dir: None,
                overwrite: false,
                wider_modes: false,
            },
        )
        .await?;
        assert_eq!(fs::read(fx.restored(&out, "file"))?, b"body");
        assert!(!report.is_complete(), "{report:?}");
        assert_eq!(report.unread_attribute_sets, [fx.src.join("file")]);
        assert_eq!(
            report.unread_attribute_values,
            [] as [(PathBuf, u8, Vec<u8>, AttributeFailure); 0]
        );
        Ok(())
    }

    async fn capture_indirect_attribute(
        fx: &Fixture,
        entry: &str,
        value: &[u8],
    ) -> Result<Vec<u8>> {
        use crate::engine::run::pack_testing::{HOOKS, Hooks};
        use crate::utils::attributes::{ABSENT, SYSTEM, encoding::test_snapshot};

        let source = fx.src.join(entry);
        let name: &[u8] = if SYSTEM == 3 { b"note" } else { b"user.note" };
        let mut snapshot = test_snapshot(name, value);
        snapshot.default = ABSENT;
        HOOKS
            .scope(
                Hooks {
                    attribute_capture: Some(Arc::new(move |path| {
                        (path == source).then(|| snapshot.clone())
                    })),
                    ..Hooks::default()
                },
                fx.run(),
            )
            .await?;
        Ok(b"user.note".to_vec())
    }

    /// Its mode would let the user in whom the ACL keeps out.
    #[tokio::test]
    async fn an_acl_with_denials_that_is_not_given_back_leaves_the_file_to_its_owner() -> Result<()>
    {
        use crate::engine::run::pack_testing::{HOOKS, Hooks};
        use crate::utils::attributes::{SYSTEM, encoding::test_denying_snapshot};
        use std::os::unix::fs::PermissionsExt as _;

        let fx = backup(1)?;
        for name in ["denying", "plain"] {
            fx.put(name, b"body")?;
            fs::set_permissions(fx.src.join(name), fs::Permissions::from_mode(0o646))?;
        }
        let source = fx.src.join("denying");
        let snapshot = test_denying_snapshot();
        HOOKS
            .scope(
                Hooks {
                    attribute_capture: Some(Arc::new(move |path| {
                        (path == source).then(|| snapshot.clone())
                    })),
                    ..Hooks::default()
                },
                fx.run(),
            )
            .await?;
        let out = fx.out("denied");
        let report = fx.restore_all(&out).await?;
        assert_eq!(report.failed, [], "{report:?}");
        let mode = |name| -> Result<u32> {
            Ok(fx.restored(&out, name).metadata()?.permissions().mode() & 0o777)
        };
        assert_eq!((mode("denying")?, mode("plain")?), (0o600, 0o646));
        let kind = if SYSTEM == 2 { 5 } else { 4 };
        assert_eq!(
            report.unread_attribute_values,
            [(
                fx.src.join("denying"),
                kind,
                Vec::new(),
                AttributeFailure::InlineUnapplied
            )]
        );
        #[cfg(target_os = "macos")]
        {
            let repeat = fx.restore_all(&out).await?;
            assert_eq!(repeat.existing, [fx.src.join("denying")], "{repeat:#?}");
            assert!(repeat.failed.is_empty(), "{repeat:#?}");
            assert_eq!((mode("denying")?, mode("plain")?), (0o600, 0o646));
        }
        Ok(())
    }

    #[tokio::test]
    async fn linked_names_share_an_inode_and_each_reports_the_missing_value() -> Result<()> {
        use crate::engine::run::pack_testing::{HOOKS, Hooks};
        use crate::utils::attributes::{SYSTEM, encoding::test_snapshot};
        use std::os::unix::fs::MetadataExt as _;

        let fx = backup(1)?;
        fx.put("a", b"linked body")?;
        fs::hard_link(fx.src.join("a"), fx.src.join("b"))?;
        let value = vec![0x66; 65_537];
        packs::pack_chunks(&fx, &[&value]).await?;
        let name: &[u8] = if SYSTEM == 3 { b"note" } else { b"user.note" };
        let snapshot = test_snapshot(name, &value);
        HOOKS
            .scope(
                Hooks {
                    attribute_capture: Some(Arc::new(move |path| {
                        matches!(path.file_name().and_then(OsStr::to_str), Some("a" | "b"))
                            .then(|| snapshot.clone())
                    })),
                    ..Hooks::default()
                },
                fx.run(),
            )
            .await?;
        fs::remove_file(fx.pack(0, &value)?)?;
        let out = fx.out("missing-linked-value");
        for repeat in [false, true] {
            if repeat {
                fs::remove_file(fx.restored(&out, "b"))?;
            }
            let report = fx.restore_all(&out).await?;
            assert_eq!(report.failed, [], "{report:?}");
            assert_eq!(report.linked, 1, "{report:?}");
            assert_eq!(
                fx.restored(&out, "a").metadata()?.ino(),
                fx.restored(&out, "b").metadata()?.ino()
            );
            assert_eq!(
                report.unread_attribute_values,
                ["a", "b"].map(|name| (
                    fx.src.join(name),
                    1,
                    b"user.note".to_vec(),
                    AttributeFailure::Missing
                ))
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn a_scratch_write_failure_does_not_replace_an_existing_file() -> Result<()> {
        use std::os::unix::fs::MetadataExt as _;

        let fx = backup(1)?;
        fx.put("file", b"backup body")?;
        capture_indirect_attribute(&fx, "file", &vec![0x46; 65_537]).await?;
        let out = fx.out("attribute-scratch-full");
        let target = fx.restored(&out, "file");
        fs::create_dir_all(target.parent().context("restore parent")?)?;
        fs::write(&target, b"previous file")?;
        let inode = target.metadata()?.ino();
        let report = stream::FAIL_ATTRIBUTE_SCRATCH_WRITE
            .scope((), fx.restore(&out, None, None, true))
            .await?;
        assert_eq!(target.metadata()?.ino(), inode);
        assert_eq!(fs::read(&target)?, b"previous file");
        assert!(report.unread_attribute_values.is_empty(), "{report:?}");
        assert!(matches!(report.failed.as_slice(), [(path, why)]
            if path == &fx.src.join("file") && why.contains("cannot write attribute scratch")));
        Ok(())
    }

    #[tokio::test]
    async fn a_directory_scratch_failure_restores_children_and_the_next_directory_retries()
    -> Result<()> {
        use crate::engine::run::pack_testing::{HOOKS, Hooks};
        use crate::utils::attributes::{ABSENT, SYSTEM, encoding::test_snapshot};

        let fx = backup(1)?;
        for dir in ["a", "b"] {
            fs::create_dir(fx.src.join(dir))?;
            fs::set_permissions(fx.src.join(dir), fs::Permissions::from_mode(0o755))?;
            fx.put(
                &format!("{dir}/child"),
                b"child survives the directory metadata failure",
            )?;
        }
        let name: &[u8] = if SYSTEM == 3 { b"note" } else { b"user.note" };
        let mut snapshot = test_snapshot(name, &vec![0x46; 65_537]);
        snapshot.default = ABSENT;
        HOOKS
            .scope(
                Hooks {
                    attribute_capture: Some(Arc::new(move |path| {
                        matches!(path.file_name().and_then(OsStr::to_str), Some("a" | "b"))
                            .then(|| snapshot.clone())
                    })),
                    ..Hooks::default()
                },
                fx.run(),
            )
            .await?;

        for preexisting in [false, true] {
            let out = fx.out(&format!("directory-without-scratch-{preexisting}"));
            let first = fx.restored(&out, "a");
            if preexisting {
                fs::create_dir_all(&first)?;
                fs::set_permissions(&first, fs::Permissions::from_mode(0o755))?;
            }
            let report = stream::FAIL_FIRST_ATTRIBUTE_SCRATCH_CREATE
                .scope(
                    std::cell::Cell::new(false),
                    fx.restore(&out, None, None, true),
                )
                .await?;
            assert!(
                matches!(report.failed.as_slice(), [(path, reason)]
                if path == &fx.src.join("a") && reason.contains("cannot create attribute scratch")),
                "{report:?}"
            );
            assert_eq!(first.metadata()?.permissions().mode() & 0o777, 0o700);
            assert_eq!(
                fx.restored(&out, "b").metadata()?.permissions().mode() & 0o777,
                0o755
            );
            for dir in ["a", "b"] {
                assert_eq!(
                    fs::read(fx.restored(&out, &format!("{dir}/child")))?,
                    b"child survives the directory metadata failure"
                );
            }
        }
        Ok(())
    }

    /// A directory above the selection whose attributes cannot be read may have
    /// had an ACL that kept somebody out: it is used only as its owner's alone.
    #[tokio::test]
    async fn unread_attributes_refuse_a_wider_directory_above_the_selection() -> Result<()> {
        use crate::engine::run::pack_testing::{HOOKS, Hooks};
        use crate::utils::attributes::{ABSENT, SYSTEM, encoding::test_snapshot};

        let fx = backup(1)?;
        for dir in ["a", "plain"] {
            fs::create_dir(fx.src.join(dir))?;
            fs::set_permissions(fx.src.join(dir), fs::Permissions::from_mode(0o755))?;
            fx.put(&format!("{dir}/child"), b"below")?;
        }
        let name: &[u8] = if SYSTEM == 3 { b"note" } else { b"user.note" };
        let mut snapshot = test_snapshot(name, &vec![0x46; 65_537]);
        snapshot.default = ABSENT;
        HOOKS
            .scope(
                Hooks {
                    attribute_capture: Some(Arc::new(move |path| {
                        (path.file_name() == Some(OsStr::new("a"))).then(|| snapshot.clone())
                    })),
                    ..Hooks::default()
                },
                fx.run(),
            )
            .await?;

        for (dir, found, wider_modes, restored) in [
            ("a", Some(0o755), false, false),
            ("a", Some(0o755), true, true),
            ("a", Some(0o700), false, true),
            ("a", None, false, true),
            ("plain", Some(0o755), false, true),
        ] {
            let case = format!("{dir}-{}-{wider_modes}", found.unwrap_or(0));
            let out = fx.out(&format!("above-{case}"));
            let at = fx.restored(&out, dir);
            if let Some(found) = found {
                fs::create_dir_all(&at)?;
                fs::set_permissions(&at, fs::Permissions::from_mode(found))?;
            }
            let target = fx.src.join(dir).join("child");
            let options = RestoreOptions {
                temp_dir: None,
                into: out.clone(),
                overwrite: false,
                wider_modes,
            };
            let selection = || select(&fx.cfg, "t", Some(target.as_os_str()), None);
            let report = stream::FAIL_FIRST_ATTRIBUTE_SCRATCH_CREATE
                .scope(
                    std::cell::Cell::new(false),
                    restore(selection()?.context("version")?, fx.words()?, &options),
                )
                .await?;
            assert_eq!(at.join("child").exists(), restored, "{case}: {report:#?}");
            assert_eq!(
                at.metadata()?.permissions().mode() & 0o777,
                found.unwrap_or(0o700),
                "{case}"
            );
            let told = |path: &Path| report.failed.iter().any(|(failed, _)| failed == path);
            assert_eq!(told(&fx.src.join(dir)), dir == "a", "{case}: {report:#?}");
            assert_eq!(told(&target), !restored, "{case}: {report:#?}");
            assert_eq!(!report.wider.is_empty(), wider_modes, "{case}: {report:#?}");

            // Once they can be read, they say that there was no ACL.
            let report = restore(selection()?.context("version")?, fx.words()?, &options).await?;
            assert!(report.failed.is_empty(), "{case}: {report:#?}");
            assert_eq!(fs::read(at.join("child"))?, b"below", "{case}");
        }
        Ok(())
    }

    #[tokio::test]
    async fn foreign_large_attributes_are_reported_without_opening_a_pack() -> Result<()> {
        let fx = backup(1)?;
        fx.put("file", b"")?;
        let value = vec![0x51; 65_537];
        let name = capture_indirect_attribute(&fx, "file", &value).await?;
        let mut selection = select(&fx.cfg, "t", None, None)?.context("Missing selection")?;
        selection
            .files
            .first_mut()
            .context("Missing file")?
            .extended
            .system = if crate::utils::attributes::SYSTEM == 1 {
            2
        } else {
            1
        };
        fs::remove_file(fx.pack(0, &value)?)?;
        let report = stream::BEFORE_CHUNK_READ
            .scope(
                Box::new(|_| anyhow::bail!("unexpected pack read")),
                restore(
                    selection,
                    fx.words()?,
                    &RestoreOptions {
                        into: fx.out("foreign-value"),
                        temp_dir: None,
                        overwrite: false,
                        wider_modes: false,
                    },
                ),
            )
            .await?;
        assert_eq!(
            report.unread_attribute_values,
            [(fx.src.join("file"), 1, name, AttributeFailure::Unapplied)]
        );
        assert!(
            report
                .metadata_warnings
                .iter()
                .all(|line| !line.contains("source recorded incomplete"))
        );
        Ok(())
    }

    #[tokio::test]
    async fn directory_attribute_scratch_does_not_change_a_settled_directory_time() -> Result<()> {
        use std::time::{Duration, UNIX_EPOCH};

        let fx = backup(1)?;
        fs::create_dir(fx.src.join("a"))?;
        fs::create_dir(fx.src.join("z"))?;
        let old = UNIX_EPOCH + Duration::from_secs(1_600_000_000);
        fs::File::open(fx.src.join("z"))?.set_modified(old)?;
        capture_indirect_attribute(&fx, "a", &vec![0x51; 65_537]).await?;
        let out = fx.out("scratch-in-directory");
        let scratch = fx.restored(&out, "z");
        fs::create_dir_all(&scratch)?;
        let selection = select(&fx.cfg, "t", None, None)?.context("Missing selection")?;
        // Confirm overwrite gives this directory its recorded final time.
        let report = restore(
            selection,
            fx.words()?,
            &RestoreOptions {
                into: out,
                temp_dir: Some(scratch.clone()),
                overwrite: true,
                wider_modes: false,
            },
        )
        .await?;
        assert!(report.failed.is_empty(), "{report:?}");
        assert_eq!(scratch.metadata()?.modified()?, old);
        Ok(())
    }

    #[tokio::test]
    async fn a_different_existing_indirect_value_is_left_alone_without_refusal() -> Result<()> {
        use crate::utils::attributes::{SYSTEM, read_native, test_set_native};
        use std::io::Read as _;
        use std::os::fd::AsFd as _;

        let fx = backup(1)?;
        fs::create_dir(fx.src.join("directory"))?;
        let value = vec![0x27; 65_537];
        capture_indirect_attribute(&fx, "directory", &value).await?;
        let out = fx.out("local-directory-value");
        let directory = fx.restored(&out, "directory");
        fs::create_dir_all(&directory)?;
        let handle = fs::File::open(&directory)?;
        let name: &[u8] = if SYSTEM == 3 { b"note" } else { b"user.note" };
        test_set_native(handle.as_fd(), name, b"local")?;
        let report = fx.restore_all(&out).await?;
        assert!(report.is_complete(), "{report:?}");
        assert!(
            report
                .metadata_warnings
                .iter()
                .any(|line| line.contains("existing plain attributes left alone")),
            "{report:?}"
        );
        let mut local = Vec::new();
        read_native(handle.as_fd(), name, 5)?.read_to_end(&mut local)?;
        assert_eq!(local, b"local");
        Ok(())
    }

    #[tokio::test]
    async fn refused_inline_attributes_report_every_path_and_name_without_failing_restore()
    -> Result<()> {
        use crate::engine::run::pack_testing::{HOOKS, Hooks};
        use crate::utils::attributes::{
            SYSTEM, encoding::test_snapshot, restore::REFUSE_INLINE_WRITE,
        };

        let fx = backup(1)?;
        let name: &[u8] = if SYSTEM == 3 { b"note" } else { b"user.note" };
        let snapshot = test_snapshot(name, b"inline");
        for i in 0..5 {
            fx.put(&format!("file-{i}"), b"body")?;
        }
        HOOKS
            .scope(
                Hooks {
                    attribute_capture: Some(Arc::new(move |path| {
                        path.file_name()
                            .and_then(OsStr::to_str)
                            .is_some_and(|name| name.starts_with("file-"))
                            .then(|| snapshot.clone())
                    })),
                    ..Hooks::default()
                },
                fx.run(),
            )
            .await?;
        let report = REFUSE_INLINE_WRITE
            .scope((), fx.restore_all(&fx.out("refused-inline")))
            .await?;
        assert!(report.is_complete(), "{report:?}");
        assert_eq!(
            report.unread_attribute_values,
            (0..5)
                .map(|i| (
                    fx.src.join(format!("file-{i}")),
                    1,
                    b"user.note".to_vec(),
                    AttributeFailure::InlineUnapplied
                ))
                .collect::<Vec<_>>()
        );
        Ok(())
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn repeat_restore_checks_the_local_fork_when_its_pack_is_gone() -> Result<()> {
        use crate::engine::run::pack_testing::{HOOKS, Hooks};
        use crate::utils::attributes::resource;

        let fx = backup(1)?;
        fx.put("file", b"body")?;
        let value = vec![0x46; 65_537];
        packs::pack_chunks(&fx, &[&value]).await?;
        let file = fs::File::open(fx.src.join("file"))?;
        rustix::fs::fsetxattr(
            &file,
            resource::NAME,
            &value,
            rustix::fs::XattrFlags::empty(),
        )?;
        HOOKS
            .scope(
                Hooks {
                    trust_attributes: true,
                    ..Hooks::default()
                },
                fx.run(),
            )
            .await?;
        let out = fx.out("repeat-fork");
        assert!(fx.restore_all(&out).await?.is_complete());
        fs::remove_file(fx.pack(0, &value)?)?;
        let report = fx.restore_all(&out).await?;
        assert_eq!(report.already, 1, "{report:?}");
        assert!(report.is_complete(), "{report:?}");
        Ok(())
    }

    #[tokio::test]
    async fn a_cache_only_scan_flushes_the_partial_pack_for_a_returning_directory_attribute()
    -> Result<()> {
        let fx = backup(1)?;
        fx.put("file", b"stable contents")?;
        let directory = fx.src.join("directory");
        fs::create_dir(&directory)?;
        let value = vec![0x76; 65_537];
        let mut unused = vec![0; 64 * 1024];
        rand::Rng::fill_bytes(&mut rand::rng(), &mut unused);
        packs::pack_chunks(&fx, &[&value, &unused]).await?;
        tokio::time::sleep(RACY_MARGIN + std::time::Duration::from_millis(50)).await;
        capture_indirect_attribute(&fx, "directory", &value).await?;
        fx.run().await?;
        let a = fx.dests.first().context("Missing first destination")?;
        let b = fx.tmp.path().join("second");
        crate::engine::testing::set_destinations(&fx.cfg, "t", &[a, &b])?;
        fx.run().await?;
        let catalog = fx.catalog()?;
        let previous = catalog
            .latest_version()?
            .context("Missing previous version")?;
        assert!(
            catalog
                .version_seals(previous)?
                .iter()
                .all(|seal| seal.sealed)
        );
        assert_eq!(
            packs::encoding(&fx, &value, 0)?.holders,
            [*fx.destination_ids()?
                .first()
                .context("Missing source of the old value")?]
        );

        capture_indirect_attribute(&fx, "directory", &value).await?;
        let latest = catalog
            .latest_version()?
            .context("Missing latest version")?;
        assert_eq!(latest, previous + 1);
        let conn = rusqlite::Connection::open(catalog.db_path())?;
        assert_eq!(
            conn.query_one(
                "SELECT files_read FROM Versions WHERE version_id = ?1",
                [latest],
                |row| row.get::<_, i64>(0)
            )?,
            0
        );
        assert!(
            catalog
                .version_seals(latest)?
                .iter()
                .all(|seal| seal.sealed)
        );
        Ok(())
    }

    #[tokio::test]
    async fn a_partial_fork_write_or_failed_read_back_makes_restore_incomplete() -> Result<()> {
        use crate::utils::attributes::{
            resource::BLOCK,
            restore::{TEST_FORK, TestFork},
        };
        use std::sync::{
            Mutex, PoisonError,
            atomic::{AtomicUsize, Ordering},
        };

        let fx = backup(1)?;
        fx.put("file", b"body")?;
        let value = vec![0x46; BLOCK + 1];
        let name = capture_indirect_attribute(&fx, "file", &value).await?;
        for expect_write_failure in [true, false] {
            let fork = Arc::new(TestFork {
                expect_write_failure,
                fail_cleanup: false,
                short_write: false,
                bytes: Mutex::default(),
                written: AtomicUsize::default(),
            });
            let out = fx.out(&format!("fork-write-fails-{expect_write_failure}"));
            let report = TEST_FORK.scope(fork.clone(), fx.restore_all(&out)).await?;
            assert_eq!(fs::read(fx.restored(&out, "file"))?, b"body");
            assert_eq!(
                fork.written.load(Ordering::Relaxed),
                if expect_write_failure {
                    BLOCK
                } else {
                    value.len()
                }
            );
            assert!(
                fork.bytes
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .is_empty()
            );
            assert!(!report.is_complete(), "{report:?}");
            assert_eq!(
                report.unread_attribute_values,
                [(
                    fx.src.join("file"),
                    1,
                    name.clone(),
                    AttributeFailure::Unapplied
                )]
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn unconfirmed_fork_cleanup_keeps_the_existing_file() -> Result<()> {
        use crate::utils::attributes::{
            resource::BLOCK,
            restore::{TEST_FORK, TestFork},
        };
        use std::sync::{
            Mutex,
            atomic::{AtomicUsize, Ordering},
        };

        let fx = backup(1)?;
        fx.put("file", b"body")?;
        capture_indirect_attribute(&fx, "file", &vec![0x46; BLOCK + 1]).await?;
        for expect_write_failure in [true, false] {
            let fork = Arc::new(TestFork {
                expect_write_failure,
                fail_cleanup: true,
                short_write: false,
                bytes: Mutex::default(),
                written: AtomicUsize::default(),
            });
            let out = fx.out(&format!("fork-cleanup-fails-{expect_write_failure}"));
            let target = fx.restored(&out, "file");
            fs::create_dir_all(target.parent().context("restore parent")?)?;
            fs::write(&target, b"previous file")?;
            let report = TEST_FORK
                .scope(fork.clone(), fx.restore(&out, None, None, true))
                .await?;
            assert_eq!(
                fork.written.load(Ordering::Relaxed),
                if expect_write_failure {
                    BLOCK
                } else {
                    BLOCK + 1
                }
            );
            assert_eq!(fs::read(target)?, b"previous file");
            assert!(!report.is_complete());
            assert!(
                report.failed.iter().any(
                    |(path, err)| path == &fx.src.join("file") && err.contains("cannot remove")
                ),
                "{report:?}"
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn short_attribute_write_requires_cleanup_before_publishing() -> Result<()> {
        use crate::utils::attributes::restore::{TEST_FORK, TestFork};
        use std::sync::{
            Mutex, PoisonError,
            atomic::{AtomicUsize, Ordering},
        };

        let fx = backup(1)?;
        fx.put("file", b"body")?;
        let value = vec![0x46; 65_537];
        let name = capture_indirect_attribute(&fx, "file", &value).await?;
        for fail_cleanup in [false, true] {
            let fork = Arc::new(TestFork {
                expect_write_failure: false,
                fail_cleanup,
                short_write: true,
                bytes: Mutex::default(),
                written: AtomicUsize::default(),
            });
            let out = fx.out(&format!("short-write-cleanup-{fail_cleanup}"));
            let target = fx.restored(&out, "file");
            fs::create_dir_all(target.parent().context("restore parent")?)?;
            fs::write(&target, b"previous file")?;
            let report = TEST_FORK
                .scope(fork.clone(), fx.restore(&out, None, None, true))
                .await?;
            assert_eq!(fork.written.load(Ordering::Relaxed), value.len() / 2);
            assert!(!report.is_complete());
            if fail_cleanup {
                assert_eq!(fs::read(&target)?, b"previous file");
                assert!(report.failed.iter().any(
                    |(path, err)| path == &fx.src.join("file") && err.contains("cannot remove")
                ));
            } else {
                assert_eq!(fs::read(&target)?, b"body");
                assert!(
                    fork.bytes
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .is_empty()
                );
                assert_eq!(
                    report.unread_attribute_values,
                    [(
                        fx.src.join("file"),
                        1,
                        name.clone(),
                        AttributeFailure::Unapplied
                    )]
                );
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn failed_directory_settlement_preserves_earlier_attribute_failures() -> Result<()> {
        let fx = backup(1)?;
        let source = fx.src.join("directory");
        fs::create_dir(&source)?;
        let value = vec![0x46; 65_537];
        let name = capture_indirect_attribute(&fx, "directory", &value).await?;
        fs::remove_file(fx.pack(0, &value)?)?;
        let catalog = fx.cfg.join("t.db");
        let out = fx.out("damaged-directory-set");
        let restored = fx.restored(&out, "directory");
        let damage_set = move || {
            assert!(restored.is_dir());
            let db = rusqlite::Connection::open(&catalog)?;
            assert_eq!(
                db.execute("UPDATE AttributeSets SET hash = zeroblob(32)", [])?,
                1
            );
            Ok(())
        };
        let report = BEFORE_SETTLE
            .scope(Box::new(damage_set), fx.restore_all(&out))
            .await?;
        assert!(!report.is_complete(), "{report:?}");
        assert_eq!(report.unread_attribute_sets, std::slice::from_ref(&source));
        assert_eq!(
            report.unread_attribute_values,
            [(source, 1, name, AttributeFailure::Missing)]
        );
        Ok(())
    }

    #[tokio::test]
    async fn directory_settlement_clears_an_indirect_attribute_read_failure() -> Result<()> {
        let fx = backup(1)?;
        fs::create_dir(fx.src.join("directory"))?;
        let value = vec![0x46; 70 * 1024];
        let name = capture_indirect_attribute(&fx, "directory", &value).await?;

        let pack = fx.pack(0, &value)?;
        let hidden = fx.tmp.path().join("offline-pack");
        fs::rename(&pack, &hidden)?;
        let out = fx.out("retry-attributes");
        let restored = fx.restored(&out, "directory");
        let make_available = move || {
            assert!(
                restored.is_dir(),
                "Directory preparation must have finished"
            );
            fs::rename(&hidden, &pack)?;
            Ok(())
        };
        let report = BEFORE_SETTLE
            .scope(Box::new(make_available), fx.restore_all(&out))
            .await?;
        if report.is_complete() {
            assert!(report.unread_attribute_values.is_empty(), "{report:?}");
        } else {
            assert_eq!(
                report.unread_attribute_values,
                [(
                    fx.src.join("directory"),
                    1,
                    name,
                    AttributeFailure::Unapplied
                )]
            );
        }
        Ok(())
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn large_native_resource_fork_round_trips() -> Result<()> {
        use crate::engine::run::pack_testing::{HOOKS, Hooks};
        use crate::utils::attributes::{read_native, resource};
        use std::io::Read as _;
        use std::os::fd::AsFd as _;

        let fx = backup(1)?;
        fx.put("file", b"body")?;
        let source = fs::File::open(fx.src.join("file"))?;
        let mut expected = vec![0; 9 * 1024 * 1024 + 7];
        for (i, bytes) in expected.chunks_mut(resource::BLOCK).enumerate() {
            bytes.fill(u8::try_from(i)?);
        }
        rustix::fs::fsetxattr(
            &source,
            resource::NAME,
            &expected,
            rustix::fs::XattrFlags::empty(),
        )?;
        HOOKS
            .scope(
                Hooks {
                    trust_attributes: true,
                    ..Hooks::default()
                },
                fx.run(),
            )
            .await?;

        let selection = select(&fx.cfg, "t", None, None)?.context("selected version")?;
        let file = selection.files.first().context("selected file")?;
        let id = file.extended.id.context("resource fork was omitted")?;
        let hash = *selection.attribute_hashes.get(&id).context("set hash")?;
        let set = selection.catalog.restore_attribute_set(id, hash)?;
        assert_eq!(set.bindings.len(), 1);
        assert!(set.data.len() < 64);

        let out = fx.out("large-resource-fork");
        let report = fx.restore_all(&out).await?;
        assert!(
            report.is_complete() && report.metadata_warnings.is_empty(),
            "{report:?}"
        );
        let restored = fs::File::open(fx.restored(&out, "file"))?;
        let mut read = Vec::new();
        read_native(restored.as_fd(), resource::NAME, expected.len() as u64)?
            .read_to_end(&mut read)?;
        assert!(read == expected);
        drop(selection);
        rustix::fs::fremovexattr(&source, resource::NAME)?;
        let shorter = b"short replacement fork";
        rustix::fs::fsetxattr(
            &source,
            resource::NAME,
            shorter,
            rustix::fs::XattrFlags::empty(),
        )?;
        HOOKS
            .scope(
                Hooks {
                    trust_attributes: true,
                    ..Hooks::default()
                },
                fx.run(),
            )
            .await?;
        let selection = select(&fx.cfg, "t", None, None)?.context("selected newer version")?;
        let report = restore(
            selection,
            fx.words()?,
            &RestoreOptions {
                temp_dir: None,
                into: out.clone(),
                overwrite: true,
                wider_modes: false,
            },
        )
        .await?;
        assert!(
            report.is_complete() && report.metadata_warnings.is_empty(),
            "{report:?}"
        );
        let restored = fs::File::open(fx.restored(&out, "file"))?;
        read.clear();
        read_native(restored.as_fd(), resource::NAME, shorter.len() as u64)?
            .read_to_end(&mut read)?;
        assert_eq!(read, shorter);

        Ok(())
    }

    #[tokio::test]
    async fn equal_framing_reads_each_large_attribute_value_from_its_own_content() -> Result<()> {
        use crate::engine::run::pack_testing::{HOOKS, Hooks};
        use crate::utils::attributes::{SYSTEM, read_native, test_capture_values, test_set_native};
        use std::{io::Read, os::fd::AsFd};

        let mut left = vec![0; 5 * 1024 * 1024];
        left.push(1);
        let mut right = left.clone();
        *right.last_mut().context("Missing test byte")? = 2;
        let shared = vec![7; 5 * 1024 * 1024];
        let (name, shared_name): (&[u8], &[u8]) = if SYSTEM == 3 {
            (b"large", b"shared")
        } else {
            (b"user.large", b"user.shared")
        };

        let fx = backup(1)?;
        fx.put("a", b"")?;
        fx.put("b", b"")?;
        let probe = tempfile::tempfile_in(&fx.src)?;
        let native = test_set_native(probe.as_fd(), name, &left)
            .and_then(|()| test_set_native(probe.as_fd(), shared_name, &shared))
            .is_ok();
        drop(probe);
        if native {
            for (filename, bytes) in [("a", &left), ("b", &right)] {
                let file = fs::File::open(fx.src.join(filename))?;
                test_set_native(file.as_fd(), name, bytes)?;
                test_set_native(file.as_fd(), shared_name, &shared)?;
            }
            fx.run().await?;
        } else {
            let snapshot =
                |bytes: &[u8]| test_capture_values(&[(name, bytes), (shared_name, &shared)]);
            let (left_set, right_set) = (snapshot(&left), snapshot(&right));
            assert_eq!(left_set.missing, 0);
            assert_eq!(right_set.missing, 0);
            let hooks = Hooks {
                attribute_capture: Some(Arc::new(move |path| {
                    match path.file_name()?.to_str()? {
                        "a" => Some(left_set.clone()),
                        "b" => Some(right_set.clone()),
                        _ => None,
                    }
                })),
                ..Hooks::default()
            };
            HOOKS.scope(hooks, fx.run()).await?;
        }

        Box::pin(assert_distinct_large_values(
            &fx,
            name,
            shared_name,
            [("a", &left), ("b", &right)],
            &shared,
        ))
        .await?;
        let out = fx.out("both-large-values");
        let report = fx.restore_all(&out).await?;
        if native {
            assert!(report.is_complete(), "{report:?}");
            for (filename, expected) in [("a", &left), ("b", &right)] {
                let file = fs::File::open(fx.restored(&out, filename))?;
                for (name, value) in [(name, expected), (shared_name, &shared)] {
                    let mut actual = Vec::new();
                    read_native(file.as_fd(), name, value.len() as u64)?
                        .read_to_end(&mut actual)?;
                    assert!(actual == *value, "Wrong restored value for {filename}");
                }
            }
        } else {
            assert!(!report.is_complete(), "{report:?}");
            for filename in ["a", "b"] {
                assert!(
                    report
                        .unread_attribute_values
                        .iter()
                        .any(|(path, _, _, failure)| {
                            *path == fx.src.join(filename)
                                && *failure == AttributeFailure::Unapplied
                        }),
                    "{report:?}"
                );
            }
        }
        Ok(())
    }

    async fn assert_distinct_large_values(
        fx: &Fixture,
        name: &[u8],
        shared_name: &[u8],
        expected: [(&str, &[u8]); 2],
        shared: &[u8],
    ) -> Result<()> {
        let selection = select(&fx.cfg, "t", None, None)?.context("Missing selection")?;
        let catalog = &selection.catalog;
        let unlocked = crate::engine::recipients::unlock(catalog, fx.words()?, "t")?;
        let opener = reader_of(&unlocked);
        let (sources, unread) = restore_sources(catalog, None)?;
        let keys = super::packs::PackKeys::new(opener.recipient);
        let scratch = crate::engine::ownership::reader_base(catalog.db_path(), None)?;
        let reader = stream::ChunkReader {
            catalog,
            key_material: (opener, &fx.naming_key),
            sources: &sources,
            unread: &unread,
            keys: &keys,
            bindings: None,
            scratch: Some((&scratch, None)),
            health: &SourceHealth::default(),
            existing: None,
        };
        assert_eq!(selection.attribute_hashes.len(), 2);
        for (filename, expected) in expected {
            let file = selection
                .files
                .iter()
                .find(|file| file.path == fx.src.join(filename))
                .context("Missing selected file")?;
            assert_eq!(file.hash, ContentId::Empty);
            let hash = file
                .extended
                .id
                .and_then(|id| selection.attribute_hashes.get(&id))
                .copied();
            let loaded = Box::pin(metadata::Metadata::load(
                file.extended,
                &reader,
                None,
                hash,
                file.attributes.mode,
            ))
            .await?;
            assert_eq!(
                loaded.indirect_unread,
                [] as [(u8, Vec<u8>, AttributeFailure); 0]
            );
            anyhow::ensure!(
                loaded.test_native_value(name).as_deref() == Some(expected),
                "Wrong distinct attribute value for {filename}"
            );
            anyhow::ensure!(
                loaded.test_native_value(shared_name).as_deref() == Some(shared),
                "Wrong shared attribute value for {filename}"
            );
        }
        catalog.check()
    }

    #[tokio::test]
    async fn restore_lists_every_path_and_name_of_an_unreadable_attribute() -> Result<()> {
        use crate::engine::run::pack_testing::{HOOKS, Hooks};
        use crate::utils::attributes::{SYSTEM, encoding::test_snapshot};

        let value = vec![0x46; 70 * 1024];
        let name: &[u8] = if SYSTEM == 3 {
            b"resource"
        } else {
            b"user.resource"
        };
        let snapshot = test_snapshot(name, &value);
        let fx = backup(1)?;
        let names = ["a", "b", "c", "d", "e"];
        for name in names {
            fx.put(name, b"")?;
        }
        let hooks = Hooks {
            attribute_capture: Some(Arc::new(move |path| {
                names
                    .iter()
                    .any(|name| path.file_name().is_some_and(|file| file == *name))
                    .then(|| snapshot.clone())
            })),
            ..Hooks::default()
        };
        HOOKS.scope(hooks, fx.run()).await?;
        let path = fx.pack(0, &value)?;
        fs::remove_file(path)?;
        let db = rusqlite::Connection::open(fx.catalog()?.db_path())?;
        for (folder, failure) in [
            ("newly-missing-attributes", AttributeFailure::Missing),
            ("accepted-attribute-loss", AttributeFailure::AcceptedLoss),
        ] {
            if failure == AttributeFailure::AcceptedLoss {
                db.execute(
                    "INSERT INTO LostChunks SELECT chunk_id, 1,1 FROM Contents WHERE form = 1",
                    [],
                )?;
            }
            let out = fx.out(folder);
            let report = fx.restore_all(&out).await?;
            assert_eq!(
                (report.restored, report.selected),
                (names.len(), names.len())
            );
            assert!(!report.is_complete());
            assert_eq!(
                report.unread_attribute_values,
                names.map(|file| (fx.src.join(file), 1, b"user.resource".to_vec(), failure))
            );
            for name in names {
                assert!(fx.restored(&out, name).is_file());
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn restore_reports_both_kinds_of_gap_in_one_attribute() -> Result<()> {
        let fx = backup(1)?;
        fx.put("file", b"")?;
        let value = vec![0x46; crate::utils::chunk::MAX_CHUNK_LEN + 1];
        let name = capture_indirect_attribute(&fx, "file", &value).await?;
        fs::remove_file(fx.pack(0, &value)?)?;
        let db = rusqlite::Connection::open(fx.catalog()?.db_path())?;
        db.execute(
            "INSERT INTO LostChunks SELECT chunk_id, 1,1 FROM ContentChunks WHERE seq = 0",
            [],
        )?;
        let report = fx.restore_all(&fx.out("mixed-attribute-gaps")).await?;
        assert_eq!(report.restored, 1);
        assert_eq!(
            report.unread_attribute_values,
            [(
                fx.src.join("file"),
                1,
                name,
                AttributeFailure::AcceptedLossAndMissing
            )]
        );
        Ok(())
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
                label: None,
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
                lock: CatalogLock::try_acquire(&self.cfg, "t")?,
            };
            run(request).await?;
            Ok(())
        }

        fn catalog(&self) -> Result<SqliteCatalog> {
            SqliteCatalog::open(&self.cfg.join("t.db"))
        }

        /// The founding words, parsed again for each use as a restore takes them.
        pub(super) fn words(&self) -> Result<Words> {
            parse_phrase(&self.phrase)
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
            restore(selection, self.words()?, &options).await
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
            fx.words()?,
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
            fx.words()?,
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
            fx.words()?,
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
            fx.words()?,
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
            fx.words()?,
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

        let tmp = TempRoot::new()?;
        let catalog = SqliteCatalog::initialize(&tmp.path().join("t.db"))?;
        crate::db::sqlite::save_backup_id_in(
            &rusqlite::Connection::open(catalog.db_path())?,
            &crate::format1::sign::BackupId::parse(&[7; 32])?,
        )?;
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
        let fx = backed_up(&[("a.txt", b"hello world"), ("sub/b.txt", b"second")], 1).await?;
        let catalog = fx.catalog()?;
        let dest = catalog
            .destinations()?
            .pop()
            .context("missing destination")?;
        let ident = dest.ident.context("missing destination identity")?;
        let conn = rusqlite::Connection::open(catalog.db_path())?;
        conn.execute(
            "UPDATE Destinations SET kind = 'detached', target = ?1 WHERE dest_id = ?2",
            rusqlite::params![
                DestinationKind::detached_target_of(dest.kind, &ident),
                dest.id
            ],
        )?;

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

    #[tokio::test]
    async fn a_carried_link_name_restores_its_older_content_on_a_separate_inode() -> Result<()> {
        let fx = backup(1)?;
        fx.put("old", b"old")?;
        fs::hard_link(fx.src.join("old"), fx.src.join("new"))?;
        fx.run().await?;
        fs::remove_file(fx.src.join("new"))?;
        fx.put("new", b"new")?;
        fx.run().await?;

        // Model a name carried from the first version of the original group.
        let catalog = fx.catalog()?;
        let conn = rusqlite::Connection::open(catalog.db_path())?;
        conn.execute_batch(
            "UPDATE Entries SET link_group = (SELECT min(link_group) FROM LinkGroups),
                 state = CASE WHEN name = x'6f6c64' THEN 2 ELSE 0 END
             WHERE is_active = 1 AND kind = 'file';",
        )?;
        catalog.check()?;

        let out = fx.out("carried-hard-link");
        let report = fx.restore_all(&out).await?;
        assert!(report.is_complete(), "{report:?}");
        assert_eq!((report.restored, report.linked), (2, 0));
        let old = fx.restored(&out, "old");
        let new = fx.restored(&out, "new");
        assert_eq!(fs::read(&old)?, b"old");
        assert_eq!(fs::read(&new)?, b"new");
        assert_ne!(fs::metadata(old)?.ino(), fs::metadata(new)?.ino());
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

    /// Words that are not of a recipient of the backup are refused before
    /// content is read and before anything is created.
    #[tokio::test]
    async fn a_wrong_mnemonic_fails_before_anything_is_read_or_written() -> Result<()> {
        let fx = backup(1)?;
        fx.put("a.txt", b"hello world")?;
        fx.run().await?;
        let other = Words::generate()?;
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
        let Err(err) = restore(selection, other, &options).await else {
            return Err(anyhow!("restored with a mnemonic of another backup"));
        };

        assert!(
            err.to_string()
                .contains("These 24 recovery words do not match"),
            "{err:#}"
        );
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
                restore_reporting(selection, fx.words()?, &options, Some(&progress)),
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
            restore_reporting(selection, fx.words()?, &options, Some(&progress)),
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
                restore_reporting(selection, fx.words()?, &options, Some(&progress)).await?;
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
        restore(selected()?, fx.words()?, &options).await?;
        fs::remove_file(fx.restored(&options.into, "b"))?;
        let progress = Progress::default();
        let report = restore_reporting(selected()?, fx.words()?, &options, Some(&progress)).await?;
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
        let report = restore_reporting(selection, fx.words()?, &options, Some(&progress)).await?;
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
        let key = crate::utils::hash::test_keys()?;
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

    /// A content whose session wrap does not open fails its files, and the
    /// others (of another session) are restored.
    #[tokio::test]
    async fn a_key_that_cannot_be_unwrapped_fails_its_files() -> Result<()> {
        let fx = backed_up_in_separate_packs(&[("a.txt", b"hello world"), ("b.txt", b"second")], 1)
            .await?;
        let conn = rusqlite::Connection::open(fx.cfg.join("t.db"))?;
        conn.execute(
            "UPDATE SessionWraps SET wrapped = zeroblob(length(wrapped))
             WHERE session_id = (SELECT session_id FROM Keys WHERE key_id = ?1)",
            [packs::encoding(&fx, b"hello world", 0)?.key_id],
        )?;
        drop(conn);

        let out = fx.out("out");
        let report = fx.restore_all(&out).await?;

        assert_eq!((report.selected, report.restored), (2, 1));
        let reason = report.failed.first().map(|(_, reason)| reason.as_str());
        assert!(
            reason.is_some_and(|reason| reason.contains("cannot open the pack key")),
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
