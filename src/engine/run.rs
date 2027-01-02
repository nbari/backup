mod packs;
mod source;
mod unmounted;
#[cfg(test)]
pub(super) use packs::testing as pack_testing;
pub(super) use packs::{RepairPacks, RepairTarget, repair as repair_packs};
pub(crate) use unmounted::check_before_keys;

use super::progress::{Phase, Progress};
use crate::{
    db::sqlite::{
        AttributeLook, CachedFiles, Carried, Destination, DestinationSeal, LatestVersion,
        MountPoint, SCAN_BATCH, ScanChanges, ScanFile, ScanFiles, ScanRecord, ScannedEntry,
        ScannedFile, SqliteCatalog, UnreadKind, UnreadRoot,
    },
    engine::{
        destination,
        format1::{self, PublicationStatus},
        lock::CatalogLock,
        reserved_work_name, scratch as work_scratch,
        seal::{SealKeys, Sealing},
        verify::Sample,
        walk::{
            DiskNamespaces, Listed, MissingMount, MountIdentity, Mounts, UnreadReason, Volume,
            WalkExclusions, Walked, listing, mount_identity, open_plainly, unmounted_above,
            volume_gone, volume_of, walk,
        },
        wkey,
        write::{Place, Recorder, Wrote, reconcile},
    },
    storage::{Namespace, Store, spool::Scratch},
    utils::{
        format::escaped_path,
        hash::{ContentId, open_plain},
        stat::{Observed, Special, Unchecked},
    },
};
use anyhow::{Context, Result, anyhow};
use futures::stream::{FuturesUnordered, StreamExt};
use rustix::io::Errno;
use std::{
    cmp,
    collections::{BTreeSet, HashMap, HashSet},
    os::fd::{AsFd, BorrowedFd, OwnedFd},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, OnceLock, PoisonError,
        atomic::{AtomicBool, Ordering},
    },
};
use tokio::{
    fs::{OpenOptions, remove_file},
    io::{self, AsyncWriteExt},
    sync::Semaphore,
};
use tracing::{debug, instrument, warn};

pub type ProgressCallback = Arc<dyn Fn(RunProgress) + Send + Sync>;

#[derive(Clone, Debug)]
pub enum RunProgress {
    FilesDiscovered(usize),
    FileFinished,
    /// Scanned content groups that needed no storage work.
    ContentGroupsExamined(usize),
    MetadataFilesWritten(usize),
    MetadataWriteStarted(usize),
    /// Start of the store phase, with the number of contents to process.
    StorePhaseStarted(usize),
}

pub use crate::engine::walk::IgnoreRules;

#[must_use]
pub fn scan_worker_count() -> usize {
    #[cfg(test)]
    if let Ok(Some(workers)) = packs::testing::HOOKS.try_with(|hooks| hooks.scan_workers) {
        return workers;
    }
    // Logical parallelism available to this process. `available_parallelism`
    // returns a `NonZeroUsize` (always ≥ 1) and respects the CPU affinity mask;
    // fall back to 1 if it can't be queried. Reserve 2 threads for the async
    // runtime and main thread, and cap the worker-id space at `u8::MAX`.
    let logical = std::thread::available_parallelism().map_or(1, std::num::NonZeroUsize::get);
    cmp::min(logical.saturating_sub(2).max(1), u8::MAX as usize)
}

/// Allow carrying missing mounts before the first completed run after recovery.
pub struct CarryUnmounted;

pub struct RunBackupRequest {
    pub name: String,
    pub label: Option<String>,
    pub config_dir: PathBuf,
    pub ignore_rules: IgnoreRules,
    pub dry_run: bool,
    /// Read every file for its content, also one that is as the last scan saw
    /// it.
    pub rehash: bool,
    /// What a file is not compared on with the stat cache
    /// (`--ignore-inode`, `--ignore-ctime`): the inode number, the change
    /// time. A file found unchanged so is not known to be on those fields,
    /// and a run that compares them reads it.
    pub unchecked: Unchecked,
    /// Mount points of the version before that nothing is mounted on any
    /// more, for good: the directories are walked as they are, and what was
    /// below them and is not there now ends.
    pub accept_unmounted: Vec<PathBuf>,
    /// Carry missing mounts on purpose before the first completed run after recovery.
    pub carry_unmounted: Option<CarryUnmounted>,
    /// A disk destination refused only because its directory, or the
    /// backup's namespace in it, is not there (a disk that is not mounted,
    /// [`crate::storage::NotMounted`]) is reported as absent
    /// ([`DestinationOutcome::Absent`]) instead of failed: a disk rotated
    /// away. It is still left out of the run, and its history is checked
    /// when it is next admitted, as for a failed one. Whether the run then
    /// succeeds is the caller's to tell (one destination at least has to seal
    /// the version).
    pub allow_absent: bool,
    /// Where a pack that is too long for memory is kept while it is stored:
    /// the configuration directory when there is none.
    pub temp_dir: Option<PathBuf>,
    pub progress: Option<ProgressCallback>,
    /// The backup's lock, taken by the caller before anything else is done for
    /// the run (the command line takes it before it asks for the mnemonic). The
    /// run keeps it until its last write is done.
    pub lock: CatalogLock,
}

/// A share of the backup's lock. Whatever writes for a run owns one until it is
/// done, so the lock outlives the run for exactly as long as something of it
/// still writes.
type LockShare = Arc<CatalogLock>;

#[derive(Debug)]
pub(crate) struct DestinationModeError {
    name: String,
    metadata_only: bool,
}

impl DestinationModeError {
    pub(crate) const fn reason(&self) -> &'static str {
        if self.metadata_only {
            "--metadata-only requires a backup with no attached destination. Run without --metadata-only"
        } else {
            "No destination configured or all destinations are detached"
        }
    }
}

impl std::fmt::Display for DestinationModeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}. No version was recorded.", self.reason())?;
        if !self.metadata_only {
            write!(
                f,
                " Use `backup edit {} --to PATH` to add a destination.",
                self.name
            )?;
        }
        Ok(())
    }
}

impl std::error::Error for DestinationModeError {}

pub(crate) fn check_destination_mode(
    catalog: &SqliteCatalog,
    name: &str,
    dry_run: bool,
    metadata_only: bool,
) -> Result<()> {
    if dry_run && !metadata_only {
        return Ok(());
    }
    let attached = catalog
        .destinations()?
        .iter()
        .any(|dest| dest.kind != crate::storage::DestinationKind::Detached);
    if attached == metadata_only {
        return Err(DestinationModeError {
            name: name.to_owned(),
            metadata_only,
        }
        .into());
    }
    Ok(())
}

#[derive(Default)]
pub struct RunBackupResult {
    details: bool,
    disk_probes: Vec<super::capacity::DiskProbe>,
    pub(crate) scanned: bool,
    pub(crate) supplied: bool,
    pub(crate) stop_reason: &'static str,
    pub(crate) publication_refusal: Option<String>,
    pub(crate) completed_at: Option<i64>,
    started_at: i64,
    pub(crate) history: Option<crate::db::sqlite::VersionDetails>,
    pub(crate) changes: ScanChanges,
    pub(crate) scanned_bytes: u128,
    pub(crate) read_bytes: u128,
    pub(crate) unread: crate::engine::verify::Sample<PathBuf>,
    pub(crate) mount_warnings: Vec<String>,
    pub(crate) excluded_cache_paths: Sample<PathBuf>,
    pub version: i64,
    pub scanned_files: usize,
    /// How many of them the scan read for their content: the others were
    /// found as the last scan saw them (see `--rehash`). Reads to seal a
    /// content for a destination are not counted.
    pub read_files: usize,
    /// How many stored files changed while they were read, including ones
    /// carried from earlier versions. A fresh torn read is logged and retried.
    pub torn_files: usize,
    pub(crate) torn_paths: Sample<PathBuf>,
    pub excluded_caches: usize,
    pub excluded_destination_dirs: usize,
    pub skipped_entries: usize,
    pub skipped_files_log: PathBuf,
    /// Number of distinct packs created or copied at one or more destinations.
    pub stored_packs: usize,
    /// Number of usable destinations the objects were written to.
    pub destination_count: usize,
    /// What the run did at each configured destination, in the order they were
    /// added. Empty for a dry run.
    pub destinations: Vec<DestinationReport>,
    pub warnings: crate::engine::verify::Sample,
    /// Scratch entries found in the temporary base and any trouble listing it.
    pub scratch_warnings: Vec<String>,
}

/// What a run did at one destination.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DestinationReport {
    pub(crate) id: i64,
    pub(crate) kind: crate::storage::DestinationKind,
    pub(crate) work: DestinationWork,
    pub target: String,
    /// Objects written to it this run.
    pub stored: usize,
    /// Whether it holds every chunk of the run's version.
    pub held: bool,
    /// Whether the run's version is sealed there: it holds every chunk of the
    /// version and the catalog published there has the version, so the version
    /// can be recovered from this destination alone.
    pub sealed: bool,
    /// The generation of the newest head on record there once the run is
    /// done: the one this run published there, or the one it found there.
    /// The number `backup recover --at-least` takes.
    pub generation: Option<u64>,
    /// The code of the newest authenticated and confirmed catalog there.
    pub catalog_code: Option<String>,
    pub outcome: DestinationOutcome,
    pub(crate) latest_sealed: Option<i64>,
    pub(crate) reason: Option<&'static str>,
    pub(crate) capacity: Option<super::capacity::Capacity>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum DestinationWork {
    Unadmitted,
    Admitted,
    CoverageKnown,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DestinationOutcome {
    /// The run wrote what it had to write there.
    Supplied,
    /// The destination is detached: a recovery gave its path to the disk it
    /// recovered from, and it is at no path until `edit` points it at one.
    Detached,
    /// The destination did not get everything; this is the first error. After
    /// a pack could not be written the run left the destination alone and went
    /// on with the others. A pack that could not be read from the destinations
    /// holding it is missing here alone: the run went on storing the rest.
    Failed(String),
    /// With `allow_absent`: a disk that is not mounted (`reason`), so the run
    /// left it alone, with the newest completed version sealed there and when
    /// it was completed (none when nothing is sealed there): a disk that
    /// died shows by how old that gets.
    Absent {
        reason: String,
        last_sealed: Option<LatestVersion>,
    },
}

/// A destination the run can write to.
struct Target {
    id: i64,
    name: String,
    store: Store,
    /// The identity in its marker.
    ident: Option<[u8; 16]>,
}

/// What went wrong at the targets (by index).
#[derive(Default)]
struct Trouble {
    /// The first admission or write error of each failed target.
    failed: HashMap<usize, String>,
    admission_reasons: HashMap<usize, &'static str>,
    /// The disks refused at admission for not being mounted.
    not_mounted: HashSet<usize>,
    publication_failed: HashSet<usize>,
    /// The first confirmed pack loss at each target that has one. It takes
    /// precedence in the report so the repair command is visible.
    pack_reads: HashMap<usize, String>,
    /// The first reason a working target lacked a pack or chunk.
    incomplete: HashMap<usize, String>,
    /// With `allow_absent`, the disks refused only for not being mounted,
    /// with the newest completed version sealed at each. Each one is in
    /// `failed` too, so nothing is planned for it.
    absent: HashMap<usize, Option<LatestVersion>>,
}

impl Trouble {
    /// Why a target did not get everything, if it did not.
    fn of(&self, index: usize) -> Option<&String> {
        self.pack_reads
            .get(&index)
            .or_else(|| self.failed.get(&index))
            .or_else(|| self.incomplete.get(&index))
    }
}

type Failures = Arc<Mutex<Trouble>>;

/// Result of the upload phase.
struct UploadOutcome {
    /// Number of copies written and recorded at each destination.
    copies: HashMap<i64, usize>,
    /// Packs newly stored during this run.
    stored_packs: usize,
    warnings: crate::engine::verify::Sample,
    /// The scanned files left out because they changed or could not be read
    /// when their content was to be stored: the next run reads them.
    read_again: Vec<UnreadRoot>,
}

type ScanTask = tokio::task::JoinHandle<Result<Result<Option<Scanned>, ScanUnread>>>;

/// The tasks one phase of a run has started.
type Tasks<T> = FuturesUnordered<tokio::task::JoinHandle<T>>;

/// The tasks of the scan: each gives what it found of one file, or the file
/// when it could not be read.
type ScanTasks = Tasks<Result<Result<Option<Scanned>, ScanUnread>>>;

struct ScanUnread {
    path: PathBuf,
    subtree: bool,
    reason: UnreadReason,
}

impl ScanUnread {
    fn into_root(self) -> UnreadRoot {
        UnreadRoot {
            reason: self.reason.recorded(&self.path),
            reason_code: i64::from(self.reason.code()),
            kind: self.reason.kind(),
            path: self.path,
            subtree: self.subtree,
        }
    }
}

fn oversized_unread(parents: BTreeSet<PathBuf>) -> Vec<UnreadRoot> {
    parents
        .into_iter()
        .map(|path| UnreadRoot {
            path,
            subtree: true,
            reason: "A descendant path exceeds the catalog byte limit. See the skipped files log."
                .to_owned(),
            reason_code: crate::db::sqlite::PATH_LIMIT_REPORT,
            kind: UnreadKind::Other,
        })
        .collect()
}

pub(crate) fn unread_hint(name: &str) -> String {
    format!(
        "Fix the permissions or add an exclusion pattern to a readable parent's .backupignore. \
         For a file added with -f, use `backup edit {name} --rm-file PATH`."
    )
}

/// Set when a run is on its way out with an error: tasks that have not begun
/// their work give it up.
type Stop = Arc<AtomicBool>;

/// Wait for every task of a phase that failed, so none of them is still reading
/// sources or writing to a destination or the skipped-files log once the run has
/// returned. A task that is dropped instead keeps running, and keeps its share of
/// the lock: the backup would stay locked for a while after the run had failed.
/// Their results no longer matter: the run already has its error.
async fn settle<T>(stop: &Stop, tasks: &mut Tasks<T>) {
    stop.store(true, Ordering::Relaxed);
    while tasks.next().await.is_some() {}
}

#[derive(Default)]
struct QueuedScan {
    queued_files: usize,
    excluded_cache_paths: Sample<PathBuf>,
    excluded_destination_dirs: HashSet<PathBuf>,
    warnings: Vec<String>,
    /// The entries that are not regular files, recorded as they were found.
    others: Vec<ScannedEntry>,
    /// Entries that could not be read. Their state is unknown: what the
    /// version before had there is carried (`unread`).
    skipped_entries: usize,
    /// What could not be read, nor told absent.
    unread: Vec<ScanUnread>,
    oversized_paths: Sample<PathBuf>,
    oversized_roots: BTreeSet<PathBuf>,
    unmounted: unmounted::CarriedMounts,
    /// The mount points found, with the device mounted on each.
    mounts: Vec<MountPoint>,
    /// Entries that are reported in the skipped log although their state is known:
    /// configured files (`-f/--file`) that were deleted, and files of the
    /// configuration directory that are never stored. They do not stop the run from closing deleted files.
    reported_entries: usize,
}

impl QueuedScan {
    fn exclude_cache(&mut self, path: PathBuf, source: &Path) {
        if path == source {
            self.warnings.push(format!(
                "Source directory {} has a valid CACHEDIR.TAG. Its contents are excluded \
                 except for the tag and any separately named sources.",
                escaped_path(&path)
            ));
        }
        self.excluded_cache_paths.push(path);
    }

    /// Count `path` as skipped, and what it had as carried.
    fn unread(&mut self, path: PathBuf, subtree: bool, reason: UnreadReason) {
        self.skipped_entries += 1;
        self.unread.push(ScanUnread {
            path,
            subtree,
            reason,
        });
    }

    async fn walk_error(
        &mut self,
        path: PathBuf,
        subtree: bool,
        reason: UnreadReason,
        log: Option<&Path>,
    ) -> Result<()> {
        let message = format!(
            "Walk error: {}: {}",
            escaped_path(&path),
            reason.recorded(&path)
        );
        log_skipped_entry(log, &message).await?;
        // The ancestor is reportable, but its other descendants were scanned.
        if path.as_os_str().as_encoded_bytes().len() > crate::db::sqlite::MAX_PATH_BYTES {
            if let Some(ancestor) = path.ancestors().skip(1).find(|parent| {
                parent.as_os_str().as_encoded_bytes().len() <= crate::db::sqlite::MAX_PATH_BYTES
            }) {
                self.oversized_roots.insert(ancestor.to_path_buf());
            }
            self.skipped_entries += 1;
            self.oversized_paths.push(path);
        } else {
            self.unread(path, subtree, reason);
        }
        Ok(())
    }

    /// Carry a whole source and keep its missing mounts on record.
    fn carry_source(
        &mut self,
        path: &Path,
        subtree: bool,
        mounts: &Mounts,
        volumes: &Volumes,
    ) -> Option<String> {
        let gone = unmounted::gone_above(mounts, path, subtree);
        let (outermost, ..) = gone.first()?;
        let reason = MissingMount::AboveSource.reason(outermost);
        self.unmounted.source(path, &gone);
        if subtree {
            self.unmounted.walked(
                path,
                false,
                unmounted::missing_below(mounts, path).cloned().collect(),
            );
        }
        self.unread(
            path.to_path_buf(),
            subtree,
            UnreadReason::CarriedMount(reason.clone()),
        );
        self.mounts
            .extend(gone.into_iter().map(|gone| volumes.not_mounted(gone)));
        Some(reason)
    }
}

#[derive(Default)]
struct ScanResults {
    #[cfg(test)]
    files: Vec<Scanned>,
    file_count: usize,
    excluded_cache_paths: Sample<PathBuf>,
    excluded_destination_dirs: usize,
    others: Vec<ScannedEntry>,
    skipped_entries: usize,
    /// What could not be read, nor told absent.
    unread: Vec<ScanUnread>,
    oversized_paths: Sample<PathBuf>,
    oversized_roots: BTreeSet<PathBuf>,
    unmounted: unmounted::CarriedMounts,
    /// The mount points found, with the device mounted on each.
    mounts: Vec<MountPoint>,
    /// How many of `files` were read for their content.
    read_files: usize,
    scanned_bytes: u128,
    read_bytes: u128,
    cached_files: usize,
    has_links: bool,
    saw_links: bool,
    saw_unproven: bool,
    /// How many of `files` changed while they were read.
    torn_paths: Sample<PathBuf>,
    attribute_bytes: usize,
    warnings: Vec<String>,
}

/// A file as the scan has it, and whether it was read for that.
type Scanned = ScanFile;

/// Run a backup metadata scan.
///
/// The run works under the backup's lock, which the request brings. Only a live
/// run starts the skipped-files log anew. Everything
/// that writes for the run holds a share of the lock until it is done: the tasks
/// that hash and store, the thread that commits the metadata, and each step that
/// puts a pack in place or records its copy. The lock is therefore never free while something of this
/// run still writes to the catalog or puts a pack in place, whatever becomes of
/// the run itself: an error (the run also waits for its tasks before it returns
/// one), a caller that stops waiting for the result, or a runtime that is shut
/// down. The skipped-files log is a diagnostics file and is not part of this: a
/// write to it that was already handed to a thread when the run was abandoned
/// still goes through.
///
/// # Errors
/// Returns an error if the lock is not this backup's, if the configured backup
/// cannot be scanned or the metadata database cannot be updated.
pub async fn run(request: RunBackupRequest) -> Result<RunBackupResult> {
    run_in_mode(request, false).await
}

/// Record a version without storing data.
///
/// # Errors
/// Returns the same errors as [`run`], except that this requires the backup
/// to have no attached destination.
pub async fn run_metadata_only(request: RunBackupRequest) -> Result<RunBackupResult> {
    run_in_mode(request, true).await
}

async fn run_in_mode(request: RunBackupRequest, metadata_only: bool) -> Result<RunBackupResult> {
    let mut probes = Vec::new();
    let mut result = run_with_probes(request, &mut probes, None, None, metadata_only).await?;
    result.warnings.extend(probes);
    Ok(result)
}

pub(crate) async fn run_with_probes(
    request: RunBackupRequest,
    probes: &mut Vec<String>,
    outage_warning: Option<crate::storage::s3::OutageWarning>,
    meter: Option<&Arc<Progress>>,
    metadata_only: bool,
) -> Result<RunBackupResult> {
    let mut report = None;
    run_reported(
        request,
        probes,
        outage_warning,
        meter,
        (false, metadata_only),
        None,
        &mut report,
    )
    .await?;
    let mut report = report.ok_or_else(|| anyhow!("The run ended without a report"))?;
    probes.append(&mut report.mount_warnings);
    if let Some(why) = &report.publication_refusal {
        anyhow::bail!("{why}");
    }
    Ok(report)
}

#[instrument(name = "run", skip(request, probes, meter, preview, report))]
pub(crate) async fn run_reported(
    mut request: RunBackupRequest,
    probes: &mut Vec<String>,
    outage_warning: Option<crate::storage::s3::OutageWarning>,
    meter: Option<&Arc<Progress>>,
    options: (bool, bool),
    preview: Option<Arc<SealKeys>>,
    report: &mut Option<RunBackupResult>,
) -> Result<()> {
    // Absolute from here on, as the lock is: the run works on the backup the lock
    // was taken for, wherever the working directory goes meanwhile.
    request.config_dir = std::path::absolute(&request.config_dir)?;
    let config = request.config_dir.clone();
    run_inner(
        request,
        RunWarnings {
            probes,
            outage_warning,
        },
        meter,
        options,
        preview,
        report,
    )
    .await
    .map_err(|err| crate::db::space::configuration(err, &config))
}

struct RunWarnings<'a> {
    probes: &'a mut Vec<String>,
    outage_warning: Option<crate::storage::s3::OutageWarning>,
}

#[cfg(test)]
tokio::task_local! {
    static BEFORE_TARGET_ADMISSION: Box<dyn Fn() -> Result<()>>;
}

async fn run_inner(
    request: RunBackupRequest,
    warnings: RunWarnings<'_>,
    meter: Option<&Arc<Progress>>,
    (details, metadata_only): (bool, bool),
    preview_hashes: Option<Arc<SealKeys>>,
    report: &mut Option<RunBackupResult>,
) -> Result<()> {
    use crate::db::space;
    request
        .lock
        .ensure_covers(&request.config_dir, &request.name)?;

    let started_at = crate::db::sqlite::history::unix_seconds(std::time::SystemTime::now());
    let skipped_files_log = request
        .config_dir
        .join(format!("{}-skipped_files.log", request.name));
    debug!("Skipped files log: {}", escaped_path(&skipped_files_log));

    let db_file = request.config_dir.join(format!("{}.db", request.name));
    let preview = prepare_run_catalog(&request, &db_file, metadata_only)?;
    let (accepted, nothing_to_let_go) = let_go(&preview, &request.accept_unmounted)?;
    let directories = preview.configured_directories()?;
    let files = preview.configured_files()?;
    let excluded_destinations = DiskNamespaces::configured(&preview)?;
    let check = unmounted::Check::at_start(
        &preview,
        &accepted,
        (&directories, &files),
        &excluded_destinations,
        (request.carry_unmounted.is_some(), request.dry_run),
    )?;
    let catalog = if request.dry_run {
        preview
    } else {
        drop(preview);
        SqliteCatalog::open(&db_file).map_err(space::unrecorded)?
    };
    let lock: LockShare = Arc::new(request.lock);
    // A walk holds a descriptor for each level of the directory it is in.
    crate::engine::walk::raise_descriptor_limit();

    let temp = std::path::absolute(request.temp_dir.as_deref().unwrap_or(&request.config_dir))?;
    let scratch = scratch_of(&temp, request.dry_run)
        .map_err(|err| space::unrecorded(space::temporary(err, &temp)))?;
    // The writer files are left out of the sources. One that cannot be looked
    // at is told before anything is changed too.
    let mut key_caches = KeyCaches::of(&request.config_dir).await?;
    key_caches.scratch_base = tokio::fs::canonicalize(scratch.directory()).await.ok();
    let scratch_warnings =
        work_scratch::existing_warnings(&request.config_dir, scratch.directory());

    let keys = if request.dry_run {
        preview_hashes.map_or_else(|| preview_keys(&catalog), Ok)?
    } else {
        let writer = catalog.format1_writer(&lock)?;
        SealKeys::new(writer.credential()?.backup_keys())?
    };
    let stop = Stop::default();
    let ctx = ScanCtx {
        catalog: &catalog,
        label: request.label.as_deref(),
        rehash: request.rehash,
        unchecked: request.unchecked,
        accept_unmounted: &accepted,
        check_mounts: check.as_ref(),
        directories: &directories,
        files: &files,
        ignore_rules: request.ignore_rules,
        progress: request.progress.as_ref(),
        meter,
        skipped_files_log: (!request.dry_run).then_some(skipped_files_log.as_path()),
        key_caches: &key_caches,
        live_scratch: None,
        excluded_destinations,
        naming_key: &keys,
        packing: None,
        supply_indirect: false,
        stop: &stop,
        lock: &lock,
    };
    let report = report.insert(RunBackupResult {
        details,
        started_at,
        scratch_warnings,
        skipped_files_log: skipped_files_log.clone(),
        skipped_entries: nothing_to_let_go.len(),
        ..RunBackupResult::default()
    });
    let work = Box::pin(scan_and_store(
        ctx,
        &scratch,
        &temp,
        (request.dry_run, request.allow_absent),
        &nothing_to_let_go,
        warnings,
        report,
    ))
    .await;
    report.finish_capacity(&request.config_dir, &request.name, &catalog);
    work?;

    if !request.dry_run && report.skipped_entries == 0 {
        report.stop_reason = "Skipped-file log could not be cleaned up";
        cleanup_skipped_log(&skipped_files_log).await?;
    }
    Ok(())
}

fn preview_keys(catalog: &SqliteCatalog) -> Result<Arc<SealKeys>> {
    let key = wkey::load_writer(&catalog.format1_key_path())?;
    anyhow::ensure!(
        key.current().backup().matches(&catalog.backup_id()?),
        "Writer file belongs to another backup"
    );
    SealKeys::new(key.current().backup_keys())
}

fn prepare_run_catalog(
    request: &RunBackupRequest,
    db_file: &Path,
    metadata_only: bool,
) -> Result<SqliteCatalog> {
    anyhow::ensure!(
        db_file.exists(),
        "No backup named \"{}\" found. Create a new backup first.",
        request.name
    );
    let preview = request
        .lock
        .read_catalog()
        .map_err(crate::db::space::unrecorded)?;
    preview.check_excludes()?;
    preview.check_new_label(request.label.as_deref())?;
    check_destination_mode(&preview, &request.name, request.dry_run, metadata_only)?;
    Ok(preview)
}

async fn prepare_scan(
    ctx: &mut ScanCtx<'_>,
    scratch: &Scratch,
    temp: &Path,
    allow_absent: bool,
    nothing_to_let_go: &[PathBuf],
    warnings: RunWarnings<'_>,
    report: &mut RunBackupResult,
) -> Result<(Recorder, PreparedTargets, Arc<ScanWork>)> {
    use crate::db::space::unrecorded;
    let (catalog, lock) = (ctx.catalog, ctx.lock);
    // Destinations are admitted before the skipped-files log is started and
    // the scan database is made: a run that can write at none of them, one
    // at least for a head this catalog did not publish, stops here and
    // leaves both as they were. Reconciliation of stopped pack writes may
    // complete before a local log or scan database error; retry is safe.
    let recorder = Recorder::new(catalog.clone(), lock.clone());
    let mut ready = ready_targets(
        catalog,
        lock,
        (&recorder, scratch),
        allow_absent,
        RunWarnings {
            probes: &mut *warnings.probes,
            outage_warning: warnings.outage_warning,
        },
        report,
        &mut ctx.excluded_destinations,
    )
    .await
    .map_err(unrecorded)?;
    let resumed = Box::pin(crate::engine::format1::resume(
        catalog,
        lock.clone(),
        ready.turned_away.clone(),
    ))
    .await
    .map_err(unrecorded)?;
    report.record_refusal(&resumed);
    warnings
        .probes
        .extend(resumed.notices.into_iter().map(|(_, notice)| notice));
    ready.resumed = resumed.destinations;
    for (dest, status) in &ready.resumed {
        match status {
            PublicationStatus::Pending(reason) => warnings.probes.push(format!(
                "Destination {dest}: earlier catalog publication is still pending: {reason}"
            )),
            PublicationStatus::Away => warnings.probes.push(format!(
                "Destination {dest} is away; earlier catalog publication was not retried"
            )),
            PublicationStatus::Refused(reason) => warnings.probes.push(format!(
                "Destination {dest}: earlier catalog publication was refused: {reason}"
            )),
            PublicationStatus::Acknowledged { .. } => (),
        }
    }
    // One that was refused here gets no credit for a pack that is back there.
    let skipped: Vec<i64> = ready.turned_away.iter().map(|(id, _)| *id).collect();
    Box::pin(crate::engine::write::probe_run_losses(
        catalog,
        lock.clone(),
        &skipped,
        warnings.probes,
    ))
    .await
    .map_err(unrecorded)?;
    catalog.prepare_chunk_reuse().map_err(unrecorded)?;
    let skipped_files_log = ctx
        .skipped_files_log
        .context("Missing live skipped-files log path")?;
    start_log(skipped_files_log, catalog.db_path(), nothing_to_let_go)
        .await
        .map_err(unrecorded)?;
    let files = ScanWork::open(temp, lock.clone()).map_err(unrecorded)?;
    ctx.live_scratch = files.directory_identity;
    Ok((recorder, ready, files))
}

async fn scan_and_store(
    mut ctx: ScanCtx<'_>,
    scratch: &Scratch,
    temp: &Path,
    (dry_run, allow_absent): (bool, bool),
    nothing_to_let_go: &[PathBuf],
    warnings: RunWarnings<'_>,
    report: &mut RunBackupResult,
) -> Result<()> {
    use crate::db::space::unrecorded;
    if dry_run {
        return preview_scan(ctx, nothing_to_let_go, warnings.probes, report).await;
    }
    let probes = warnings.probes;
    let (recorder, ready, files) = prepare_scan(
        &mut ctx,
        scratch,
        temp,
        allow_absent,
        nothing_to_let_go,
        RunWarnings {
            probes,
            outage_warning: warnings.outage_warning,
        },
        report,
    )
    .await?;
    let ScanCtx {
        catalog,
        label,
        lock,
        naming_key,
        accept_unmounted,
        progress,
        meter,
        stop,
        check_mounts: check,
        ..
    } = ctx;
    let skipped_files_log = ctx
        .skipped_files_log
        .context("Missing live skipped-files log path")?;
    let writer = catalog.format1_writer(lock)?;
    let sessions = writer
        .session_sealer(lock, report.started_at)
        .map_err(unrecorded)?;
    let sealing = Sealing {
        keys: naming_key.clone(),
        scratch: scratch.clone(),
    };
    let packs = packs::for_scan(&ready, &recorder, sealing, sessions, catalog);
    ctx.supply_indirect = !catalog
        .latest_unheld(&ready.admitted)
        .map_err(unrecorded)?
        .is_empty();
    let writers = packs.start_scan(stop).map_err(unrecorded)?;
    ctx.packing = Some(writers.files());
    report.stop_reason = "Source scan did not finish";
    let scan_start = std::time::Instant::now();
    let scanned = scan(ctx, Some(&files)).await;
    debug!("Scanned the sources in {:?}", scan_start.elapsed());
    let scanned_at = crate::db::sqlite::history::unix_seconds(std::time::SystemTime::now());
    writers.finish().await.map_err(unrecorded)?;
    let mut scan = checked_scan(scanned, check, report, probes)?;
    let unread: Vec<_> = scan.unread.into_iter().map(ScanUnread::into_root).collect();
    store_and_record(
        UploadCtx {
            scanned_at,
            label,
            files,
            file_count: scan.file_count,
            has_links: scan.has_links,
            all_cached: scan.cached_files == scan.file_count,
            others: std::mem::take(&mut scan.others),
            unread: &unread,
            report_only: oversized_unread(scan.oversized_roots),
            mounts: &scan.mounts,
            let_go: accept_unmounted,
            skipped_files_log,
            progress,
            meter,
            stop,
        },
        &ready,
        &packs,
        catalog,
        lock,
        report,
    )
    .await?;
    attribute_warnings(catalog, scan.attribute_bytes != 0, probes, report);
    report.warnings.extend(packs.work.finish());
    Ok(())
}

fn checked_scan(
    scanned: Result<(ScanResults, usize)>,
    check: Option<&unmounted::Check<'_>>,
    report: &mut RunBackupResult,
    probes: &mut Vec<String>,
) -> Result<ScanResults> {
    use crate::db::space::unrecorded;
    let (mut scan, reported) = scanned.map_err(|err| {
        if err.is::<MissingSource>() {
            report.stop_reason = "Source directory is missing";
        }
        unrecorded(err)
    })?;
    report.scan(&mut scan, reported);
    probes.append(&mut scan.warnings);
    if let Some(check) = check {
        report.stop_reason = "A source mount is missing";
        check.refuse(std::mem::take(&mut scan.unmounted.whole))?;
    }
    scan.others.sort_unstable_by(|a, b| a.path.cmp(&b.path));
    Ok(scan)
}

fn attribute_warnings(
    catalog: &SqliteCatalog,
    captured: bool,
    probes: &mut Vec<String>,
    report: &mut RunBackupResult,
) {
    match catalog.current_missing_attributes() {
        Ok(0) => (),
        Ok(count) => probes.push(format!(
            "Entries with missing extended attributes or ACLs: {count}"
        )),
        Err(err) => probes.push(format!(
            "Could not count entries with missing extended attributes: {err}"
        )),
    }
    if captured {
        report.warnings.extend(attribute_size_warning(catalog));
    }
}

async fn preview_scan(
    ctx: ScanCtx<'_>,
    nothing_to_let_go: &[PathBuf],
    probes: &mut Vec<String>,
    report: &mut RunBackupResult,
) -> Result<()> {
    let check = ctx.check_mounts;
    probes.extend(
        nothing_to_let_go
            .iter()
            .map(|path| nothing_to_let_go_at(path)),
    );
    let (mut scan, reported) = scan(ctx, None).await?;
    probes.extend(scan.warnings_with_attributes());
    if let Some(check) = check
        && let Err(refusal) = check.refuse(scan.unmounted.whole.clone())
    {
        probes.push(format!("A live run would refuse: {refusal}"));
    }
    report.scan(&mut scan, reported);
    Ok(())
}

fn attribute_size_warning(catalog: &SqliteCatalog) -> Option<String> {
    match catalog.stored_attribute_bytes() {
        Ok(bytes) if bytes > 256 * 1024 * 1024 => Some(format!(
            "The catalog stores {bytes} bytes of extended attribute sets (over 256 MiB)"
        )),
        Ok(_) => None,
        Err(_) => Some("Could not total the catalog's extended attribute sets".to_owned()),
    }
}

/// The mount points of the last version at or below `paths`, made
/// absolute, to let go; and the paths with none at or below them, which let
/// nothing go (told, not refused: a command that is run again keeps them).
fn let_go(catalog: &SqliteCatalog, paths: &[PathBuf]) -> Result<(Vec<PathBuf>, Vec<PathBuf>)> {
    if paths.is_empty() {
        return Ok((Vec::new(), Vec::new()));
    }
    let mounts = catalog.mount_points()?;
    let (mut let_go, mut nothing) = (Vec::new(), Vec::new());
    for path in paths {
        let path = std::path::absolute(path)?;
        let below: Vec<PathBuf> = mounts
            .keys()
            .filter(|mount| mount.starts_with(&path))
            .cloned()
            .collect();
        if below.is_empty() {
            nothing.push(path);
        }
        let_go.extend(below);
    }
    Ok((let_go, nothing))
}

/// Where packs that are too long for memory are kept while they are on
/// their way. One that cannot be used is told before anything is changed.
fn scratch_of(temp: &Path, dry_run: bool) -> Result<Scratch> {
    #[cfg(test)]
    if let Ok(Some(scratch)) = pack_testing::HOOKS.try_with(|hooks| hooks.scratch.clone()) {
        return Ok(scratch);
    }
    Ok(if dry_run {
        Scratch::new(temp)
    } else {
        Scratch::ready(temp)?
    })
}

/// Start the skipped-files log of a run anew, with the paths given to let go
/// that had no mount point at or below them. Only once there is a backup to
/// run: a run that is refused keeps the log of the last one.
///
/// The log names paths, so it is made private ([`private_log`]) before it
/// is emptied, also when it was there before with another mode.
async fn start_log(log: &Path, catalog: &Path, nothing_to_let_go: &[PathBuf]) -> Result<()> {
    let (path, catalog) = (log.to_path_buf(), catalog.to_path_buf());
    tokio::task::spawn_blocking(move || {
        let file = private_log(&path, &catalog)?;
        rustix::fs::ftruncate(&file, 0)?;
        anyhow::Ok(())
    })
    .await??;
    tell_nothing_to_let_go(log, nothing_to_let_go).await
}

/// Make the skipped-files log `log` of a repair private ([`private_log`])
/// before the repair writes into it. It is kept as it is otherwise: a
/// repair adds to it.
pub(super) async fn keep_log_private(log: &Path, catalog: &Path) -> Result<()> {
    let (log, catalog) = (log.to_path_buf(), catalog.to_path_buf());
    tokio::task::spawn_blocking(move || {
        private_log(&log, &catalog)
            .map(drop)
            .map_err(|err| crate::db::space::configuration(err, log.parent().unwrap_or(&log)))
    })
    .await?
}

/// Open the skipped-files log `log` without following a link and without
/// waiting on a pipe, and give it mode 0600 through the open descriptor.
/// One that is not there is made, given to the owner of the catalog
/// `catalog` when root makes it; one that is there is taken only when it is
/// a regular file [`takes_existing_log`] allows. Anything else at its name
/// is refused and nothing is written into it.
fn private_log(log: &Path, catalog: &Path) -> Result<rustix::fd::OwnedFd> {
    use rustix::{
        fs::{FileType, Mode, OFlags, fchmod, fstat, open},
        io::Errno,
    };
    let refused = |why: &str| {
        anyhow!(
            "the skipped-files log {} {why}, so nothing is written into it: remove it and run \
             again",
            escaped_path(log)
        )
    };
    let flags = OFlags::WRONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
    // Made here, or there before: only what is made here is given away.
    let (file, made) = match open(
        log,
        flags | OFlags::CREATE | OFlags::EXCL,
        Mode::from_raw_mode(0o600),
    ) {
        Ok(file) => Ok((file, true)),
        Err(Errno::EXIST) => open(log, flags, Mode::empty()).map(|file| (file, false)),
        Err(err) => Err(err),
    }
    .map_err(|err| match err {
        // `EMLINK` on FreeBSD, `ELOOP` elsewhere.
        Errno::LOOP | Errno::MLINK => refused("is a link"),
        // A directory, or a pipe with nobody to read it.
        Errno::ISDIR | Errno::NXIO => refused("is not a regular file"),
        err => anyhow::Error::new(err).context(format!(
            "cannot open the skipped-files log {}",
            escaped_path(log)
        )),
    })?;
    let seen = fstat(&file)?;
    if FileType::from_raw_mode(seen.st_mode) != FileType::RegularFile {
        return Err(refused("is not a regular file"));
    }
    let catalog = rustix::fs::stat(catalog)
        .with_context(|| format!("cannot look at the catalog {}", escaped_path(catalog)))?;
    if made {
        crate::utils::stat::give_to_catalog_owner(&file, &catalog)?;
    } else {
        let euid = rustix::process::geteuid().as_raw();
        takes_existing_log(euid, seen.st_uid, catalog.st_uid).map_err(refused)?;
    }
    fchmod(&file, Mode::from_raw_mode(0o600))?;
    Ok(file)
}

/// Whether a command run by the user `euid` takes a skipped-files log that
/// is there already and belongs to `log`, beside a catalog of `catalog`, or
/// why not. It takes one of the catalog's owner, run by that owner or by
/// root (the owner is left as it is), and one of the user who runs it when
/// that is not root. Root does not take a log of its own beside the catalog
/// of another user: made 0600 it would leave the catalog's owner unable to
/// run. Nor does it give such a log to that owner: the directory is the
/// owner's, so the name may be a hard link to another file of root's, which
/// would be given away. Refused, the log is one the owner can remove.
fn takes_existing_log(euid: u32, log: u32, catalog: u32) -> Result<(), &'static str> {
    if (log == catalog && euid == 0) || (log == euid && euid != 0) {
        Ok(())
    } else if euid == 0 && log == 0 {
        Err("belongs to root, beside the catalog of another user, who could not run with it")
    } else {
        Err("belongs to another user")
    }
}

/// Tell each path given to let go that had no mount point at or below it.
async fn tell_nothing_to_let_go(log: &Path, paths: &[PathBuf]) -> Result<()> {
    for path in paths {
        log_skipped_entry(Some(log), &nothing_to_let_go_at(path)).await?;
    }
    Ok(())
}

fn nothing_to_let_go_at(path: &Path) -> String {
    format!(
        "No mount point of the last version to let go at or below {}",
        escaped_path(path)
    )
}

/// Inputs to [`scan_sources`].
struct ScanCtx<'a> {
    /// What the last scan saw of each file, so as not to read it again.
    catalog: &'a SqliteCatalog,
    label: Option<&'a str>,
    rehash: bool,
    /// What a file is not compared on with the stat cache, on any volume.
    unchecked: Unchecked,
    /// The mount points of the version before that are gone for good.
    accept_unmounted: &'a [PathBuf],
    check_mounts: Option<&'a unmounted::Check<'a>>,
    directories: &'a [PathBuf],
    files: &'a [PathBuf],
    ignore_rules: IgnoreRules,
    progress: Option<&'a ProgressCallback>,
    meter: Option<&'a Arc<Progress>>,
    skipped_files_log: Option<&'a Path>,
    /// The writer files, which are never scanned.
    key_caches: &'a KeyCaches,
    live_scratch: Option<(u64, u64)>,
    excluded_destinations: DiskNamespaces,
    naming_key: &'a Arc<SealKeys>,
    packing: Option<Arc<packs::ScanPacking>>,
    supply_indirect: bool,
    stop: &'a Stop,
    lock: &'a LockShare,
}

/// Scan the sources ([`scan_sources`]); when that fails, the tasks
/// still at work are waited for before the error is returned (see
/// [`settle`]).
async fn scan(ctx: ScanCtx<'_>, files: Option<&Arc<ScanWork>>) -> Result<(ScanResults, usize)> {
    if let Some(meter) = ctx.meter {
        meter.start(Phase::Scan, None, None);
    }
    let writer = files.map(|files| {
        let files = files.clone();
        let (send, mut receive) = tokio::sync::mpsc::channel::<Vec<Scanned>>(2);
        let writer = tokio::spawn(async move {
            while let Some(batch) = receive.recv().await {
                let files = files.clone();
                tokio::task::spawn_blocking(move || files.append(&batch)).await??;
            }
            Ok::<_, anyhow::Error>(())
        });
        (send, writer)
    });
    let mut tasks = ScanTasks::new();
    let mut queue = ScanQueue {
        tasks: &mut tasks,
        results: Some(ScanResults::default()),
        files: writer.as_ref().map(|(send, _)| send),
        work: files,
    };
    let notices = Arc::new(crate::utils::attributes::Notices::default());
    let scanned = scan_sources(&mut queue, &ctx, &notices).await;
    if scanned.is_err() {
        settle(ctx.stop, &mut tasks).await;
    }
    if let Some((send, writer)) = writer {
        drop(send);
        writer.await??;
    }
    let (mut scan, count, sources) = scanned?;
    if let Some(files) = files {
        #[cfg(test)]
        if let Ok(Some(hook)) = pack_testing::HOOKS.try_with(|hooks| hooks.after_first_scan.clone())
        {
            hook()?;
        }
        let retry = sources.reread(files, &ctx, scan.read_bytes).await?;
        finish_scan_files(files, &ctx, &mut scan, retry).await?;
    } else if scan.saw_unproven {
        scan.warnings.push(
            "Dry run estimates the first pass. A live run also tries to prove changed or recent files."
                .to_owned(),
        );
    }
    scan.warnings.extend(notices.warnings());
    Ok((scan, count))
}

async fn finish_scan_files(
    files: &Arc<ScanWork>,
    ctx: &ScanCtx<'_>,
    scan: &mut ScanResults,
    retry: source::RetryScan,
) -> Result<()> {
    let work = files.clone();
    scan.has_links |= retry.linked;
    scan.file_count -= retry.excluded_keys;
    scan.read_files -= retry.excluded_keys;
    scan.skipped_entries += retry.excluded_keys;
    let (agreed, apart, sizes) = tokio::task::spawn_blocking({
        let saw_links = scan.saw_links || retry.linked;
        move || {
            let (agreed, apart) = if saw_links {
                work.agree_linked_reads(source::recheck_link)?
            } else {
                (0, 0)
            };
            let sizes = (retry.attempted || agreed != 0)
                .then(|| work.scan_sizes())
                .transpose()?;
            Ok::<_, anyhow::Error>((agreed, apart, sizes))
        }
    })
    .await??;
    if let Some(sizes) = sizes {
        (scan.scanned_bytes, scan.read_bytes) = sizes;
    }
    if agreed != 0 {
        // Some names which used the cache may now take another name's read.
        scan.cached_files = 0;
        scan.has_links = true;
    }
    if apart != 0 {
        scan.warnings.push(format!(
            "Hard-link names have different readings for {apart} device and inode pairs"
        ));
    }
    if retry.attempted || agreed != 0 || !scan.torn_paths.is_empty() {
        scan.torn_paths = Sample::default();
        let mut after = None;
        loop {
            let work = files.clone();
            let paths =
                tokio::task::spawn_blocking(move || work.torn_page(after.as_deref())).await??;
            if paths.is_empty() {
                break;
            }
            after = paths.last().cloned();
            for path in paths {
                log_skipped_entry(
                    ctx.skipped_files_log,
                    &format!(
                        "Changed while it was read, recorded as read and read again next run: {}",
                        escaped_path(&path)
                    ),
                )
                .await?;
                scan.torn_paths.push(path);
            }
        }
    }
    Ok(())
}

async fn scan_sources(
    queue: &mut ScanQueue<'_>,
    ctx: &ScanCtx<'_>,
    notices: &Arc<crate::utils::attributes::Notices>,
) -> Result<(ScanResults, usize, Arc<source::SourceScan>)> {
    let (queued, sources) = queue_scan_tasks(queue, ctx, notices).await?;
    if let Some(progress) = ctx.progress {
        progress(RunProgress::FilesDiscovered(queued.queued_files));
    }
    if let Some(meter) = ctx.meter {
        meter.totals(Some(queued.queued_files as u64), None);
    }
    while !queue.tasks.is_empty() {
        queue.drain().await?;
    }
    let mut scan = queue
        .results
        .take()
        .ok_or_else(|| anyhow!("No scan results"))?;
    scan.skipped_entries += queued.skipped_entries;
    scan.excluded_cache_paths = queued.excluded_cache_paths;
    scan.excluded_destination_dirs = queued.excluded_destination_dirs.len();
    scan.warnings = queued.warnings;
    scan.unread.extend(queued.unread);
    scan.oversized_paths = queued.oversized_paths;
    scan.oversized_roots = queued.oversized_roots;
    scan.unmounted = queued.unmounted;
    scan.others = queued.others;
    scan.mounts = queued.mounts;
    Ok((scan, queued.reported_entries, sources))
}

struct ScanQueue<'a> {
    tasks: &'a mut ScanTasks,
    results: Option<ScanResults>,
    files: Option<&'a tokio::sync::mpsc::Sender<Vec<Scanned>>>,
    work: Option<&'a Arc<ScanWork>>,
}

impl ScanQueue<'_> {
    async fn directory(
        &mut self,
        spawner: &ScanSpawner,
        held: &Listed,
        observed: Observed,
    ) -> Result<()> {
        #[cfg(test)]
        if let Some(wait) = packs::testing::HOOKS
            .try_with(|hooks| hooks.before_directory_attributes.clone())
            .ok()
            .flatten()
        {
            wait(&held.path).await;
        }
        let look =
            spawner
                .sources
                .directory_attributes(held.directory.as_fd(), observed, &held.path);
        if let Some(results) = self.results.as_mut() {
            results.count_attributes(Some(&look));
        }
        if let Some(files) = self.work {
            let files = files.clone();
            let path = held.path.clone();
            spawner
                .sources
                .stage_attributes(move |packing, stop| {
                    files.append_directory(&path, &look, |value| {
                        packing.store_attribute(value, stop)
                    })
                })
                .await?;
        }
        Ok(())
    }

    async fn push(&mut self, task: ScanTask) -> Result<()> {
        self.tasks.push(task);
        if self.tasks.len() >= SCAN_BATCH * 2 && self.results.is_some() {
            self.drain().await?;
        }
        Ok(())
    }

    async fn drain(&mut self) -> Result<()> {
        let mut batch = Vec::with_capacity(SCAN_BATCH);
        let results = self
            .results
            .as_mut()
            .ok_or_else(|| anyhow!("No scan results"))?;
        for _ in 0..SCAN_BATCH {
            let Some(result) = self.tasks.next().await else {
                break;
            };
            if let Some(scanned) = results.accept(result??)
                && self.files.is_some()
            {
                batch.push(scanned);
            }
        }
        if let Some(files) = self.files
            && !batch.is_empty()
        {
            files
                .send(batch)
                .await
                .map_err(|_| anyhow!("Scan writer stopped"))?;
        }
        Ok(())
    }
}

struct ScanWork {
    // Close SQLite before removing the directory, and keep the lock through both.
    files: ScanFiles,
    directory: ScanDirectory,
    directory_identity: Option<(u64, u64)>,
    _lock: LockShare,
}

struct ScanDirectory {
    held: Option<work_scratch::ScratchDirectory>,
    #[cfg(test)]
    remove_on_close: Option<PathBuf>,
}

impl ScanDirectory {
    fn finish(&mut self) -> Option<String> {
        #[cfg(test)]
        if let Some(path) = self.remove_on_close.take()
            && let Err(err) = std::fs::remove_file(&path)
        {
            warn!(
                "Cannot remove simulated hidden entry {}: {err}",
                escaped_path(&path)
            );
        }
        let directory = self.held.take()?;
        // The database is unlinked and closed: what kept the directory from
        // being removed was a name the filesystem kept for the open file
        // (an NFS client takes it away after the close, and `rmdir` waits for
        // that). A bare removal settles it; a foreign entry still there makes
        // it fail, and is then refused and left in place by `close`.
        if let Ok(true) = directory.try_remove_unlinked(true) {
            return None;
        }
        directory.close().err().map(|err| {
            format!(
                "Cannot remove scan scratch at {}: {err:#}",
                escaped_path(directory.path())
            )
        })
    }
}

impl Drop for ScanDirectory {
    fn drop(&mut self) {
        if let Some(warning) = self.finish() {
            warn!("{warning}");
        }
    }
}

/// An entry the tests put in the scan scratch, as a filesystem that keeps a
/// name for an unlinked file does: gone at close, or kept (which leaves the
/// directory in place, so a test can tell the scan scratch was made).
#[cfg(test)]
#[derive(Clone, Copy)]
pub(crate) enum HiddenScanEntry {
    UntilClose,
    Persistent,
}

#[cfg(test)]
tokio::task_local! {
    pub(crate) static HIDDEN_SCAN_ENTRY: HiddenScanEntry;
}

impl ScanWork {
    fn open(base: &Path, lock: LockShare) -> Result<Arc<Self>> {
        Self::open_in(base, lock).map_err(|err| crate::db::space::temporary(err, base))
    }

    fn open_in(base: &Path, lock: LockShare) -> Result<Arc<Self>> {
        const NAME: &str = "scan.sqlite";
        let shorter = || {
            format!(
                "Cannot open scan scratch under {}; try a shorter --temp-dir",
                escaped_path(base)
            )
        };
        let (directory, _) = work_scratch::scratch(base).with_context(shorter)?;
        let path = directory.path().join(NAME);
        let mut work = ScanDirectory {
            held: Some(directory),
            #[cfg(test)]
            remove_on_close: None,
        };
        let directory = work.held.as_mut().context("scan scratch is missing")?;
        directory.create_database_file(NAME).with_context(shorter)?;
        let mut last_name_gone = false;
        let files = ScanFiles::open(&path, base, || {
            last_name_gone = directory.unlink_database_file(NAME)?;
            #[cfg(test)]
            if let Ok(entry) = HIDDEN_SCAN_ENTRY.try_with(|entry| *entry) {
                let path = directory.path().join(".nfs000000000001");
                std::fs::File::create_new(&path)?;
                if matches!(entry, HiddenScanEntry::UntilClose) {
                    work.remove_on_close = Some(path);
                }
            }
            Ok(())
        })
        .with_context(shorter)?;
        let removed = directory
            .try_remove_unlinked(last_name_gone)
            .with_context(|| {
                format!(
                    "Cannot remove scan scratch at {}",
                    escaped_path(directory.path())
                )
            })?;
        let directory_identity = if removed {
            work.held.take();
            None
        } else {
            Some(directory.identity()?)
        };
        Ok(Arc::new(Self {
            files,
            directory: work,
            directory_identity,
            _lock: lock,
        }))
    }

    fn finish(self) -> Option<String> {
        let Self {
            files,
            mut directory,
            _lock,
            ..
        } = self;
        drop(files);
        directory.finish()
    }
}

impl std::ops::Deref for ScanWork {
    type Target = ScanFiles;

    fn deref(&self) -> &Self::Target {
        &self.files
    }
}

/// Inputs to [`store_and_record`].
struct UploadCtx<'a> {
    scanned_at: i64,
    label: Option<&'a str>,
    files: Arc<ScanWork>,
    file_count: usize,
    all_cached: bool,
    has_links: bool,
    others: Vec<ScannedEntry>,
    /// What the scan could not read.
    unread: &'a [UnreadRoot],
    report_only: Vec<UnreadRoot>,
    /// The mount points the scan found.
    mounts: &'a [MountPoint],
    /// The mount points let go in this run.
    let_go: &'a [PathBuf],
    skipped_files_log: &'a Path,
    progress: Option<&'a ProgressCallback>,
    meter: Option<&'a Arc<Progress>>,
    stop: &'a Stop,
}

/// Bring every destination up to date with the scan, then record the scan as a
/// version.
///
/// Each copy is recorded as soon as it is at a destination. A run that stops
/// keeps what it stored, so the next one can store the rest and record the version.
///
/// A destination that fails leaves the others available for supply. The
/// version can commit once its newly live chunks have confirmed pack copies.
async fn store_and_record(
    ctx: UploadCtx<'_>,
    ready: &PreparedTargets,
    packs: &Arc<packs::PackRun>,
    catalog: &SqliteCatalog,
    lock: &LockShare,
    report: &mut RunBackupResult,
) -> Result<()> {
    use crate::db::space::unrecorded;
    report.stop_reason = "Pack supply did not finish";
    let upload = packs.store(&ctx).await.map_err(unrecorded)?;
    report.supplied = true;
    // A failed pack read prevents new holding. Admitted destinations can
    // still receive the catalog they need to recover the packs they have.
    let holding = active_target_ids(&ready.targets, &ready.failures);
    let upload_skipped = upload.read_again.len();
    report.stored_packs = upload.stored_packs;
    report.destination_count = holding.len();
    report.skipped_entries += upload_skipped;
    report.warnings = upload.warnings;
    report
        .unread
        .extend(upload.read_again.iter().map(|root| root.path.clone()));
    if report.details {
        ready.snapshot(catalog, &ready.destinations, &upload.copies, None, report);
    }

    let progress = ctx.progress.cloned();
    if let Some(meter) = ctx.meter {
        meter.start(
            Phase::Metadata,
            Some((ctx.file_count - upload_skipped) as u64),
            None,
        );
    }
    if let Some(progress) = &progress {
        progress(RunProgress::MetadataWriteStarted(
            ctx.file_count - upload_skipped,
        ));
    }

    report.stop_reason = "The version could not be recorded";
    let (version, (changes, completed_at), scratch_warning) = record_version(
        catalog,
        lock,
        progress,
        ctx.meter.cloned(),
        ScanRecordOwned {
            started_at: report.started_at,
            scanned_at: ctx.scanned_at,
            label: ctx.label.map(str::to_owned),
            files_read: report.read_files,
            files: ctx.files,
            file_count: ctx.file_count - upload_skipped,
            has_links: ctx.has_links,
            others: ctx.others,
            read_again: upload
                .read_again
                .iter()
                .map(|root| root.path.clone())
                .collect(),
            unread: ctx
                .unread
                .iter()
                .cloned()
                .chain(upload.read_again)
                .collect(),
            report_only: ctx.report_only,
            mounts: ctx.mounts.to_vec(),
            let_go: ctx.let_go.to_vec(),
            admitted: holding.clone(),
        },
    )
    .await
    .map_err(|error| ready.recording_error(error, catalog, &upload.copies, report))?;

    report.recorded(catalog, version, completed_at, changes)?;
    report.warnings.extend(scratch_warning);

    // The version is on record: the catalog that has it is published at the
    // destinations, and seals there what they hold of it.
    // The retry of the previous version was reported before the scan; this
    // outcome describes the new version.
    if let Some(meter) = ctx.meter {
        meter.start(Phase::Publish, None, None);
    }
    report.stop_reason = "Catalog publication did not finish";
    let publish_start = std::time::Instant::now();
    let publication = Box::pin(format1::publish_beside(
        catalog,
        lock.clone(),
        false,
        ready.turned_away.clone(),
    ))
    .await;
    debug!("Published the catalog in {:?}", publish_start.elapsed());
    match publication {
        Ok(outcome) => {
            report
                .warnings
                .extend(outcome.notices.iter().map(|(_, notice)| notice.clone()));
            ready.note_publication(&outcome);
            report.replace_refusals(&ready.resumed, &outcome);
            report.stop_reason = "Destination results could not be read from the catalog";
            ready.report(catalog, version, &upload.copies, report)?;
            Ok(())
        }
        Err(error) => {
            let _ = ready.report(catalog, version, &upload.copies, report);
            Err(error).with_context(|| {
                format!("Version {version} was recorded, but catalog publication did not finish")
            })
        }
    }
}

struct PreparedTargets {
    destinations: Vec<Destination>,
    targets: Arc<Vec<Target>>,
    unopened: Vec<(i64, String)>,
    admitted: Vec<i64>,
    /// What publication reports of the destinations refused at admission.
    turned_away: Vec<(i64, PublicationStatus)>,
    /// What became of earlier publications before the scan.
    resumed: Vec<(i64, PublicationStatus)>,
    failures: Failures,
}

/// Admit destinations and reconcile stopped pack writes before reading any source. Exclude the namespaces held
/// open during admission, which may differ from the ones seen during preflight.
async fn ready_targets(
    catalog: &SqliteCatalog,
    lock: &LockShare,
    (recorder, scratch): (&Recorder, &Scratch),
    allow_absent: bool,
    warnings: RunWarnings<'_>,
    report: &mut RunBackupResult,
    excluded: &mut DiskNamespaces,
) -> Result<PreparedTargets> {
    report.stop_reason = "Destinations could not be prepared";
    #[cfg(test)]
    BEFORE_TARGET_ADMISSION
        .try_with(|before| before())
        .unwrap_or(Ok(()))?;
    let destinations = catalog.destinations()?;
    let failures = Failures::default();
    let (mut targets, unopened) = usable_targets(
        &destinations,
        &Namespace::format1(&catalog.backup_id()?),
        lock,
    );
    let newer = admit_targets(
        catalog,
        &destinations,
        &mut targets,
        lock,
        &failures,
        allow_absent,
    )
    .await;
    warnings.probes.extend(
        targets
            .iter()
            .filter_map(|at| destination::probe_warning(&at.store)),
    );
    let admitted = active_target_ids(&targets, &failures);
    let turned_away = turned_away(&targets, &failures);
    let ready = PreparedTargets {
        destinations,
        targets: Arc::new(targets),
        unopened,
        admitted,
        turned_away,
        resumed: Vec::new(),
        failures,
    };
    report
        .disk_probes
        .extend(ready.targets.iter().filter_map(|target| {
            let Store::Local(store) = &target.store else {
                return None;
            };
            ready.admitted.contains(&target.id).then_some(())?;
            Some(super::capacity::DiskProbe {
                id: target.id,
                store: store.for_space_probe(),
                ident: target.ident?,
            })
        }));
    if report.details {
        ready.snapshot(catalog, &ready.destinations, &HashMap::new(), None, report);
    }
    let newer = newer?;
    let PreparedTargets {
        destinations,
        targets,
        unopened,
        admitted,
        failures,
        ..
    } = &ready;
    if admitted.is_empty() && newer {
        report.stop_reason =
            "No destination could be written and a destination holds a newer catalog";
        return Err(stopped(targets, unopened, destinations, failures));
    }
    lock.outage_warning.get_or_init(|| warnings.outage_warning);
    for target in targets
        .iter()
        .filter(|target| admitted.contains(&target.id))
    {
        target.store.admitted_for_writes(warnings.outage_warning);
    }
    reconcile_targets(recorder, targets, admitted, scratch, failures).await?;
    report.stop_reason = "Scan could not be prepared";
    ready.exclude_held_namespaces(excluded)?;
    Ok(ready)
}

/// Why a run that could write at no destination, one at least of which holds
/// a head this catalog did not publish ([`admit_targets`]), stops before its
/// scan: each destination, by its label, with why it was refused. A version
/// recorded then would be held nowhere, and would take this catalog further
/// from the one that published there.
fn stopped(
    targets: &[Target],
    unopened: &[(i64, String)],
    destinations: &[Destination],
    failures: &Failures,
) -> anyhow::Error {
    let refused = destination_failure_details(targets, unopened, destinations, failures);
    anyhow!(
        "No destination could be written, and one at least holds a catalog head this catalog \
         did not publish, so the run stopped before its scan: nothing was scanned, no version \
         was recorded, and no pack or catalog was published at any destination. What ran \
         before the stop: the command's setup (its lock, the writer file) and an attempt to \
         admit each destination, which, as far as it got there, read its marker and newest \
         head and, at S3, made the create-only probe.{refused}"
    )
}

fn destination_failure_details(
    targets: &[Target],
    unopened: &[(i64, String)],
    destinations: &[Destination],
    failures: &Failures,
) -> String {
    let failures = failures.lock().unwrap_or_else(PoisonError::into_inner);
    targets
        .iter()
        .enumerate()
        .filter_map(|(index, target)| {
            failures
                .failed
                .get(&index)
                .map(|why| format!("\n  {}: {why}", target.name))
        })
        .chain(unopened.iter().filter_map(|(id, why)| {
            let destination = destinations.iter().find(|known| known.id == *id)?;
            Some(format!("\n  {}: {why}", destination.display_label()))
        }))
        .collect()
}

/// What [`record_version`] records: a [`ScanRecord`] that owns what it has.
struct ScanRecordOwned {
    started_at: i64,
    scanned_at: i64,
    label: Option<String>,
    files_read: usize,
    files: Arc<ScanWork>,
    file_count: usize,
    has_links: bool,
    others: Vec<ScannedEntry>,
    unread: Vec<UnreadRoot>,
    report_only: Vec<UnreadRoot>,
    mounts: Vec<MountPoint>,
    let_go: Vec<PathBuf>,
    read_again: Vec<PathBuf>,
    admitted: Vec<i64>,
}

/// Record the scan as a version ([`SqliteCatalog::record_scan`]), on a thread
/// that holds a share of the lock: the transaction goes through even when the
/// run is no longer there to wait for it.
async fn record_version(
    catalog: &SqliteCatalog,
    lock: &LockShare,
    progress: Option<ProgressCallback>,
    meter: Option<Arc<Progress>>,
    record: ScanRecordOwned,
) -> Result<(i64, (ScanChanges, i64), Option<String>)> {
    let catalog = catalog.clone();
    let lock = lock.clone();
    tokio::task::spawn_blocking(move || {
        let _lock = lock;
        let progress_callback = |written| {
            if let Some(progress) = &progress {
                progress(RunProgress::MetadataFilesWritten(written));
            }
        };

        let started = std::time::Instant::now();
        let recorded = catalog.record_scan_files(
            &ScanRecord {
                version: 0,
                scanned_files: &[],
                others: &record.others,
                unread: &record.unread,
                mounts: &record.mounts,
                let_go: &record.let_go,
                read_again: &record.read_again,
                admitted: Some(&record.admitted),
            },
            Some(crate::db::sqlite::history::ScanStart {
                started: record.started_at,
                scanned: record.scanned_at,
                system: std::env::consts::OS,
                label: record.label.as_deref(),
            }),
            &record.files,
            crate::db::sqlite::ScanCounts {
                files: record.file_count,
                read: record.files_read,
                has_links: record.has_links,
                report_only: &record.report_only,
            },
            progress
                .as_ref()
                .map(|_| &progress_callback as &dyn Fn(usize)),
            meter.as_deref(),
        );
        debug!("Recorded the scan in {:?}", started.elapsed());
        let (version, recorded) = recorded?;
        let scratch_warning = Arc::into_inner(record.files).and_then(ScanWork::finish);
        Ok((version, recorded, scratch_warning))
    })
    .await?
}

/// A store for each destination that is at a place, and why each one whose
/// store cannot be opened (an S3 host that does not resolve) failed: by its
/// id. A detached destination has neither.
fn usable_targets(
    destinations: &[Destination],
    namespace: &Namespace,
    lock: &LockShare,
) -> (Vec<Target>, Vec<(i64, String)>) {
    let mut targets = Vec::new();
    let mut unopened = Vec::new();
    for destination in destinations {
        match Store::open(destination.kind, &destination.target, namespace) {
            Ok(Some(store)) => targets.push(Target {
                id: destination.id,
                name: destination.display_label(),
                store: store
                    .for_owner(rustix::process::geteuid().as_raw())
                    .holding(lock.clone()),
                ident: destination.ident,
            }),
            Ok(None) => warn!("{}", crate::storage::skipped(&destination.label())),
            Err(err) => unopened.push((destination.id, format!("{err:#}"))),
        }
    }

    (targets, unopened)
}

/// What each configured destination got from the run, and whether it now holds
/// the whole version; with the generation on record there `now`.
impl PreparedTargets {
    fn note_publication(&self, report: &format1::PublicationReport) {
        for (id, status) in &report.destinations {
            let Some(index) = self.targets.iter().position(|at| at.id == *id) else {
                continue;
            };
            let reason = match status {
                PublicationStatus::Pending(reason) => {
                    format!("Catalog publication pending: {reason}")
                }
                PublicationStatus::Refused(reason) => {
                    format!("Catalog publication refused: {reason}")
                }
                PublicationStatus::Away => {
                    "Destination was away during catalog publication".to_owned()
                }
                PublicationStatus::Acknowledged { .. } => continue,
            };
            if matches!(status, PublicationStatus::Refused(_)) {
                self.failures
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .absent
                    .remove(&index);
            }
            note_incomplete(&self.failures, index, &reason);
            self.failures
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .publication_failed
                .insert(index);
        }
    }

    /// A store still writes to its admitted directory if its path changes.
    fn exclude_held_namespaces(&self, excluded: &mut DiskNamespaces) -> Result<()> {
        for target in self.targets.iter() {
            if let Some(identity) = target.store.held_namespace()? {
                excluded.add_identity(identity);
            }
        }
        Ok(())
    }

    fn report(
        &self,
        catalog: &SqliteCatalog,
        version: i64,
        copies: &HashMap<i64, usize>,
        report: &mut RunBackupResult,
    ) -> Result<()> {
        let now = catalog.destinations()?;
        let seals = catalog.version_seals(version)?;
        self.snapshot(catalog, &now, copies, Some(&seals), report);
        for site in &mut report.destinations {
            // While a publication is pending its head may be the newest one
            // there: the code of the one before it would name the wrong one.
            if self.admitted.contains(&site.id)
                && site.generation.is_some()
                && !catalog.has_pending_publication(site.id)?
            {
                site.catalog_code = catalog.catalog_code(site.id)?;
            }
        }
        Ok(())
    }

    fn recording_error(
        &self,
        error: anyhow::Error,
        catalog: &SqliteCatalog,
        copies: &HashMap<i64, usize>,
        report: &mut RunBackupResult,
    ) -> anyhow::Error {
        if !error.is::<crate::db::sqlite::contents::UnlocatedScanChunk>() {
            return crate::db::space::unrecorded(error);
        }
        if !report.details {
            self.snapshot(catalog, &self.destinations, copies, None, report);
        }
        let refused = destination_failure_details(
            &self.targets,
            &self.unopened,
            &self.destinations,
            &self.failures,
        );
        anyhow!("{error}{refused}")
    }

    fn snapshot(
        &self,
        catalog: &SqliteCatalog,
        now: &[Destination],
        copies: &HashMap<i64, usize>,
        seals: Option<&[DestinationSeal]>,
        report: &mut RunBackupResult,
    ) {
        let failures = self.failures.lock().unwrap_or_else(PoisonError::into_inner);
        report.destinations = self
            .destinations
            .iter()
            .map(|destination| {
                let index = self
                    .targets
                    .iter()
                    .position(|target| target.id == destination.id);
                let outcome = match index {
                    None if destination.kind == crate::storage::DestinationKind::Detached => {
                        DestinationOutcome::Detached
                    }
                    None => self
                        .unopened
                        .iter()
                        .find(|(id, _)| *id == destination.id)
                        .map_or(DestinationOutcome::Detached, |(_, reason)| {
                            DestinationOutcome::Failed(reason.clone())
                        }),
                    Some(index) => match (failures.of(index), failures.absent.get(&index)) {
                        (None, _) => DestinationOutcome::Supplied,
                        // Refused at admission for not being mounted, and given
                        // nothing after: its first error is that refusal.
                        (Some(reason), Some(last_sealed))
                            if !failures.pack_reads.contains_key(&index) =>
                        {
                            DestinationOutcome::Absent {
                                reason: reason.clone(),
                                last_sealed: *last_sealed,
                            }
                        }
                        (Some(error), _) => DestinationOutcome::Failed(error.clone()),
                    },
                };
                let held = seals
                    .unwrap_or_default()
                    .iter()
                    .any(|seal| seal.dest_id == destination.id && seal.held_at.is_some());
                let sealed = seals
                    .unwrap_or_default()
                    .iter()
                    .any(|seal| seal.dest_id == destination.id && seal.sealed);
                let latest_sealed = match &outcome {
                    DestinationOutcome::Absent { last_sealed, .. } => {
                        last_sealed.map(|last| last.version)
                    }
                    _ if sealed => Some(report.version),
                    _ if report.details => catalog
                        .latest_sealed(destination.id)
                        .ok()
                        .flatten()
                        .map(|last| last.version),
                    _ => None,
                };
                let admitted = self.admitted.contains(&destination.id);
                let capacity =
                    (destination.kind == crate::storage::DestinationKind::S3).then(|| {
                        super::capacity::Capacity::s3(
                            catalog
                                .known_s3_bytes(destination.id, destination.ident.is_some())
                                .ok(),
                            None,
                            None,
                        )
                    });
                DestinationReport {
                    capacity,
                    id: destination.id,
                    kind: destination.kind,
                    work: if !admitted {
                        DestinationWork::Unadmitted
                    } else if seals.is_some() {
                        DestinationWork::CoverageKnown
                    } else {
                        DestinationWork::Admitted
                    },
                    target: destination.label(),
                    stored: copies.get(&destination.id).copied().unwrap_or_default(),
                    held,
                    sealed,
                    generation: now
                        .iter()
                        .find(|known| known.id == destination.id)
                        .and_then(|known| known.heads.floor)
                        .map(|(generation, _)| generation),
                    catalog_code: None,
                    latest_sealed,
                    reason: failures.report_reason(&outcome, index),
                    outcome,
                }
            })
            .collect();
    }
}

impl Trouble {
    fn report_reason(
        &self,
        outcome: &DestinationOutcome,
        index: Option<usize>,
    ) -> Option<&'static str> {
        match outcome {
            DestinationOutcome::Absent { .. } => Some("Disk destination is absent"),
            DestinationOutcome::Failed(_) => Some(match index {
                None => "Destination could not be opened",
                Some(index) if self.pack_reads.contains_key(&index) => {
                    "A pack copy was found missing or damaged"
                }
                Some(index) if self.failed.contains_key(&index) => self
                    .admission_reasons
                    .get(&index)
                    .copied()
                    .unwrap_or("Destination could not be written"),
                Some(index) if self.publication_failed.contains(&index) => {
                    "Catalog publication did not finish"
                }
                Some(_) => "Destination could not be supplied in full",
            }),
            _ => None,
        }
    }
}

/// Admit each destination before anything recorded of it is trusted (see
/// [`format1::admit`]): one that is not mounted, is not the destination on
/// record, or holds heads that this catalog does not know is out of the run.
/// What it holds cannot be told, so it is neither written to nor read from,
/// its copies stay on record (and keep their keys), and the run reports it as
/// failed even when it lacks nothing. Each one that is admitted is worked
/// with in the namespace that was admitted.
///
/// With `allow_absent`, a disk refused only because it is not mounted
/// ([`crate::storage::not_mounted`]) is noted as absent too, with the newest
/// version sealed there; any other refusal, and any refusal of an S3
/// destination, is a failure as without it.
///
/// Returns whether a destination was refused for a head newer than this
/// catalog knows of ([`format1::FenceError::Unknown`]): one this catalog did not
/// publish. It is refused as any other, and the others are still admitted;
/// only a run that is left with no destination stops for it.
///
/// # Errors
/// Returns an error if the catalog cannot be read for the version sealed at
/// an absent disk.
async fn admit_targets(
    catalog: &SqliteCatalog,
    destinations: &[Destination],
    targets: &mut [Target],
    lock: &LockShare,
    failures: &Failures,
    allow_absent: bool,
) -> Result<bool> {
    let mut newer = false;
    let mut blocked = None;
    for (index, target) in targets.iter_mut().enumerate() {
        let Some(destination) = destinations.iter().find(|d| d.id == target.id) else {
            fail(failures, index, "it is not configured any more");
            continue;
        };
        match Box::pin(destination::admit(catalog, lock.clone(), destination)).await {
            Ok(admitted) => {
                target.store = admitted.store;
            }
            Err(err) => {
                if let Some(store) = destination::identified_store(&err) {
                    target.store = store;
                }
                let fence = err.downcast_ref::<format1::FenceError>();
                let newer_head = matches!(fence, Some(format1::FenceError::Unknown(_)));
                if matches!(
                    fence,
                    Some(format1::FenceError::Behind | format1::FenceError::Unnamed)
                ) {
                    // More than the head can be gone. Once the head is back,
                    // the next catalog there takes over nothing unseen.
                    catalog
                        .format1_writer(lock)?
                        .require_fresh(destination.id)?;
                }
                let not_mounted = destination.kind == crate::storage::DestinationKind::Filesystem
                    && crate::storage::not_mounted(&err);
                let reason = destination::admission_reason(&err);
                newer |= newer_head;
                fail(failures, index, &format!("{err:#}"));
                failures
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .admission_reasons
                    .insert(index, reason);
                if not_mounted {
                    failures
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .not_mounted
                        .insert(index);
                }
                if allow_absent && not_mounted {
                    let last_sealed = catalog.latest_sealed(destination.id)?;
                    failures
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .absent
                        .insert(index, last_sealed);
                }
                if err.is::<format1::WriterBlocked>() {
                    blocked.get_or_insert(err);
                }
            }
        }
    }
    blocked.map_or(Ok(newer), Err)
}

/// The outcome that publication has for each target refused at admission.
fn turned_away(targets: &[Target], failures: &Failures) -> Vec<(i64, PublicationStatus)> {
    let failures = failures.lock().unwrap_or_else(PoisonError::into_inner);
    targets
        .iter()
        .enumerate()
        .filter_map(|(index, target)| {
            let reason = failures.failed.get(&index)?;
            let status = if failures.not_mounted.contains(&index) {
                PublicationStatus::Away
            } else {
                PublicationStatus::Refused(reason.clone())
            };
            Some((target.id, status))
        })
        .collect()
}

/// Record the first failure that stops writing data at a target.
fn fail(failures: &Failures, index: usize, reason: &str) {
    failures
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .failed
        .entry(index)
        .or_insert_with(|| reason.to_string());
}

/// Reconcile what a run or a repair that was stopped left of its writes at the
/// `admitted` targets, before anything is planned: an object that it put in place
/// whole counts (and keeps its key), so nothing is planned to go where it is.
/// A write that cannot be told leaves its destination incomplete.
async fn reconcile_targets(
    recorder: &Recorder,
    targets: &[Target],
    admitted: &[i64],
    scratch: &Scratch,
    failures: &Failures,
) -> Result<()> {
    let places: Vec<Place<'_>> = targets
        .iter()
        .filter(|target| admitted.contains(&target.id))
        .map(|target| Place {
            dest_id: target.id,
            name: &target.name,
            store: &target.store,
        })
        .collect();
    for (dest_id, trouble) in reconcile(recorder, &places, scratch).await? {
        if let Some(index) = targets.iter().position(|target| target.id == dest_id) {
            note_incomplete(failures, index, &trouble);
        }
    }
    Ok(())
}

/// Record the first object that a working target did not get.
fn note_incomplete(failures: &Failures, index: usize, reason: &str) {
    failures
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .incomplete
        .entry(index)
        .or_insert_with(|| reason.to_string());
}

fn active_target_ids(targets: &[Target], failures: &Failures) -> Vec<i64> {
    let failures = failures.lock().unwrap_or_else(PoisonError::into_inner);
    targets
        .iter()
        .enumerate()
        .filter(|(index, _)| {
            !failures.failed.contains_key(index) && !failures.pack_reads.contains_key(index)
        })
        .map(|(_, target)| target.id)
        .collect()
}

/// Spawns one hashing task per file, bounded by the scan worker count.
struct ScanSpawner {
    /// What the volumes found ask of the comparison with the cache.
    volumes: Arc<Volumes>,
    semaphore: Arc<Semaphore>,
    skipped_files_log: Option<PathBuf>,
    sources: Arc<source::SourceScan>,
    work: Option<Arc<ScanWork>>,
    progress: Option<ProgressCallback>,
    found: std::sync::atomic::AtomicUsize,
    stop: Stop,
}

impl ScanSpawner {
    /// Scan the file at `file_path`, from the directory it was listed in when
    /// the walk found it. A place among the workers is taken first: what is
    /// waiting to be scanned, and the directories it holds open, stay as few
    /// as the workers.
    async fn spawn(&self, listed: Listed, from_walk: bool) -> Result<ScanTask> {
        let permit = self.semaphore.clone().acquire_owned().await?;
        let log_file = self.skipped_files_log.clone();
        let progress = self.progress.clone();
        if let Some(progress) = &progress {
            let found = self.found.fetch_add(1, Ordering::Relaxed) + 1;
            if found.is_multiple_of(256) {
                progress(RunProgress::FilesDiscovered(found));
            }
        }
        let stop = self.stop.clone();
        let sources = self.sources.clone();
        let work = self.work.clone();

        Ok(tokio::spawn(async move {
            let _permit = permit;
            let file_path = listed.path.clone();
            if stop.load(Ordering::Relaxed) {
                return Ok(Err(ScanUnread {
                    path: file_path,
                    subtree: false,
                    reason: UnreadReason::Other("it could not be read".to_owned()),
                }));
            }
            let directory = listed.directory.clone();
            let scanned = sources.read(listed, log_file.as_deref()).await;
            if scanned.is_err() {
                stop.store(true, Ordering::Relaxed);
            }
            let scanned = scanned?;
            sources.file_finished();
            if let Some(progress) = progress {
                progress(RunProgress::FileFinished);
            }
            // Listed as a file, a directory by now: what is below it was not
            // listed, nor told absent.
            let reason = match scanned {
                Ok(None) => return Ok(Ok(None)),
                Ok(Some(mut scanned)) => {
                    // A worker holds its slot until it has dropped its payload.
                    // Task results and the row writer carry only scratch IDs.
                    if work.is_some() && scanned.attrs.needs_staging() {
                        scanned = sources
                            .stage_attributes(move |packing, stop| {
                                scanned
                                    .attrs
                                    .stage(work.as_deref().map(|work| &work.files), |value| {
                                        packing.store_attribute(value, stop)
                                    })?;
                                Ok::<_, anyhow::Error>(scanned)
                            })
                            .await?;
                    } else {
                        scanned
                            .attrs
                            .stage(None, |_| anyhow::bail!("No attribute staging"))?;
                    }
                    return Ok(Ok(Some(scanned)));
                }
                Err(reason) => reason,
            };
            let unread = tokio::task::spawn_blocking(move || {
                let directory_now = file_path.file_name().is_some_and(|name| {
                    rustix::fs::statat(
                        directory.as_fd(),
                        name,
                        rustix::fs::AtFlags::SYMLINK_NOFOLLOW,
                    )
                    .is_ok_and(|stat| {
                        rustix::fs::FileType::from_raw_mode(stat.st_mode)
                            == rustix::fs::FileType::Directory
                    })
                });
                let reason = if directory_now {
                    UnreadReason::Failed(
                        reason.code(),
                        "it changed into a directory as it was read".to_owned(),
                    )
                } else if !from_walk && matches!(reason, UnreadReason::Vanished) {
                    UnreadReason::Failed(reason.code(), "it could not be read".to_owned())
                } else {
                    reason
                };
                ScanUnread {
                    path: file_path,
                    subtree: directory_now,
                    reason,
                }
            })
            .await?;
            Ok(Err(unread))
        }))
    }
}

/// What the walks of a scan know of the mount points of the version before,
/// and what each volume found asks of the comparison with the cache, with
/// the identities on record.
fn mounts_on_record(ctx: &ScanCtx<'_>) -> Result<(Mounts, Arc<Volumes>)> {
    // A mount point of the version before that nothing is mounted on now is
    // not taken for an empty directory, unless it was let go.
    let mounts = Mounts {
        before: unmounted::source_mounts(ctx.catalog, &ctx.excluded_destinations)?,
        accepted: ctx.accept_unmounted.iter().cloned().collect(),
        root_mount: None,
        disks: Arc::default(),
    };
    let volumes = Volumes::new(ctx.unchecked, ctx.catalog.volume_ids()?);
    Ok((mounts, Arc::new(volumes)))
}

struct SourceWalks<'a> {
    mounts: Mounts,
    roots: HashSet<&'a Path>,
    /// A nested walk can find files below a parent source with a missing
    /// mount. Those files count when deciding if that parent is empty.
    populated: HashSet<&'a Path>,
}

/// Queue a hashing task for every file under the configured directories and for
/// every configured file (`-f/--file`) that the directory walks did not reach.
///
/// Ignore rules apply to the directory walks only: a configured file is an
/// explicit choice and is always scanned.
async fn queue_scan_tasks(
    tasks: &mut ScanQueue<'_>,
    ctx: &ScanCtx<'_>,
    notices: &Arc<crate::utils::attributes::Notices>,
) -> Result<(QueuedScan, Arc<source::SourceScan>)> {
    let ScanCtx {
        directories,
        files,
        skipped_files_log,
        key_caches,
        ..
    } = *ctx;
    let (mounts, volumes) = mounts_on_record(ctx)?;
    let worker_count = scan_worker_count();
    let spawner = ScanSpawner {
        sources: Arc::new(source::SourceScan::new(
            ctx,
            volumes.clone(),
            notices.clone(),
        )),
        volumes,
        // Each in-flight file can hold one snapshot up to the native
        // metadata budgets. The walk can hold a directory snapshot as well.
        semaphore: Arc::new(Semaphore::new(worker_count.min(packs::SEAL_WORKERS))),
        work: tasks.work.cloned(),
        skipped_files_log: skipped_files_log.map(Path::to_path_buf),
        stop: ctx.stop.clone(),
        progress: ctx.progress.cloned(),
        found: std::sync::atomic::AtomicUsize::new(0),
    };
    let mut queued = QueuedScan::default();
    // Configured files not queued yet; a directory walk that reaches one takes it
    // out, so no file is scanned twice.
    let mut pending_files: HashSet<&Path> = files
        .iter()
        .map(PathBuf::as_path)
        .filter(|file| file.is_absolute())
        .collect();

    let roots: HashSet<&Path> = directories.iter().map(PathBuf::as_path).collect();
    let mut ordered: Vec<&Path> = roots.iter().copied().collect();
    ordered.sort_unstable();
    let mut walks = SourceWalks {
        mounts,
        roots,
        populated: HashSet::new(),
    };
    // Walk children before parents so the parent knows about files they find.
    for directory in ordered.into_iter().rev() {
        if let Some(namespace) = ctx.excluded_destinations.containing(directory) {
            queued
                .excluded_destination_dirs
                .insert(namespace.to_path_buf());
            continue;
        }
        if let Some(reason) = key_caches.reserved(directory) {
            log_reserved(skipped_files_log, directory, reason, &mut queued).await?;
            continue;
        }
        let before = queued.queued_files;
        walk_source(
            directory,
            &walks,
            ctx,
            &spawner,
            tasks,
            &mut queued,
            &mut pending_files,
        )
        .await?;
        if queued.queued_files > before {
            walks.populated.extend(
                directory
                    .ancestors()
                    .skip(1)
                    .filter(|path| walks.roots.contains(path)),
            );
        }
    }

    for file in files {
        // Already queued by a directory walk, or listed twice. A relative path is
        // never matched against the walk, so it is always reported.
        if file.is_absolute() && !pending_files.remove(file.as_path()) {
            continue;
        }
        if let Some(namespace) = ctx.excluded_destinations.containing(file) {
            queued
                .excluded_destination_dirs
                .insert(namespace.to_path_buf());
            continue;
        }
        if let Some(reason) = key_caches.reserved(file) {
            log_reserved(skipped_files_log, file, reason, &mut queued).await?;
            continue;
        }
        queue_configured_file(file, &walks.mounts, ctx, &spawner, tasks, &mut queued).await?;
    }

    Ok((queued, spawner.sources))
}

/// Queue an explicitly named file that the directory walks did not reach.
async fn queue_configured_file(
    file: &Path,
    mounts: &Mounts,
    ctx: &ScanCtx<'_>,
    spawner: &ScanSpawner,
    tasks: &mut ScanQueue<'_>,
    queued: &mut QueuedScan,
) -> Result<()> {
    let skipped_files_log = ctx.skipped_files_log;
    let key_caches = ctx.key_caches;
    let mut parent_mount = None;
    if let Some(directory) = file.parent().filter(|_| file.is_absolute()) {
        // Taken first, as for a source (see `walk_source`).
        queued
            .mounts
            .extend(volume_of(directory, mounts).map(|found| spawner.volumes.found(found)));
        parent_mount = mount_identity(directory);
        if let Some(reason) = queued.carry_source(file, false, mounts, &spawner.volumes) {
            let message = format!("Configured file {}: {reason}", escaped_path(file));
            log_skipped_entry(skipped_files_log, &message).await?;
            return Ok(());
        }
    }
    match configured_file_state(file, parent_mount).await {
        // Known to be a regular file now: whether it is a writer file is
        // told from what is there now too.
        ConfiguredFile::Regular(parent) => {
            if leave_out_configured(key_caches, file, skipped_files_log, queued).await? {
                return Ok(());
            }
            queued.queued_files += 1;
            let listed = Listed {
                path: file.to_path_buf(),
                directory: parent,
                tag: None,
            };
            tasks.push(spawner.spawn(listed, false).await?).await?;
        }
        ConfiguredFile::Deleted => {
            let message = format!("Missing configured file: {}", escaped_path(file));
            log_skipped_entry(skipped_files_log, &message).await?;
            queued.reported_entries += 1;
        }
        ConfiguredFile::Special(parent) => {
            record_other(file, parent, false, skipped_files_log, queued).await?;
        }
        ConfiguredFile::Unknown(reason) => {
            log_skipped_entry(skipped_files_log, &reason.recorded(file)).await?;
            queued.unread(file.to_path_buf(), false, reason);
        }
    }
    Ok(())
}

/// Queue what the walk of the source `directory` finds (see
/// [`queue_scan_tasks`]), and count what it could not read.
async fn walk_source(
    directory: &Path,
    walks: &SourceWalks<'_>,
    ctx: &ScanCtx<'_>,
    spawner: &ScanSpawner,
    tasks: &mut ScanQueue<'_>,
    queued: &mut QueuedScan,
    pending_files: &mut HashSet<&Path>,
) -> Result<()> {
    let mounts = &walks.mounts;
    let ignore_rules = ctx.ignore_rules;
    let skipped_files_log = ctx.skipped_files_log;
    let key_caches = ctx.key_caches;
    // What it is on, so as to tell next time that it is no longer there:
    // taken first, so that a volume unmounted from here on is what is on
    // record.
    queued
        .mounts
        .extend(volume_of(directory, mounts).map(|found| spawner.volumes.found(found)));
    // Looked at before its volumes are: the walk checks it is on the same
    // mount still.
    let root_mount = mount_identity(directory);
    // On a volume that is not mounted: what it had is carried, and the
    // mount point stays on record.
    if let Some(reason) = queued.carry_source(directory, true, mounts, &spawner.volumes) {
        let message = format!("Walk error: {}: {reason}", escaped_path(directory));
        log_skipped_entry(skipped_files_log, &message).await?;
        return Ok(());
    }
    if gone_with_its_volume(mounts, directory).await {
        let message = format!(
            "Gone with the volume it was on, let go: {}",
            escaped_path(directory)
        );
        log_skipped_entry(skipped_files_log, &message).await?;
        queued.reported_entries += 1;
        return Ok(());
    }
    check_source_directory(directory).await?;

    let walk_mounts = Mounts {
        root_mount,
        ..mounts.clone()
    };
    let queued_before = queued.queued_files;
    let mut missing = std::collections::BTreeSet::new();
    for walked in walk(
        directory,
        ignore_rules,
        walk_mounts,
        &|path| key_caches.reserved(path),
        WalkExclusions {
            sources: Some(&walks.roots),
            destinations: Some(&ctx.excluded_destinations),
            live_scratch: ctx.live_scratch,
        },
    ) {
        match walked {
            // Told before anything on it is: its files are compared with
            // the cache as it asks.
            Walked::Mount {
                path,
                dev,
                ino,
                volume,
            } => queued
                .mounts
                .push(spawner.volumes.found((path, dev, ino, volume))),
            Walked::Within { dev, parent } => spawner.volumes.within(dev, parent),
            Walked::Directory { held, mut observed } => {
                pending_files.remove(held.path.as_path());
                observed.capture_flags(held.directory.as_fd());
                tasks.directory(spawner, &held, observed).await?;
                // The source itself too, `/` included: its entry is keyed by
                // its own path (see `record_scan`).
                queued.others.push(ScannedEntry {
                    path: held.path,
                    special: Special::Directory,
                    attributes: observed.attributes,
                });
            }
            Walked::Other(Listed {
                path, directory, ..
            }) => {
                pending_files.remove(path.as_path());
                record_other(&path, directory, true, skipped_files_log, queued).await?;
            }
            Walked::File(listed) => {
                let file_path = &listed.path;
                // Reached by the walk: whatever happens to it is reported here.
                pending_files.remove(file_path.as_path());
                queue_listed_file(listed, ctx, spawner, tasks, queued).await?;
            }
            Walked::CacheExcluded(path) => queued.exclude_cache(path, directory),
            Walked::DestinationExcluded(path) => {
                pending_files.remove(path.as_path());
                queued.excluded_destination_dirs.insert(path);
            }
            Walked::CacheTagWarning(warning) => queued.warnings.push(warning),
            Walked::Skipped { path, reason } => {
                pending_files.remove(path.as_path());
                log_reserved(skipped_files_log, &path, reason, queued).await?;
            }
            // What could not be read, nor told absent: what it had is
            // carried.
            Walked::Unread {
                path,
                subtree,
                reason,
            } => {
                unmounted::walk_unread(&mut missing, mounts, &path, &reason);
                pending_files.remove(path.as_path());
                queued
                    .walk_error(path, subtree, reason, skipped_files_log)
                    .await?;
            }
        }
    }
    let found_file = queued.queued_files != queued_before || walks.populated.contains(directory);
    queued.unmounted.walked(directory, found_file, missing);
    Ok(())
}

/// Check a listed file from the directory the walk opened, then queue it.
async fn queue_listed_file(
    listed: Listed,
    ctx: &ScanCtx<'_>,
    spawner: &ScanSpawner,
    tasks: &mut ScanQueue<'_>,
    queued: &mut QueuedScan,
) -> Result<()> {
    let file_path = &listed.path;
    let skipped_files_log = ctx.skipped_files_log;
    let key_caches = ctx.key_caches;
    // Looked at where the walk listed it, as it is read.
    let looked = look_listed(&listed.directory, file_path);
    if key_caches.holds(file_path, looked.unwrap_or_default()) {
        log_key_cache(skipped_files_log, file_path).await?;
        queued.reported_entries += 1;
    } else if let Err(err) = looked {
        not_looked_at(listed.path, err, skipped_files_log, queued).await?;
    } else {
        queued.queued_files += 1;
        tasks.push(spawner.spawn(listed, true).await?).await?;
    }
    Ok(())
}

/// Record the entry at `path` that is not a regular file, as it is now. One
/// that cannot be told (gone, or a link replaced as it was read) is skipped,
/// and logged: its state is unknown. One that is a regular file by now is
/// skipped as well, as a change during the backup. The root of the
/// filesystem has no name to record.
async fn record_other(
    path: &Path,
    directory: Arc<OwnedFd>,
    from_walk: bool,
    skipped_files_log: Option<&Path>,
    queued: &mut QueuedScan,
) -> Result<()> {
    let Some(name) = path.file_name().map(std::ffi::OsStr::to_os_string) else {
        return Ok(());
    };
    #[cfg(test)]
    let injected_target = pack_testing::HOOKS
        .try_with(|hooks| {
            hooks
                .link_target
                .as_ref()
                .filter(|(link, _)| link == path)
                .map(|(_, target)| target.clone())
        })
        .ok()
        .flatten();
    let found = tokio::task::spawn_blocking(move || {
        use std::os::unix::ffi::OsStringExt;

        let directory = directory.as_fd();
        observe_other_at(directory, &name, || {
            #[cfg(test)]
            if let Some(target) = &injected_target {
                return Ok(target.clone());
            }
            rustix::fs::readlinkat(directory, &name, Vec::new())
                .map(|target| PathBuf::from(std::ffi::OsString::from_vec(target.into_bytes())))
                .map_err(io::Error::from)
        })
    })
    .await?;
    match found {
        // Listed as something else, a directory by the look at it: what is
        // below it was not listed, nor told absent.
        Ok(Some((Special::Directory, _))) => {
            let message = format!("Changed during backup, skipped: {}", escaped_path(path));
            log_skipped_entry(skipped_files_log, &message).await?;
            let reason = UnreadReason::Other("it changed as it was looked at".to_owned());
            queued.unread(path.to_path_buf(), true, reason);
        }
        Ok(Some((special, attributes))) => queued.others.push(ScannedEntry {
            path: path.to_path_buf(),
            special,
            attributes,
        }),
        Ok(None) => {
            let message = format!("Changed during backup, skipped: {}", escaped_path(path));
            log_skipped_entry(skipped_files_log, &message).await?;
            let reason = UnreadReason::Other("it changed as it was looked at".to_owned());
            queued.unread(path.to_path_buf(), false, reason);
        }
        Err(err) => {
            log_skipped_entry(
                skipped_files_log,
                &format!("Cannot record {}: {err}", escaped_path(path)),
            )
            .await?;
            // What a look at something listed cannot tell may be a
            // directory by now: what is below it too.
            let reason = if from_walk && err.raw_os_error() == Some(libc::ENOENT) {
                UnreadReason::Vanished
            } else {
                UnreadReason::Failed(err.raw_os_error().unwrap_or_default(), err.to_string())
            };
            queued.unread(path.to_path_buf(), true, reason);
        }
    }
    Ok(())
}

/// What `name` in the open `directory` is. Read a link's bytes between two
/// matching looks at the link itself. `None` for a regular file.
fn observe_other_at(
    directory: BorrowedFd<'_>,
    name: &std::ffi::OsStr,
    read_link: impl Fn() -> io::Result<PathBuf>,
) -> io::Result<Option<(Special, crate::utils::stat::Attributes)>> {
    use crate::utils::stat::EntryStat;

    let look = || EntryStat::at(directory, name).map_err(io::Error::from);
    let identity = |stat: EntryStat| {
        let observed = stat.observed.signature;
        (observed.dev, observed.ino, observed.ctime_ns, observed.size)
    };
    let target = || {
        let target = read_link()?;
        let bytes = target.as_os_str().as_encoded_bytes();
        if bytes.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "symlink has an empty target",
            ));
        }
        if bytes.len() > crate::db::sqlite::MAX_PATH_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "symlink target exceeds the catalog byte limit",
            ));
        }
        if bytes.contains(&0) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "symlink target contains a NUL byte",
            ));
        }
        Ok(target)
    };
    for _ in 0..OBSERVATIONS_OF_A_LINK {
        let stat = look()?;
        let special = Special::of_kind(stat.kind, stat.rdev, target)?;
        if !matches!(special, Some(Special::Symlink(_))) {
            return Ok(special.map(|special| (special, stat.observed.attributes)));
        }
        let after = look()?;
        if identity(after) == identity(stat) {
            return Ok(special.map(|special| (special, after.observed.attributes)));
        }
    }
    Err(io::Error::other("the link changed each time it was read"))
}

/// How many times a link is looked at before it is taken for one that keeps
/// changing.
const OBSERVATIONS_OF_A_LINK: usize = 3;

/// The writer files of the configuration directory ([`wkey`]), which a run
/// never stores, not even sealed: they hold the keys a run needs.
struct KeyCaches {
    /// The canonical configuration directory. The scan reaches a source by its
    /// canonical path, so a file in it is a writer file by its name
    /// ([`wkey::is_local_key_name`]).
    directory: PathBuf,
    scratch_base: Option<PathBuf>,
    /// The device and file number of each writer file in it when the run
    /// started, to know one by another name: a hard link, or the directory
    /// reached another way (a bind mount). A cache made during the run is
    /// known by its own name only.
    files: HashSet<(u64, u64)>,
    /// Those caches, held open while the run lasts: a file that is open keeps
    /// its number even when its name is removed, so no other file takes it,
    /// and a hard link to a cache that was replaced meanwhile is still known.
    _held: Vec<std::fs::File>,
}

fn name_below<'a>(path: &'a Path, directory: &Path) -> Option<&'a [u8]> {
    Some(
        path.strip_prefix(directory)
            .ok()?
            .components()
            .next()?
            .as_os_str()
            .as_encoded_bytes(),
    )
}

impl KeyCaches {
    async fn of(config_dir: &Path) -> Result<Self> {
        use std::os::unix::fs::MetadataExt;

        let directory = tokio::fs::canonicalize(config_dir).await?;
        let mut files = HashSet::new();
        let mut held = Vec::new();
        let mut entries = tokio::fs::read_dir(&directory).await?;
        while let Some(entry) = entries.next_entry().await? {
            if wkey::is_local_key_name(&entry.file_name()) {
                // A cache that another backup renames into place meanwhile
                // is found under its own name.
                let path = entry.path();
                let cannot = |err: &io::Error| {
                    anyhow!(
                        "Cannot look at the writer file {}, to leave it out of the sources: {err}",
                        escaped_path(&entry.path())
                    )
                };
                let opened = tokio::task::spawn_blocking(move || open_plain(&path)).await?;
                match opened {
                    Ok(Some(file)) => {
                        let metadata = file.metadata().map_err(|err| cannot(&err))?;
                        files.insert((metadata.dev(), metadata.ino()));
                        held.push(file);
                    }
                    Err(err) if err.kind() != io::ErrorKind::NotFound => {
                        return Err(cannot(&err));
                    }
                    _ => {}
                }
            }
        }
        Ok(Self {
            directory,
            scratch_base: None,
            files,
            _held: held,
        })
    }

    /// Whether the file the walk reached at `path`, whose `metadata` the run
    /// has just read, is a writer file.
    fn holds(&self, path: &Path, identity: Option<(u64, u64)>) -> bool {
        (path.parent() == Some(self.directory.as_path())
            && path.file_name().is_some_and(wkey::is_local_key_name))
            || self.is_one(identity)
    }

    /// The reason to leave out a reserved name directly in the configuration
    /// directory, or anything below it.
    fn reserved(&self, path: &Path) -> Option<&'static str> {
        if let Ok(relative) = path.strip_prefix(&self.directory)
            && let Some(name) = relative
                .components()
                .next()
                .map(std::path::Component::as_os_str)
        {
            if wkey::is_local_key_name(name) {
                return Some("Writer file left out");
            }
            if let Some(reason) = reserved_work_name(name.as_encoded_bytes()) {
                return Some(reason);
            }
        }
        let name = name_below(path, self.scratch_base.as_deref()?)?;
        work_scratch::is_scratch_name(name).then_some("Scratch left out")
    }

    /// Check a configured file's parent by its canonical name too.
    async fn reserved_configured(&self, file: &Path) -> Result<Option<&'static str>, String> {
        let (Some(directory), Some(name)) = (file.parent(), file.file_name()) else {
            return Ok(None);
        };
        let directory = tokio::fs::canonicalize(directory)
            .await
            .map_err(|err| format!("Cannot read configured file {}: {err}", escaped_path(file)))?;
        Ok(self.reserved(&directory.join(name)))
    }

    /// Whether a configured file, which was just found to be a regular file,
    /// is a writer file, whichever way it is named. What cannot be told (its
    /// directory or the file cannot be looked at, or the file is not there any
    /// more) is not scanned: the message says why.
    async fn holds_configured(&self, file: &Path) -> Result<bool, String> {
        let cannot =
            |err: &io::Error| format!("Cannot read configured file {}: {err}", escaped_path(file));
        let (Some(directory), Some(name)) = (file.parent(), file.file_name()) else {
            return Ok(false);
        };
        if wkey::is_local_key_name(name)
            && tokio::fs::canonicalize(directory)
                .await
                .map_err(|err| cannot(&err))?
                == self.directory
        {
            return Ok(true);
        }
        let metadata = tokio::fs::symlink_metadata(file)
            .await
            .map_err(|err| cannot(&err))?;
        Ok(self.is_one(identity_of(&metadata)))
    }

    /// Whether the regular file of the device and file number `identity` is
    /// one of the caches.
    fn is_one(&self, identity: Option<(u64, u64)>) -> bool {
        identity.is_some_and(|identity| self.files.contains(&identity))
    }
}

/// Whether the source `directory` is on a volume let go in this run that is
/// not mounted, and is not there: nothing of it is left. Whatever else keeps
/// it from being looked at is no evidence of that.
async fn gone_with_its_volume(mounts: &Mounts, directory: &Path) -> bool {
    let let_go = mounts
        .accepted
        .iter()
        .filter(|mount| directory.starts_with(mount))
        .max_by_key(|mount| mount.components().count())
        .is_some_and(|mount| {
            mounts
                .before
                .get(mount)
                .is_some_and(|&recorded| volume_gone(mount, recorded) == Some(true))
        });
    let absent = |err: io::Error| {
        matches!(
            err.kind(),
            io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
        )
    };
    let_go
        && tokio::fs::symlink_metadata(directory)
            .await
            .is_err_and(absent)
}

/// The file `path`, listed in the open `directory`, looked at there: its
/// device and file number when it is a regular file, or why it could not be
/// looked at.
fn look_listed(directory: &OwnedFd, path: &Path) -> Result<Option<(u64, u64)>, Errno> {
    use rustix::fs::{AtFlags, FileType, statat};

    let name = path.file_name().ok_or(Errno::INVAL)?;
    let stat = statat(directory.as_fd(), name, AtFlags::SYMLINK_NOFOLLOW)?;
    let signature = Observed::of_stat(&stat).signature;
    let regular = FileType::from_raw_mode(stat.st_mode) == FileType::RegularFile;
    Ok(regular.then_some((signature.dev, signature.ino)))
}

/// A file listed that could not be looked at, for `err`: not told absent.
/// One gone by the look is carried alone; one that cannot be told may be a
/// directory by now, and what may be below it is carried too.
async fn not_looked_at(
    path: PathBuf,
    err: Errno,
    skipped_files_log: Option<&Path>,
    queued: &mut QueuedScan,
) -> Result<()> {
    let gone = err == Errno::NOENT;
    let message = if gone {
        format!("Missing file: {}", escaped_path(&path))
    } else {
        format!("Cannot look at {}: {err}", escaped_path(&path))
    };
    log_skipped_entry(skipped_files_log, &message).await?;
    let reason = if gone {
        UnreadReason::Vanished
    } else {
        UnreadReason::Failed(err.raw_os_error(), err.to_string())
    };
    queued.unread(path, !gone, reason);
    Ok(())
}

/// The device and file number of a regular file, `None` for anything else.
fn identity_of(metadata: &std::fs::Metadata) -> Option<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;

    metadata.is_file().then(|| (metadata.dev(), metadata.ino()))
}

impl KeyCaches {
    /// Nothing is a writer file.
    #[cfg(test)]
    fn none() -> Self {
        let directory = PathBuf::from("/no/configuration/directory");
        Self {
            directory,
            scratch_base: None,
            files: HashSet::new(),
            _held: Vec::new(),
        }
    }
}

/// Leave a configured file out if it is a writer file, or if that cannot be
/// told, and log it; whether it was left out.
async fn leave_out_configured(
    key_caches: &KeyCaches,
    file: &Path,
    skipped_files_log: Option<&Path>,
    queued: &mut QueuedScan,
) -> Result<bool> {
    match key_caches.reserved_configured(file).await {
        Ok(None) => {}
        Ok(Some(reason)) => {
            log_reserved(skipped_files_log, file, reason, queued).await?;
            return Ok(true);
        }
        Err(message) => {
            log_skipped_entry(skipped_files_log, &message).await?;
            queued.unread(file.to_path_buf(), false, UnreadReason::Other(message));
            return Ok(true);
        }
    }
    match key_caches.holds_configured(file).await {
        Ok(false) => Ok(false),
        Ok(true) => {
            log_key_cache(skipped_files_log, file).await?;
            queued.reported_entries += 1;
            Ok(true)
        }
        Err(message) => {
            log_skipped_entry(skipped_files_log, &message).await?;
            queued.unread(file.to_path_buf(), false, UnreadReason::Other(message));
            Ok(true)
        }
    }
}

async fn log_reserved(
    skipped_files_log: Option<&Path>,
    path: &Path,
    reason: &str,
    queued: &mut QueuedScan,
) -> Result<()> {
    let message = format!("{reason}: {}", escaped_path(path));
    log_skipped_entry(skipped_files_log, &message).await?;
    queued.reported_entries += 1;
    Ok(())
}

async fn log_key_cache(skipped_files_log: Option<&Path>, path: &Path) -> Result<()> {
    let message = format!("Writer file left out: {}", escaped_path(path));
    log_skipped_entry(skipped_files_log, &message).await
}

#[derive(Debug)]
struct MissingSource(PathBuf);

impl std::fmt::Display for MissingSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Directory does not exist: {}", escaped_path(&self.0))
    }
}

impl std::error::Error for MissingSource {}

/// A source directory is scanned only while it is a directory that is still its
/// own canonical path. A relative path, or one that now leads through a symlink,
/// names something else than what was configured, and scanning it would record
/// another tree, or an empty one, under the configured name.
///
/// # Errors
/// Returns an error that stops the run, as a missing source directory does.
async fn check_source_directory(directory: &Path) -> Result<()> {
    let canonical = match tokio::fs::canonicalize(directory).await {
        Ok(canonical) => canonical,
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            return Err(MissingSource(directory.to_path_buf()).into());
        }
        Err(err) => {
            return Err(anyhow!(
                "Cannot read directory {}: {err}",
                escaped_path(directory)
            ));
        }
    };

    if canonical != directory {
        return Err(anyhow!(
            "Source directory {} now resolves to {}. Add that path with `edit -d` \
             and remove the old entry with `edit --rm-dir`.",
            escaped_path(directory),
            escaped_path(&canonical)
        ));
    }

    if !tokio::fs::metadata(directory).await?.is_dir() {
        return Err(anyhow!(
            "Source is not a directory: {}",
            escaped_path(directory)
        ));
    }

    Ok(())
}

/// Whether `path` is a regular file itself, not a symlink to one.
enum ConfiguredFile {
    /// A regular file: scan it, from its directory.
    Regular(Arc<OwnedFd>),
    /// A symlink (not followed), a pipe, a socket or a device: recorded as it
    /// is, looked at from its directory. A directory is not one: its files
    /// are not walked, so what it holds is unknown.
    Special(Arc<OwnedFd>),
    /// Gone, while the directory that held it is still there.
    Deleted,
    /// It cannot be scanned and cannot be told to be deleted either; the message
    /// goes to the skipped log.
    Unknown(UnreadReason),
}

/// Look at a configured file, without following a symlink.
///
/// A file that is not found counts as deleted only when the directory that held it
/// can be opened and does not list it. If that directory is gone as well (a volume
/// that is not mounted, a renamed parent) the file may still exist, so its state
/// is unknown, like any other entry that could not be read. The same holds when
/// its directory now leads through a symlink: what is there is not the configured
/// file. A relative path, which only a catalog made by an earlier version can
/// hold, names a different file in every working directory and is never looked up.
async fn configured_file_state(file: &Path, mount: Option<MountIdentity>) -> ConfiguredFile {
    if !file.is_absolute() {
        return configured_unread(
            0,
            format!(
                "Relative configured file skipped, add it again with `edit -f`: {}",
                escaped_path(file)
            ),
        );
    }
    let owned = file.to_path_buf();
    tokio::task::spawn_blocking(move || configured_file_at(&owned, mount))
        .await
        .unwrap_or_else(|err| {
            configured_unread(
                0,
                format!("Cannot read configured file {}: {err}", escaped_path(file)),
            )
        })
}

/// What [`configured_file_state`] tells, from the directory of the absolute
/// `file` opened the way its path reads (see [`open_plainly`]), on the mount
/// `mount` it was on when its volumes were looked at.
fn configured_file_at(file: &Path, mount: Option<MountIdentity>) -> ConfiguredFile {
    let unreachable = |code| {
        configured_unread(
            code,
            format!("Configured file not reachable: {}", escaped_path(file)),
        )
    };
    // Nothing is concluded about the file, least of all that it was deleted,
    // unless its directory is there, reached the way its path reads.
    let (Some(parent), Some(name)) = (file.parent(), file.file_name()) else {
        return unreachable(0);
    };
    let directory = match open_plainly(parent, false) {
        Ok(directory) => Arc::new(directory),
        // A link on the way: what is there is not the configured file.
        Err(err)
            if parent.ancestors().any(|on_the_way| {
                std::fs::symlink_metadata(on_the_way).is_ok_and(|found| found.is_symlink())
            }) =>
        {
            return configured_unread(
                err.raw_os_error().unwrap_or_default(),
                format!(
                    "Configured file is reached through a symlink, add it again with `edit -f`: {}",
                    escaped_path(file)
                ),
            );
        }
        Err(err) if err.raw_os_error() == Some(Errno::NOTDIR.raw_os_error()) => {
            return configured_unread(
                err.raw_os_error().unwrap_or_default(),
                format!("Cannot read configured file {}: {err}", escaped_path(file)),
            );
        }
        Err(err) => return unreachable(err.raw_os_error().unwrap_or_default()),
    };
    if mount.is_some_and(|mount| !mount.is_that_of(&directory)) {
        return configured_unread(
            0,
            format!(
                "Configured file {}: the volume it is on changed as it was read",
                escaped_path(file)
            ),
        );
    }
    if let Some(state) = found_configured_file(&directory, name, file) {
        return state;
    }
    // Not found by its name. That alone does not tell a deleted file from a
    // directory that was away for a moment, so ask the directory itself.
    let (entries, incomplete) = listing(&directory);
    if let Some(err) = incomplete {
        return unreachable(err.raw_os_error());
    }
    let listed = entries.iter().any(|(entry, _)| entry == name);
    // Look the name up once more: the filesystem, not the byte comparison of
    // the listing, decides which names are the same (on a case-insensitive
    // one the entry may be spelled differently).
    match found_configured_file(&directory, name, file) {
        Some(state) => state,
        // Listed, yet not found: the directory changed again.
        None if listed => unreachable(libc::ENOENT),
        None => ConfiguredFile::Deleted,
    }
}

/// What is at `name` in `directory` (a symlink is not followed), or `None`
/// when nothing is; `file` is its path, to tell of it.
fn found_configured_file(
    directory: &Arc<OwnedFd>,
    name: &std::ffi::OsStr,
    file: &Path,
) -> Option<ConfiguredFile> {
    use rustix::fs::{AtFlags, FileType, statat};

    match statat(directory.as_fd(), name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(stat) => Some(match FileType::from_raw_mode(stat.st_mode) {
            FileType::RegularFile => ConfiguredFile::Regular(directory.clone()),
            FileType::Directory => {
                configured_unread(0, format!("Not a regular file: {}", escaped_path(file)))
            }
            _ => ConfiguredFile::Special(directory.clone()),
        }),
        Err(Errno::NOENT) => None,
        Err(err) => Some(configured_unread(
            err.raw_os_error(),
            format!("Cannot read configured file {}: {err}", escaped_path(file)),
        )),
    }
}

fn configured_unread(code: i32, detail: String) -> ConfiguredFile {
    ConfiguredFile::Unknown(UnreadReason::Failed(code, detail))
}

impl RunBackupResult {
    fn record_refusal(&mut self, publication: &format1::PublicationReport) {
        if let Err(error) = publication.ensure_not_refused() {
            self.publication_refusal = Some(error.to_string());
        }
    }

    /// Say what the publication of this version refused. A refusal from
    /// before the scan stays where this one had no answer: a destination that
    /// took the newer catalog no longer lacks the earlier one.
    fn replace_refusals(
        &mut self,
        earlier: &[(i64, PublicationStatus)],
        outcome: &format1::PublicationReport,
    ) {
        let unanswered = |id: i64| {
            !outcome.destinations.iter().any(|(at, status)| {
                *at == id
                    && matches!(
                        status,
                        PublicationStatus::Acknowledged { .. } | PublicationStatus::Refused(_)
                    )
            })
        };
        let refused = earlier
            .iter()
            .filter(|(id, _)| unanswered(*id))
            .chain(&outcome.destinations)
            .filter(|(_, status)| matches!(status, PublicationStatus::Refused(_)))
            .cloned()
            .collect();
        self.publication_refusal = None;
        self.record_refusal(&format1::PublicationReport {
            destinations: refused,
            notices: Vec::new(),
        });
    }

    fn finish_capacity(&mut self, config_dir: &Path, name: &str, catalog: &SqliteCatalog) {
        use super::capacity::{self, Capacity, Shortages};
        use crate::storage::DestinationKind;

        match super::capacity::configured_limit_warnings(catalog) {
            Ok(warnings) => self.warnings.extend(warnings),
            Err(err) => self.warnings.push(format!(
                "Could not check configured destination size limits ({err:#})"
            )),
        }

        if self.destinations.is_empty() && self.disk_probes.is_empty() {
            return;
        }
        let disks = std::mem::take(&mut self.disk_probes);
        let records: HashMap<_, _> = disks
            .iter()
            .map(|disk| (disk.id, (disk.ident, disk.store.shortage())))
            .collect();
        let growth: HashMap<_, _> = self
            .destinations
            .iter()
            .map(|site| (site.id, catalog.recent_growth(site.id)))
            .collect();
        let spaces = capacity::disk_spaces(disks);
        let devices =
            capacity::disk_growth(&spaces, growth.iter().map(|(&id, &written)| (id, written)));

        let mut shortages = Shortages::read(config_dir, name);
        let mut changed = false;
        for (&id, &(ident, fresh)) in &records {
            if let Some(fresh) = fresh {
                changed |= shortages.update(
                    ident,
                    Some(capacity::with_shortfall(fresh, spaces.get(&id).copied())),
                );
            }
        }
        for site in &mut self.destinations {
            site.capacity = match site.kind {
                DestinationKind::Filesystem => {
                    let space = spaces.get(&site.id).copied();
                    let written = space.and_then(|space| devices.get(&space.device).copied());
                    let shortage = records.get(&site.id).and_then(|&(ident, fresh)| {
                        if let Some(fresh) = fresh {
                            return Some(capacity::with_shortfall(fresh, space));
                        }
                        let still_short = shortages.get(ident, space);
                        let quota_cleared = still_short.is_some_and(|shortage| shortage.quota)
                            && site.sealed
                            && matches!(site.outcome, DestinationOutcome::Supplied);
                        if still_short.is_none() || quota_cleared {
                            changed |= shortages.update(ident, None);
                            return None;
                        }
                        still_short
                    });
                    Some(Capacity::disk(space, written, shortage))
                }
                DestinationKind::S3 => {
                    let used = site
                        .capacity
                        .as_ref()
                        .and_then(|measure| measure.used_bytes);
                    Some(Capacity::s3(
                        used,
                        growth.get(&site.id).copied().flatten(),
                        None,
                    ))
                }
                DestinationKind::Detached => None,
            };
        }
        if changed && let Err(err) = shortages.write(config_dir, name) {
            self.warnings.push(format!(
                "Could not save destination shortages for status: {err}"
            ));
        }
    }

    fn recorded(
        &mut self,
        catalog: &SqliteCatalog,
        version: i64,
        completed_at: i64,
        mut changes: ScanChanges,
    ) -> Result<()> {
        self.version = version;
        self.completed_at = Some(completed_at);
        self.torn_paths = std::mem::take(&mut changes.torn_paths);
        self.torn_files = self.torn_paths.len();
        self.changes = changes;
        self.history = catalog.version_details(version)?;
        if !self.unread.is_empty() {
            self.unread = Sample::default();
            self.unread.extend(
                catalog
                    .unread_roots(version)?
                    .into_iter()
                    .map(|root| root.path),
            );
        }
        Ok(())
    }

    fn scan(&mut self, scan: &mut ScanResults, reported: usize) {
        self.scanned = true;
        self.scanned_files = scan.file_count;
        self.read_files = scan.read_files;
        self.torn_files = scan.torn_paths.len();
        self.torn_paths = std::mem::take(&mut scan.torn_paths);
        self.excluded_caches = scan.excluded_cache_paths.len();
        self.excluded_destination_dirs = scan.excluded_destination_dirs;
        self.excluded_cache_paths = std::mem::take(&mut scan.excluded_cache_paths);
        self.scanned_bytes = scan.scanned_bytes;
        self.read_bytes = scan.read_bytes;
        self.skipped_entries += scan.skipped_entries + reported;
        let mut seen = HashSet::new();
        for root in &scan.unread {
            if seen.insert(root.path.as_path()) {
                self.unread.push(root.path.clone());
            }
        }
        self.unread.merge(std::mem::take(&mut scan.oversized_paths));
        self.mount_warnings.extend(scan.unmounted.warnings());
    }
}

impl ScanResults {
    fn count_attributes(&mut self, look: Option<&crate::utils::attributes::Snapshot>) {
        if let Some(data) = look.and_then(|look| look.data.as_ref()) {
            self.add_attribute_bytes(data.len());
        }
    }

    fn add_attribute_bytes(&mut self, bytes: usize) {
        self.attribute_bytes = self.attribute_bytes.saturating_add(bytes);
    }

    fn warnings_with_attributes(&self) -> Vec<String> {
        let mut warnings = self.warnings.clone();
        if self.attribute_bytes > 256 * 1024 * 1024 {
            warnings.push(format!(
                "Scan observed {} bytes of extended attribute sets (over 256 MiB)",
                self.attribute_bytes
            ));
        }
        warnings
    }

    fn accept(&mut self, result: Result<Option<Scanned>, ScanUnread>) -> Option<Scanned> {
        match result {
            Ok(Some(scanned)) => {
                self.add_attribute_bytes(scanned.attrs.bytes());
                self.file_count += 1;
                let bytes = u128::from(
                    scanned
                        .read_bytes
                        .unwrap_or(scanned.file.observed.signature.size),
                );
                self.scanned_bytes += bytes;
                if scanned.read_bytes.is_some() {
                    self.read_bytes += bytes;
                    self.read_files += 1;
                }
                self.cached_files += usize::from(scanned.cached);
                self.has_links |= scanned.file.link_candidate();
                self.saw_links |= scanned.file.observed.signature.nlink > 1;
                self.saw_unproven |= scanned.file.torn || scanned.file.racy;
                if scanned.file.torn {
                    self.torn_paths.push(scanned.file.path.clone());
                }
                Some(scanned)
            }
            Ok(None) => {
                self.skipped_entries += 1;
                None
            }
            Err(unread) => {
                self.skipped_entries += 1;
                self.unread.push(unread);
                None
            }
        }
    }
}

#[cfg(test)]
async fn collect_scan_results(
    tasks: &mut ScanTasks,
    initial_skipped_entries: usize,
    unread: Vec<ScanUnread>,
) -> Result<ScanResults> {
    let mut scan = ScanResults {
        skipped_entries: initial_skipped_entries,
        unread,
        ..ScanResults::default()
    };
    while let Some(result) = tasks.next().await {
        if let Some(file) = scan.accept(result??) {
            scan.files.push(file);
        }
    }
    Ok(scan)
}

/// How many directories of the stat cache a scan keeps at hand. The walk
/// finishes a directory's files before it is far into other directories, so
/// a few are enough; one that was let go is read again when it is needed.
const CACHED_DIRECTORIES: usize = 256;

/// The stat cache of the last scan, read a directory at a time
/// ([`SqliteCatalog::cached_directory`]) and kept for the directories seen
/// last. Workers that need a directory at once wait for one read of it.
struct StatCacheReader {
    catalog: SqliteCatalog,
    lost: OnceLock<Option<crate::db::sqlite::contents::LostReferences>>,
    /// What each volume leaves out of the comparison.
    volumes: Arc<Volumes>,
    directories: Mutex<CachedDirectories>,
    /// The content of the files of more than one name this scan has seen,
    /// to give their other names without a read.
    linked: Mutex<LinkedReads>,
}

/// How many files of more than one name a scan keeps the content of at
/// most: each is let go once all its names were seen, and a tree whose
/// other names are elsewhere fills it; past it, a name is read.
const LINKED_READS: usize = 65_536;

/// The files of more than one name a scan read, with what they were seen
/// as and how many of their names were seen.
#[derive(Default)]
struct LinkedReads(HashMap<(u64, u64), LinkedRead>, usize);

type LinkedRead = (
    Observed,
    ContentId,
    u64,
    Option<crate::utils::attributes::Snapshot>,
);

impl LinkedReads {
    /// Keep the content of `file`, a name read of a file with more than one
    /// name, when it was not changing and not changed while it was read.
    /// Each name seen counts toward releasing the record.
    fn remember(&mut self, file: &ScannedFile, attrs: Option<&crate::utils::attributes::Snapshot>) {
        let signature = file.observed.signature;
        if signature.nlink < 2 || file.racy || file.torn {
            return;
        }
        let key = (signature.dev, signature.ino);
        if let Some((seen, _, names, _)) = self.0.get_mut(&key) {
            if seen.signature.matches(&signature)
                && seen.attributes.for_comparison() == file.observed.attributes.for_comparison()
            {
                *names += 1;
                if *names >= signature.nlink.max(seen.signature.nlink) {
                    self.remove(key);
                }
            }
        } else if self.0.len() < LINKED_READS {
            let attrs = attrs.filter(|look| {
                look.indirect.is_empty() && self.1 + Self::size(Some(look)) <= 8 * 1024 * 1024
            });
            self.1 += Self::size(attrs);
            self.0
                .insert(key, (file.observed, file.hash, 1, attrs.cloned()));
        }
    }

    fn size(attrs: Option<&crate::utils::attributes::Snapshot>) -> usize {
        attrs
            .and_then(|look| look.data.as_ref())
            .map_or(0, |data| data.len())
    }

    fn remove(&mut self, key: (u64, u64)) {
        if let Some((_, _, _, attrs)) = self.0.remove(&key) {
            self.1 -= Self::size(attrs.as_ref());
        }
    }

    /// The content of the file seen as `observed`, which is not changing,
    /// under another name: when a name of it was seen as it is now, to the
    /// nanosecond and with the same attributes.
    fn content_of(
        &mut self,
        observed: &Observed,
    ) -> Option<(
        ContentId,
        crate::utils::file_flags::Observation,
        Option<crate::utils::attributes::Snapshot>,
    )> {
        let signature = observed.signature;
        let key = (signature.dev, signature.ino);
        let (seen, hash, names, attrs) = self.0.get_mut(&key)?;
        if !signature.matches(&seen.signature) || !seen.matches_listed_attributes(observed) {
            return None;
        }
        let found = (
            *hash,
            seen.attributes.flags,
            attrs
                .as_ref()
                .filter(|_| seen.signature == signature)
                .cloned(),
        );
        *names += 1;
        if *names >= signature.nlink.max(seen.signature.nlink) {
            self.remove(key);
        }
        Some(found)
    }
}

/// What a scan leaves out when it compares a file with the stat cache: what
/// the run was asked to (`--ignore-inode`, `--ignore-ctime`) and, by device,
/// what the volume of a file asks for besides (FAT and exFAT keep no change
/// time), or that the cache of its files is not trusted at all (see
/// [`Volumes::found`]). Each volume is told once, as its mount point is
/// found and before any file on it is looked at.
struct Volumes {
    /// What the run leaves out on every volume.
    run: Unchecked,
    /// The identities on record with the mount points of the last version.
    recorded: HashMap<PathBuf, u64>,
    /// Whether a volume asks for more than the run: until one does,
    /// `by_device` is not looked at, and a file costs nothing more.
    any: AtomicBool,
    /// What each device that asks for more leaves out besides the run;
    /// `None`: the cache of its files is not trusted.
    by_device: Mutex<HashMap<u64, Option<Unchecked>>>,
    attrs_ctime: Mutex<HashMap<u64, bool>>,
}

impl Volumes {
    fn new(run: Unchecked, recorded: HashMap<PathBuf, u64>) -> Self {
        Self {
            run,
            recorded,
            any: AtomicBool::new(false),
            by_device: Mutex::new(HashMap::new()),
            attrs_ctime: Mutex::new(HashMap::new()),
        }
    }

    /// Take in the mount point found at `path`, the root of what is
    /// mounted there of the device `dev` (file number `ino`), whose
    /// filesystem is `volume` (with the identity it tells, recorded as it
    /// is: one on record is never carried). The cache of its files is not
    /// trusted when the volume is another than the one on record there
    /// (both known, and not the same), and, where a change time is no
    /// evidence (the run leaves it out, or the volume keeps none), when
    /// either is not known: there another volume in the same place, under
    /// the same device number, may show files of the same size, mtime and
    /// made-up inode, and only its identity would tell.
    fn found(&self, (path, dev, ino, volume): (PathBuf, u64, u64, Volume)) -> MountPoint {
        self.attrs_ctime
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .entry(dev)
            .and_modify(|trust| *trust &= volume.attrs_ctime)
            .or_insert(volume.attrs_ctime);
        let no_ctime = self.run.has(Unchecked::CTIME) || volume.no_ctime;
        let trusted = match (self.recorded.get(&path), volume.id) {
            (Some(was), Some(now)) => *was == now,
            _ => !no_ctime,
        };
        let own = if volume.no_ctime {
            Unchecked::CTIME
        } else {
            Unchecked::NONE
        };
        if !trusted || own != Unchecked::NONE {
            let mut by_device = self
                .by_device
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let left_out = by_device.entry(dev).or_insert(Some(Unchecked::NONE));
            *left_out = left_out.filter(|_| trusted).map(|left| left.with(own));
            self.any.store(true, Ordering::Release);
        }
        MountPoint {
            path,
            dev,
            ino,
            volume_id: volume.id,
        }
    }

    /// Take in a directory on the device `dev` within the device `parent`,
    /// no mount point of its own (a btrfs subvolume): its files are
    /// compared as those of `parent` are, so another volume mounted where
    /// one was on record has its subvolumes read as well.
    fn within(&self, dev: u64, parent: u64) {
        {
            let mut devices = self
                .attrs_ctime
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let trust = devices.get(&parent).copied().unwrap_or(false);
            devices
                .entry(dev)
                .and_modify(|own| *own &= trust)
                .or_insert(trust);
        }
        if !self.any.load(Ordering::Acquire) {
            return;
        }
        let mut by_device = self
            .by_device
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let Some(&verdict) = by_device.get(&parent) else {
            return;
        };
        let left_out = by_device.entry(dev).or_insert(Some(Unchecked::NONE));
        *left_out = left_out.zip(verdict).map(|(own, more)| own.with(more));
    }

    /// A mount point of the version before that is not mounted now, kept
    /// as it was, with the identity on record there: nothing on it is
    /// looked at, and what it had is carried.
    fn not_mounted(&self, (path, dev, ino): (PathBuf, u64, u64)) -> MountPoint {
        let volume_id = self.recorded.get(&path).copied();
        MountPoint {
            path,
            dev,
            ino,
            volume_id,
        }
    }

    /// What a file on the device `dev` is not compared on; `None` when the
    /// cache of it is not trusted.
    fn unchecked_on(&self, dev: u64) -> Option<Unchecked> {
        if !self.any.load(Ordering::Acquire) {
            return Some(self.run);
        }
        let by_device = self
            .by_device
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        match by_device.get(&dev) {
            Some(own) => own.map(|own| self.run.with(own)),
            None => Some(self.run),
        }
    }

    fn trust_attributes(&self, dev: u64) -> bool {
        self.unchecked_on(dev).is_some()
            && self
                .attrs_ctime
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .get(&dev)
                .copied()
                .unwrap_or(false)
    }
}

/// What the cache has of one directory, once a worker has read it (`None`:
/// it could not be read).
type DirectorySlot = Arc<OnceLock<Option<Arc<CachedFiles>>>>;

#[derive(Default)]
struct CachedDirectories {
    /// Each directory, with when it was last asked for.
    by_path: HashMap<PathBuf, (DirectorySlot, u64)>,
    tick: u64,
}

impl StatCacheReader {
    fn new(catalog: SqliteCatalog, volumes: Arc<Volumes>) -> Self {
        Self {
            catalog,
            lost: OnceLock::new(),
            volumes,
            directories: Mutex::new(CachedDirectories::default()),
            linked: Mutex::new(LinkedReads::default()),
        }
    }

    /// Keep the content of `file` for its other names (see
    /// [`LinkedReads::remember`]).
    fn remember(&self, file: &ScannedFile, attrs: Option<&crate::utils::attributes::Snapshot>) {
        if file.observed.signature.nlink > 1 {
            self.linked
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .remember(file, attrs);
        }
    }

    /// The content of the file seen as `observed` under another name (see
    /// [`LinkedReads::content_of`]).
    fn linked_content(
        &self,
        observed: &Observed,
    ) -> Option<(
        ContentId,
        crate::utils::file_flags::Observation,
        Option<crate::utils::attributes::Snapshot>,
    )> {
        self.linked
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .content_of(observed)
    }

    /// What the cache has of the files of `directory`.
    ///
    /// # Errors
    /// Returns an error if it could not be read (now, or by the worker that
    /// read it for the others).
    fn directory(&self, directory: &Path) -> Result<Arc<CachedFiles>> {
        let slot = {
            let mut directories = self
                .directories
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            directories.tick += 1;
            let tick = directories.tick;
            if let Some((slot, used)) = directories.by_path.get_mut(directory) {
                *used = tick;
                if let Some(cached) = slot.get() {
                    return cached.clone().context("the stat cache could not be read");
                }
                slot.clone()
            } else {
                if directories.by_path.len() >= CACHED_DIRECTORIES
                    && let Some(oldest) = directories
                        .by_path
                        .iter()
                        .min_by_key(|(_, (_, used))| *used)
                        .map(|(path, _)| path.clone())
                {
                    directories.by_path.remove(&oldest);
                }
                let slot = Arc::default();
                directories
                    .by_path
                    .insert(directory.to_path_buf(), (Arc::clone(&slot), tick));
                slot
            }
        };
        slot.get_or_init(|| {
            let lost = self
                .lost
                .get_or_init(|| match self.catalog.lost_references() {
                    Ok(lost) => Some(lost),
                    Err(err) => {
                        debug!("the scan could not check accepted losses: {err:#}");
                        None
                    }
                });
            match self
                .catalog
                .cached_scan_directory(directory, lost.as_ref()?)
            {
                Ok(files) => Some(Arc::new(files)),
                Err(err) => {
                    debug!(
                        "the stat cache of {} could not be read: {err:#}",
                        escaped_path(directory)
                    );
                    None
                }
            }
        })
        .clone()
        .ok_or_else(|| anyhow!("the stat cache could not be read"))
    }
}

// Check if the log file is empty
async fn is_log_file_empty(log_file: &Path) -> io::Result<bool> {
    let metadata = tokio::fs::metadata(log_file).await?;
    Ok(metadata.len() == 0)
}

pub(super) async fn cleanup_skipped_log(skipped_files_log: &Path) -> Result<()> {
    if is_log_file_empty(skipped_files_log).await? {
        remove_file(skipped_files_log).await?;
    }

    Ok(())
}

async fn log_skipped_entry(log_file: Option<&Path>, message: &str) -> Result<()> {
    let Some(log_file) = log_file else {
        return Ok(());
    };
    // Never through a link: the log was made private when the run began.
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(log_file)
        .await?;

    // One entry per line, even for a path with a line break in its name.
    let message = message.replace('\n', "\\n").replace('\r', "\\r");
    let local = |err: std::io::Error| {
        crate::db::space::configuration(err.into(), log_file.parent().unwrap_or(Path::new(".")))
    };
    file.write_all(format!("{message}\n").as_bytes())
        .await
        .map_err(local)?;
    // tokio hands the write to a blocking thread: without the flush the entry may
    // land after this returns, and after a later entry.
    file.flush().await.map_err(local)?;

    Ok(())
}

#[cfg(test)]
mod tests {
    #[cfg(target_os = "linux")]
    #[path = "attributes_tests.rs"]
    mod attributes;
    mod packs;

    use super::*;
    use crate::engine::walk::BACKUP_IGNORE_FILE;
    use crate::engine::walk::walk;
    use crate::format1::words::Words;
    use crate::{
        db::sqlite::{RestoreEntry, SqliteCatalog},
        engine::testing::{TempRoot, first_pack, pack_path, record_test_contents},
        storage::PackHash,
        utils::hash::blake3_keyed_bytes,
    };
    use anyhow::Context;
    use zeroize::Zeroizing;

    fn words(phrase: &str) -> Result<Words> {
        crate::engine::recipients::parse_phrase(phrase)
    }

    fn file_keys(cfg: &Path, name: &str) -> Result<Arc<SealKeys>> {
        let key = crate::format1::text::KeyFile::load(&wkey::writer_path(cfg, name))?;
        SealKeys::new(key.current().backup_keys())
    }
    use std::{collections::BTreeMap, fs, sync::atomic::AtomicUsize};

    /// Queue the scan of `directories` and `files` the way a run does.
    async fn queue(
        tasks: &mut ScanTasks,
        directories: &[PathBuf],
        files: &[PathBuf],
        ignore_rules: IgnoreRules,
        log: &Path,
        naming_key: &Arc<SealKeys>,
    ) -> Result<QueuedScan> {
        let catalog = SqliteCatalog::initialize(&log.with_extension("db"))?;
        let ctx = ScanCtx {
            catalog: &catalog,
            label: None,
            rehash: false,
            unchecked: Unchecked::NONE,
            accept_unmounted: &[],
            check_mounts: None,
            directories,
            files,
            ignore_rules,
            progress: None,
            meter: None,
            skipped_files_log: Some(log),
            key_caches: &KeyCaches::none(),
            live_scratch: None,
            excluded_destinations: DiskNamespaces::default(),
            naming_key,
            packing: None,
            supply_indirect: false,
            stop: &Stop::default(),
            lock: &Arc::new(CatalogLock::try_acquire(
                log.parent().context("no directory for the log")?,
                "queue",
            )?),
        };
        queue_scan_tasks(
            &mut ScanQueue {
                tasks,
                results: None,
                files: None,
                work: None,
            },
            &ctx,
            &Arc::default(),
        )
        .await
        .map(|(queued, _)| queued)
    }

    #[tokio::test]
    async fn a_scan_drains_completed_tasks_before_queuing_more() -> Result<()> {
        let mut tasks = ScanTasks::new();
        let mut queue = ScanQueue {
            tasks: &mut tasks,
            results: Some(ScanResults::default()),
            files: None,
            work: None,
        };
        let files = SCAN_BATCH * 4;
        for _ in 0..files {
            queue
                .push(tokio::spawn(async {
                    Ok(Ok(Some(Scanned {
                        file: ScannedFile::of("/source/file", ContentId::from_bytes([0; 32])),
                        cache_tag: false,
                        read_bytes: None,
                        cached: true,
                        sealed: false,
                        attrs: AttributeLook::NotSeen,
                    })))
                }))
                .await?;
            assert!(queue.tasks.len() < SCAN_BATCH * 2);
        }
        while !queue.tasks.is_empty() {
            queue.drain().await?;
        }
        let results = queue.results.context("no scan results")?;
        assert_eq!(results.file_count, files);
        assert_eq!(results.cached_files, files);
        Ok(())
    }

    struct ExpectedVersion {
        version: i64,
        label: &'static str,
        entries: Vec<(PathBuf, ContentId)>,
    }

    struct TestPaths {
        source_a: PathBuf,
        source_b: PathBuf,
        alpha: PathBuf,
        duplicate_a: PathBuf,
        duplicate_b: PathBuf,
        stable: PathBuf,
        new_file: PathBuf,
    }

    impl TestPaths {
        fn new(root: &Path) -> Self {
            let source_a = root.join("source-a");
            let source_b = root.join("source-b");

            Self {
                alpha: source_a.join("alpha.txt"),
                duplicate_a: source_a.join("duplicate.txt"),
                duplicate_b: source_b.join("duplicate.txt"),
                stable: source_b.join("stable.txt"),
                new_file: source_a.join("new.txt"),
                source_a,
                source_b,
            }
        }

        fn sources(&self) -> Vec<PathBuf> {
            vec![self.source_a.clone(), self.source_b.clone()]
        }
    }

    /// Another name of a file is given the content of a look at the file
    /// only when that look and the file as it is now agree, neither changing
    /// and the read not torn; once all its names were seen it is let go.
    #[test]
    fn another_name_takes_a_content_seen_as_the_file_is() {
        use crate::utils::stat::{Attributes, Signature};

        let observed = |nlink, mtime_ns| Observed {
            attributes: Attributes {
                mode: 0o644,
                ..Attributes::default()
            },
            signature: Signature {
                size: 5,
                mtime_ns,
                ctime_ns: 7,
                ino: 11,
                dev: 13,
                nlink,
            },
        };
        let file = |observed, racy, torn| ScannedFile {
            path: PathBuf::from("/s/a"),
            hash: ContentId::from_bytes([1; 32]),
            observed,
            racy,
            torn,
            weak: Unchecked::NONE,
        };
        let id = Some((
            ContentId::from_bytes([1; 32]),
            observed(3, 3).attributes.flags,
            None,
        ));

        let mut reads = LinkedReads::default();
        // One name, changing, or torn: nothing kept.
        reads.remember(&file(observed(1, 3), false, false), None);
        reads.remember(&file(observed(2, 3), true, false), None);
        reads.remember(&file(observed(2, 3), false, true), None);
        assert_eq!(reads.content_of(&observed(2, 3)), None);

        // Three names: the two others get it, then it is let go.
        reads.remember(&file(observed(3, 3), false, false), None);
        assert_eq!(reads.content_of(&observed(3, 4)), None);
        let mut other = observed(3, 3);
        other.attributes.mode = 0o600;
        assert_eq!(reads.content_of(&other), None);
        assert_eq!(reads.content_of(&observed(3, 3)), id);
        assert_eq!(reads.content_of(&observed(3, 3)), id);
        assert_eq!(reads.content_of(&observed(3, 3)), None);
        assert!(reads.0.is_empty());

        // Names read at once by other workers are counted as well: the file
        // is let go once all its names were seen, one way or the other.
        reads.remember(&file(observed(3, 3), false, false), None);
        reads.remember(&file(observed(3, 3), false, false), None);
        assert_eq!(reads.content_of(&observed(3, 3)), id);
        assert!(reads.0.is_empty());
        // A read of the file changed since is not counted.
        reads.remember(&file(observed(2, 3), false, false), None);
        reads.remember(&file(observed(2, 4), false, false), None);
        assert_eq!(reads.0.len(), 1);
    }

    /// Every name of a file a run reads is recorded with the file's content,
    /// one set, whether it was read or given the content of another name.
    #[tokio::test]
    async fn the_names_of_a_file_read_once_have_its_content() -> Result<()> {
        let backup = FileBackup::new()?;
        fs::write(backup.src.join("a"), b"linked")?;
        for index in 0..20 {
            let directory = backup.src.join(format!("d{index}"));
            fs::create_dir(&directory)?;
            fs::hard_link(backup.src.join("a"), directory.join("b"))?;
        }
        std::thread::sleep(crate::utils::stat::RACY_MARGIN + std::time::Duration::from_millis(50));
        let opens = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let hook = pack_testing::Hooks {
            source_opened: Some(Arc::new({
                let opens = opens.clone();
                move |_| {
                    opens.fetch_add(1, Ordering::Relaxed);
                    Ok(())
                }
            })),
            ..pack_testing::Hooks::default()
        };
        let result = pack_testing::HOOKS.scope(hook, backup.run()).await?;
        // With the fixture's two files.
        assert_eq!(result.scanned_files, 23);
        assert_eq!(result.read_files, 3);
        assert_eq!(opens.load(Ordering::Relaxed), 3);
        let catalog = SqliteCatalog::open(&backup.cfg.join("t.db"))?;
        let entries: Vec<RestoreEntry> = catalog
            .restore_entries(result.version)?
            .into_iter()
            .filter(|entry| entry.path.starts_with(&backup.src) && !entry.path.ends_with("a.txt"))
            .collect();
        assert_eq!(entries.len(), 21);
        let first = entries.first().ok_or_else(|| anyhow!("no entry"))?;
        assert!(first.link_group.is_some());
        assert_eq!(catalog.content_manifest(&first.hash)?.chunks, 1);
        assert_eq!(catalog.count_rows("Contents")?, 3);
        assert!(backup.restores_from(&backup.dest, b"linked").await?);
        assert!(
            entries
                .iter()
                .all(|entry| (entry.hash, entry.link_group) == (first.hash, first.link_group))
        );
        Ok(())
    }

    #[test]
    fn scan_worker_count_is_in_range() {
        // Always at least one worker, never more than the worker-id space (u8).
        let count = scan_worker_count();
        assert!((1..=u8::MAX as usize).contains(&count));
    }

    #[test]
    fn issue_70_scan_slot_reuse_never_makes_a_read_fail() {
        let meter = Progress::with_scan_workers(2);
        meter.start(Phase::Scan, None, None);
        let now = std::time::Instant::now();
        let a = meter.scan_read(Path::new("a"), 1, now);
        let _b = meter.scan_read(Path::new("b"), 2, now);
        let mut c = meter.scan_read(Path::new("c"), 4, now);
        c.read(4);
        assert_eq!(
            meter.snapshot().map(|s| (s.active_bytes, s.done.bytes)),
            Some((3, 4))
        );
        drop(a);
        let _d = meter.scan_read(Path::new("d"), 8, now);
        assert_eq!(meter.snapshot().map(|s| s.active_bytes), Some(10));
    }

    fn hash_content(naming_key: &Arc<SealKeys>, content: &str) -> ContentId {
        blake3_keyed_bytes(content.as_bytes(), naming_key)
    }

    fn write_test_file(
        expected: &mut BTreeMap<PathBuf, ContentId>,
        path: &Path,
        content: &str,
        naming_key: &Arc<SealKeys>,
    ) -> Result<()> {
        let parent = path
            .parent()
            .ok_or_else(|| anyhow!("Test file has no parent directory"))?;
        fs::create_dir_all(parent)?;
        fs::write(path, content)?;
        expected.insert(path.to_path_buf(), hash_content(naming_key, content));

        Ok(())
    }

    fn remove_test_file(expected: &mut BTreeMap<PathBuf, ContentId>, path: &Path) -> Result<()> {
        fs::remove_file(path)?;
        expected.remove(path);

        Ok(())
    }

    fn snapshot_from_expected(
        expected: &BTreeMap<PathBuf, ContentId>,
    ) -> Vec<(PathBuf, ContentId)> {
        expected
            .iter()
            .map(|(path, hash)| (path.clone(), *hash))
            .collect()
    }

    /// The paths and contents of `entries`, without their attributes.
    fn contents(entries: Vec<RestoreEntry>) -> Vec<(PathBuf, ContentId)> {
        entries
            .into_iter()
            .map(|entry| (entry.path, entry.hash))
            .collect()
    }

    async fn run_and_record_expected(
        config_dir: &Path,
        name: &str,
        label: &'static str,
        expected: &BTreeMap<PathBuf, ContentId>,
        expected_versions: &mut Vec<ExpectedVersion>,
    ) -> Result<()> {
        let result = run(RunBackupRequest {
            label: None,
            name: name.to_string(),
            config_dir: config_dir.to_path_buf(),
            ignore_rules: IgnoreRules::backupignore_only(),
            dry_run: false,
            rehash: false,
            unchecked: Unchecked::NONE,
            accept_unmounted: Vec::new(),
            carry_unmounted: None,
            allow_absent: false,
            temp_dir: None,
            lock: CatalogLock::try_acquire(config_dir, name)?,
            progress: None,
        })
        .await?;
        let expected_version = i64::try_from(expected_versions.len() + 1)?;

        assert_eq!(
            result.version, expected_version,
            "version mismatch for {label}"
        );
        assert_eq!(
            result.scanned_files,
            expected.len(),
            "scanned file count mismatch for version {} ({label})",
            result.version
        );

        expected_versions.push(ExpectedVersion {
            version: result.version,
            label,
            entries: snapshot_from_expected(expected),
        });

        Ok(())
    }

    fn format_entries(root: &Path, entries: &[(PathBuf, ContentId)]) -> String {
        let mut output = String::new();

        for (path, hash) in entries {
            if !output.is_empty() {
                output.push('\n');
            }

            let path = path.strip_prefix(root).unwrap_or(path);
            output.push_str(&path.display().to_string());
            output.push(' ');
            output.push_str(&hash.to_hex());
        }

        output
    }

    fn assert_restore_entries(
        catalog: &SqliteCatalog,
        root: &Path,
        expected: &ExpectedVersion,
    ) -> Result<()> {
        let actual = contents(catalog.restore_entries(expected.version)?);

        assert_eq!(
            format_entries(root, &actual),
            format_entries(root, &expected.entries),
            "restore snapshot mismatch for version {} ({})",
            expected.version,
            expected.label
        );
        assert_eq!(
            actual, expected.entries,
            "restore entries differ for version {} ({})",
            expected.version, expected.label
        );

        Ok(())
    }

    fn assert_recovery_material_is_not_stored(catalog: &SqliteCatalog) -> Result<()> {
        assert_eq!(catalog.recovery_secret_count()?, 0);

        Ok(())
    }

    async fn record_initial_versions(
        root: &Path,
        name: &str,
        paths: &TestPaths,
        expected: &mut BTreeMap<PathBuf, ContentId>,
        expected_versions: &mut Vec<ExpectedVersion>,
        naming_key: &Arc<SealKeys>,
    ) -> Result<()> {
        write_test_file(expected, &paths.alpha, "alpha original\n", naming_key)?;
        write_test_file(
            expected,
            &paths.duplicate_a,
            "same duplicate content\n",
            naming_key,
        )?;
        write_test_file(
            expected,
            &paths.duplicate_b,
            "same duplicate content\n",
            naming_key,
        )?;
        write_test_file(expected, &paths.stable, "stable content\n", naming_key)?;

        run_and_record_expected(
            root,
            name,
            "initial files with duplicate content",
            expected,
            expected_versions,
        )
        .await?;

        run_and_record_expected(root, name, "unchanged scan", expected, expected_versions).await
    }

    async fn record_changed_versions(
        root: &Path,
        name: &str,
        paths: &TestPaths,
        expected: &mut BTreeMap<PathBuf, ContentId>,
        expected_versions: &mut Vec<ExpectedVersion>,
        naming_key: &Arc<SealKeys>,
    ) -> Result<()> {
        write_test_file(expected, &paths.alpha, "alpha modified\n", naming_key)?;
        run_and_record_expected(root, name, "alpha modified", expected, expected_versions).await?;

        remove_test_file(expected, &paths.duplicate_b)?;
        run_and_record_expected(
            root,
            name,
            "duplicate removed from source-b",
            expected,
            expected_versions,
        )
        .await?;

        write_test_file(expected, &paths.new_file, "new file content\n", naming_key)?;
        run_and_record_expected(root, name, "new file added", expected, expected_versions).await?;

        write_test_file(
            expected,
            &paths.duplicate_b,
            "same duplicate content\n",
            naming_key,
        )?;
        run_and_record_expected(
            root,
            name,
            "duplicate restored with original content",
            expected,
            expected_versions,
        )
        .await?;

        write_test_file(
            expected,
            &paths.duplicate_a,
            "updated duplicate content\n",
            naming_key,
        )?;
        write_test_file(
            expected,
            &paths.duplicate_b,
            "updated duplicate content\n",
            naming_key,
        )?;
        run_and_record_expected(
            root,
            name,
            "both duplicates modified to matching content",
            expected,
            expected_versions,
        )
        .await
    }

    async fn record_deleted_versions(
        root: &Path,
        name: &str,
        paths: &TestPaths,
        expected: &mut BTreeMap<PathBuf, ContentId>,
        expected_versions: &mut Vec<ExpectedVersion>,
        naming_key: &Arc<SealKeys>,
    ) -> Result<()> {
        remove_test_file(expected, &paths.alpha)?;
        run_and_record_expected(root, name, "alpha deleted", expected, expected_versions).await?;

        write_test_file(expected, &paths.alpha, "alpha original\n", naming_key)?;
        run_and_record_expected(
            root,
            name,
            "alpha restored with original content",
            expected,
            expected_versions,
        )
        .await?;

        remove_test_file(expected, &paths.duplicate_a)?;
        remove_test_file(expected, &paths.duplicate_b)?;
        run_and_record_expected(
            root,
            name,
            "both duplicates deleted",
            expected,
            expected_versions,
        )
        .await
    }

    #[tokio::test]
    async fn ten_filesystem_versions_match_restore_snapshots() -> Result<()> {
        use crate::engine::create::{CreateBackupRequest, created};

        let temp_dir = TempRoot::new()?;
        let root = temp_dir.path();
        let cfg = root.join("config");
        crate::engine::create::make_config_dir(&cfg)?;
        let name = "metadata";
        let paths = TestPaths::new(root);
        let directories = paths.sources();
        for path in &directories {
            fs::create_dir(path)?;
        }
        let created = created(CreateBackupRequest {
            retention: Vec::new(),
            name: name.into(),
            config_dir: cfg.clone(),
            directories,
            files: Vec::new(),
            destinations: vec![escaped_path(&root.join("destination"))],
        })?;
        let catalog = SqliteCatalog::open(&cfg.join(format!("{name}.db")))?;
        let mnemonic = created.recovery_phrase;
        let naming_key = file_keys(&cfg, name)?;
        let mut expected = BTreeMap::new();
        let mut expected_versions = Vec::new();

        record_initial_versions(
            &cfg,
            name,
            &paths,
            &mut expected,
            &mut expected_versions,
            &naming_key,
        )
        .await?;
        record_changed_versions(
            &cfg,
            name,
            &paths,
            &mut expected,
            &mut expected_versions,
            &naming_key,
        )
        .await?;
        record_deleted_versions(
            &cfg,
            name,
            &paths,
            &mut expected,
            &mut expected_versions,
            &naming_key,
        )
        .await?;

        for expected_version in &expected_versions {
            assert_restore_entries(&catalog, root, expected_version)?;
            let into = root.join(format!("restore-{}", expected_version.version));
            assert_restored_snapshot(&cfg, name, &mnemonic, &naming_key, expected_version, into)
                .await?;
        }

        assert_eq!(catalog.count_rows("Contents")?, 6);
        assert_eq!(catalog.count_unique_hashes()?, 6);
        assert_eq!(catalog.count_file_entries()?, 10);
        assert_eq!(catalog.count_active_file_names()?, 3);
        assert_eq!(
            contents(catalog.restore_entries(10)?),
            snapshot_from_expected(&expected)
        );

        assert_recovery_material_is_not_stored(&catalog)?;

        Ok(())
    }

    async fn assert_restored_snapshot(
        cfg: &Path,
        name: &str,
        mnemonic: &str,
        naming_key: &Arc<SealKeys>,
        expected: &ExpectedVersion,
        into: PathBuf,
    ) -> Result<()> {
        use crate::engine::restore::{RestoreOptions, restore, select};

        let selection =
            select(cfg, name, None, Some(expected.version))?.context("no completed version")?;
        let report = restore(
            selection,
            words(mnemonic)?,
            &RestoreOptions {
                temp_dir: None,
                into: into.clone(),
                overwrite: false,
                wider_modes: false,
            },
        )
        .await?;
        assert!(report.is_complete(), "{report:?}");
        assert_eq!(report.restored, expected.entries.len());
        for (path, hash) in &expected.entries {
            let bytes = fs::read(into.join(path.strip_prefix("/")?))?;
            assert_eq!(
                blake3_keyed_bytes(&bytes, naming_key),
                *hash,
                "{}",
                escaped_path(path)
            );
        }
        Ok(())
    }

    fn test_catalog() -> Result<(TempRoot, SqliteCatalog)> {
        let temp_dir = TempRoot::new()?;
        let catalog = SqliteCatalog::initialize(&temp_dir.path().join("test.db"))?;

        Ok((temp_dir, catalog))
    }

    /// Record a scan of `files` as `version`, which is begun here: the
    /// next version, as a run begins one.
    fn scan_files(catalog: &SqliteCatalog, version: i64, files: &[(&str, &str)]) -> Result<()> {
        assert_eq!(catalog.create_version()?, version);
        let scanned_files = files
            .iter()
            .map(|(name, hash)| {
                ScannedFile::of(
                    PathBuf::from(format!("/backup/{name}")),
                    ContentId::named(hash),
                )
            })
            .collect::<Vec<_>>();

        record_test_contents(catalog, &scanned_files)?;
        catalog.record_scan(
            &ScanRecord {
                version,
                scanned_files: &scanned_files,
                others: &[],
                unread: &[],
                mounts: &[],
                let_go: &[],
                read_again: &[],
                admitted: None,
            },
            None,
        )
    }

    /// The stat cache is read a directory at a time and kept for the last
    /// directories asked for: one that was let go is read again, and every
    /// answer is the catalog's.
    #[test]
    fn the_stat_cache_is_read_a_directory_at_a_time() -> Result<()> {
        let (_dir, catalog) = test_catalog()?;
        let directories = CACHED_DIRECTORIES + 10;
        let signature = |n: usize| crate::utils::stat::Signature {
            size: u64::try_from(n).unwrap_or_default(),
            mtime_ns: 1,
            ctime_ns: 2,
            ino: 3,
            dev: 4,
            nlink: 1,
        };
        let files: Vec<ScannedFile> = (0..directories)
            .flat_map(|d| (0..2).map(move |f| (d, f)))
            .map(|(d, f)| {
                let mut file = ScannedFile::of(
                    PathBuf::from(format!("/b/d{d}/f{f}")),
                    ContentId::named(&format!("{d}.{f}")),
                );
                file.observed.signature = signature(d);
                file.racy = f == 1;
                file
            })
            .collect();
        let version = catalog.create_version()?;
        record_test_contents(&catalog, &files)?;
        catalog.record_scan(
            &ScanRecord {
                version,
                scanned_files: &files,
                others: &[],
                unread: &[],
                mounts: &[],
                let_go: &[],
                read_again: &[],
                admitted: None,
            },
            None,
        )?;

        let reader = StatCacheReader::new(
            catalog,
            Arc::new(Volumes::new(Unchecked::NONE, HashMap::new())),
        );
        let unchanged =
            |cached: &CachedFiles, name: &str, signature: crate::utils::stat::Signature| {
                cached
                    .unchanged(std::ffi::OsStr::new(name), &signature, Unchecked::NONE)
                    .map(|(id, _)| id)
            };
        for _ in 0..2 {
            for d in 0..directories {
                let cached = reader.directory(Path::new(&format!("/b/d{d}")))?;
                assert_eq!(
                    unchanged(&cached, "f0", signature(d)),
                    Some(ContentId::named(&format!("{d}.0")))
                );
                assert_eq!(unchanged(&cached, "f0", signature(d + 1)), None);
                // Racy: never taken as unchanged.
                assert_eq!(unchanged(&cached, "f1", signature(d)), None);
            }
        }
        let kept = reader
            .directories
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .by_path
            .len();
        assert_eq!(kept, CACHED_DIRECTORIES);
        let nowhere = reader.directory(Path::new("/nowhere"))?;
        assert!(unchanged(&nowhere, "f0", signature(0)).is_none());
        Ok(())
    }

    fn restore_hashes(catalog: &SqliteCatalog, version: i64) -> Result<Vec<ContentId>> {
        Ok(catalog
            .restore_entries(version)?
            .into_iter()
            .map(|entry| entry.hash)
            .collect())
    }

    fn relative_walked_files(root: &Path, ignore_rules: IgnoreRules) -> Result<Vec<PathBuf>> {
        let mut files = walk(
            root,
            ignore_rules,
            Mounts::default(),
            &|_| None,
            WalkExclusions::default(),
        )
        .filter_map(|walked| match walked {
            Walked::File(file) => Some(file.path),
            _ => None,
        })
        .map(|path| {
            path.strip_prefix(root)
                .map(Path::to_path_buf)
                .with_context(|| format!("{} is not under {}", path.display(), root.display()))
        })
        .collect::<Result<Vec<_>>>()?;

        files.sort();

        Ok(files)
    }

    #[test]
    fn backupignore_is_default_ignore_file() -> Result<()> {
        let temp_dir = TempRoot::new()?;
        let root = temp_dir.path();

        fs::write(root.join(BACKUP_IGNORE_FILE), "ignored.txt\n")?;
        fs::write(root.join(".gitignore"), "git-ignored.txt\n")?;
        fs::write(root.join("ignored.txt"), "ignored by backup rules")?;
        fs::write(root.join("git-ignored.txt"), "not ignored by default")?;
        fs::write(root.join("kept.txt"), "kept")?;

        assert_eq!(
            relative_walked_files(root, IgnoreRules::backupignore_only())?,
            vec![
                PathBuf::from(BACKUP_IGNORE_FILE),
                PathBuf::from(".gitignore"),
                PathBuf::from("git-ignored.txt"),
                PathBuf::from("kept.txt"),
            ]
        );

        Ok(())
    }

    #[test]
    fn gitignore_is_only_used_when_enabled() -> Result<()> {
        let temp_dir = TempRoot::new()?;
        let root = temp_dir.path();

        fs::write(root.join(BACKUP_IGNORE_FILE), "backup-ignored.txt\n")?;
        fs::write(root.join(".gitignore"), "git-ignored.txt\n")?;
        fs::write(root.join("backup-ignored.txt"), "ignored by backup rules")?;
        fs::write(root.join("git-ignored.txt"), "ignored by git rules")?;
        fs::write(root.join("kept.txt"), "kept")?;

        assert_eq!(
            relative_walked_files(
                root,
                IgnoreRules {
                    backupignore: true,
                    gitignore: true,
                    exclude_caches: false,
                },
            )?,
            vec![
                PathBuf::from(BACKUP_IGNORE_FILE),
                PathBuf::from(".gitignore"),
                PathBuf::from("kept.txt"),
            ]
        );

        Ok(())
    }

    #[test]
    fn no_ignore_disables_backupignore_and_gitignore() -> Result<()> {
        let temp_dir = TempRoot::new()?;
        let root = temp_dir.path();

        fs::write(root.join(BACKUP_IGNORE_FILE), "backup-ignored.txt\n")?;
        fs::write(root.join(".gitignore"), "git-ignored.txt\n")?;
        fs::write(root.join("backup-ignored.txt"), "included")?;
        fs::write(root.join("git-ignored.txt"), "included")?;
        fs::write(root.join("kept.txt"), "kept")?;

        assert_eq!(
            relative_walked_files(root, IgnoreRules::none())?,
            vec![
                PathBuf::from(BACKUP_IGNORE_FILE),
                PathBuf::from(".gitignore"),
                PathBuf::from("backup-ignored.txt"),
                PathBuf::from("git-ignored.txt"),
                PathBuf::from("kept.txt"),
            ]
        );

        Ok(())
    }

    #[test]
    fn unchanged_file_does_not_create_new_history_row() -> Result<()> {
        let (_temp_dir, catalog) = test_catalog()?;

        scan_files(&catalog, 1, &[("file.txt", "hash-a")])?;
        scan_files(&catalog, 2, &[("file.txt", "hash-a")])?;

        assert_eq!(catalog.count_rows("Entries")?, 1);
        assert_eq!(catalog.count_active_file_names()?, 1);
        assert_eq!(
            restore_hashes(&catalog, 2)?,
            vec![ContentId::named("hash-a")]
        );

        Ok(())
    }

    #[test]
    fn modified_file_restores_only_current_content() -> Result<()> {
        let (_temp_dir, catalog) = test_catalog()?;

        scan_files(&catalog, 1, &[("file.txt", "hash-a")])?;
        scan_files(&catalog, 2, &[("file.txt", "hash-b")])?;

        assert_eq!(
            restore_hashes(&catalog, 1)?,
            vec![ContentId::named("hash-a")]
        );
        assert_eq!(
            restore_hashes(&catalog, 2)?,
            vec![ContentId::named("hash-b")]
        );

        Ok(())
    }

    #[test]
    fn missing_file_is_closed_as_deleted() -> Result<()> {
        let (_temp_dir, catalog) = test_catalog()?;

        scan_files(&catalog, 1, &[("file.txt", "hash-a")])?;
        scan_files(&catalog, 2, &[])?;

        assert_eq!(
            restore_hashes(&catalog, 1)?,
            vec![ContentId::named("hash-a")]
        );
        assert_eq!(restore_hashes(&catalog, 2)?, Vec::<ContentId>::new());

        Ok(())
    }

    #[test]
    fn reverted_content_keeps_separate_intervals() -> Result<()> {
        let (_temp_dir, catalog) = test_catalog()?;

        scan_files(&catalog, 1, &[("file.txt", "hash-a")])?;
        scan_files(&catalog, 2, &[("file.txt", "hash-b")])?;
        scan_files(&catalog, 3, &[("file.txt", "hash-a")])?;

        assert_eq!(catalog.count_rows("Entries")?, 3);
        assert_eq!(
            restore_hashes(&catalog, 1)?,
            vec![ContentId::named("hash-a")]
        );
        assert_eq!(
            restore_hashes(&catalog, 2)?,
            vec![ContentId::named("hash-b")]
        );
        assert_eq!(
            restore_hashes(&catalog, 3)?,
            vec![ContentId::named("hash-a")]
        );

        Ok(())
    }

    /// A run over a tree that is as the last run saw it reads no file: each
    /// keeps the content on record. A file seen too close to its last change
    /// is read once more; one rewritten with its size and mtime kept is read
    /// (its ctime moved); `--rehash` reads every file.
    #[tokio::test]
    async fn an_unchanged_file_is_not_read_again() -> Result<()> {
        use crate::{
            engine::create::{CreateBackupRequest, created as create},
            utils::stat::RACY_MARGIN,
        };

        let tmp = TempRoot::new()?;
        let (cfg, src) = (tmp.path().join("cfg"), tmp.path().join("src"));
        crate::engine::create::make_config_dir(&cfg)?;
        fs::create_dir_all(&src)?;
        fs::write(src.join("a.txt"), b"first")?;
        fs::write(src.join("b.txt"), b"second")?;
        create(CreateBackupRequest {
            retention: Vec::new(),
            name: "t".to_string(),
            config_dir: cfg.clone(),
            directories: vec![src.clone()],
            files: Vec::new(),
            destinations: vec![escaped_path(&tmp.path().join("destination"))],
        })?;
        let naming_key = file_keys(&cfg, "t")?;
        let read = |rehash: bool| {
            let cfg = cfg.clone();
            async move {
                let result = run(RunBackupRequest {
                    label: None,
                    name: "t".to_string(),
                    config_dir: cfg.clone(),
                    ignore_rules: IgnoreRules::backupignore_only(),
                    dry_run: false,
                    rehash,
                    unchecked: Unchecked::NONE,
                    accept_unmounted: Vec::new(),
                    carry_unmounted: None,
                    allow_absent: false,
                    temp_dir: None,
                    lock: CatalogLock::try_acquire(&cfg, "t")?,
                    progress: None,
                })
                .await?;
                anyhow::Ok((result.scanned_files, result.read_files))
            }
        };
        let settle = || std::thread::sleep(RACY_MARGIN + std::time::Duration::from_millis(50));
        let content_of = |name: &str| -> Result<Option<ContentId>> {
            let catalog = SqliteCatalog::open(&cfg.join("t.db"))?;
            let version = catalog
                .latest_version()?
                .ok_or_else(|| anyhow!("no version"))?;
            Ok(catalog
                .restore_entries(version)?
                .into_iter()
                .find(|entry| entry.path.ends_with(name))
                .map(|entry| entry.hash))
        };

        settle();
        assert_eq!(read(false).await?, (2, 2));
        assert_eq!(read(false).await?, (2, 0));
        assert_eq!(
            content_of("a.txt")?,
            Some(blake3_keyed_bytes(b"first", &naming_key))
        );

        // A future mtime can be confirmed by a reread using ctime.
        // Changing the mtime again invalidates the per-name cache.
        let c = src.join("c.txt");
        fs::write(&c, b"third")?;
        let later = std::time::SystemTime::now() + std::time::Duration::from_secs(3600);
        fs::File::options()
            .write(true)
            .open(&c)?
            .set_modified(later)?;
        assert_eq!(read(false).await?, (3, 1));
        assert_eq!(read(false).await?, (3, 0));
        let earlier = std::time::SystemTime::now() - std::time::Duration::from_secs(3600);
        fs::File::options()
            .write(true)
            .open(&c)?
            .set_modified(earlier)?;
        settle();
        assert_eq!(read(false).await?, (3, 1));
        assert_eq!(read(false).await?, (3, 0));

        // Other bytes, the same size, the mtime put back: the ctime tells.
        let a = src.join("a.txt");
        let mtime = fs::metadata(&a)?.modified()?;
        fs::write(&a, b"FIRST")?;
        fs::File::options()
            .write(true)
            .open(&a)?
            .set_modified(mtime)?;
        settle();
        assert_eq!(read(false).await?, (3, 1));
        assert_eq!(
            content_of("a.txt")?,
            Some(blake3_keyed_bytes(b"FIRST", &naming_key))
        );

        assert_eq!(read(true).await?, (3, 3));
        assert_eq!(read(false).await?, (3, 0));

        Ok(())
    }

    /// A backup of `src` with no destination, and a run of it that leaves
    /// `unchecked` out of the comparison with the stat cache, giving how
    /// many files it scanned and how many it read.
    struct CacheBackup {
        _tmp: TempRoot,
        cfg: PathBuf,
        src: PathBuf,
        naming_key: Arc<SealKeys>,
    }

    impl CacheBackup {
        fn new(files: &[(&str, &[u8])]) -> Result<Self> {
            use crate::engine::create::{CreateBackupRequest, created as create};

            let tmp = TempRoot::new()?;
            let (cfg, src) = (tmp.path().join("cfg"), tmp.path().join("src"));
            crate::engine::create::make_config_dir(&cfg)?;
            fs::create_dir_all(&src)?;
            for (name, content) in files {
                fs::write(src.join(name), content)?;
            }
            create(CreateBackupRequest {
                retention: Vec::new(),
                name: "t".to_string(),
                config_dir: cfg.clone(),
                directories: vec![src.clone()],
                files: Vec::new(),
                destinations: vec![escaped_path(&tmp.path().join("destination"))],
            })?;
            let naming_key = file_keys(&cfg, "t")?;
            Ok(Self {
                _tmp: tmp,
                cfg,
                src,
                naming_key,
            })
        }

        async fn read(&self, unchecked: Unchecked) -> Result<(usize, usize)> {
            self.read_as(unchecked, false).await
        }

        /// A run that leaves `unchecked` out, reading every file when
        /// `rehash`.
        async fn read_as(&self, unchecked: Unchecked, rehash: bool) -> Result<(usize, usize)> {
            let result = run(RunBackupRequest {
                label: None,
                name: "t".to_string(),
                config_dir: self.cfg.clone(),
                ignore_rules: IgnoreRules::backupignore_only(),
                dry_run: false,
                rehash,
                unchecked,
                accept_unmounted: Vec::new(),
                carry_unmounted: None,
                allow_absent: false,
                temp_dir: None,
                lock: CatalogLock::try_acquire(&self.cfg, "t")?,
                progress: None,
            })
            .await?;
            Ok((result.scanned_files, result.read_files))
        }

        /// Wait until what was just changed is no longer racy.
        fn settle() {
            std::thread::sleep(
                crate::utils::stat::RACY_MARGIN + std::time::Duration::from_millis(50),
            );
        }

        /// The fields the cache row of `name` was not checked on.
        fn weak(&self, name: &str) -> Result<Unchecked> {
            let bits: u8 = rusqlite::Connection::open(self.cfg.join("t.db"))?.query_row(
                "SELECT StatCache.weak FROM StatCache
                 JOIN Entries ON Entries.entry_id = StatCache.entry_id
                 WHERE Entries.name = ?1 AND Entries.is_active = 1",
                [name.as_bytes()],
                |row| row.get(0),
            )?;
            Ok(Unchecked::from_bits(bits))
        }

        /// The content the latest version has of `name`.
        fn content(&self, name: &str) -> Result<Option<ContentId>> {
            let catalog = SqliteCatalog::open(&self.cfg.join("t.db"))?;
            let version = catalog
                .latest_version()?
                .ok_or_else(|| anyhow!("no version"))?;
            Ok(catalog
                .restore_entries(version)?
                .into_iter()
                .find(|entry| entry.path.ends_with(name))
                .map(|entry| entry.hash))
        }

        fn id(&self, content: &[u8]) -> ContentId {
            blake3_keyed_bytes(content, &self.naming_key)
        }
    }

    /// A file rewritten with its size and its modification time kept, which
    /// a run that leaves the change time out takes as unchanged (where the
    /// volume tells an identity; elsewhere such a run reads it), is read by
    /// `--rehash`, and the version has its new content.
    #[tokio::test]
    async fn a_change_that_keeps_size_and_mtime_is_caught_by_rehash() -> Result<()> {
        let fx = CacheBackup::new(&[("a.txt", b"first")])?;
        CacheBackup::settle();
        assert_eq!(fx.read(Unchecked::NONE).await?, (1, 1));

        let a = fx.src.join("a.txt");
        let mtime = fs::metadata(&a)?.modified()?;
        fs::write(&a, b"FIRST")?;
        fs::File::options()
            .write(true)
            .open(&a)?
            .set_modified(mtime)?;
        CacheBackup::settle();
        if fx.read(Unchecked::CTIME).await? == (1, 0) {
            assert_eq!(fx.content("a.txt")?, Some(fx.id(b"first")));
        }

        assert_eq!(fx.read_as(Unchecked::CTIME, true).await?, (1, 1));
        assert_eq!(fx.content("a.txt")?, Some(fx.id(b"FIRST")));
        Ok(())
    }

    /// A run that leaves the change time or the inode out takes a file as
    /// unchanged when only those moved, and marks its cache row weak on
    /// them; a run that leaves them out too trusts the row, one that
    /// compares them reads the file, and the row is whole again. A file
    /// replaced with its size and mtime kept is missed while both are left
    /// out (the weaker guarantee), and read by the next run that compares
    /// either; one whose size changed is read whatever is left out. Where
    /// the volume tells no identity, a run that leaves the change time out
    /// reads every file.
    #[tokio::test]
    async fn a_weak_cache_row_is_read_by_a_run_that_compares_its_fields() -> Result<()> {
        let (none, ino, ctime) = (Unchecked::NONE, Unchecked::INO, Unchecked::CTIME);
        let both = ino.with(ctime);
        let backup = CacheBackup::new(&[("a.txt", b"first"), ("b.txt", b"second")])?;
        let (a, b) = (backup.src.join("a.txt"), backup.src.join("b.txt"));
        let (.., volume) =
            volume_of(&backup.src, &Mounts::default()).ok_or_else(|| anyhow!("no volume"))?;

        CacheBackup::settle();
        assert_eq!(backup.read(none).await?, (2, 2));
        if volume.id.is_none() {
            assert_eq!(backup.read(ctime).await?, (2, 2));
            assert_eq!(backup.read(ino).await?, (2, 0));
            return Ok(());
        }

        // A chmod moves the change time alone.
        fs::set_permissions(&a, std::os::unix::fs::PermissionsExt::from_mode(0o600))?;
        CacheBackup::settle();
        assert_eq!(backup.read(ctime).await?, (2, 0));
        assert_eq!(
            (backup.weak("a.txt")?, backup.weak("b.txt")?),
            (ctime, none)
        );
        assert_eq!(backup.read(both).await?, (2, 0));
        assert_eq!(backup.weak("a.txt")?, ctime);
        // Not checked on its change time: a run that compares it reads it.
        assert_eq!(backup.read(ino).await?, (2, 1));
        assert_eq!(backup.weak("a.txt")?, none);
        assert_eq!(backup.read(none).await?, (2, 0));

        // Another file at the name: another inode and change time, the
        // size and the mtime of the one before.
        let mtime = fs::metadata(&b)?.modified()?;
        let replacement = backup.src.join("b.new");
        fs::write(&replacement, b"SECOND")?;
        fs::File::options()
            .write(true)
            .open(&replacement)?
            .set_modified(mtime)?;
        fs::rename(&replacement, &b)?;
        CacheBackup::settle();
        assert_eq!(backup.read(both).await?, (2, 0));
        assert_eq!(backup.weak("b.txt")?, both);
        assert_eq!(backup.content("b.txt")?, Some(backup.id(b"second")));
        assert_eq!(backup.read(ctime).await?, (2, 1));
        assert_eq!(backup.content("b.txt")?, Some(backup.id(b"SECOND")));
        assert_eq!(backup.weak("b.txt")?, none);

        fs::write(&a, b"first, longer")?;
        CacheBackup::settle();
        assert_eq!(backup.read(both).await?, (2, 1));
        assert_eq!(backup.content("a.txt")?, Some(backup.id(b"first, longer")));
        Ok(())
    }

    /// The identity of the volume a source is on is recorded with its mount
    /// point as each run tells it, never carried. Where the change time is
    /// left out, a volume without an identity to compare has every file
    /// read. Another identity on record than the one found has every file
    /// read by any run, and the one found is recorded.
    #[tokio::test]
    async fn another_volume_at_a_mount_point_has_its_files_read() -> Result<()> {
        use crate::utils::stat::to_stored;
        use std::os::unix::ffi::OsStrExt;

        let backup = CacheBackup::new(&[("a.txt", b"first"), ("b.txt", b"second")])?;
        let (mount, .., volume) =
            volume_of(&backup.src, &Mounts::default()).ok_or_else(|| anyhow!("no volume"))?;
        let told = volume.id.map(to_stored);
        let unless_told = |known: bool| if known { 0 } else { 2 };
        let db = backup.cfg.join("t.db");
        let recorded = || -> Result<Option<i64>> {
            Ok(rusqlite::Connection::open(&db)?.query_row(
                "SELECT volume_id FROM MountPoints WHERE path = ?1 AND version_id = (
                     SELECT MAX(version_id) FROM Versions)",
                [mount.as_os_str().as_bytes()],
                |row| row.get(0),
            )?)
        };
        let forge = || -> Result<()> {
            rusqlite::Connection::open(&db)?.execute(
                "UPDATE MountPoints SET volume_id = ?1 WHERE path = ?2",
                rusqlite::params![
                    to_stored(volume.id.unwrap_or(1).wrapping_add(1)),
                    mount.as_os_str().as_bytes()
                ],
            )?;
            Ok(())
        };

        CacheBackup::settle();
        assert_eq!(backup.read(Unchecked::NONE).await?, (2, 2));
        assert_eq!(recorded()?, told);
        let ctime = backup.read(Unchecked::CTIME).await?;
        assert_eq!(ctime, (2, unless_told(told.is_some())));
        assert_eq!(backup.read(Unchecked::NONE).await?, (2, 0));
        assert_eq!(recorded()?, told);

        // Another identity on record: compared by a run that compares
        // change times as well.
        forge()?;
        let none = backup.read(Unchecked::NONE).await?;
        assert_eq!(none, (2, 2 - unless_told(told.is_some())));
        assert_eq!(recorded()?, told);
        let ctime = backup.read(Unchecked::CTIME).await?;
        assert_eq!(ctime, (2, unless_told(told.is_some())));
        Ok(())
    }

    /// What a scan leaves out on each volume: nothing more than the run on
    /// a volume with a change time; the change time on FAT and exFAT; and
    /// the cache of a volume is not trusted when its identity differs from
    /// the one on record at its mount point, nor, where the change time is
    /// left out, when either is unknown. The identity found is what is
    /// recorded; a mount point not mounted keeps the one on record.
    #[test]
    fn each_volume_is_compared_as_it_asks() {
        let (none, ctime) = (Unchecked::NONE, Unchecked::CTIME);
        let recorded: HashMap<PathBuf, u64> = [(PathBuf::from("/m"), 7)].into_iter().collect();
        let at = |path: &str, dev: u64, no_ctime: bool, id: Option<u64>| {
            (
                PathBuf::from(path),
                dev,
                2,
                Volume {
                    no_ctime,
                    id,
                    attrs_ctime: !no_ctime,
                },
            )
        };

        // The default: the same identity, or none to compare, keeps
        // nothing by device; another one has the cache not trusted.
        let volumes = Volumes::new(none, recorded.clone());
        assert_eq!(
            volumes.found(at("/m", 1, false, Some(7))).volume_id,
            Some(7)
        );
        assert_eq!(volumes.found(at("/m", 1, false, None)).volume_id, None);
        volumes.found(at("/n", 2, false, Some(9)));
        assert!(!volumes.any.load(Ordering::Acquire));
        assert_eq!(volumes.unchecked_on(1), Some(none));
        assert_eq!(
            volumes.found(at("/m", 3, false, Some(8))).volume_id,
            Some(8)
        );
        assert_eq!(volumes.unchecked_on(3), None);
        assert_eq!(volumes.unchecked_on(1), Some(none));
        let gone = volumes.not_mounted((PathBuf::from("/m"), 1, 2));
        assert_eq!(gone.volume_id, Some(7));
        // A subvolume within a volume not trusted is not trusted either;
        // one within a trusted volume is as it was.
        volumes.within(30, 3);
        assert_eq!(volumes.unchecked_on(30), None);
        volumes.within(10, 1);
        assert_eq!(volumes.unchecked_on(10), Some(none));

        let volumes = Volumes::new(ctime, recorded.clone());
        volumes.found(at("/m", 1, false, Some(7)));
        assert_eq!(volumes.unchecked_on(1), Some(ctime));
        let found = volumes.found(at("/m", 3, false, Some(8)));
        assert_eq!(found.volume_id, Some(8));
        assert_eq!(volumes.unchecked_on(3), None);
        volumes.found(at("/n", 4, false, Some(9)));
        volumes.found(at("/m", 5, false, None));
        assert_eq!(volumes.unchecked_on(4), None);
        assert_eq!(volumes.unchecked_on(5), None);
        assert_eq!(volumes.unchecked_on(6), Some(ctime));

        let volumes = Volumes::new(Unchecked::INO, recorded);
        volumes.found(at("/m", 1, true, Some(7)));
        volumes.found(at("/f", 2, true, None));
        volumes.found(at("/x", 3, false, Some(1)));
        assert_eq!(volumes.unchecked_on(1), Some(Unchecked::INO.with(ctime)));
        assert_eq!(volumes.unchecked_on(2), None);
        assert_eq!(volumes.unchecked_on(3), Some(Unchecked::INO));
        volumes.found(at("/m", 6, true, Some(8)));
        assert_eq!(volumes.unchecked_on(6), None);
    }

    /// A file that the stat cache takes as unchanged, but whose bytes are not
    /// the content on record when the run has to seal it (a filesystem whose
    /// times did not move), is left out of that version and read by the next
    /// run, which records what it has: it is not taken as unchanged forever.
    #[tokio::test]
    async fn a_file_that_contradicts_its_cache_is_read_by_the_next_run() -> Result<()> {
        use crate::{
            engine::create::{CreateBackupRequest, created as create},
            utils::stat::RACY_MARGIN,
        };

        let tmp = TempRoot::new()?;
        let (cfg, src, dest) = (
            tmp.path().join("cfg"),
            tmp.path().join("src"),
            tmp.path().join("dest"),
        );
        crate::engine::create::make_config_dir(&cfg)?;
        fs::create_dir_all(&src)?;
        let a = src.join("a.txt");
        fs::write(&a, b"first")?;
        create(CreateBackupRequest {
            retention: Vec::new(),
            name: "t".to_string(),
            config_dir: cfg.clone(),
            directories: vec![src.clone()],
            files: Vec::new(),
            destinations: vec![dest.to_string_lossy().into_owned()],
        })?;
        let naming_key = file_keys(&cfg, "t")?;
        let once = || {
            let cfg = cfg.clone();
            async move {
                run(RunBackupRequest {
                    label: None,
                    name: "t".to_string(),
                    config_dir: cfg.clone(),
                    ignore_rules: IgnoreRules::backupignore_only(),
                    dry_run: false,
                    rehash: false,
                    unchecked: Unchecked::NONE,
                    accept_unmounted: Vec::new(),
                    carry_unmounted: None,
                    allow_absent: false,
                    temp_dir: None,
                    lock: CatalogLock::try_acquire(&cfg, "t")?,
                    progress: None,
                })
                .await
            }
        };
        let settle = || std::thread::sleep(RACY_MARGIN + std::time::Duration::from_millis(50));
        let db = cfg.join("t.db");
        let content = || -> Result<Vec<ContentId>> {
            let catalog = SqliteCatalog::open(&db)?;
            let version = catalog
                .latest_version()?
                .ok_or_else(|| anyhow!("no version"))?;
            Ok(catalog
                .restore_entries(version)?
                .into_iter()
                .map(|entry| entry.hash)
                .collect())
        };

        settle();
        once().await?;
        let first = blake3_keyed_bytes(b"first", &naming_key);
        assert_eq!(content()?, vec![first]);

        // Other bytes of the same size; the cache is made to match the file
        // as it is now, as a filesystem whose times did not move would leave
        // it; and the only copy of the first content is gone.
        fs::write(&a, b"FIRST")?;
        settle();
        let now = crate::utils::stat::Observed::of(&fs::symlink_metadata(&a)?).signature;
        let catalog = SqliteCatalog::open(&db)?;
        rusqlite::Connection::open(&db)?.execute(
            "UPDATE StatCache SET size = ?1, mtime_ns = ?2, ctime_ns = ?3, ino = ?4",
            rusqlite::params![
                crate::utils::stat::to_stored(now.size),
                now.mtime_ns,
                now.ctime_ns,
                crate::utils::stat::to_stored(now.ino)
            ],
        )?;
        let dest_id = catalog
            .destinations()?
            .first()
            .map(|destination| destination.id)
            .ok_or_else(|| anyhow!("no destination"))?;
        let pack = first_pack(&catalog, &first)?.pack;
        fs::remove_file(pack_path(&dest, pack)?)?;
        catalog.record_pack_lost(pack, dest_id)?;

        let contradicted = once().await?;
        assert_eq!(contradicted.read_files, 0);
        assert_eq!(contradicted.skipped_entries, 1);
        assert_eq!(content()?, vec![first]);

        let next = once().await?;
        assert_eq!(next.read_files, 1);
        assert_eq!(next.skipped_entries, 0);
        assert_eq!(content()?, vec![blake3_keyed_bytes(b"FIRST", &naming_key)]);

        Ok(())
    }

    #[tokio::test]
    async fn a_default_backup_stores_packs_and_restores_each_version() -> Result<()> {
        let backup = FileBackup::new()?;
        let catalog = backup.catalog()?;
        fs::write(backup.src.join("twin"), b"in the directory")?;
        CacheBackup::settle();
        let first = backup.run().await?;
        assert!((1..=2).contains(&first.stored_packs));
        assert_eq!(catalog.count_rows("Chunks")?, 2);

        let unchanged = backup.run().await?;
        assert_eq!(unchanged.version, first.version + 1);
        assert_eq!((unchanged.read_files, unchanged.stored_packs), (0, 0));

        fs::write(backup.src.join("a.txt"), b"changed")?;
        let changed = backup.run().await?;
        assert_eq!(changed.version, unchanged.version + 1);
        assert_eq!(changed.stored_packs, 1);

        fs::remove_dir_all(&backup.src)?;
        fs::remove_file(&backup.configured_file)?;
        for (version, expected) in [
            (first.version, &b"in the directory"[..]),
            (unchanged.version, b"in the directory"),
            (changed.version, b"changed"),
        ] {
            let into = backup.tmp.path().join(format!("version-{version}"));
            let selection = crate::engine::restore::select(&backup.cfg, "t", None, Some(version))?
                .ok_or_else(|| anyhow!("no version {version}"))?;
            let report = crate::engine::restore::restore(
                selection,
                words(&backup.mnemonic)?,
                &crate::engine::restore::RestoreOptions {
                    temp_dir: None,
                    into: into.clone(),
                    overwrite: false,
                    wider_modes: false,
                },
            )
            .await?;
            assert!(report.is_complete(), "{report:?}");
            let src = into.join(backup.src.strip_prefix("/")?);
            assert_eq!(fs::read(src.join("a.txt"))?, expected);
            assert_eq!(fs::read(src.join("twin"))?, b"in the directory");
        }
        Ok(())
    }

    #[tokio::test]
    async fn run_burns_a_pending_publication_with_missing_staging() -> Result<()> {
        use crate::engine::restore::{RestoreOptions, restore, select};

        let backup = FileBackup::new()?;
        CacheBackup::settle();
        let first = backup.run().await?;
        let catalog = backup.catalog()?;
        let db = rusqlite::Connection::open(catalog.db_path())?;
        let state = |generation: i64| -> Result<String> {
            Ok(db.query_one(
                "SELECT state FROM Format1PublicationHeads WHERE gen=?",
                [generation],
                |row| row.get(0),
            )?)
        };
        assert_eq!(state(1)?, "acknowledged");
        db.execute_batch(
            "CREATE TRIGGER lost_ack BEFORE UPDATE OF state ON Format1PublicationHeads
            WHEN NEW.state='acknowledged' BEGIN SELECT RAISE(ABORT,'lost reply'); END",
        )?;
        let lock = Arc::new(backup.request(None)?.lock);
        let attempt = format1::publish(&catalog, lock, false).await?;
        assert!(matches!(
            attempt.destinations.as_slice(),
            [(_, PublicationStatus::Pending(_))]
        ));
        let (directory, hash): (String, Vec<u8>) = db.query_one(
            "SELECT stage,head_hash FROM Format1PublicationHeads WHERE gen=2 AND state='pending'",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
        db.execute_batch("DROP TRIGGER lost_ack")?;
        let (certificate, _) = catalog.certificate()?;
        let pending = crate::format1::object_name::HeadName::new(
            certificate.term(),
            certificate.salt(),
            crate::format1::tree::Generation::new(2)?,
        );
        fs::remove_file(
            crate::engine::testing::namespace_dir(&backup.dest)?.join(pending.to_string()),
        )?;
        fs::remove_dir_all(format1::stage::directory(catalog.db_path())?.join(directory))?;
        let unchanged = backup.run().await?;
        assert_eq!(unchanged.version, first.version + 1);
        assert_eq!((unchanged.read_files, unchanged.stored_packs), (0, 0));
        assert_eq!(state(2)?, "cancelled");
        let retained: Vec<u8> = db.query_one(
            "SELECT head_hash FROM Format1PublicationHeads WHERE gen=2",
            [],
            |row| row.get(0),
        )?;
        assert_eq!(retained, hash);
        assert_eq!(state(3)?, "acknowledged");

        fs::write(backup.src.join("a.txt"), b"changed")?;
        let changed = backup.run().await?;
        assert_eq!(changed.version, unchanged.version + 1);
        fs::remove_dir_all(&backup.src)?;
        for (version, expected) in [
            (unchanged.version, &b"in the directory"[..]),
            (changed.version, b"changed"),
        ] {
            let into = backup.tmp.path().join(format!("restored-{version}"));
            let selection =
                select(&backup.cfg, "t", None, Some(version))?.context("missing version")?;
            let restored = restore(
                selection,
                words(&backup.mnemonic)?,
                &RestoreOptions {
                    temp_dir: None,
                    into: into.clone(),
                    overwrite: false,
                    wider_modes: false,
                },
            )
            .await?;
            assert!(restored.is_complete());
            assert_eq!(
                fs::read(into.join(backup.src.strip_prefix("/")?).join("a.txt"))?,
                expected
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn a_refusal_after_pack_supply_reports_both_destinations_and_fails() -> Result<()> {
        let backup = FileBackup::new()?;
        let second = backup.tmp.path().join("second");
        backup.set_destinations(&[&backup.dest, &second])?;
        let first = backup.run().await?;
        fs::write(backup.src.join("a.txt"), b"latest contents")?;
        let marker = crate::engine::testing::namespace_dir(&second)?.join("destination");
        let progress: ProgressCallback = Arc::new(move |event| {
            if matches!(event, RunProgress::MetadataWriteStarted(_)) {
                assert!(fs::write(&marker, b"replaced marker").is_ok());
            }
        });
        let mut report = None;
        run_reported(
            backup.request(Some(progress))?,
            &mut Vec::new(),
            None,
            None,
            (true, false),
            None,
            &mut report,
        )
        .await?;
        let report = report.context("missing run report")?;
        let [healthy, refused] = report.destinations.as_slice() else {
            anyhow::bail!("missing destination");
        };
        assert!(
            report
                .publication_refusal
                .as_deref()
                .is_some_and(|why| why.contains("refused"))
        );
        assert_eq!(report.version, first.version + 1);
        assert!(healthy.held && healthy.sealed && healthy.catalog_code.is_some());
        assert!(
            refused.held
                && !refused.sealed
                && matches!(&refused.outcome, DestinationOutcome::Failed(why) if why.contains("publication refused"))
        );
        let error = backup
            .run()
            .await
            .err()
            .context("reported a successful run after refusal")?;
        assert!(
            error.to_string().contains("publication refused"),
            "{error:#}"
        );
        Ok(())
    }

    #[test]
    fn a_later_publication_settles_only_the_refusals_it_answers() -> Result<()> {
        let refused = |id: i64, why: &str| (id, PublicationStatus::Refused(why.into()));
        let earlier = [
            refused(1, "earlier 1"),
            refused(2, "earlier 2"),
            refused(3, "earlier 3"),
        ];
        let mut report = RunBackupResult::default();
        report.record_refusal(&format1::PublicationReport {
            destinations: earlier.to_vec(),
            notices: Vec::new(),
        });
        let mut outcome = format1::PublicationReport {
            destinations: vec![
                (
                    1,
                    PublicationStatus::Acknowledged {
                        generation: crate::format1::tree::Generation::new(2)?,
                        bytes: 1,
                    },
                ),
                (2, PublicationStatus::Pending("no answer".into())),
                refused(3, "later 3"),
            ],
            notices: Vec::new(),
        };
        report.replace_refusals(&earlier, &outcome);
        let why = report.publication_refusal.take().context("no refusal")?;
        assert!(
            why.contains("earlier 2") && why.contains("later 3"),
            "{why}"
        );
        assert!(
            !why.contains("earlier 1") && !why.contains("earlier 3"),
            "{why}"
        );
        outcome.destinations.truncate(1);
        report.replace_refusals(&earlier[..1], &outcome);
        assert_eq!(report.publication_refusal, None);
        Ok(())
    }

    #[tokio::test]
    async fn an_image_directory_that_lost_its_mode_is_closed_and_used() -> Result<()> {
        use std::os::unix::fs::PermissionsExt as _;

        let backup = FileBackup::new()?;
        backup.run().await?;
        let images = format1::image_directory(&backup.cfg.join("t.db"));
        fs::set_permissions(&images, fs::Permissions::from_mode(0o755))?;
        fs::write(backup.src.join("a.txt"), b"after a copy")?;
        let report = backup.run().await?;
        assert!(report.destinations.iter().all(|dest| dest.sealed));
        assert_eq!(fs::metadata(&images)?.permissions().mode() & 0o7777, 0o700);

        // A link to a directory is not taken for it.
        let away = backup.cfg.join("away");
        fs::rename(&images, &away)?;
        std::os::unix::fs::symlink(&away, &images)?;
        let error = backup.run().await.err().context("followed the link")?;
        assert!(
            format!("{error:#}").contains(&format!(
                "{} is not a private directory of this user",
                escaped_path(&images)
            )),
            "{error:#}"
        );
        Ok(())
    }

    #[tokio::test]
    async fn run_leaves_an_object_it_did_not_write() -> Result<()> {
        let backup = FileBackup::new()?;
        backup.run().await?;
        let second = backup.tmp.path().join("second");
        backup.set_destinations(&[&backup.dest, &second])?;
        let entry = backup.pack_for(b"in the directory")?;
        let path = pack_path(&second, entry.pack)?;
        fs::create_dir_all(path.parent().context("missing pack directory")?)?;
        fs::write(&path, b"another object")?;

        let result = backup.run().await?;
        assert_eq!(backup.held(result.version)?, vec![true, true]);
        assert_eq!(fs::read(&path)?, b"another object");
        assert!(matches!(
            result.destinations.get(1).map(|dest| &dest.outcome),
            Some(DestinationOutcome::Supplied)
        ));

        assert!(backup.restores_from(&second, b"in the directory").await?);
        Ok(())
    }

    async fn publish_history_after_stop(backup: &FileBackup, version: i64) -> Result<()> {
        let request = backup.request(None)?;
        let lock = Arc::new(request.lock);
        let catalog = backup.catalog()?;
        catalog.check()?;
        assert_eq!(catalog.latest_version()?, Some(version));
        let dest = catalog
            .destinations()?
            .into_iter()
            .next()
            .context("missing destination")?;
        catalog.format1_writer(&lock)?.require_fresh(dest.id)?;
        let published = format1::publish(&catalog, lock, false).await?;
        assert!(
            matches!(published.destinations.as_slice(), [(id, PublicationStatus::Acknowledged { .. })] if *id == dest.id)
        );
        catalog.check()
    }

    fn stop_history_writer(cfg: &Path) -> Result<()> {
        let system = std::env::var("BACKUP_TEST_HISTORY_SYSTEM")?;
        let point = std::env::var("BACKUP_TEST_HISTORY_POINT")?;
        let _lock = CatalogLock::try_acquire(cfg, "t")?;
        let catalog = SqliteCatalog::open(&cfg.join("t.db"))?;
        if point == "reserved" {
            // An unfinished row left by a writer that reserved its number before recording.
            let db = rusqlite::Connection::open(catalog.db_path())?;
            db.execute(
                "INSERT INTO Versions(system, created_gen, needs_gen)
                 VALUES(?1, ?2, ?2)",
                rusqlite::params![system, i64::try_from(catalog.catalog_generation()? + 1)?],
            )?;
        } else {
            let key = file_keys(cfg, "t")?;
            let file = ScannedFile::of("/src/file", blake3_keyed_bytes(b"in the directory", &key));
            let files = ScanFiles::of_slice(&[file])?;
            let stop = |_| {
                if point == "recording" {
                    std::process::exit(77);
                }
            };
            catalog.record_scan_files(
                &ScanRecord {
                    version: 0,
                    scanned_files: &[],
                    others: &[],
                    unread: &[],
                    mounts: &[],
                    let_go: &[],
                    read_again: &[],
                    admitted: None,
                },
                Some(crate::db::sqlite::history::ScanStart {
                    started: 10,
                    scanned: 20,
                    system: &system,
                    label: None,
                }),
                &files,
                crate::db::sqlite::ScanCounts {
                    files: 1,
                    read: 1,
                    has_links: false,
                    report_only: &[],
                },
                Some(&stop),
                None,
            )?;
        }
        std::process::exit(77);
    }

    #[tokio::test]
    async fn stopped_scans_never_block_catalog_publication() -> Result<()> {
        const CHILD: &str = "BACKUP_TEST_HISTORY_CONFIG";
        if let Some(cfg) = std::env::var_os(CHILD) {
            return stop_history_writer(Path::new(&cfg));
        }

        let backup = FileBackup::new()?;
        let first = backup.run().await?.version;
        let db = rusqlite::Connection::open(backup.cfg.join("t.db"))?;
        db.execute(
            "UPDATE Versions SET system = 'linux' WHERE version_id = ?1",
            [first],
        )?;
        // Its entries say the same system, whatever this one is.
        db.execute(
            "UPDATE Entries SET attrs_system = 1 WHERE attrs_system IS NOT NULL",
            [],
        )?;
        publish_history_after_stop(&backup, first).await?;

        for (system, point, latest, rows) in [
            ("freebsd", "reserved", 1, 2),
            ("freebsd", "recording", 1, 2),
            ("freebsd", "committed", 3, 3),
            ("freebsd", "recording", 3, 3),
            ("freebsd", "reserved", 3, 4),
            ("freebsd", "committed", 5, 5),
            ("macos", "recording", 5, 5),
            ("macos", "committed", 6, 6),
        ] {
            let child = std::process::Command::new(std::env::current_exe()?)
                .args([
                    "--exact",
                    "engine::run::tests::stopped_scans_never_block_catalog_publication",
                ])
                .env(CHILD, &backup.cfg)
                .env("BACKUP_TEST_HISTORY_SYSTEM", system)
                .env("BACKUP_TEST_HISTORY_POINT", point)
                .output()?;
            assert_eq!(child.status.code(), Some(77), "{system} {point}: {child:?}");
            let count: i64 = db.query_row("SELECT count(*) FROM Versions", [], |row| row.get(0))?;
            assert_eq!(count, rows);
            publish_history_after_stop(&backup, latest).await?;
        }

        let mut history = db.prepare(
            "SELECT first_version, last_version FROM Entries LEFT JOIN Ends USING (entry_id)
             WHERE name = x'66696C65' ORDER BY first_version",
        )?;
        assert_eq!(
            history
                .query_map([], |row| Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, Option<i64>>(1)?
                )))?
                .collect::<rusqlite::Result<Vec<_>>>()?,
            [(3, Some(5)), (6, None)],
        );
        Ok(())
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn a_version_with_acls_is_published() -> Result<()> {
        let backup = FileBackup::new()?;
        let file = backup.src.join("with-acl");
        fs::write(&file, b"content")?;
        for (rule, path) in [
            ("everyone deny delete", &file),
            (
                "root allow list,file_inherit,directory_inherit",
                &backup.src,
            ),
        ] {
            let chmod = std::process::Command::new("/bin/chmod")
                .args(["+a", rule])
                .arg(path)
                .status()?;
            anyhow::ensure!(chmod.success(), "chmod +a {rule}");
        }
        let version = backup.run().await?.version;
        let catalog = backup.catalog()?;
        catalog.check()?;
        let db = rusqlite::Connection::open(catalog.db_path())?;
        let acls: i64 = db.query_row(
            "SELECT count(*) FROM Entries WHERE access_acl = 2 AND acl_state = 1",
            [],
            |row| row.get(0),
        )?;
        assert_eq!(acls, 2);
        // The same check stands before every publication.
        publish_history_after_stop(&backup, version).await
    }

    #[tokio::test]
    async fn an_unchanged_returning_mount_keeps_cached_file_contents() -> Result<()> {
        let backup = FileBackup::new()?;
        let mount = backup.src.join("mount");
        let parked = backup.tmp.path().join("parked");
        fs::create_dir(&mount)?;
        fs::write(mount.join("one"), b"one")?;
        fs::write(mount.join("two"), b"two")?;
        tokio::time::sleep(crate::utils::stat::RACY_MARGIN + std::time::Duration::from_millis(50))
            .await;
        let first = backup.run().await?;
        assert_eq!(first.read_files, 4);
        let identity = Observed::of(&fs::metadata(&mount)?).signature;
        rusqlite::Connection::open(backup.cfg.join("t.db"))?.execute(
            "INSERT INTO MountPoints (version_id, path, dev, ino) VALUES (?1, ?2, ?3, ?4)",
            rusqlite::params![
                first.version,
                mount.as_os_str().as_encoded_bytes(),
                i64::from_ne_bytes(identity.dev.to_ne_bytes()),
                i64::from_ne_bytes(identity.ino.to_ne_bytes()),
            ],
        )?;

        fs::rename(&mount, &parked)?;
        fs::create_dir(&mount)?;
        let away = backup.run().await?;
        assert_eq!(away.read_files, 0);
        assert_eq!(away.history.context("missing history")?.files_carried, 2);
        backup.catalog()?.check()?;

        fs::remove_dir(&mount)?;
        fs::rename(&parked, &mount)?;
        let back = backup.run().await?;
        assert_eq!((back.scanned_files, back.read_files), (4, 0));
        let history = back.history.context("missing history")?;
        assert_eq!((history.files_read, history.files_carried), (0, 0));
        assert_eq!(
            backup.restored_paths(back.version)?,
            backup.restored_paths(first.version)?
        );
        backup.catalog()?.check()
    }

    /// A backup named "t" with one source directory holding `a.txt`, one configured
    /// file outside every directory, and one filesystem destination.
    struct FileBackup {
        tmp: TempRoot,
        cfg: PathBuf,
        src: PathBuf,
        configured_file: PathBuf,
        dest: PathBuf,
        naming_key: Arc<SealKeys>,
        mnemonic: Zeroizing<String>,
    }

    impl FileBackup {
        fn new() -> Result<Self> {
            use crate::engine::create::{CreateBackupRequest, created as create};

            let tmp = TempRoot::new()?;
            let cfg = tmp.path().join("cfg");
            let src = tmp.path().join("src");
            let extra = tmp.path().join("extra");
            let configured_file = extra.join("only.txt");
            let dest = tmp.path().join("dest");
            crate::engine::create::make_config_dir(&cfg)?;
            fs::create_dir_all(&src)?;
            fs::create_dir_all(&extra)?;
            fs::write(src.join("a.txt"), b"in the directory")?;
            fs::write(&configured_file, b"only by file")?;

            let created = create(CreateBackupRequest {
                retention: Vec::new(),
                name: "t".to_string(),
                config_dir: cfg.clone(),
                directories: vec![src.clone()],
                files: vec![configured_file.clone()],
                destinations: vec![dest.to_string_lossy().into_owned()],
            })?;
            let mnemonic = Zeroizing::new(created.recovery_phrase);
            let naming_key = file_keys(&cfg, "t")?;

            Ok(Self {
                tmp,
                cfg,
                src,
                configured_file,
                dest,
                naming_key,
                mnemonic,
            })
        }

        async fn run(&self) -> Result<RunBackupResult> {
            self.run_with(None).await
        }

        async fn run_with(&self, progress: Option<ProgressCallback>) -> Result<RunBackupResult> {
            run(self.request(progress)?).await
        }

        /// A run that fails because a destination refused the publication,
        /// with what it did at the others.
        async fn refused(&self) -> Result<RunBackupResult> {
            let mut report = None;
            run_reported(
                self.request(None)?,
                &mut Vec::new(),
                None,
                None,
                (false, false),
                None,
                &mut report,
            )
            .await?;
            let report = report.context("missing run report")?;
            anyhow::ensure!(
                report
                    .publication_refusal
                    .as_deref()
                    .is_some_and(|why| why.contains("publication refused")),
                "the run did not fail: {:?}",
                report.publication_refusal
            );
            Ok(report)
        }

        /// A run of the backup, with the lock taken for it.
        fn request(&self, progress: Option<ProgressCallback>) -> Result<RunBackupRequest> {
            Ok(RunBackupRequest {
                label: None,
                name: "t".to_string(),
                config_dir: self.cfg.clone(),
                ignore_rules: IgnoreRules::backupignore_only(),
                dry_run: false,
                rehash: false,
                unchecked: Unchecked::NONE,
                accept_unmounted: Vec::new(),
                carry_unmounted: None,
                allow_absent: false,
                temp_dir: None,
                lock: CatalogLock::try_acquire(&self.cfg, "t")?,
                progress,
            })
        }

        /// Wait until nothing of a run that was stopped holds the lock any more:
        /// the writes it had handed to a thread are done by then.
        fn wait_for_lock(&self) -> Result<()> {
            use crate::engine::lock::CatalogBusy;

            for _ in 0..3000 {
                match CatalogLock::try_acquire(&self.cfg, "t") {
                    Ok(_) => return Ok(()),
                    Err(err) if err.downcast_ref::<CatalogBusy>().is_some() => {
                        std::thread::sleep(std::time::Duration::from_millis(10));
                    }
                    Err(err) => return Err(err),
                }
            }

            Err(anyhow!("the run that was stopped never let go of the lock"))
        }

        fn pack_for(&self, content: &[u8]) -> Result<crate::db::sqlite::EncodingSource> {
            first_pack(
                &self.catalog()?,
                &blake3_keyed_bytes(content, &self.naming_key),
            )
        }

        fn recorded_packs(&self) -> Result<Vec<(PackHash, PathBuf)>> {
            let raw = rusqlite::Connection::open(self.cfg.join("t.db"))?;
            let mut query = raw.prepare(
                "SELECT p.hash, d.target FROM Packs AS p JOIN PackCopies AS c USING (pack_id)
                 JOIN Destinations AS d USING (dest_id) ORDER BY p.hash, d.dest_id",
            )?;
            let copies = query
                .query_map([], |row| {
                    Ok((
                        PackHash::from_bytes(row.get(0)?),
                        PathBuf::from(row.get::<_, String>(1)?),
                    ))
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            Ok(copies)
        }

        fn catalog(&self) -> Result<SqliteCatalog> {
            SqliteCatalog::open(&self.cfg.join("t.db"))
        }

        /// Make the backup's destinations these directories, made as `edit`
        /// makes them (what is there already is left as it is).
        fn set_destinations(&self, destinations: &[&Path]) -> Result<()> {
            crate::engine::testing::set_destinations(&self.cfg, "t", destinations)
        }

        /// Open the recorded chunk encodings at this destination and check the content.
        async fn restores_from(&self, destination: &Path, contents: &[u8]) -> Result<bool> {
            let catalog = self.catalog()?;
            let id = blake3_keyed_bytes(contents, &self.naming_key);
            let manifest = catalog.content_manifest(&id)?;
            let dest = catalog
                .destinations()?
                .into_iter()
                .find(|dest| Path::new(&dest.target) == destination)
                .context("missing destination")?;
            let store = crate::storage::local::LocalStore::new(
                crate::engine::testing::namespace_dir(destination)?,
            );
            let keys = crate::engine::recipients::unlock(&catalog, words(&self.mnemonic)?, "t")?;
            let mut hasher = self.naming_key.hasher(id);
            let mut next = 0;
            while next < manifest.chunks {
                let page = catalog.manifest_page(&manifest, next)?;
                anyhow::ensure!(!page.is_empty(), "incomplete manifest");
                for chunk in page {
                    let Some(entry) = catalog
                        .encoding_sources(chunk.hash, (0, 0))?
                        .into_iter()
                        .find(|entry| {
                            entry.holders.contains(&dest.id)
                                && pack_path(destination, entry.pack)
                                    .is_ok_and(|path| path.is_file())
                        })
                    else {
                        return Ok(false);
                    };
                    let length = entry.digest.len;
                    let encoding = crate::storage::read_range(
                        &store,
                        entry.pack,
                        entry.pack_len,
                        entry.offset..entry.offset + length,
                    )
                    .await?;
                    let key = catalog.key_opening(entry.key_id, keys.recipient)?;
                    let session =
                        keys.backup_keys()
                            .open_session(&keys.root, &key.session, &key.wrap)?;
                    let opened = crate::format1::chunk::Encoding {
                        id: blake3::Hash::from_bytes(*chunk.hash.as_bytes()),
                        sequence: entry.seq,
                        codec: entry.codec.try_into()?,
                        plain_len: usize::try_from(chunk.size)?,
                        sealed_len: usize::try_from(entry.digest.len)?,
                        hash: blake3::Hash::from_bytes(entry.digest.hash),
                    }
                    .open(
                        &encoding,
                        &session.pack_key(&key.key)?,
                        &keys.backup_keys().chunk_id_key()?,
                    )?;
                    if let Some(hasher) = &mut hasher {
                        hasher.update(&opened);
                    }
                    next += 1;
                }
            }
            Ok(hasher.map_or(id == ContentId::Empty, |hash| hash.matches(id)))
        }

        /// For each configured destination, whether it holds every blob of
        /// `version`.
        fn held(&self, version: i64) -> Result<Vec<bool>> {
            Ok(self
                .catalog()?
                .version_seals(version)?
                .into_iter()
                .map(|seal| seal.held_at.is_some())
                .collect())
        }

        /// A file with `contents` outside the source directory and the configured
        /// file's directory.
        fn outside_file(&self, contents: &[u8]) -> Result<PathBuf> {
            let outside = self.tmp.path().join("outside");
            fs::create_dir_all(&outside)?;
            let file = outside.join("secret.txt");
            fs::write(&file, contents)?;
            Ok(file)
        }

        /// Whether `contents` reached the catalog or the destination.
        fn is_stored(&self, contents: &[u8]) -> Result<bool> {
            let id = blake3_keyed_bytes(contents, &self.naming_key);
            let raw = rusqlite::Connection::open(self.cfg.join("t.db"))?;
            Ok(raw.query_row(
                "SELECT EXISTS (SELECT 1 FROM Contents JOIN ContentIdentities USING (content_id) WHERE identity = ?1)",
                [id],
                |row| row.get(0),
            )?)
        }

        fn restored_paths(&self, version: i64) -> Result<Vec<PathBuf>> {
            let catalog = SqliteCatalog::open(&self.cfg.join("t.db"))?;
            Ok(catalog
                .restore_entries(version)?
                .into_iter()
                .map(|entry| entry.path)
                .collect())
        }

        /// The links of `version`, with what each holds.
        fn links(&self, version: i64) -> Result<Vec<(PathBuf, PathBuf)>> {
            let catalog = SqliteCatalog::open(&self.cfg.join("t.db"))?;
            Ok(catalog
                .other_entries(version)?
                .into_iter()
                .filter_map(|entry| match entry.special {
                    Special::Symlink(target) => Some((entry.path, target)),
                    _ => None,
                })
                .collect())
        }
    }

    /// Directories (an empty one too), links, pipes and devices are recorded
    /// as what they are, with their attributes; a tree that did not change
    /// starts no entry; a change of mode, of kind or of a link's bytes ends
    /// the entry and starts another; a directory that is gone ends.
    #[tokio::test]
    async fn entries_that_are_not_files_are_recorded_as_they_are() -> Result<()> {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let backup = FileBackup::new()?;
        let empty = backup.src.join("empty");
        fs::create_dir(&empty)?;
        fs::set_permissions(&empty, fs::Permissions::from_mode(0o750))?;
        let link = backup.src.join("link");
        symlink("a.txt", &link)?;
        let pipe = backup.src.join("pipe");
        assert!(
            std::process::Command::new("mkfifo")
                .arg(&pipe)
                .status()?
                .success()
        );
        fs::set_permissions(&pipe, fs::Permissions::from_mode(0o640))?;
        let catalog = || SqliteCatalog::open(&backup.cfg.join("t.db"));
        let kinds = |version| -> Result<Vec<(PathBuf, Special, u32)>> {
            Ok(catalog()?
                .other_entries(version)?
                .into_iter()
                .map(|entry| (entry.path, entry.special, entry.attributes.mode))
                .collect())
        };
        let mode_of = |path: &Path| -> Result<u32> {
            Ok(fs::symlink_metadata(path)?.permissions().mode() & 0o7777)
        };

        let first = backup.run().await?;
        assert_eq!(first.skipped_entries, 0);
        assert_eq!(
            kinds(first.version)?,
            vec![
                (
                    backup.src.clone(),
                    Special::Directory,
                    mode_of(&backup.src)?
                ),
                (empty.clone(), Special::Directory, 0o750),
                (
                    link.clone(),
                    Special::Symlink("a.txt".into()),
                    mode_of(&link)?
                ),
                (pipe.clone(), Special::Fifo, 0o640),
            ]
        );
        let metadata = fs::symlink_metadata(&empty)?;
        let recorded = catalog()?.other_entries(first.version)?;
        let empty_entry = recorded
            .iter()
            .find(|entry| entry.path == empty)
            .ok_or_else(|| anyhow!("no entry for the empty directory"))?;
        let mut observed = Observed::of(&metadata);
        observed.capture_flags(fs::File::open(&empty)?.as_fd());
        assert_eq!(empty_entry.attributes, observed.attributes);

        // Nothing changed: no entry starts.
        let rows = |catalog: &SqliteCatalog| catalog.count_rows("Entries");
        let before = rows(&catalog()?)?;
        let second = backup.run().await?;
        assert_eq!(rows(&catalog()?)?, before);
        assert_eq!(kinds(second.version)?, kinds(first.version)?);

        // Another mode, another link, a pipe that is a file now, a directory gone.
        fs::set_permissions(&empty, fs::Permissions::from_mode(0o700))?;
        fs::remove_file(&link)?;
        symlink("elsewhere", &link)?;
        fs::remove_file(&pipe)?;
        fs::write(&pipe, b"a file now")?;
        let gone = backup.src.join("gone");
        fs::create_dir(&gone)?;
        let third = backup.run().await?;
        fs::remove_dir(&gone)?;
        let fourth = backup.run().await?;
        assert!(
            kinds(third.version)?
                .iter()
                .any(|(path, kind, _)| *path == gone && *kind == Special::Directory)
        );
        let now = kinds(fourth.version)?;
        assert!(now.iter().all(|(path, ..)| *path != gone && *path != pipe));
        assert!(now.contains(&(empty.clone(), Special::Directory, 0o700)));
        assert!(now.contains(&(
            link.clone(),
            Special::Symlink("elsewhere".into()),
            mode_of(&link)?
        )));
        assert!(backup.restored_paths(fourth.version)?.contains(&pipe));
        // The first version keeps what it had.
        assert!(kinds(first.version)?.contains(&(pipe, Special::Fifo, 0o640)));

        Ok(())
    }

    #[tokio::test]
    async fn scan_scratch_inside_a_source_is_not_reported() -> Result<()> {
        let backup = FileBackup::new()?;
        let temp = backup.src.join("work");
        fs::create_dir(&temp)?;
        let mut request = backup.request(None)?;
        request.temp_dir = Some(temp.clone());
        let first = run(request).await?;
        assert_eq!(first.skipped_entries, 0);
        assert_eq!(first.scratch_warnings, Vec::<String>::new());
        assert_eq!(fs::read_dir(&temp)?.count(), 0);

        let old = temp.join(".backup-scratch-left-behind");
        fs::create_dir(&old)?;
        let mut request = backup.request(None)?;
        request.temp_dir = Some(temp);
        let second = run(request).await?;
        assert_eq!(second.skipped_entries, 1);
        assert_eq!(
            second.scratch_warnings,
            [format!(
                "Found 1 temporary directory that looks like those of a backup command; this \
                 command goes on without them. Only the name tells them, and one may belong to a \
                 backup command still at work: remove one once you know it is a backup \
                 command's scratch and no `backup` command is running:\n  {}",
                escaped_path(&old)
            )]
        );
        assert!(old.is_dir());
        Ok(())
    }

    #[tokio::test]
    async fn scan_scratch_is_removed_when_the_hidden_entry_goes_at_close() -> Result<()> {
        let backup = FileBackup::new()?;
        let temp = backup.src.join("work");
        fs::create_dir(&temp)?;
        let source = backup.src.join("a.txt");
        let mut versions = Vec::new();
        for contents in [
            b"in the directory".as_slice(),
            b"in the directory",
            b"changed",
        ] {
            if contents == b"changed" {
                fs::write(&source, contents)?;
            }
            // Past the racy margin, so an unchanged file is not read again.
            tokio::time::sleep(
                crate::utils::stat::RACY_MARGIN + std::time::Duration::from_millis(50),
            )
            .await;
            let mut request = backup.request(None)?;
            request.temp_dir = Some(temp.clone());
            let result = HIDDEN_SCAN_ENTRY
                .scope(HiddenScanEntry::UntilClose, run(request))
                .await?;
            assert_eq!(result.skipped_entries, 0);
            assert_eq!(result.scratch_warnings, Vec::<String>::new());
            assert_eq!(result.warnings.iter().count(), 0);
            assert_eq!(fs::read_dir(&temp)?.count(), 0);
            let read = if versions.is_empty() {
                2
            } else {
                usize::from(contents == b"changed")
            };
            assert_eq!(result.read_files, read);
            assert_eq!(backup.catalog()?.latest_version()?, Some(result.version));
            assert_eq!(
                backup.restored_paths(result.version)?,
                [backup.configured_file.clone(), source.clone()]
            );
            versions.push(ExpectedVersion {
                version: result.version,
                label: "deferred scan scratch cleanup",
                entries: vec![
                    (
                        source.clone(),
                        blake3_keyed_bytes(contents, &backup.naming_key),
                    ),
                    (
                        backup.configured_file.clone(),
                        blake3_keyed_bytes(b"only by file", &backup.naming_key),
                    ),
                ],
            });
        }
        for expected in &versions {
            let into = backup
                .tmp
                .path()
                .join(format!("restore-{}", expected.version));
            assert_restored_snapshot(
                &backup.cfg,
                "t",
                &backup.mnemonic,
                &backup.naming_key,
                expected,
                into,
            )
            .await?;
        }
        Ok(())
    }

    #[tokio::test]
    async fn scan_scratch_with_a_persistent_hidden_entry_is_left_and_reported() -> Result<()> {
        let backup = FileBackup::new()?;
        let temp = backup.src.join("work");
        fs::create_dir(&temp)?;
        let mut request = backup.request(None)?;
        request.temp_dir = Some(temp.clone());
        let result = HIDDEN_SCAN_ENTRY
            .scope(HiddenScanEntry::Persistent, run(request))
            .await?;
        assert_eq!(backup.catalog()?.latest_version()?, Some(result.version));
        assert_eq!(result.skipped_entries, 0);
        let paths = work_scratch::existing_scratch(&temp, |_| {});
        let [remaining] = paths.as_slice() else {
            anyhow::bail!("expected one directory left in scratch");
        };
        assert!(remaining.join(".nfs000000000001").is_file());
        assert!(result.warnings.iter().any(|warning| {
            warning.contains(&escaped_path(remaining))
                && warning.contains("unexpected entry in scratch: .nfs000000000001")
        }));

        let mut request = backup.request(None)?;
        request.temp_dir = Some(temp);
        let next = run(request).await?;
        assert_eq!(next.skipped_entries, 1);
        assert_eq!(
            next.scratch_warnings,
            [format!(
                "Found 1 temporary directory that looks like those of a backup command; this \
                 command goes on without them. Only the name tells them, and one may belong to a \
                 backup command still at work: remove one once you know it is a backup \
                 command's scratch and no `backup` command is running:\n  {}",
                escaped_path(remaining)
            )]
        );
        assert!(remaining.join(".nfs000000000001").is_file());
        Ok(())
    }

    #[tokio::test]
    async fn scan_scratch_path_too_long_suggests_a_shorter_temp_dir() -> Result<()> {
        let backup = FileBackup::new()?;
        let component = "x".repeat(180);
        let path = backup
            .tmp
            .path()
            .join(&component)
            .join(&component)
            .join(&component);
        fs::create_dir_all(&path)?;
        let mut request = backup.request(None)?;
        request.temp_dir = Some(path.clone());
        let err = run(request)
            .await
            .err()
            .context("scan unexpectedly opened")?;
        assert!(err.to_string().contains("try a shorter --temp-dir"));
        assert_eq!(fs::read_dir(path)?.count(), 0);
        assert_eq!(backup.catalog()?.latest_version()?, None);
        Ok(())
    }

    #[tokio::test]
    async fn issue_70_run_counts_reads_separately_from_the_final_walk_total() -> Result<()> {
        let backup = FileBackup::new()?;
        for index in 0..256 {
            fs::write(backup.src.join(format!("duplicate-{index}")), b"same")?;
        }
        fs::hard_link(backup.src.join("duplicate-0"), backup.src.join("linked"))?;
        // The first observation must not be racy for the second run to hit
        // the stat cache, even on a filesystem with coarse timestamps.
        tokio::time::sleep(crate::utils::stat::RACY_MARGIN + std::time::Duration::from_millis(50))
            .await;
        for (expected_read, expected_bytes) in [(258, 256 * 4 + 16 + 12), (0, 0)] {
            let meter = Arc::new(Progress::with_scan_workers(scan_worker_count()));
            let scan = Arc::new(Mutex::new(None));
            let observed = scan.clone();
            let counts = meter.clone();
            let request = backup.request(Some(Arc::new(move |event| {
                if matches!(event, RunProgress::StorePhaseStarted(_)) {
                    *observed.lock().unwrap_or_else(PoisonError::into_inner) = counts.snapshot();
                }
            })))?;
            let report =
                run_with_probes(request, &mut Vec::new(), None, Some(&meter), false).await?;
            assert_eq!(report.read_files, expected_read);
            let scan = scan
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .context("missing scan")?;
            assert_eq!(
                (scan.done.items, scan.done.bytes, scan.items),
                (259, expected_bytes, Some(259))
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn issue_70_torn_sources_still_credit_the_bytes_actually_read() -> Result<()> {
        let backup = FileBackup::new()?;
        let changed = backup.src.join("torn");
        fs::write(&changed, b"short")?;
        let opens = AtomicUsize::new(0);
        let hook = pack_testing::Hooks {
            source_opened: Some(Arc::new(move |path| {
                if path == changed {
                    let n = opens.fetch_add(1, Ordering::Relaxed);
                    let byte = if n == 0 { b'x' } else { b'y' };
                    fs::write(path, vec![byte; 13 + n])?;
                }
                Ok(())
            })),
            ..Default::default()
        };
        let meter = Arc::new(Progress::with_scan_workers(scan_worker_count()));
        let observed = Arc::new(Mutex::new(None));
        let counts = meter.clone();
        let seen = observed.clone();
        let request = backup.request(Some(Arc::new(move |event| {
            if matches!(event, RunProgress::StorePhaseStarted(_)) {
                *seen.lock().unwrap_or_else(PoisonError::into_inner) = counts.snapshot();
            }
        })))?;
        let result = pack_testing::HOOKS
            .scope(
                hook,
                run_with_probes(request, &mut Vec::new(), None, Some(&meter), false),
            )
            .await?;
        assert_eq!(result.torn_files, 1);
        let scan = observed
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .context("no scan counts")?;
        assert_eq!(
            (scan.done.items, scan.done.bytes, scan.active_bytes),
            (3, 16 + 12 + 13, 0)
        );
        assert_eq!(
            (result.read_files, result.scanned_bytes, result.read_bytes),
            (3, 16 + 12 + 13, 16 + 12 + 13)
        );
        Ok(())
    }

    #[tokio::test]
    async fn issue_70b_dry_and_packed_scans_credit_the_same_large_file() -> Result<()> {
        let backup = FileBackup::new()?;
        fs::remove_file(backup.src.join("a.txt"))?;
        fs::remove_file(&backup.configured_file)?;
        let size = 3 * crate::utils::chunk::MAX_CHUNK_LEN + 1;
        let file = std::fs::File::create(backup.src.join("large"))?;
        file.set_len(size as u64)?;

        let opens = Arc::new(AtomicUsize::default());
        let hooks = pack_testing::Hooks {
            source_opened: Some(Arc::new({
                let opens = opens.clone();
                move |_| {
                    opens.fetch_add(1, Ordering::Relaxed);
                    Ok(())
                }
            })),
            same_source_tick: Some(Arc::new({
                let opens = opens.clone();
                move |_| opens.load(Ordering::Relaxed) == 1
            })),
            ..Default::default()
        };
        for dry_run in [true, false] {
            let meter = Arc::new(Progress::with_scan_workers(scan_worker_count()));
            let observed = Arc::new(Mutex::new(None));
            let seen = observed.clone();
            let counts = meter.clone();
            let progress: ProgressCallback = Arc::new(move |event| {
                if matches!(event, RunProgress::StorePhaseStarted(_)) {
                    *seen.lock().unwrap_or_else(PoisonError::into_inner) = counts.snapshot();
                }
            });
            let mut request = backup.request(Some(progress))?;
            request.dry_run = dry_run;
            let report = pack_testing::HOOKS
                .scope(
                    hooks.clone(),
                    run_with_probes(request, &mut Vec::new(), None, Some(&meter), false),
                )
                .await?;
            assert_eq!(
                (
                    report.scanned_files,
                    report.read_files,
                    report.scanned_bytes,
                    report.read_bytes
                ),
                (1, 1, size as u128, size as u128)
            );
            let sample = if dry_run {
                meter.snapshot()
            } else {
                *observed.lock().unwrap_or_else(PoisonError::into_inner)
            }
            .context("missing scan progress")?;
            assert_eq!((sample.done.items, sample.done.bytes), (1, size as u64));
        }
        assert_eq!(opens.load(Ordering::Relaxed), 2);
        Ok(())
    }

    #[tokio::test]
    async fn held_unchanged_run_skips_pack_planning_with_progress() -> Result<()> {
        let backup = FileBackup::new()?;
        // Past the racy margin, so the second run reads nothing.
        tokio::time::sleep(crate::utils::stat::RACY_MARGIN + std::time::Duration::from_millis(50))
            .await;
        let first = backup.run().await?;
        let totals = Arc::new(Mutex::new(Vec::new()));
        let seen = totals.clone();
        let second = backup
            .run_with(Some(Arc::new(move |event| {
                if let RunProgress::StorePhaseStarted(total) = event {
                    seen.lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .push(total);
                }
            })))
            .await?;
        assert_eq!(*totals.lock().unwrap_or_else(PoisonError::into_inner), [0]);
        assert_eq!(second.read_files, 0);
        assert_eq!(
            backup.catalog()?.restore_entries(first.version)?,
            backup.catalog()?.restore_entries(second.version)?
        );
        Ok(())
    }

    #[tokio::test]
    async fn progress_counts_covered_contents_in_a_mixed_page_after_backfill() -> Result<()> {
        let backup = FileBackup::new()?;
        // Past the racy margin, so each later run finds the files cached.
        tokio::time::sleep(crate::utils::stat::RACY_MARGIN + std::time::Duration::from_millis(50))
            .await;
        backup.run().await?;

        // Record a third file, then lose its separate pack. The next run
        // can backfill the other contents but needs the source for this one.
        let missing = b"must be read after backfill";
        fs::write(backup.src.join("missing.txt"), missing)?;
        tokio::time::sleep(crate::utils::stat::RACY_MARGIN + std::time::Duration::from_millis(50))
            .await;
        backup.run().await?;
        let pack = backup.pack_for(missing)?.pack;
        fs::remove_file(pack_path(&backup.dest, pack)?)?;
        let catalog = backup.catalog()?;
        let dest = catalog
            .destinations()?
            .first()
            .context("missing destination")?
            .id;
        catalog.record_pack_lost(pack, dest)?;
        let second = backup.tmp.path().join("second");
        backup.set_destinations(&[&backup.dest, &second])?;

        let examined = Arc::new(Mutex::new(Vec::new()));
        let events = examined.clone();
        let result = backup
            .run_with(Some(Arc::new(move |event| {
                if let RunProgress::ContentGroupsExamined(count) = event {
                    events
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .push(count);
                }
            })))
            .await?;
        assert_eq!(result.read_files, 0);
        assert_eq!(
            *examined.lock().unwrap_or_else(PoisonError::into_inner),
            [2, 0]
        );
        assert_eq!(backup.held(result.version)?, [true, true]);
        assert!(
            backup
                .restores_from(&second, b"must be read after backfill")
                .await?
        );
        Ok(())
    }

    #[tokio::test]
    async fn configured_file_outside_directories_is_backed_up() -> Result<()> {
        let backup = FileBackup::new()?;

        let result = backup.run().await?;

        assert_eq!(result.scanned_files, 2);
        assert!(result.stored_packs > 0);
        assert_eq!(result.stored_packs, backup.recorded_packs()?.len());
        assert_eq!(result.skipped_entries, 0);
        assert!(!result.skipped_files_log.exists());

        let id = blake3_keyed_bytes(b"only by file", &backup.naming_key);
        let catalog = SqliteCatalog::open(&backup.cfg.join("t.db"))?;
        assert_eq!(
            contents(catalog.restore_entries(result.version)?),
            vec![
                (backup.configured_file.clone(), id),
                (
                    backup.src.join("a.txt"),
                    blake3_keyed_bytes(b"in the directory", &backup.naming_key),
                ),
            ]
        );
        assert!(pack_path(&backup.dest, first_pack(&backup.catalog()?, &id)?.pack)?.is_file());

        Ok(())
    }

    /// The lock stays held for as long as the run works, also when the caller has
    /// stopped waiting for it: the run goes on to its end and only then lets go.
    #[tokio::test]
    async fn a_run_keeps_the_lock_until_its_last_write() -> Result<()> {
        use crate::engine::lock::CatalogBusy;
        use std::{sync::mpsc, time::Duration};

        let backup = FileBackup::new()?;
        let lock = || CatalogLock::try_acquire(&backup.cfg, "t");
        let busy = |result: Result<CatalogLock>| {
            result.is_err_and(|err| err.downcast_ref::<CatalogBusy>().is_some())
        };

        // The run stops inside its metadata transaction until it is let go on.
        // That callback is made on a thread of its own, not on the runtime's.
        let (reached_tx, mut reached_rx) = tokio::sync::mpsc::unbounded_channel();
        let (go_on_tx, go_on_rx) = mpsc::channel::<()>();
        let go_on_rx = Mutex::new(go_on_rx);
        let progress: ProgressCallback = Arc::new(move |event| {
            if matches!(event, RunProgress::MetadataFilesWritten(_)) {
                let _ = reached_tx.send(());
                let _ = go_on_rx
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .recv();
            }
        });
        let running = tokio::spawn(run(RunBackupRequest {
            label: None,
            name: "t".to_string(),
            config_dir: backup.cfg.clone(),
            ignore_rules: IgnoreRules::backupignore_only(),
            dry_run: false,
            rehash: false,
            unchecked: Unchecked::NONE,
            accept_unmounted: Vec::new(),
            carry_unmounted: None,
            allow_absent: false,
            temp_dir: None,
            progress: Some(progress),
            lock: lock()?,
        }));

        tokio::time::timeout(Duration::from_secs(30), reached_rx.recv()).await?;
        assert!(busy(lock()));

        // Nobody waits for the result any more; the run still holds the lock and
        // has not completed its version.
        running.abort();
        assert!(running.await.is_err_and(|err| err.is_cancelled()));
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(busy(lock()));
        let catalog = SqliteCatalog::open(&backup.cfg.join("t.db"))?;
        assert_eq!(catalog.latest_version()?, None);

        // Let it finish: the version is completed, and then the lock is free.
        go_on_tx.send(())?;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
        while busy(lock()) {
            assert!(
                tokio::time::Instant::now() < deadline,
                "the lock is still held"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(catalog.latest_version()?, Some(1));

        Ok(())
    }

    #[tokio::test]
    async fn a_run_under_another_backups_lock_is_refused() -> Result<()> {
        let backup = FileBackup::new()?;

        let refused = run(RunBackupRequest {
            label: None,
            name: "t".to_string(),
            config_dir: backup.cfg.clone(),
            ignore_rules: IgnoreRules::backupignore_only(),
            dry_run: false,
            rehash: false,
            unchecked: Unchecked::NONE,
            accept_unmounted: Vec::new(),
            carry_unmounted: None,
            allow_absent: false,
            temp_dir: None,
            progress: None,
            lock: CatalogLock::try_acquire(&backup.cfg, "other")?,
        })
        .await;
        let Err(err) = refused else {
            return Err(anyhow!("a run went ahead under the lock of another backup"));
        };
        assert!(err.to_string().contains("not the lock of backup"), "{err}");
        assert!(!backup.is_stored(b"in the directory")?);

        Ok(())
    }

    /// Every regular file below `dir`, with its length.
    fn files_below(dir: &Path) -> Result<BTreeMap<PathBuf, u64>> {
        let mut found = BTreeMap::new();
        let mut pending = vec![dir.to_path_buf()];
        while let Some(dir) = pending.pop() {
            for entry in fs::read_dir(&dir)? {
                let entry = entry?;
                if entry.file_type()?.is_dir() {
                    pending.push(entry.path());
                } else {
                    found.insert(entry.path(), entry.metadata()?.len());
                }
            }
        }
        Ok(found)
    }

    /// A run that fails while it stores waits for the workers it started: once it
    /// has returned, and its lock is free, nothing of it writes to the destination
    /// any more, so it cannot overwrite what the next run stores.
    #[tokio::test]
    async fn a_failed_run_leaves_no_worker_behind() -> Result<()> {
        use std::time::Duration;

        let backup = FileBackup::new()?;
        let mut contents = Vec::new();
        for index in 0..200 {
            let content = format!("content {index}").into_bytes();
            fs::write(backup.src.join(format!("f{index}.txt")), &content)?;
            contents.push(content);
        }

        // The run may fail before it has stored anything.
        fs::create_dir_all(&backup.dest)?;

        // The opened file changes and the skipped-files log cannot be
        // written. The run must settle its other readers and the pack writer.
        let changed = backup.src.join("f0.txt");
        let log = backup.cfg.join("t-skipped_files.log");
        let opens = AtomicUsize::new(0);
        let hook = pack_testing::Hooks {
            source_opened: Some(Arc::new({
                let log = log.clone();
                move |path| {
                    if path == changed {
                        let n = opens.fetch_add(1, Ordering::Relaxed);
                        let mut bytes = b"changed while being read".to_vec();
                        bytes.push(if n == 0 { b'a' } else { b'b' });
                        bytes.resize(bytes.len() + n, b'!');
                        fs::write(path, bytes)?;
                        if n == 0 {
                            fs::remove_file(&log)?;
                            fs::create_dir(&log)?;
                        }
                    }
                    Ok(())
                }
            })),
            ..Default::default()
        };
        let Err(err) = pack_testing::HOOKS.scope(hook, backup.run()).await else {
            anyhow::bail!("expected the skipped-files log to fail");
        };
        assert_eq!(
            err.downcast_ref::<std::io::Error>()
                .and_then(std::io::Error::raw_os_error),
            Some(libc::EISDIR)
        );
        // The lock is free, and nothing is still being written.
        let lock = CatalogLock::try_acquire(&backup.cfg, "t")?;
        let stored = files_below(&backup.dest)?;
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(files_below(&backup.dest)?, stored);
        assert_eq!(backup.catalog()?.latest_version()?, None);
        drop(lock);

        // With the obstacle gone the next run stores everything, and every blob
        // opens with the key the catalog holds for it.
        let path = backup.src.join("f0.txt");
        let changed = fs::read(&path)?;
        assert!(changed.starts_with(b"changed while being read"));
        fs::remove_dir(&log)?;
        let result = backup.run().await?;
        assert_eq!(result.skipped_entries, 0);
        let recorded = backup.catalog()?.restore_entries(result.version)?;
        let entry = recorded
            .iter()
            .find(|entry| entry.path == path)
            .context("missing f0.txt")?;
        assert_eq!(entry.hash, blake3_keyed_bytes(&changed, &backup.naming_key));
        if let Some(first) = contents.first_mut() {
            *first = changed;
        }
        for content in &contents {
            assert!(backup.restores_from(&backup.dest, content).await?);
        }

        Ok(())
    }

    #[tokio::test]
    async fn metadata_only_does_not_record_unstored_content() -> Result<()> {
        let backup = FileBackup::new()?;
        backup.set_destinations(&[])?;
        let catalog = backup.catalog()?;

        let error = run_metadata_only(backup.request(None)?)
            .await
            .err()
            .context("recorded a metadata-only version with unstored bytes")?;
        assert!(
            error.to_string().contains("no stored pack location"),
            "{error:#}"
        );
        assert_eq!(catalog.latest_version()?, None);

        // A metadata-only version can still record empty files and directories.
        fs::write(backup.src.join("a.txt"), b"")?;
        fs::write(&backup.configured_file, b"")?;
        let first = run_metadata_only(backup.request(None)?).await?;
        assert_eq!((first.stored_packs, first.destination_count), (0, 0));
        assert_eq!(catalog.latest_version()?, Some(first.version));
        catalog.check()
    }

    /// A destination that is added later gets, on the next run, every blob of
    /// what is backed up now. The encodings keep their keys under fresh pack names.
    #[tokio::test]
    async fn a_destination_added_later_is_backfilled() -> Result<()> {
        let backup = FileBackup::new()?;
        let second_dest = backup.tmp.path().join("dest2");

        let original = backup.run().await?;
        // The deleted file lives in its own pack.
        fs::write(backup.src.join("gone.txt"), b"only in version 1")?;
        let v1 = backup.run().await?;
        fs::remove_file(backup.src.join("gone.txt"))?;
        let v2 = backup.run().await?;
        assert_eq!((v1.stored_packs, v2.stored_packs), (1, 0));

        backup.set_destinations(&[&backup.dest, &second_dest])?;
        // Nothing is there yet, so nothing is restorable from it.
        assert_eq!(backup.held(v2.version)?, vec![true, false]);

        let v3 = backup.run().await?;
        assert_eq!(
            (v3.stored_packs, v3.destination_count),
            (original.stored_packs, 2)
        );
        let stored: Vec<(usize, bool)> = v3
            .destinations
            .iter()
            .map(|destination| (destination.stored, destination.held))
            .collect();
        assert_eq!(stored, vec![(0, true), (original.stored_packs, true)]);

        for contents in [&b"in the directory"[..], b"only by file"] {
            assert!(backup.restores_from(&second_dest, contents).await?);
            let hash = backup.pack_for(contents)?.pack;
            assert!(!pack_path(&second_dest, hash)?.try_exists()?);
        }

        // Version 2 has the same files as version 3 and is complete there as
        // well. Version 1 is not: the file it alone has was not copied.
        assert_eq!(backup.held(v3.version)?, vec![true, true]);
        assert_eq!(backup.held(v2.version)?, vec![true, true]);
        assert_eq!(backup.held(v1.version)?, vec![true, false]);
        assert!(
            !backup
                .restores_from(&second_dest, b"only in version 1")
                .await?
        );

        Ok(())
    }

    /// A file that memory has no room for is backed up all the same: it is
    /// sealed as it is read. Checked in a process of its own that may not
    /// have as much memory as the file is long. (The test runs itself there,
    /// and is that process when it is told so.)
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_file_that_memory_has_no_room_for_is_backed_up() -> Result<()> {
        const LIMITED: &str = "BACKUP_TEST_LIMITED_MEMORY";
        const GIB: u64 = 1 << 30;

        if std::env::var_os(LIMITED).is_some() {
            let backup = FileBackup::new()?;
            // Two GiB that take no room on the disk.
            let large = backup.src.join("large");
            fs::File::create(&large)?.set_len(2 * GIB)?;

            let result = backup.run().await?;
            assert_eq!(result.skipped_entries, 0);
            assert!(result.stored_packs > 0);
            assert_eq!(result.stored_packs, backup.recorded_packs()?.len());
            assert_eq!(backup.held(result.version)?, vec![true]);
            let id = backup
                .catalog()?
                .restore_entries(result.version)?
                .into_iter()
                .find(|entry| entry.path == large)
                .map(|entry| entry.hash)
                .ok_or_else(|| anyhow!("the large file is not in the version"))?;
            assert!(pack_path(&backup.dest, first_pack(&backup.catalog()?, &id)?.pack)?.is_file());
            return Ok(());
        }

        let output = std::process::Command::new("sh")
            .arg("-c")
            // One GiB of address space, in KiB.
            .arg(r#"ulimit -v 1048576 && exec "$0" "$@""#)
            .arg(std::env::current_exe()?)
            .args([
                "--exact",
                "engine::run::tests::a_file_that_memory_has_no_room_for_is_backed_up",
                "--nocapture",
            ])
            .env(LIMITED, "1")
            // glibc reserves 64 MiB of address space for each thread's arena,
            // used or not, and enough threads starting at once reach the
            // limit with nothing allocated. The limit is there for what the
            // run allocates.
            .env("MALLOC_ARENA_MAX", "2")
            .output()?;
        assert!(
            output.status.success(),
            "{}\n{}\n{}",
            output.status,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        // The process did run the backup.
        assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed"));

        Ok(())
    }

    /// A configuration directory below a source: its writer files are not
    /// stored, whether a directory walk reaches them or they are configured
    /// files, or a hard link to one under another name, and the log says so.
    /// What else is there is backed up as usual.
    #[tokio::test]
    async fn the_key_caches_are_left_out_of_the_sources() -> Result<()> {
        use crate::engine::create::{CreateBackupRequest, created as create};

        let tmp = TempRoot::new()?;
        let src = std::fs::canonicalize(tmp.path())?.join("src");
        let cfg = src.join(".backup");
        let dest = tmp.path().join("dest");
        crate::engine::create::make_config_dir(&cfg)?;
        fs::write(src.join("a.txt"), b"a")?;
        let linked = tmp.path().join("linked");
        std::os::unix::fs::symlink(&cfg, &linked)?;
        create(CreateBackupRequest {
            retention: Vec::new(),
            name: "other".to_string(),
            config_dir: cfg.clone(),
            directories: Vec::new(),
            files: Vec::new(),
            destinations: Vec::new(),
        })?;
        create(CreateBackupRequest {
            retention: Vec::new(),
            name: "t".to_string(),
            config_dir: cfg.clone(),
            directories: vec![src.clone()],
            files: vec![cfg.join("t.writer"), linked.join("other.writer")],
            destinations: vec![dest.to_string_lossy().into_owned()],
        })?;
        // A file of that name elsewhere is an ordinary file; a hard link to a
        // cache, whatever its name, is the cache.
        fs::write(src.join("elsewhere.writer"), b"not a cache")?;
        fs::write(cfg.join("t.reads"), b"pack read journal")?;
        fs::create_dir(src.join("sub"))?;
        fs::hard_link(cfg.join("t.writer"), src.join("sub").join("keys"))?;

        let result = run(RunBackupRequest {
            label: None,
            name: "t".to_string(),
            config_dir: cfg.clone(),
            ignore_rules: IgnoreRules::backupignore_only(),
            dry_run: false,
            rehash: false,
            unchecked: Unchecked::NONE,
            accept_unmounted: Vec::new(),
            carry_unmounted: None,
            allow_absent: false,
            temp_dir: None,
            lock: CatalogLock::try_acquire(&cfg, "t")?,
            progress: None,
        })
        .await?;

        let catalog = SqliteCatalog::open(&cfg.join("t.db"))?;
        let stored: Vec<PathBuf> = catalog
            .restore_entries(result.version)?
            .into_iter()
            .map(|entry| entry.path)
            .collect();
        assert!(stored.contains(&src.join("a.txt")), "{stored:?}");
        assert!(stored.contains(&src.join("elsewhere.writer")), "{stored:?}");
        assert!(stored.contains(&cfg.join("t.db")), "{stored:?}");
        assert!(!stored.contains(&cfg.join("t.reads")), "{stored:?}");
        for cache in ["t.writer", "other.writer"] {
            assert!(!stored.contains(&cfg.join(cache)), "{stored:?}");
            assert!(!stored.contains(&linked.join(cache)), "{stored:?}");
        }
        assert!(
            !stored.contains(&src.join("sub").join("keys")),
            "{stored:?}"
        );
        let log = fs::read_to_string(cfg.join("t-skipped_files.log"))?;
        for cache in [
            cfg.join("t.writer"),
            cfg.join("other.writer"),
            src.join("sub").join("keys"),
        ] {
            assert!(
                log.contains(&format!("Writer file left out: {}", cache.display())),
                "{log}"
            );
        }
        // A configured file whose directory leads through a link is not the
        // configured file, whatever it is, and is not scanned.
        assert!(
            log.contains(&linked.join("other.writer").display().to_string()),
            "{log}"
        );
        Ok(())
    }

    #[tokio::test]
    async fn writer_files_are_left_out_of_a_home_backup() -> Result<()> {
        use crate::engine::create::{CreateBackupRequest, created as create};

        let tmp = TempRoot::new()?;
        let home = tmp.path().join("home");
        let cfg = home.join(".backup");
        let dest = tmp.path().join("dest");
        crate::engine::create::make_config_dir(&cfg)?;
        let copy = home.join("writer-copy.txt");
        let ordinary = home.join("personal.writer");
        create(CreateBackupRequest {
            retention: Vec::new(),
            name: "t".to_owned(),
            config_dir: cfg.clone(),
            directories: vec![home.clone()],
            files: vec![copy.clone()],
            destinations: vec![dest.to_string_lossy().into_owned()],
        })?;
        let catalog = SqliteCatalog::open(&cfg.join("t.db"))?;
        let lock = CatalogLock::try_acquire(&cfg, "t")?;
        let writer = catalog.format1_key_path();
        let leftover = cfg.join(".t.tmp.writer");
        // Interrupted before it had enough bytes to match the prefix.
        fs::write(&leftover, b"backup-wri")?;
        fs::copy(&writer, &copy)?;
        let ordinary_data = b"my own file with a .writer name";
        fs::write(&ordinary, ordinary_data)?;
        let keys = file_keys(&cfg, "t")?;
        let result = run(RunBackupRequest {
            label: None,
            name: "t".to_owned(),
            config_dir: cfg.clone(),
            ignore_rules: IgnoreRules::backupignore_only(),
            dry_run: false,
            rehash: false,
            unchecked: Unchecked::NONE,
            accept_unmounted: Vec::new(),
            carry_unmounted: None,
            allow_absent: false,
            temp_dir: None,
            lock,
            progress: None,
        })
        .await?;
        let stored = catalog.restore_entries(result.version)?;
        let log = fs::read_to_string(cfg.join("t-skipped_files.log"))?;
        let excluded = [&writer, &leftover, &copy];
        let leaked: Vec<_> = excluded
            .iter()
            .filter(|path| stored.iter().any(|entry| &entry.path == **path))
            .map(|path| escaped_path(path))
            .collect();
        assert!(leaked.is_empty(), "Stored writer files: {leaked:?}");
        for path in excluded {
            let message = format!("Writer file left out: {}", escaped_path(path));
            assert_eq!(
                log.lines().filter(|line| *line == message).count(),
                1,
                "{log}"
            );
        }
        let personal = stored
            .iter()
            .find(|entry| entry.path == ordinary)
            .context("Missing the user's .writer file")?;
        assert_eq!(
            personal.hash,
            crate::utils::hash::blake3_keyed_bytes(ordinary_data, &keys)
        );
        Ok(())
    }

    #[tokio::test]
    async fn only_the_configuration_directory_restore_scratch_is_left_out() -> Result<()> {
        use crate::engine::create::{CreateBackupRequest, created as create};

        let tmp = TempRoot::new()?;
        let src = std::fs::canonicalize(tmp.path())?.join("src");
        let cfg = src.join("cfg");
        let name = ".backup-scratch-matching";
        let scratch = cfg.join(name);
        let work = scratch.join("nested");
        let data = src.join(name);
        let same_named_file = src.join("files").join(name);
        let document = data.join("document");
        let reserved_file = cfg.join(".backup-scratch-file");
        crate::engine::create::make_config_dir(&cfg)?;
        fs::create_dir_all(&work)?;
        fs::write(&reserved_file, b"reserved by name")?;
        fs::write(work.join("plan.sqlite"), b"restore plan")?;
        fs::create_dir_all(&data)?;
        fs::write(&document, b"user file")?;
        fs::create_dir_all(src.join("files"))?;
        fs::write(&same_named_file, b"also a user file")?;
        create(CreateBackupRequest {
            retention: Vec::new(),
            name: "t".to_string(),
            config_dir: cfg.clone(),
            directories: vec![src.clone()],
            files: Vec::new(),
            destinations: vec![escaped_path(&tmp.path().join("destination"))],
        })?;
        SqliteCatalog::open(&cfg.join("t.db"))?.set_files(&[work.join("plan.sqlite")])?;
        let run_backup = || async {
            run(RunBackupRequest {
                label: None,
                name: "t".to_string(),
                config_dir: cfg.clone(),
                ignore_rules: IgnoreRules::none(),
                dry_run: false,
                rehash: false,
                unchecked: Unchecked::NONE,
                accept_unmounted: Vec::new(),
                carry_unmounted: None,
                allow_absent: false,
                temp_dir: None,
                lock: CatalogLock::try_acquire(&cfg, "t")?,
                progress: None,
            })
            .await
        };
        let first = run_backup().await?.version;
        fs::write(&same_named_file, b"updated user file")?;
        let second = run_backup().await?.version;
        let catalog = SqliteCatalog::open(&cfg.join("t.db"))?;
        let mut hashes = Vec::new();
        for version in [first, second] {
            let files = catalog.restore_entries(version)?;
            let directories = catalog.other_entries(version)?;
            let hash = |path: &Path| {
                files
                    .iter()
                    .find(|entry| entry.path == path)
                    .map(|entry| entry.hash)
                    .ok_or_else(|| {
                        anyhow!("{} is missing in version {version}", escaped_path(path))
                    })
            };
            hashes.push((hash(&document)?, hash(&same_named_file)?));
            assert!(directories.iter().any(|entry| entry.path == data));
            assert!(
                files
                    .iter()
                    .all(|entry| !entry.path.starts_with(&scratch) && entry.path != reserved_file)
            );
            assert!(
                directories
                    .iter()
                    .all(|entry| !entry.path.starts_with(&scratch))
            );
        }
        let [
            (unchanged_before, changed_before),
            (unchanged_after, changed_after),
        ] = hashes.as_slice()
        else {
            return Err(anyhow!("expected two versions"));
        };
        assert_eq!(unchanged_before, unchanged_after);
        assert_ne!(changed_before, changed_after);
        let log = fs::read_to_string(cfg.join("t-skipped_files.log"))?;
        for path in [scratch, work.join("plan.sqlite"), reserved_file] {
            assert!(
                log.contains(&format!("Scratch left out: {}", escaped_path(&path))),
                "{log}"
            );
        }
        Ok(())
    }

    /// What is in the publication directory of a backup of the configuration
    /// directory (a catalog being sealed, a sealed one kept until it is
    /// published) is not stored, whether a directory walk reaches it or it is
    /// a configured file, and the log says so.
    #[tokio::test]
    async fn the_publication_directories_are_left_out_of_the_sources() -> Result<()> {
        use crate::engine::create::{CreateBackupRequest, created as create};

        let tmp = TempRoot::new()?;
        let src = std::fs::canonicalize(tmp.path())?.join("src");
        let cfg = src.join(".backup");
        let publishing = format1::stage::directory(&cfg.join("other.db"))?;
        crate::engine::create::make_config_dir(&cfg)?;
        fs::create_dir_all(&publishing)?;
        fs::write(publishing.join("snapshot"), b"a catalog being sealed")?;
        fs::write(publishing.join("4.1.manifest"), b"a sealed manifest")?;
        let images = format1::image_directory(&cfg.join("other.db"));
        fs::create_dir(&images)?;
        let names = images.join("names.db");
        fs::write(&names, b"private names image")?;
        let short_publication = cfg.join(format1::stage::PREFIX.trim_end_matches('-'));
        let ordinary_images = cfg.join(".images");
        let bare_scratch_prefix = cfg.join(".backup-scratch-");
        for path in [&short_publication, &ordinary_images, &bare_scratch_prefix] {
            fs::write(path, b"before")?;
        }
        create(CreateBackupRequest {
            retention: Vec::new(),
            name: "t".to_string(),
            config_dir: cfg.clone(),
            directories: vec![src.clone()],
            files: Vec::new(),
            destinations: vec![escaped_path(&tmp.path().join("destination"))],
        })?;

        SqliteCatalog::open(&cfg.join("t.db"))?
            .set_files(&[publishing.join("snapshot"), names.clone()])?;
        let run_backup = || async {
            run(RunBackupRequest {
                label: None,
                name: "t".to_string(),
                config_dir: cfg.clone(),
                ignore_rules: IgnoreRules::backupignore_only(),
                dry_run: false,
                rehash: false,
                unchecked: Unchecked::NONE,
                accept_unmounted: Vec::new(),
                carry_unmounted: None,
                allow_absent: false,
                temp_dir: None,
                lock: CatalogLock::try_acquire(&cfg, "t")?,
                progress: None,
            })
            .await
        };
        let first = run_backup().await?.version;
        fs::write(&short_publication, b"changed")?;
        let second = run_backup().await?.version;
        assert_ne!(first, second);
        let catalog = SqliteCatalog::open(&cfg.join("t.db"))?;
        let (before, after) = (
            catalog.restore_entries(first)?,
            catalog.restore_entries(second)?,
        );
        let hash = |entries: &[crate::db::sqlite::RestoreEntry], path: &Path| {
            entries
                .iter()
                .find(|entry| entry.path == path)
                .map(|entry| entry.hash)
                .ok_or_else(|| anyhow!("{} is missing", escaped_path(path)))
        };
        assert_ne!(
            hash(&before, &short_publication)?,
            hash(&after, &short_publication)?
        );
        for path in [&ordinary_images, &bare_scratch_prefix] {
            assert_eq!(hash(&before, path)?, hash(&after, path)?);
        }
        for entries in [&before, &after] {
            assert!(
                entries
                    .iter()
                    .all(|entry| !entry.path.starts_with(&publishing)
                        && !entry.path.starts_with(&images))
            );
        }
        let log = fs::read_to_string(cfg.join("t-skipped_files.log"))?;
        for entry in [names, images] {
            assert!(
                log.contains(&format!(
                    "Private catalog images left out: {}",
                    escaped_path(&entry)
                )),
                "{log}"
            );
        }
        for entry in [publishing.join("snapshot"), publishing] {
            assert!(
                log.contains(&format!(
                    "Private catalog publication left out: {}",
                    escaped_path(&entry)
                )),
                "{log}"
            );
        }
        Ok(())
    }

    /// A hard link to a cache is a cache, also when the cache is removed or
    /// replaced during the run (as another backup's write of its cache does):
    /// the caches are held open, so no other file takes their number.
    #[tokio::test]
    async fn a_cache_is_known_by_its_identity_for_the_whole_run() -> Result<()> {
        let tmp = TempRoot::new()?;
        let cfg = tmp.path().join("cfg");
        fs::create_dir(&cfg)?;
        fs::write(cfg.join("t.writer"), b"keys")?;
        let alias = tmp.path().join("alias");
        fs::hard_link(cfg.join("t.writer"), &alias)?;
        let ordinary = tmp.path().join("ordinary");
        fs::write(&ordinary, b"data")?;

        let caches = KeyCaches::of(&cfg).await?;
        let metadata = |path: &Path| fs::metadata(path).ok().as_ref().and_then(identity_of);
        assert!(caches.holds(&alias, metadata(&alias)));
        assert!(!caches.holds(&ordinary, metadata(&ordinary)));

        // The cache is replaced, as a write of it does.
        fs::write(cfg.join(".t.tmp.writer"), b"keys")?;
        fs::rename(cfg.join(".t.tmp.writer"), cfg.join("t.writer"))?;
        assert!(caches.holds(&alias, metadata(&alias)));
        assert_eq!(caches.holds_configured(&alias).await, Ok(true));
        assert_eq!(caches.holds_configured(&ordinary).await, Ok(false));
        // What cannot be looked at, or is not there any more, is not taken
        // for an ordinary file.
        for gone in [ordinary.join("below"), tmp.path().join("missing")] {
            assert!(caches.holds_configured(&gone).await.is_err(), "{gone:?}");
        }
        assert!(
            caches
                .holds_configured(&tmp.path().join("missing").join("t.writer"))
                .await
                .is_err()
        );
        Ok(())
    }

    /// A writer file that cannot be looked at fails the run before it changes
    /// anything: the last log is kept and no version is started.
    #[tokio::test]
    async fn a_cache_that_cannot_be_looked_at_stops_the_run_first() -> Result<()> {
        use std::os::unix::fs::PermissionsExt;

        let backup = FileBackup::new()?;
        let skipped = backup.cfg.join("t-skipped_files.log");
        fs::write(&skipped, b"skipped by the last run\n")?;
        let other = backup.cfg.join("other.writer");
        fs::write(&other, b"keys")?;
        fs::set_permissions(&other, fs::Permissions::from_mode(0o000))?;
        if fs::File::open(&other).is_ok() {
            // Run as root: nothing to see.
            return Ok(());
        }

        let refused = backup.run().await;
        fs::set_permissions(&other, fs::Permissions::from_mode(0o600))?;
        let Err(err) = refused else {
            return Err(anyhow!("ran without looking at every writer file"));
        };
        let message = format!("{err:#}");
        assert!(
            message.contains("Cannot look at the writer file"),
            "{message}"
        );
        assert!(message.contains("other.writer"), "{message}");
        assert_eq!(fs::read(&skipped)?, b"skipped by the last run\n");
        // No version was started, finished or not: the next run is version 1.
        backup.run().await?;
        assert_eq!(backup.catalog()?.latest_version()?, Some(1));
        Ok(())
    }

    /// A run keeps packs that are too large for memory in the temporary
    /// directory it is given. One that cannot be used fails the run before a
    /// version is made, whether or not a pack would have gone there.
    #[tokio::test]
    async fn a_run_keeps_large_packs_in_its_temporary_directory() -> Result<()> {
        use crate::storage::spool::SPOOL_MEMORY;
        use rand::Rng;

        let backup = FileBackup::new()?;
        let mut long = vec![0_u8; SPOOL_MEMORY + 1000];
        rand::rng().fill_bytes(&mut long);
        fs::write(backup.src.join("long"), &long)?;

        // What the last run skipped is kept by a run that is refused.
        let skipped = backup.cfg.join("t-skipped_files.log");
        fs::write(&skipped, b"skipped by the last run\n")?;
        let missing = backup.tmp.path().join("missing");
        let mut request = backup.request(None)?;
        request.temp_dir = Some(missing.clone());
        let Err(err) = run(request).await else {
            return Err(anyhow!("a run went on without its temporary directory"));
        };
        let message = format!("{err:#}");
        assert!(message.contains("temporary directory"), "{message}");
        assert!(
            message.contains(&missing.display().to_string()),
            "{message}"
        );
        assert_eq!(backup.catalog()?.latest_version()?, None);
        assert_eq!(fs::read(&skipped)?, b"skipped by the last run\n");

        let temp = backup.tmp.path().join("temp");
        fs::create_dir(&temp)?;
        let mut request = backup.request(None)?;
        request.temp_dir = Some(temp.clone());
        let result = run(request).await?;
        assert!(result.stored_packs > 0);
        assert_eq!(result.stored_packs, backup.recorded_packs()?.len());
        assert_eq!(backup.held(result.version)?, vec![true]);
        // Nothing is left of what was kept there.
        assert_eq!(fs::read_dir(&temp)?.count(), 0);

        Ok(())
    }

    #[tokio::test]
    async fn backfill_from_a_damaged_pack_requires_intact_encodings() -> Result<()> {
        for grown in [false, true] {
            let backup = FileBackup::new()?;
            fs::remove_file(&backup.configured_file)?;
            backup.run().await?;
            fs::write(&backup.configured_file, b"only by file")?;
            backup.run().await?;
            let second = backup.tmp.path().join("second");
            backup.set_destinations(&[&backup.dest, &second])?;
            let pack = backup.pack_for(b"only by file")?.pack;
            let original = pack_path(&backup.dest, pack)?;
            let copy = pack_path(&second, pack)?;
            fs::create_dir_all(copy.parent().context("missing pack shard")?)?;
            let good = fs::read(&original)?;
            fs::write(&copy, &good)?;
            let mut damaged = good.clone();
            if grown {
                damaged.extend_from_slice(b"more");
            } else if let Some(last) = damaged.last_mut() {
                *last ^= 1;
            }
            fs::write(&original, &damaged)?;
            fs::remove_file(&backup.configured_file)?;
            fs::create_dir(&backup.configured_file)?;

            let result = backup.run().await?;
            assert_eq!(fs::read(&copy)?, good);
            assert_eq!(fs::read(&original)?, damaged);
            let [holder, recipient] = result.destinations.as_slice() else {
                return Err(anyhow!("expected two destinations"));
            };
            assert!(
                matches!(&holder.outcome, DestinationOutcome::Failed(why) if why.contains("is damaged"))
            );
            assert_eq!((recipient.held, recipient.sealed), (grown, grown));
            // The edit that added the second disk published generation 3.
            assert_eq!(
                (holder.generation, recipient.generation),
                (Some(4), Some(4))
            );
            if !grown {
                assert!(matches!(recipient.outcome, DestinationOutcome::Failed(_)));
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn a_good_copy_is_found_behind_the_ones_that_are_not() -> Result<()> {
        let backup = FileBackup::new()?;
        let second = backup.tmp.path().join("second");
        let third = backup.tmp.path().join("third");
        backup.set_destinations(&[&backup.dest, &second, &third])?;
        backup.run().await?;
        let pack = backup.pack_for(b"in the directory")?.pack;
        let good = fs::read(pack_path(&third, pack)?)?;
        let mut longer = good.clone();
        longer.extend_from_slice(b"more");
        fs::write(pack_path(&backup.dest, pack)?, &longer)?;
        fs::remove_file(pack_path(&second, pack)?)?;

        let fourth = backup.tmp.path().join("fourth");
        backup.set_destinations(&[&backup.dest, &second, &third, &fourth])?;
        let result = backup.run().await?;
        assert!(backup.restores_from(&fourth, b"in the directory").await?);
        assert!(!pack_path(&fourth, pack)?.try_exists()?);
        assert!(result.destinations.last().is_some_and(|dest| dest.held));
        assert_eq!(fs::read(pack_path(&backup.dest, pack)?)?, longer);
        assert!(!pack_path(&second, pack)?.exists());
        Ok(())
    }

    #[test]
    fn a_run_that_is_stopped_keeps_what_it_stored() -> Result<()> {
        use super::pack_testing::{HOOKS, held_at};
        use crate::engine::testing::{Stepper, stepping_runtime};
        use std::os::unix::fs::MetadataExt;

        let backup = FileBackup::new()?;
        let second = backup.tmp.path().join("second");
        backup.set_destinations(&[&backup.dest, &second])?;
        let waiting = backup
            .catalog()?
            .destinations()?
            .last()
            .context("second")?
            .id;
        let hooks = held_at(waiting, &Arc::new(Semaphore::new(0)));
        let runtime = stepping_runtime()?;
        let stepper = runtime.block_on(async {
            let mut stepper = Stepper::hold().await?;
            let run = tokio::spawn(HOOKS.scope(hooks, run(backup.request(None)?)));
            // A count, not a clock: a step is slow when many tests share the process.
            let mut steps = 0;
            while backup.recorded_packs()?.is_empty() {
                stepper.step().await?;
                anyhow::ensure!(!run.is_finished(), "the run ended before it was stopped");
                steps += 1;
                anyhow::ensure!(steps < 1000, "the first copy waited for the held write");
            }
            Ok(stepper)
        })?;
        stepper.stop(runtime);
        backup.wait_for_lock()?;

        assert_eq!(backup.catalog()?.latest_version()?, None);
        let kept = backup.recorded_packs()?;
        assert_eq!(kept.len(), 1);
        let [(hash, dest)] = kept.as_slice() else {
            return Err(anyhow!("expected one recorded copy"));
        };
        assert_eq!(*dest, backup.dest);
        assert_eq!(backup.catalog()?.write_intents(&[waiting])?.len(), 1);
        let path = pack_path(dest, *hash)?;
        let inode = fs::metadata(&path)?.ino();

        stepping_runtime()?.block_on(async {
            let next = backup.run().await?;
            assert_eq!(backup.held(next.version)?, vec![true, true]);
            assert_eq!(fs::metadata(path)?.ino(), inode);
            for dest in [&backup.dest, &second] {
                assert!(backup.restores_from(dest, b"in the directory").await?);
                assert!(backup.restores_from(dest, b"only by file").await?);
            }
            Ok(())
        })
    }

    #[test]
    fn a_copy_is_on_record_while_another_write_waits() -> Result<()> {
        use super::pack_testing::{HOOKS, held_at};
        use crate::engine::testing::{Stepper, stepping_runtime};
        use std::time::Duration;

        let backup = FileBackup::new()?;
        let second = backup.tmp.path().join("second");
        backup.set_destinations(&[&backup.dest, &second])?;
        stepping_runtime()?.block_on(async {
            let waiting = backup
                .catalog()?
                .destinations()?
                .last()
                .context("second")?
                .id;
            let gate = Arc::new(Semaphore::new(0));
            let mut stepper = Stepper::hold().await?;
            let run =
                tokio::spawn(HOOKS.scope(held_at(waiting, &gate), run(backup.request(None)?)));
            // A count, not a clock: a step is slow when many tests share the process.
            let mut steps = 0;
            let (hash, first) = loop {
                stepper.step().await?;
                anyhow::ensure!(!run.is_finished(), "the run ended before the first copy");
                steps += 1;
                anyhow::ensure!(steps < 1000, "the first copy waited for the held write");
                if let [(hash, dest)] = backup.recorded_packs()?.as_slice() {
                    break (*hash, dest.clone());
                }
            };
            assert_eq!(first, backup.dest);
            assert!(pack_path(&first, hash)?.is_file());
            assert!(!pack_path(&second, hash)?.exists());

            gate.add_permits(1);
            drop(stepper);
            let result = tokio::time::timeout(Duration::from_secs(30), run).await???;
            assert_eq!(backup.held(result.version)?, vec![true, true]);
            assert!(backup.restores_from(&second, b"in the directory").await?);
            Ok(())
        })
    }

    /// A run that was stopped after its last copy, before it recorded its
    /// version, left a destination complete and not sealed. The next run has
    /// nothing to store there and seals what the destination holds: its own
    /// version and the earlier one.
    #[tokio::test]
    async fn a_run_with_nothing_to_store_seals_what_a_stopped_run_completed() -> Result<()> {
        let backup = FileBackup::new()?;
        let second = backup.tmp.path().join("dest2");
        let v1 = backup.run().await?;
        backup.set_destinations(&[&backup.dest, &second])?;

        // What the stopped run leaves: each blob at the new destination and on
        // record, and a version that was begun.
        let catalog = backup.catalog()?;
        let added = catalog
            .destinations()?
            .last()
            .map(|destination| destination.id)
            .ok_or_else(|| anyhow!("no destination"))?;
        catalog.create_version()?;
        for (hash, _) in backup.recorded_packs()? {
            let path = pack_path(&second, hash)?;
            fs::create_dir_all(path.parent().context("missing pack shard")?)?;
            fs::copy(pack_path(&backup.dest, hash)?, path)?;
            let attempt = catalog.intend_pack_write(hash, added)?;
            catalog.record_pack_copy(hash, added, attempt)?;
        }
        assert_eq!(backup.held(v1.version)?, vec![true, false]);

        let next = backup.run().await?;
        assert_eq!(next.stored_packs, 0);
        assert_eq!(backup.held(next.version)?, vec![true, true]);
        assert_eq!(backup.held(v1.version)?, vec![true, true]);

        Ok(())
    }

    /// A destination that is not admitted comes to hold nothing more by a
    /// run, whatever its records say: they may be of a disk that was rolled
    /// back or replaced. Here its copies are on record but the version is not
    /// held there (a repair stopped before it got to that), and its marker is
    /// gone: the other destination is supplied and holds the version, and
    /// this one holds nothing until it is admitted again.
    #[tokio::test]
    async fn a_destination_that_is_refused_holds_nothing_more() -> Result<()> {
        let backup = FileBackup::new()?;
        let other = backup.tmp.path().join("other");
        backup.set_destinations(&[&backup.dest, &other])?;
        let first = backup.run().await?;
        assert_eq!(backup.held(first.version)?, vec![true, true]);

        let catalog = backup.catalog()?;
        let dest = catalog
            .destinations()?
            .first()
            .context("no destination")?
            .id;
        for (hash, path) in backup.recorded_packs()? {
            if path == backup.dest {
                catalog.record_pack_lost(hash, dest)?;
                let attempt = catalog.intend_pack_write(hash, dest)?;
                catalog.record_pack_copy(hash, dest, attempt)?;
            }
        }
        let marker = crate::engine::testing::namespace_dir(&backup.dest)?.join("destination");
        let kept = backup.tmp.path().join("marker");
        fs::rename(&marker, &kept)?;

        let second = backup.refused().await?;
        let [refused, healthy] = second.destinations.as_slice() else {
            return Err(anyhow!("expected two destinations"));
        };
        assert!(matches!(refused.outcome, DestinationOutcome::Failed(_)));
        assert_eq!(healthy.outcome, DestinationOutcome::Supplied);
        assert_eq!(backup.held(first.version)?, vec![false, true]);
        assert_eq!(backup.held(second.version)?, vec![false, true]);

        // Admitted again, it holds what its records say it does.
        fs::rename(&kept, &marker)?;
        let third = backup.run().await?;
        assert_eq!(backup.held(first.version)?, vec![true, true]);
        assert_eq!(backup.held(third.version)?, vec![true, true]);

        Ok(())
    }

    #[tokio::test]
    async fn a_returning_destination_seals_the_unchanged_version_it_missed() -> Result<()> {
        let backup = FileBackup::new()?;
        let other = backup.tmp.path().join("other");
        backup.set_destinations(&[&backup.dest, &other])?;
        CacheBackup::settle();
        let first = backup.run().await?;
        let catalog = backup.catalog()?;
        let copies = backup.recorded_packs()?;
        let marker = crate::engine::testing::namespace_dir(&backup.dest)?.join("destination");
        let kept = backup.tmp.path().join("marker");
        assert!(
            catalog
                .version_seals(first.version)?
                .iter()
                .all(|s| s.sealed)
        );
        fs::rename(&marker, &kept)?;

        let second = backup.refused().await?;
        assert_eq!(second.version, first.version + 1);
        assert_eq!((second.read_files, second.stored_packs), (0, 0));
        let [refused, healthy] = second.destinations.as_slice() else {
            return Err(anyhow!("expected two destinations"));
        };
        assert!(matches!(refused.outcome, DestinationOutcome::Failed(_)));
        assert!(healthy.held);
        assert_eq!(backup.held(first.version)?, vec![true, true]);
        assert_eq!(backup.held(second.version)?, vec![false, true]);

        fs::rename(&kept, &marker)?;
        let third = backup.run().await?;
        assert_eq!(third.version, second.version + 1);
        assert_eq!((third.read_files, third.stored_packs), (0, 0));
        assert_eq!(backup.recorded_packs()?, copies);
        for version in [first.version, second.version, third.version] {
            let seals = catalog.version_seals(version)?;
            assert_eq!(seals.len(), 2);
            assert!(seals.iter().all(|s| s.held_at.is_some() && s.sealed));
        }
        Ok(())
    }

    #[tokio::test]
    async fn a_run_that_stores_nothing_keeps_the_returning_disks_packs_restorable() -> Result<()> {
        use crate::engine::restore::{RestoreOptions, restore, select};

        let backup = FileBackup::new()?;
        let first = backup.run().await?;
        let catalog = backup.catalog()?;
        let [dest]: [_; 1] = catalog
            .destinations()?
            .try_into()
            .map_err(|_| anyhow!("expected one destination"))?;
        let copies = backup.recorded_packs()?;
        copies.first().context("no recorded pack copies")?;
        let away = backup.tmp.path().join("away");
        fs::rename(&backup.dest, &away)?;
        for (hash, _) in copies {
            catalog.record_pack_lost(hash, dest.id)?;
        }
        assert_eq!(backup.held(first.version)?, vec![false]);

        let failed = backup.run().await?;
        assert_eq!(failed.stored_packs, 0);
        assert_eq!(backup.held(failed.version)?, vec![false]);
        assert!(matches!(
            failed.destinations.as_slice(),
            [dest] if matches!(dest.outcome, DestinationOutcome::Failed(_))
        ));
        assert!(catalog.packs_page(dest.id, i64::MIN, 1)?.is_empty());

        fs::rename(&away, &backup.dest)?;
        let selection =
            select(&backup.cfg, "t", None, Some(failed.version))?.context("missing version")?;
        let into = backup.tmp.path().join("restored");
        let report = restore(
            selection,
            words(&backup.mnemonic)?,
            &RestoreOptions {
                temp_dir: None,
                into: into.clone(),
                overwrite: false,
                wider_modes: false,
            },
        )
        .await?;
        assert!(report.is_complete(), "{report:?}");
        assert_eq!(report.unrecorded, 2);
        assert_eq!(
            fs::read(into.join(backup.src.join("a.txt").strip_prefix("/")?))?,
            b"in the directory"
        );
        assert_eq!(
            fs::read(into.join(backup.configured_file.strip_prefix("/")?))?,
            b"only by file"
        );
        assert!(catalog.packs_page(dest.id, i64::MIN, 1)?.is_empty());
        Ok(())
    }

    /// A destination that cannot be written to does not stop the run: the other
    /// one is supplied and holds the version, the failed one is reported and does
    /// not, and the command fails in the end. Once it works again, the next run brings it up to date.
    #[tokio::test]
    async fn a_destination_that_fails_leaves_the_other_sealed() -> Result<()> {
        let backup = FileBackup::new()?;
        let broken = backup.tmp.path().join("broken");
        backup.set_destinations(&[&backup.dest, &broken])?;
        // The disk is taken away, and a file is where its directory has to be.
        let away = backup.tmp.path().join("away");
        fs::rename(&broken, &away)?;
        fs::write(&broken, "in the way")?;

        let first = backup.refused().await?;
        assert!(first.stored_packs > 0);
        assert_eq!(first.stored_packs, backup.recorded_packs()?.len());
        assert_eq!(first.destination_count, 1);
        let [healthy, failed] = first.destinations.as_slice() else {
            return Err(anyhow!("expected two destinations"));
        };
        assert_eq!(
            (healthy.stored, healthy.held, &healthy.outcome),
            (first.stored_packs, true, &DestinationOutcome::Supplied)
        );
        assert_eq!((failed.stored, failed.held), (0, false));
        assert!(matches!(failed.outcome, DestinationOutcome::Failed(_)));
        assert_eq!(backup.held(first.version)?, vec![true, false]);
        for contents in [&b"in the directory"[..], b"only by file"] {
            assert!(backup.restores_from(&backup.dest, contents).await?);
        }

        // The disk is back where the file was.
        fs::remove_file(&broken)?;
        fs::rename(&away, &broken)?;
        let second = backup.run().await?;
        let stored: Vec<(usize, bool, &DestinationOutcome)> = second
            .destinations
            .iter()
            .map(|destination| (destination.stored, destination.held, &destination.outcome))
            .collect();
        assert_eq!(
            stored,
            vec![
                (0, true, &DestinationOutcome::Supplied),
                (first.stored_packs, true, &DestinationOutcome::Supplied)
            ]
        );
        assert_eq!(backup.held(first.version)?, vec![true, true]);
        for contents in [&b"in the directory"[..], b"only by file"] {
            assert!(backup.restores_from(&broken, contents).await?);
        }

        Ok(())
    }

    /// A destination whose disk is not mounted (an empty mount point is left)
    /// fails the run even when it lacks nothing: what it holds cannot be told. Nothing is made in its
    /// place, its copies stay on record, and once it is back it holds the
    /// version again without anything being stored.
    #[tokio::test]
    async fn a_destination_that_is_not_mounted_fails_the_run() -> Result<()> {
        let backup = FileBackup::new()?;
        let second = backup.tmp.path().join("second");
        backup.set_destinations(&[&backup.dest, &second])?;
        let first = backup.run().await?;
        let recorded = |backup: &FileBackup| Ok::<_, anyhow::Error>(backup.recorded_packs()?.len());
        assert_eq!(recorded(&backup)?, first.stored_packs * 2);

        let away = backup.tmp.path().join("away");
        fs::rename(&second, &away)?;
        // What an unmounted disk leaves: its mount point, empty.
        fs::create_dir(&second)?;
        let unchanged = backup.run().await?;
        let [healthy, unmounted] = unchanged.destinations.as_slice() else {
            return Err(anyhow!("expected two destinations"));
        };
        assert_eq!(healthy.outcome, DestinationOutcome::Supplied);
        assert!(
            matches!(&unmounted.outcome, DestinationOutcome::Failed(err)
                if err.contains("mount the original disk")),
            "{:?}",
            unmounted.outcome
        );
        assert_eq!(fs::read_dir(&second)?.count(), 0);
        assert_eq!(recorded(&backup)?, first.stored_packs * 2);

        fs::remove_dir(&second)?;
        fs::rename(&away, &second)?;
        let back = backup.run().await?;
        let outcomes: Vec<(usize, &DestinationOutcome)> = back
            .destinations
            .iter()
            .map(|destination| (destination.stored, &destination.outcome))
            .collect();
        assert_eq!(
            outcomes,
            vec![
                (0, &DestinationOutcome::Supplied),
                (0, &DestinationOutcome::Supplied)
            ]
        );
        for contents in [&b"in the directory"[..], b"only by file"] {
            assert!(backup.restores_from(&second, contents).await?);
        }

        Ok(())
    }

    #[tokio::test]
    async fn an_offline_scan_cannot_strand_history_if_the_source_disappears() -> Result<()> {
        let backup = FileBackup::new()?;
        let first = backup.run().await?;
        let away = backup.tmp.path().join("away");
        fs::rename(&backup.dest, &away)?;
        let transient = backup.src.join("transient");
        fs::write(
            &transient,
            b"bytes present only while the destination was offline",
        )?;

        let error = backup
            .run()
            .await
            .err()
            .context("recorded a version without a location")?;
        assert!(
            error.to_string().contains("no stored pack location"),
            "{error:#}"
        );
        let catalog = backup.catalog()?;
        assert_eq!(catalog.latest_version()?, Some(first.version));
        let conn = rusqlite::Connection::open(catalog.db_path())?;
        let versions: i64 =
            conn.query_one("SELECT count(*) FROM Versions", [], |row| row.get(0))?;
        assert_eq!(versions, 1);

        fs::remove_file(transient)?;
        fs::rename(away, &backup.dest)?;
        let next = backup.run().await?;
        assert_eq!(next.version, first.version + 1);
        assert!(matches!(next.destinations.as_slice(), [dest] if dest.held && dest.sealed));
        assert_eq!(
            backup.restored_paths(next.version)?,
            backup.restored_paths(first.version)?
        );
        catalog.check()
    }

    /// A file that could not be read stays in the version as it was. Its blob is
    /// part of the version all the same, and a destination that lacks it gets it
    /// from one that holds it.
    #[tokio::test]
    async fn a_file_kept_from_the_last_version_reaches_a_new_destination() -> Result<()> {
        let backup = FileBackup::new()?;
        let second_dest = backup.tmp.path().join("dest2");
        let first = backup.run().await?;

        backup.set_destinations(&[&backup.dest, &second_dest])?;
        // The configured path is now a directory: it cannot be backed up as a
        // file, so what the catalog has for it stays.
        fs::remove_file(&backup.configured_file)?;
        fs::create_dir(&backup.configured_file)?;

        let second = backup.run().await?;
        assert_eq!(second.skipped_entries, 1);
        assert_eq!(
            backup.restored_paths(second.version)?,
            backup.restored_paths(first.version)?
        );
        let stored: Vec<(usize, bool, &DestinationOutcome)> = second
            .destinations
            .iter()
            .map(|destination| (destination.stored, destination.held, &destination.outcome))
            .collect();
        assert_eq!(
            stored,
            vec![
                (0, true, &DestinationOutcome::Supplied),
                (first.stored_packs, true, &DestinationOutcome::Supplied)
            ]
        );
        for contents in [&b"in the directory"[..], b"only by file"] {
            assert!(backup.restores_from(&second_dest, contents).await?);
        }

        Ok(())
    }

    /// Many blobs left by a stopped scan are supplied in parallel on retry.
    #[tokio::test(flavor = "multi_thread", worker_threads = 8)]
    async fn a_stopped_scan_supplies_its_manifests_in_parallel_on_retry() -> Result<()> {
        let backup = FileBackup::new()?;
        let away = backup.tmp.path().join("away");
        fs::rename(&backup.dest, &away)?;
        for index in 0..300 {
            fs::write(
                backup.src.join(format!("f{index}.txt")),
                format!("content {index}"),
            )?;
        }
        let error = backup
            .run()
            .await
            .err()
            .context("recorded a version while offline")?;
        assert!(
            error.to_string().contains("no stored pack location"),
            "{error:#}"
        );
        assert_eq!(backup.catalog()?.latest_version()?, None);

        fs::rename(away, &backup.dest)?;
        let next = backup.run().await?;
        assert!(next.stored_packs > 0);
        assert_eq!(next.stored_packs, backup.recorded_packs()?.len());
        assert_eq!(backup.held(next.version)?, [true]);
        for index in [0, 150, 299] {
            let contents = format!("content {index}");
            assert!(
                backup
                    .restores_from(&backup.dest, contents.as_bytes())
                    .await?
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn a_copy_that_cannot_be_read_holds_back_only_its_pack() -> Result<()> {
        let backup = FileBackup::new()?;
        fs::remove_file(&backup.configured_file)?;
        backup.run().await?;
        fs::write(&backup.configured_file, b"only by file")?;
        backup.run().await?;
        fs::write(backup.src.join("other.txt"), b"other pack")?;
        backup.run().await?;

        let pack = backup.pack_for(b"only by file")?.pack;
        let path = pack_path(&backup.dest, pack)?;
        fs::remove_file(&path)?;
        fs::create_dir(&path)?;
        let second = backup.tmp.path().join("second");
        backup.set_destinations(&[&backup.dest, &second])?;
        fs::remove_file(&backup.configured_file)?;
        fs::create_dir(&backup.configured_file)?;

        let result = backup.run().await?;
        let [first, recipient] = result.destinations.as_slice() else {
            return Err(anyhow!("expected two destinations"));
        };
        assert!(matches!(first.outcome, DestinationOutcome::Failed(_)));
        assert_eq!((recipient.stored, recipient.held), (2, false));
        assert!(backup.restores_from(&second, b"other pack").await?);
        assert!(!backup.restores_from(&second, b"only by file").await?);
        Ok(())
    }

    /// A blob that its destination lost is not noticed by a run, which goes by
    /// what the catalog records; a destination that is added then gets its copy
    /// from a destination that still has one.
    #[tokio::test]
    async fn a_copy_comes_from_a_destination_that_still_has_the_pack() -> Result<()> {
        let backup = FileBackup::new()?;
        let second_dest = backup.tmp.path().join("dest2");
        let third_dest = backup.tmp.path().join("dest3");
        backup.set_destinations(&[&backup.dest, &second_dest])?;
        backup.run().await?;

        let id = blake3_keyed_bytes(b"in the directory", &backup.naming_key);
        fs::remove_file(pack_path(
            &backup.dest,
            first_pack(&backup.catalog()?, &id)?.pack,
        )?)?;
        backup.set_destinations(&[&backup.dest, &second_dest, &third_dest])?;

        let result = backup.run().await?;
        let supplied: Vec<&DestinationOutcome> = result
            .destinations
            .iter()
            .map(|destination| &destination.outcome)
            .collect();
        assert!(matches!(
            supplied.as_slice(),
            [
                DestinationOutcome::Failed(_),
                DestinationOutcome::Supplied,
                DestinationOutcome::Supplied
            ]
        ));
        for contents in [&b"in the directory"[..], b"only by file"] {
            assert!(backup.restores_from(&third_dest, contents).await?);
        }

        Ok(())
    }

    #[tokio::test]
    async fn deleted_configured_file_is_closed_and_reported() -> Result<()> {
        let backup = FileBackup::new()?;
        let first = backup.run().await?;

        // The configured file and a directory file are deleted before the same run:
        // the missing configured file must not stop either from being closed.
        fs::remove_file(&backup.configured_file)?;
        fs::remove_file(backup.src.join("a.txt"))?;
        fs::write(backup.src.join("b.txt"), b"new")?;
        let second = backup.run().await?;

        assert_eq!(second.scanned_files, 1);
        assert_eq!(second.skipped_entries, 1);
        assert_eq!(
            fs::read_to_string(&second.skipped_files_log)?,
            format!(
                "Missing configured file: {}\n",
                backup.configured_file.display()
            )
        );
        assert_eq!(
            backup.restored_paths(second.version)?,
            vec![backup.src.join("b.txt")]
        );
        assert_eq!(
            backup.restored_paths(first.version)?,
            vec![backup.configured_file.clone(), backup.src.join("a.txt")]
        );

        // The file comes back with the same content: a new interval, no new blob.
        fs::write(&backup.configured_file, b"only by file")?;
        let third = backup.run().await?;

        assert_eq!(third.skipped_entries, 0);
        assert_eq!(third.stored_packs, 0);
        assert!(!third.skipped_files_log.exists());
        assert_eq!(
            backup.restored_paths(third.version)?,
            vec![backup.configured_file.clone(), backup.src.join("b.txt")]
        );
        assert_eq!(
            backup.restored_paths(second.version)?,
            vec![backup.src.join("b.txt")]
        );

        Ok(())
    }

    #[tokio::test]
    async fn an_unreadable_configured_file_is_carried_and_a_deleted_file_ends() -> Result<()> {
        let backup = FileBackup::new()?;
        let first = backup.run().await?;

        // The configured path is now a directory: it exists but cannot be backed up
        // as a file, so its state is unknown and it is not recorded as deleted.
        fs::remove_file(&backup.configured_file)?;
        fs::create_dir(&backup.configured_file)?;
        fs::remove_file(backup.src.join("a.txt"))?;
        let second = backup.run().await?;

        assert_eq!(second.scanned_files, 0);
        assert_eq!(second.skipped_entries, 1);
        assert_eq!(
            fs::read_to_string(&second.skipped_files_log)?,
            format!("Not a regular file: {}\n", backup.configured_file.display())
        );
        // What could not be read is carried; a.txt, gone from a directory
        // that was listed in full, is not.
        let mut expected = backup.restored_paths(first.version)?;
        expected.retain(|path| *path != backup.src.join("a.txt"));
        assert_eq!(backup.restored_paths(second.version)?, expected);
        let unread = SqliteCatalog::open(&backup.cfg.join("t.db"))?.unread_roots(second.version)?;
        assert_eq!(
            unread
                .iter()
                .map(|root| root.path.clone())
                .collect::<Vec<_>>(),
            vec![backup.configured_file.clone()]
        );

        Ok(())
    }

    #[tokio::test]
    async fn an_unreachable_configured_file_is_carried_and_a_deleted_file_ends() -> Result<()> {
        let backup = FileBackup::new()?;
        let first = backup.run().await?;

        // The directory that held the configured file is gone as well (as with a
        // volume that is not mounted): the file may still exist, so it is not
        // recorded as deleted.
        let parent = backup
            .configured_file
            .parent()
            .ok_or_else(|| anyhow!("configured file has no parent"))?;
        fs::remove_dir_all(parent)?;
        fs::remove_file(backup.src.join("a.txt"))?;
        let second = backup.run().await?;

        assert_eq!(second.scanned_files, 0);
        assert_eq!(second.skipped_entries, 1);
        assert_eq!(
            fs::read_to_string(&second.skipped_files_log)?,
            format!(
                "Configured file not reachable: {}\n",
                backup.configured_file.display()
            )
        );
        // What could not be read is carried; a.txt, gone from a directory
        // that was listed in full, is not.
        let mut expected = backup.restored_paths(first.version)?;
        expected.retain(|path| *path != backup.src.join("a.txt"));
        assert_eq!(backup.restored_paths(second.version)?, expected);
        let unread = SqliteCatalog::open(&backup.cfg.join("t.db"))?.unread_roots(second.version)?;
        assert_eq!(
            unread
                .iter()
                .map(|root| root.path.clone())
                .collect::<Vec<_>>(),
            vec![backup.configured_file.clone()]
        );

        Ok(())
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn symlink_to_a_file_outside_the_root_is_not_read_or_stored() -> Result<()> {
        use std::os::unix::fs::symlink;

        let backup = FileBackup::new()?;
        let outside = backup.outside_file(b"outside the backup")?;
        let link = backup.src.join("link.txt");
        symlink(&outside, &link)?;

        let result = backup.run().await?;

        // The link is recorded as a link; only the two regular files are
        // scanned and stored.
        assert_eq!(result.scanned_files, 2);
        assert!(result.stored_packs > 0);
        assert_eq!(result.stored_packs, backup.recorded_packs()?.len());
        assert_eq!(result.skipped_entries, 0);
        assert!(!result.skipped_files_log.exists());
        assert_eq!(backup.links(result.version)?, vec![(link, outside.clone())]);
        assert_eq!(
            backup.restored_paths(result.version)?,
            vec![backup.configured_file.clone(), backup.src.join("a.txt")]
        );
        assert!(!backup.is_stored(b"outside the backup")?);

        Ok(())
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn symlink_to_a_directory_is_not_descended_into() -> Result<()> {
        use std::os::unix::fs::symlink;

        let backup = FileBackup::new()?;
        let outside = backup.outside_file(b"outside the backup")?;
        let outside_dir = outside
            .parent()
            .ok_or_else(|| anyhow!("outside file has no parent"))?;
        // One link leaves the backed-up directory, the other loops back into it.
        let leaves = backup.src.join("outside-dir");
        let loops = backup.src.join("loop");
        symlink(outside_dir, &leaves)?;
        symlink(&backup.src, &loops)?;

        let result = backup.run().await?;

        assert_eq!(result.scanned_files, 2);
        assert_eq!(result.skipped_entries, 0);
        assert_eq!(
            backup.links(result.version)?,
            vec![
                (loops, backup.src.clone()),
                (leaves, outside_dir.to_path_buf()),
            ]
        );
        assert_eq!(
            backup.restored_paths(result.version)?,
            vec![backup.configured_file.clone(), backup.src.join("a.txt")]
        );
        assert!(!backup.is_stored(b"outside the backup")?);

        Ok(())
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn file_replaced_by_a_symlink_becomes_a_link() -> Result<()> {
        use std::os::unix::fs::symlink;

        let backup = FileBackup::new()?;
        let first = backup.run().await?;

        // Both the directory file and the configured file become symlinks, and a
        // third file is deleted outright: each link ends its file and is
        // recorded as a link, and the deleted file ends.
        let outside = backup.outside_file(b"outside the backup")?;
        fs::write(backup.src.join("b.txt"), b"second")?;
        let second = backup.run().await?;
        for path in [&backup.src.join("a.txt"), &backup.configured_file] {
            fs::remove_file(path)?;
            symlink(&outside, path)?;
        }
        fs::remove_file(backup.src.join("b.txt"))?;
        let third = backup.run().await?;

        assert_eq!(third.scanned_files, 0);
        assert_eq!(third.skipped_entries, 0);
        assert_eq!(backup.restored_paths(third.version)?, Vec::<PathBuf>::new());
        let mut links = vec![
            (backup.configured_file.clone(), outside.clone()),
            (backup.src.join("a.txt"), outside.clone()),
        ];
        links.sort();
        assert_eq!(backup.links(third.version)?, links);
        assert!(!backup.is_stored(b"outside the backup")?);

        // Earlier versions keep what they recorded.
        assert_eq!(
            backup.restored_paths(first.version)?,
            vec![backup.configured_file.clone(), backup.src.join("a.txt")]
        );
        assert_eq!(
            backup.restored_paths(second.version)?,
            vec![
                backup.configured_file.clone(),
                backup.src.join("a.txt"),
                backup.src.join("b.txt")
            ]
        );

        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn walk_reports_links_and_reads_no_ignore_file_but_its_own() -> Result<()> {
        use std::os::unix::fs::symlink;

        let tmp = TempRoot::new()?;
        let root = tmp.path().join("root");
        fs::create_dir_all(root.join("sub"))?;
        fs::write(root.join("f.txt"), b"f")?;
        fs::write(root.join("sub").join("g.txt"), b"g")?;
        fs::write(root.join("hidden-by-backupignore.txt"), b"h")?;
        symlink(root.join("f.txt"), root.join("link-to-file"))?;
        symlink(root.join("sub"), root.join("link-to-dir"))?;
        symlink(tmp.path().join("nowhere"), root.join("dangling"))?;
        symlink(root.join("f.txt"), root.join("ignored-link"))?;
        // `.ignore` belongs to other tools and must not hide anything.
        fs::write(root.join(".ignore"), "f.txt\n")?;
        fs::write(
            root.join(".backupignore"),
            "hidden-by-backupignore.txt\nignored-link\n",
        )?;

        let mut files = Vec::new();
        let mut others = Vec::new();
        for walked in walk(
            &root,
            IgnoreRules::backupignore_only(),
            Mounts::default(),
            &|_| None,
            WalkExclusions::default(),
        ) {
            match walked {
                Walked::File(file) => files.push(file.path),
                Walked::Other(Listed { path, .. })
                | Walked::Directory {
                    held: Listed { path, .. },
                    ..
                } => {
                    others.push(path);
                }
                Walked::Mount { .. }
                | Walked::Within { .. }
                | Walked::Skipped { .. }
                | Walked::CacheExcluded(_)
                | Walked::DestinationExcluded(_)
                | Walked::CacheTagWarning(_) => {}
                Walked::Unread { path, reason, .. } => {
                    return Err(anyhow!(
                        "{} was not read: {}",
                        escaped_path(&path),
                        reason.recorded(&path)
                    ));
                }
            }
        }
        files.sort();
        others.sort();

        assert_eq!(
            files,
            vec![
                root.join(".backupignore"),
                root.join(".ignore"),
                root.join("f.txt"),
                root.join("sub").join("g.txt"),
            ]
        );
        // The directory walked, its directories and its links (not followed).
        assert_eq!(
            others,
            vec![
                root.clone(),
                root.join("dangling"),
                root.join("link-to-dir"),
                root.join("link-to-file"),
                root.join("sub"),
            ]
        );

        // Without ignore rules `.ignore` is still only a file.
        let all = relative_walked_files(&root, IgnoreRules::none())?;
        assert!(all.contains(&PathBuf::from("f.txt")));
        assert!(all.contains(&PathBuf::from("hidden-by-backupignore.txt")));

        Ok(())
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn source_directory_must_be_a_canonical_directory() -> Result<()> {
        use std::os::unix::fs::symlink;

        let tmp = TempRoot::new()?;
        let real = tmp.path().join("real");
        fs::create_dir(&real)?;
        fs::write(real.join("f.txt"), b"f")?;
        let link = tmp.path().join("link");
        symlink(&real, &link)?;
        let link_to_file = tmp.path().join("link-to-file");
        symlink(real.join("f.txt"), &link_to_file)?;
        let log = tmp.path().join("skipped.log");
        let naming_key: Arc<SealKeys> = crate::utils::hash::test_keys()?;

        let rejected = [
            (link, "now resolves to"),
            (link_to_file, "now resolves to"),
            (real.join("f.txt"), "Source is not a directory"),
            (tmp.path().join("absent"), "Directory does not exist"),
            // Relative: whatever it names depends on the working directory.
            (PathBuf::from("."), "now resolves to"),
        ];
        let mut tasks = ScanTasks::new();
        for (directory, expected) in rejected {
            let error = queue(
                &mut tasks,
                std::slice::from_ref(&directory),
                &[],
                IgnoreRules::none(),
                &log,
                &naming_key,
            )
            .await
            .err()
            .ok_or_else(|| anyhow!("{} was scanned", directory.display()))?;
            assert!(
                error.to_string().contains(expected),
                "{}: {error}",
                directory.display()
            );
        }
        // Nothing was scanned or reported for any of them.
        assert!(!log.exists());

        let queued = queue(
            &mut tasks,
            std::slice::from_ref(&real),
            &[],
            IgnoreRules::none(),
            &log,
            &naming_key,
        )
        .await?;
        assert_eq!(queued.queued_files, 1);
        collect_scan_results(&mut tasks, 0, Vec::new()).await?;

        Ok(())
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn configured_file_behind_a_symlinked_directory_is_not_read() -> Result<()> {
        use std::os::unix::fs::symlink;

        let backup = FileBackup::new()?;
        let first = backup.run().await?;

        // The directory that held the configured file is replaced by a link to
        // another one, holding a file of the same name.
        let outside = backup.outside_file(b"outside the backup")?;
        let outside_dir = outside
            .parent()
            .ok_or_else(|| anyhow!("outside file has no parent"))?;
        fs::rename(&outside, outside_dir.join("only.txt"))?;
        let parent = backup
            .configured_file
            .parent()
            .ok_or_else(|| anyhow!("configured file has no parent"))?;
        fs::remove_dir_all(parent)?;
        symlink(outside_dir, parent)?;
        fs::remove_file(backup.src.join("a.txt"))?;
        let second = backup.run().await?;

        assert_eq!(second.scanned_files, 0);
        assert_eq!(second.skipped_entries, 1);
        assert_eq!(
            fs::read_to_string(&second.skipped_files_log)?,
            format!(
                "Configured file is reached through a symlink, add it again with `edit -f`: {}\n",
                backup.configured_file.display()
            )
        );
        // Nothing is read through the link.
        // What could not be read is carried; a.txt, gone from a directory
        // that was listed in full, is not.
        let mut expected = backup.restored_paths(first.version)?;
        expected.retain(|path| *path != backup.src.join("a.txt"));
        assert_eq!(backup.restored_paths(second.version)?, expected);
        let unread = SqliteCatalog::open(&backup.cfg.join("t.db"))?.unread_roots(second.version)?;
        assert_eq!(
            unread
                .iter()
                .map(|root| root.path.clone())
                .collect::<Vec<_>>(),
            vec![backup.configured_file.clone()]
        );
        assert!(!backup.is_stored(b"outside the backup")?);

        Ok(())
    }

    /// A name of raw bytes. Only Linux file systems take one that is not UTF-8.
    #[cfg(target_os = "linux")]
    fn raw_name(bytes: &[u8]) -> &std::ffi::OsStr {
        use std::os::unix::ffi::OsStrExt;

        std::ffi::OsStr::from_bytes(bytes)
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn names_that_are_not_utf8_are_backed_up_under_their_own_bytes() -> Result<()> {
        use std::os::unix::fs::symlink;

        let backup = FileBackup::new()?;
        // Two names that differ only in an invalid byte, the valid name that a
        // lossy conversion would have given both, and a directory.
        let first = backup.src.join(raw_name(b"a\xFE"));
        let second = backup.src.join(raw_name(b"a\xFF"));
        let literal = backup.src.join("a\u{FFFD}");
        let directory = backup.src.join(raw_name(b"d\xFF"));
        let inner = directory.join("sub").join("inner.txt");
        fs::write(&first, b"first invalid name")?;
        fs::write(&second, b"second invalid name")?;
        fs::write(&literal, b"a real replacement character")?;
        fs::create_dir_all(directory.join("sub"))?;
        fs::write(&inner, b"below an invalid name")?;
        let link = backup.src.join(raw_name(b"l\xFF"));
        symlink(&first, &link)?;

        let result = backup.run().await?;

        assert_eq!(result.scanned_files, 6);
        assert!(result.stored_packs > 0);
        assert_eq!(result.stored_packs, backup.recorded_packs()?.len());
        // The link is recorded under its own bytes, with the bytes it holds.
        assert_eq!(result.skipped_entries, 0);
        assert_eq!(
            backup.links(result.version)?,
            vec![(link.clone(), first.clone())]
        );
        let mut expected = vec![
            backup.configured_file.clone(),
            backup.src.join("a.txt"),
            first.clone(),
            second.clone(),
            literal.clone(),
            inner.clone(),
        ];
        expected.sort();
        assert_eq!(backup.restored_paths(result.version)?, expected);
        for contents in [
            b"first invalid name".as_slice(),
            b"second invalid name",
            b"a real replacement character",
            b"below an invalid name",
        ] {
            assert!(backup.is_stored(contents)?);
        }

        // One is modified, one deleted, and the directory is renamed.
        fs::write(&first, b"first invalid name, changed")?;
        fs::remove_file(&second)?;
        fs::remove_file(&link)?;
        let renamed = backup.src.join(raw_name(b"d\xFE"));
        fs::rename(&directory, &renamed)?;
        let next = backup.run().await?;

        assert_eq!(next.skipped_entries, 0);
        let mut expected_next = vec![
            backup.configured_file.clone(),
            backup.src.join("a.txt"),
            first,
            literal,
            renamed.join("sub").join("inner.txt"),
        ];
        expected_next.sort();
        assert_eq!(backup.restored_paths(next.version)?, expected_next);
        assert_eq!(backup.restored_paths(result.version)?, expected);
        assert!(backup.is_stored(b"first invalid name, changed")?);

        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn unreadable_directories_are_logged_with_their_own_bytes() -> Result<()> {
        use std::os::unix::fs::PermissionsExt;

        let backup = FileBackup::new()?;
        let names: [&[u8]; 2] = [b"bad\t\xFE", b"bad\t\xFF"];
        for name in names {
            let directory = backup.src.join(raw_name(name));
            fs::create_dir(&directory)?;
            fs::set_permissions(&directory, fs::Permissions::from_mode(0o000))?;
        }
        // Permissions do not stop a privileged user: nothing to test then.
        let readable = fs::read_dir(backup.src.join(raw_name(b"bad\t\xFE"))).is_ok();

        let result = backup.run().await;

        for name in names {
            let directory = backup.src.join(raw_name(name));
            fs::set_permissions(&directory, fs::Permissions::from_mode(0o755))?;
        }
        let result = result?;
        if readable {
            return Ok(());
        }

        assert_eq!(result.skipped_entries, 2);
        let logged = fs::read_to_string(&result.skipped_files_log)?;
        let mut lines: Vec<&str> = logged.lines().collect();
        lines.sort_unstable();
        let src = backup.src.display();
        assert_eq!(
            lines,
            vec![
                format!("Walk error: {src}/bad\\x09\\xFE: Permission denied (os error 13)"),
                format!("Walk error: {src}/bad\\x09\\xFF: Permission denied (os error 13)"),
            ]
        );

        Ok(())
    }

    #[tokio::test]
    async fn vanished_entries_are_carried_without_making_status_unhealthy() -> Result<()> {
        use std::os::unix::fs::PermissionsExt;

        let backup = FileBackup::new()?;
        let file = backup.src.join("vanished-file");
        let directory = backup.src.join("vanished-directory");
        let locked = backup.src.join("locked");
        fs::create_dir(&locked)?;
        fs::write(locked.join("kept"), b"unreadable directory's file")?;
        fs::create_dir(&directory)?;
        fs::write(directory.join("kept"), b"vanished directory's file")?;
        fs::write(&file, b"vanished file")?;
        let first = backup.run().await?;
        let original = backup.restored_paths(first.version)?;

        for denied in [false, true] {
            if denied && rustix::process::geteuid().is_root() {
                break;
            }
            if denied {
                fs::create_dir(&directory)?;
                fs::write(directory.join("kept"), b"vanished directory's file")?;
                fs::write(&file, b"vanished file")?;
                fs::set_permissions(&locked, fs::Permissions::from_mode(0o000))?;
            }
            let (vanish_file, vanish_dir) = (file.clone(), directory.clone());
            let before_entry = Box::new(move |path: &Path| {
                if path == vanish_file {
                    assert!(fs::remove_file(path).is_ok());
                }
                if path == vanish_dir {
                    assert!(fs::remove_dir_all(path).is_ok());
                }
            });
            let next = crate::engine::walk::BEFORE_ENTRY
                .scope(before_entry, backup.run())
                .await;
            if denied {
                fs::set_permissions(&locked, fs::Permissions::from_mode(0o700))?;
            }
            let next = next?;
            let expected: Vec<_> = denied.then(|| locked.clone()).into_iter().collect();
            let count = 2 + expected.len();
            assert_eq!(next.unread.len(), count);
            assert_eq!(
                next.history.context("missing history")?.files_unread,
                i64::try_from(count)?
            );
            assert_eq!(next.skipped_entries, count);
            assert_eq!(backup.restored_paths(next.version)?, original);
            let log = fs::read_to_string(&next.skipped_files_log)?;
            assert!(log.contains(&escaped_path(&file)));
            assert!(log.contains(&format!("Walk error: {}", escaped_path(&directory))));

            let roots = backup.catalog()?.unread_roots(next.version)?;
            for path in [&directory, &file] {
                assert!(roots.iter().any(|root| {
                    &root.path == path
                        && (path != &directory || root.subtree)
                        && root.reason == crate::engine::walk::VANISHED_REASON
                }));
            }
            let status = crate::engine::status::status(
                &backup.cfg,
                "t",
                jiff::Timestamp::now().as_second(),
                None,
                None,
            )?;
            assert_eq!(status.ok(), !denied, "{:?}", status.reasons);
            assert_eq!(status.catalog.unreadable.other.as_slice(), &expected);
            assert_eq!(status.catalog.unreadable.vanished.len(), 2);
            let json: serde_json::Value = serde_json::from_str(&status.json()?)?;
            assert_eq!(
                json.get("unreadable_paths")
                    .and_then(|paths| paths.get("count"))
                    .and_then(serde_json::Value::as_u64),
                Some(u64::try_from(count)?)
            );
            let mut printed = Vec::new();
            status.write_text(&mut printed)?;
            assert!(String::from_utf8(printed)?.lines().any(|line| {
                line.starts_with("Unread paths:") && line.ends_with(&count.to_string())
            }));
            assert_eq!(status.reasons.len(), expected.len());
        }
        Ok(())
    }

    /// A directory that cannot be listed keeps what it had, below it too,
    /// and a file that cannot be read keeps its content on record; a file
    /// gone from a directory that was listed in full ends. Once they can be
    /// read again, what is gone from them ends as well.
    #[cfg(unix)]
    #[tokio::test]
    async fn what_cannot_be_read_is_carried_and_only_what_is_gone_ends() -> Result<()> {
        use std::os::unix::fs::PermissionsExt;

        let backup = FileBackup::new()?;
        let closed = backup.src.join("closed");
        fs::create_dir_all(closed.join("deep"))?;
        fs::write(closed.join("deep/kept.txt"), b"kept below")?;
        fs::write(closed.join("gone-later.txt"), b"gone later")?;
        let locked = backup.src.join("locked.txt");
        fs::write(&locked, b"first content")?;
        fs::write(backup.src.join("gone.txt"), b"gone now")?;
        let first = backup.run().await?;

        fs::remove_file(backup.src.join("gone.txt"))?;
        fs::write(&locked, b"second content")?;
        let mode = |path: &Path, mode| fs::set_permissions(path, fs::Permissions::from_mode(mode));
        mode(&closed, 0o000)?;
        mode(&locked, 0o000)?;
        // Permissions do not stop a privileged user: nothing to test then.
        let readable = fs::read_dir(&closed).is_ok();
        let second = backup.run().await;
        mode(&closed, 0o755)?;
        mode(&locked, 0o644)?;
        let second = second?;
        if readable {
            return Ok(());
        }

        let mut expected = backup.restored_paths(first.version)?;
        expected.retain(|path| *path != backup.src.join("gone.txt"));
        assert_eq!(backup.restored_paths(second.version)?, expected);
        let catalog = SqliteCatalog::open(&backup.cfg.join("t.db"))?;
        let unread: Vec<(PathBuf, bool)> = catalog
            .unread_roots(second.version)?
            .into_iter()
            .map(|root| (root.path, root.subtree))
            .collect();
        assert_eq!(
            unread,
            vec![(closed.clone(), true), (locked.clone(), false)]
        );
        // The content on record, not the one it could not be read with.
        let content = |version| -> Result<Option<ContentId>> {
            Ok(catalog
                .restore_entries(version)?
                .into_iter()
                .find(|entry| entry.path == locked)
                .map(|entry| entry.hash))
        };
        assert_eq!(content(second.version)?, content(first.version)?);

        fs::remove_file(closed.join("gone-later.txt"))?;
        let third = backup.run().await?;
        assert_eq!(third.skipped_entries, 0);
        assert_eq!(catalog.unread_roots(third.version)?, Vec::new());
        let paths = backup.restored_paths(third.version)?;
        assert!(!paths.contains(&closed.join("gone-later.txt")));
        assert!(paths.contains(&closed.join("deep/kept.txt")));
        assert_ne!(content(third.version)?, content(first.version)?);

        Ok(())
    }

    /// Rules that cannot be read, or do not parse, leave out what they
    /// leave out without a word from the walk: what is below them is
    /// carried, never ended.
    #[cfg(unix)]
    #[tokio::test]
    async fn what_unread_rules_may_leave_out_is_carried() -> Result<()> {
        use std::os::unix::fs::PermissionsExt;

        let backup = FileBackup::new()?;
        let sub = backup.src.join("sub");
        let bad = backup.src.join("bad");
        fs::create_dir_all(&sub)?;
        fs::create_dir_all(&bad)?;
        fs::write(backup.src.join(".backupignore"), "retained\n")?;
        fs::write(sub.join(".backupignore"), "!retained\n")?;
        fs::write(sub.join("retained"), b"kept by its own rule")?;
        fs::write(bad.join(".backupignore"), "!retained\n")?;
        fs::write(bad.join("retained"), b"kept by a rule that breaks")?;
        let first = backup.run().await?;
        let paths = backup.restored_paths(first.version)?;
        assert!(paths.contains(&sub.join("retained")));
        assert!(paths.contains(&bad.join("retained")));

        let rules = sub.join(".backupignore");
        fs::set_permissions(&rules, fs::Permissions::from_mode(0o000))?;
        fs::write(bad.join(".backupignore"), "[z-a]\n!retained\n")?;
        let unreadable = fs::read(&rules).is_err();
        let second = backup.run().await;
        fs::set_permissions(&rules, fs::Permissions::from_mode(0o644))?;
        let second = second?;

        let paths = backup.restored_paths(second.version)?;
        assert!(paths.contains(&bad.join("retained")));
        let unread: Vec<PathBuf> = SqliteCatalog::open(&backup.cfg.join("t.db"))?
            .unread_roots(second.version)?
            .into_iter()
            .map(|root| root.path)
            .collect();
        if unreadable {
            assert!(paths.contains(&sub.join("retained")));
            assert_eq!(unread, vec![bad.clone(), sub.clone()]);
        } else {
            assert_eq!(unread, vec![bad.clone()]);
        }

        Ok(())
    }

    /// A directory that a volume was mounted on, and that nothing is
    /// mounted on now, is not taken for empty: what was below it is carried,
    /// and so is the mount point, until it is let go.
    #[tokio::test]
    async fn an_unmounted_volume_is_carried_until_it_is_let_go() -> Result<()> {
        let backup = FileBackup::new()?;
        let mount = backup.src.join("mnt");
        fs::create_dir(&mount)?;
        fs::write(mount.join("on-the-volume"), b"on the volume")?;
        let first = backup.run().await?;
        // As if a volume had been mounted there when the version was made.
        let db = rusqlite::Connection::open(backup.cfg.join("t.db"))?;
        db.execute(
            "INSERT INTO MountPoints (version_id, path, dev, ino) VALUES (?1, ?2, 7, 0)",
            rusqlite::params![first.version, mount.as_os_str().as_encoded_bytes()],
        )?;
        drop(db);
        fs::remove_file(mount.join("on-the-volume"))?;
        let tag = mount.join("CACHEDIR.TAG");
        fs::write(&tag, b"Signature: 8a477f597d28d172789f06886806bc55")?;
        let catalog = SqliteCatalog::open(&backup.cfg.join("t.db"))?;

        let mut request = backup.request(None)?;
        request.ignore_rules.exclude_caches = true;
        let second = run(request).await?;
        assert_eq!(second.excluded_caches, 0);
        assert_eq!(
            backup.restored_paths(second.version)?,
            backup.restored_paths(first.version)?
        );
        let unread = catalog.unread_roots(second.version)?;
        assert_eq!(
            unread
                .iter()
                .map(|root| (root.path.clone(), root.subtree))
                .collect::<Vec<_>>(),
            vec![(mount.clone(), true)]
        );
        assert!(
            unread
                .iter()
                .all(|root| root.reason.contains("--accept-unmounted"))
        );
        assert_eq!(catalog.mount_points()?.get(&mount), Some(&(7, 0)));

        let mut request = backup.request(None)?;
        request.accept_unmounted = vec![mount.clone()];
        request.ignore_rules.exclude_caches = true;
        let third = run(request).await?;
        assert_eq!(third.skipped_entries, 0);
        assert_eq!(
            third.excluded_cache_paths.as_slice(),
            std::slice::from_ref(&mount)
        );
        let restored = backup.restored_paths(third.version)?;
        assert!(restored.contains(&tag));
        assert!(!restored.contains(&mount.join("on-the-volume")));
        assert_eq!(catalog.mount_points()?.get(&mount), None);

        Ok(())
    }

    /// A mount point gone with its volume, or replaced by a file, keeps
    /// what was below it too; a directory that was mounted on itself, and is
    /// the same directory now, is walked as it is; and a path that is no
    /// mount point on record cannot be let go.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_mount_point_that_went_with_its_volume_is_carried() -> Result<()> {
        use std::os::unix::fs::MetadataExt;

        let backup = FileBackup::new()?;
        let (gone, replaced, itself) = (
            backup.src.join("gone"),
            backup.src.join("replaced"),
            backup.src.join("itself"),
        );
        for directory in [&gone, &replaced, &itself] {
            fs::create_dir(directory)?;
            fs::write(directory.join("on-it"), b"on it")?;
        }
        let first = backup.run().await?;
        let db = rusqlite::Connection::open(backup.cfg.join("t.db"))?;
        let itself_stat = fs::metadata(&itself)?;
        for (path, dev, ino) in [
            (&gone, 7_u64, 2_u64),
            (&replaced, 7, 2),
            (&itself, itself_stat.dev(), itself_stat.ino()),
        ] {
            db.execute(
                "INSERT INTO MountPoints (version_id, path, dev, ino) VALUES (?1, ?2, ?3, ?4)",
                rusqlite::params![
                    first.version,
                    path.as_os_str().as_encoded_bytes(),
                    i64::from_ne_bytes(dev.to_ne_bytes()),
                    i64::from_ne_bytes(ino.to_ne_bytes())
                ],
            )?;
        }
        drop(db);
        fs::remove_dir_all(&gone)?;
        fs::remove_dir_all(&replaced)?;
        fs::write(&replaced, b"a file now")?;
        fs::remove_file(itself.join("on-it"))?;

        let second = backup.run().await?;
        let paths = backup.restored_paths(second.version)?;
        assert!(paths.contains(&gone.join("on-it")));
        assert!(paths.contains(&replaced.join("on-it")));
        assert!(!paths.contains(&replaced));
        assert!(!paths.contains(&itself.join("on-it")));
        let catalog = SqliteCatalog::open(&backup.cfg.join("t.db"))?;
        let unread: Vec<PathBuf> = catalog
            .unread_roots(second.version)?
            .into_iter()
            .map(|root| root.path)
            .collect();
        assert_eq!(unread, vec![gone.clone(), replaced.clone()]);

        // A path with no mount point at or below it lets nothing go, and is
        // told; the source lets both go.
        let mut request = backup.request(None)?;
        request.accept_unmounted = vec![backup.src.join("elsewhere")];
        let third = run(request).await?;
        assert!(fs::read_to_string(&third.skipped_files_log)?.contains("No mount point"));
        assert_eq!(catalog.unread_roots(third.version)?.len(), 2);
        let mut request = backup.request(None)?;
        request.accept_unmounted = vec![backup.src.clone()];
        let fourth = run(request).await?;
        assert_eq!(fourth.skipped_entries, 0);
        assert!(
            !backup
                .restored_paths(fourth.version)?
                .contains(&gone.join("on-it"))
        );

        Ok(())
    }

    /// Record `path` as a mount point of `version`, of a volume that is not
    /// the directory there now.
    fn record_mount_point(backup: &FileBackup, version: i64, path: &Path) -> Result<()> {
        rusqlite::Connection::open(backup.cfg.join("t.db"))?.execute(
            "INSERT INTO MountPoints (version_id, path, dev, ino) VALUES (?1, ?2, 7, 2)",
            rusqlite::params![version, path.as_os_str().as_encoded_bytes()],
        )?;
        Ok(())
    }

    fn mark_publication_recovered(backup: &FileBackup, version: i64) -> Result<()> {
        let changed = rusqlite::Connection::open(backup.cfg.join("t.db"))?.execute(
            "INSERT OR REPLACE INTO Config(name,value) VALUES ('recovered_version',CAST(?1 AS TEXT))",
            [version],
        )?;
        assert_eq!(changed, 1);
        Ok(())
    }

    #[tokio::test]
    async fn a_nested_walk_with_files_keeps_the_parent_from_looking_empty_after_recovery()
    -> Result<()> {
        let backup = FileBackup::new()?;
        let nested = backup.src.join("nested");
        let mount = backup.src.join("mount");
        let kept = nested.join("readable");
        let carried = mount.join("on-the-volume");
        fs::create_dir(&nested)?;
        fs::create_dir(&mount)?;
        fs::write(&kept, b"a file the nested source finds")?;
        fs::write(&carried, b"a file on a missing volume")?;
        let catalog = backup.catalog()?;
        catalog.set_directories(&[backup.src.clone(), nested])?;
        catalog.set_files(&[])?;
        let before = backup.run().await?;
        record_mount_point(&backup, before.version, &mount)?;
        mark_publication_recovered(&backup, before.version)?;
        fs::remove_dir_all(&mount)?;
        fs::remove_file(backup.src.join("a.txt"))?;

        let after = backup.run().await?;
        assert_eq!(after.scanned_files, 1);
        assert_eq!(backup.restored_paths(after.version)?, [carried, kept]);
        let [warning] = after.warnings.as_slice() else {
            anyhow::bail!(
                "expected one missing-mount warning, got {:?}",
                after.warnings
            );
        };
        assert!(warning.contains(&escaped_path(&mount)));
        assert!(!catalog.before_first_recovered_version()?);
        Ok(())
    }

    #[tokio::test]
    async fn a_missing_mount_at_a_nested_source_is_carried_by_its_own_walk() -> Result<()> {
        let backup = FileBackup::new()?;
        let way = backup.src.join("way");
        let nested = way.join("nested");
        let carried = nested.join("on-the-volume");
        fs::create_dir_all(&nested)?;
        fs::write(&carried, b"a file on a missing volume")?;
        let catalog = backup.catalog()?;
        catalog.set_directories(&[backup.src.clone(), nested.clone()])?;
        let before = backup.run().await?;
        record_mount_point(&backup, before.version, &nested)?;
        fs::remove_dir_all(&way)?;

        let after = backup.run().await?;
        let unread: Vec<_> = catalog
            .unread_roots(after.version)?
            .into_iter()
            .map(|root| root.path)
            .collect();
        assert_eq!(unread, [nested]);
        assert!(backup.restored_paths(after.version)?.contains(&carried));
        Ok(())
    }

    #[tokio::test]
    async fn a_namespace_identity_does_not_excuse_a_missing_mount_at_another_path() -> Result<()> {
        use std::os::unix::fs::MetadataExt as _;

        let backup = FileBackup::new()?;
        let before = backup.run().await?;
        mark_publication_recovered(&backup, before.version)?;
        let namespace = crate::engine::testing::namespace_dir(&backup.dest)?;
        let stat = fs::metadata(namespace)?;
        rusqlite::Connection::open(backup.cfg.join("t.db"))?.execute(
            "INSERT INTO MountPoints (version_id, path, dev, ino) VALUES (?1, ?2, ?3, ?4)",
            rusqlite::params![
                before.version,
                backup.src.as_os_str().as_encoded_bytes(),
                i64::from_ne_bytes(stat.dev().to_ne_bytes()),
                i64::from_ne_bytes(stat.ino().to_ne_bytes()),
            ],
        )?;

        let Err(error) = backup.run().await else {
            anyhow::bail!("the run accepted a missing mount after recovery");
        };
        assert!(format!("{error:#}").contains(&format!(
            "recorded mount {} is not mounted or cannot be checked",
            escaped_path(&backup.src)
        )));
        assert_eq!(backup.catalog()?.latest_version()?, Some(before.version));
        Ok(())
    }

    /// The way to a mount point that is gone keeps what was below it from
    /// where the way ends, until a directory above it lets it go; a source
    /// and a configured file on a volume mounted above them that is gone are
    /// carried whole.
    #[cfg(unix)]
    #[tokio::test]
    async fn what_was_on_a_volume_above_or_below_the_way_is_carried() -> Result<()> {
        let backup = FileBackup::new()?;
        let way = backup.src.join("a");
        let mount = way.join("b/vol");
        fs::create_dir_all(&mount)?;
        fs::write(mount.join("f"), b"on the volume")?;
        let first = backup.run().await?;
        record_mount_point(&backup, first.version, &mount)?;
        fs::remove_dir_all(&way)?;

        let second = backup.run().await?;
        assert!(
            backup
                .restored_paths(second.version)?
                .contains(&mount.join("f"))
        );
        let catalog = SqliteCatalog::open(&backup.cfg.join("t.db"))?;
        let unread: Vec<PathBuf> = catalog
            .unread_roots(second.version)?
            .into_iter()
            .map(|root| root.path)
            .collect();
        assert_eq!(unread, vec![way.clone()]);

        let mut request = backup.request(None)?;
        request.accept_unmounted = vec![way.clone()];
        let third = run(request).await?;
        assert!(
            !backup
                .restored_paths(third.version)?
                .contains(&mount.join("f"))
        );
        assert_eq!(third.skipped_entries, 0);

        // A volume above both the source and the configured file is gone,
        // and directories of their names are left: nothing on it ends.
        let above = backup.tmp.path().to_path_buf();
        record_mount_point(&backup, third.version, &above)?;
        fs::remove_file(backup.src.join("a.txt"))?;
        fs::remove_file(&backup.configured_file)?;
        let fourth = backup.run().await?;
        let paths = backup.restored_paths(fourth.version)?;
        assert!(paths.contains(&backup.src.join("a.txt")));
        assert!(paths.contains(&backup.configured_file));
        let mut unread: Vec<PathBuf> = catalog
            .unread_roots(fourth.version)?
            .into_iter()
            .map(|root| root.path)
            .collect();
        unread.sort();
        let mut expected = vec![backup.src.clone(), backup.configured_file.clone()];
        expected.sort();
        assert_eq!(unread, expected);
        assert!(catalog.mount_points()?.contains_key(&above));

        // Two volumes, one in the other, both gone: both stay on record.
        record_mount_point(&backup, fourth.version, &backup.src)?;
        let fifth = backup.run().await?;
        let mounts = catalog.mount_points()?;
        assert!(mounts.contains_key(&above) && mounts.contains_key(&backup.src));
        assert!(
            backup
                .restored_paths(fifth.version)?
                .contains(&backup.src.join("a.txt"))
        );

        // Let go, with the source no longer there: what was on it ends, and
        // the run goes on.
        fs::remove_dir_all(&backup.src)?;
        let mut request = backup.request(None)?;
        request.accept_unmounted = vec![above.clone()];
        let sixth = run(request).await?;
        assert!(
            !backup
                .restored_paths(sixth.version)?
                .contains(&backup.src.join("a.txt"))
        );
        assert!(
            fs::read_to_string(&sixth.skipped_files_log)?.contains("Gone with the volume"),
            "the log says why"
        );
        Ok(())
    }

    /// A mount point that nothing is mounted on keeps the attributes it was
    /// recorded with, not those of the directory left in its place; and one
    /// let go is not carried by what could not be read above it.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_carried_mount_point_keeps_its_entry_and_one_let_go_goes() -> Result<()> {
        use std::os::unix::fs::PermissionsExt;

        let backup = FileBackup::new()?;
        let held = backup.src.join("held");
        let closed = backup.src.join("closed");
        let below = closed.join("vol");
        fs::create_dir(&held)?;
        fs::create_dir_all(&below)?;
        fs::set_permissions(&held, fs::Permissions::from_mode(0o700))?;
        let first = backup.run().await?;
        record_mount_point(&backup, first.version, &held)?;
        record_mount_point(&backup, first.version, &below)?;
        fs::set_permissions(&held, fs::Permissions::from_mode(0o755))?;
        fs::set_permissions(&closed, fs::Permissions::from_mode(0o000))?;

        let mut request = backup.request(None)?;
        request.accept_unmounted = vec![below.clone()];
        let second = run(request).await;
        fs::set_permissions(&closed, fs::Permissions::from_mode(0o755))?;
        let second = second?;
        let catalog = SqliteCatalog::open(&backup.cfg.join("t.db"))?;
        let mode = catalog
            .other_entries(second.version)?
            .into_iter()
            .find(|entry| entry.path == held)
            .map(|entry| entry.attributes.mode);
        assert_eq!(mode, Some(0o700));
        let mounts = catalog.mount_points()?;
        assert!(mounts.contains_key(&held));
        assert!(!mounts.contains_key(&below), "{mounts:?}");
        Ok(())
    }

    /// A source on a volume let go ends only when the volume is not mounted
    /// and the source is not there: one that cannot be looked at, or on a
    /// volume that is mounted, does not.
    #[cfg(unix)]
    #[tokio::test]
    async fn only_a_source_gone_with_its_volume_is_let_go() -> Result<()> {
        use std::os::unix::fs::PermissionsExt;

        let tmp = TempRoot::new()?;
        let vol = tmp.path().join("vol");
        fs::create_dir_all(vol.join("locked/data"))?;
        // Each on record with a root that is not the directory there now.
        let mounts = |accepted: &Path| Mounts {
            before: [(accepted.to_path_buf(), (7, 2))].into_iter().collect(),
            accepted: [accepted.to_path_buf()].into_iter().collect(),
            ..Mounts::default()
        };
        assert!(gone_with_its_volume(&mounts(&vol), &vol.join("missing")).await);
        assert!(!gone_with_its_volume(&mounts(&vol), &vol.join("locked/data")).await);
        assert!(!gone_with_its_volume(&mounts(Path::new("/")), &vol.join("missing")).await);
        fs::set_permissions(vol.join("locked"), fs::Permissions::from_mode(0o000))?;
        let locked = gone_with_its_volume(&mounts(&vol), &vol.join("locked/data")).await;
        fs::set_permissions(vol.join("locked"), fs::Permissions::from_mode(0o755))?;
        // Root reads through a directory it cannot list: then it is there.
        assert!(!locked);
        Ok(())
    }

    /// A configured file is read through directories that can be gone
    /// through and not listed; one whose directory was put elsewhere, a link
    /// to another left in its place, is carried, not taken for deleted.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_configured_file_is_looked_at_the_way_its_path_reads() -> Result<()> {
        use std::os::unix::fs::PermissionsExt;

        let backup = FileBackup::new()?;
        let extra = backup
            .configured_file
            .parent()
            .ok_or_else(|| anyhow!("no directory"))?
            .to_path_buf();
        fs::write(&backup.configured_file, b"changed")?;
        fs::set_permissions(&extra, fs::Permissions::from_mode(0o311))?;
        let first = backup.run().await;
        fs::set_permissions(&extra, fs::Permissions::from_mode(0o755))?;
        let first = first?;
        let catalog = SqliteCatalog::open(&backup.cfg.join("t.db"))?;
        assert_eq!(catalog.unread_roots(first.version)?, Vec::new());
        assert!(
            backup
                .restored_paths(first.version)?
                .contains(&backup.configured_file)
        );

        let empty = backup.tmp.path().join("empty");
        fs::create_dir(&empty)?;
        fs::rename(&extra, backup.tmp.path().join("moved"))?;
        std::os::unix::fs::symlink(&empty, &extra)?;
        let second = backup.run().await?;
        assert!(
            backup
                .restored_paths(second.version)?
                .contains(&backup.configured_file)
        );
        let unread: Vec<PathBuf> = catalog
            .unread_roots(second.version)?
            .into_iter()
            .map(|root| root.path)
            .collect();
        assert_eq!(unread, vec![backup.configured_file.clone()]);
        Ok(())
    }

    /// A mount point above what a run could not read stays on record, even
    /// when the run did not find it again: what may be on it is not told.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_mount_point_above_what_was_not_read_stays_on_record() -> Result<()> {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};

        let backup = FileBackup::new()?;
        let first = backup.run().await?;
        let above = backup.tmp.path().to_path_buf();
        let stat = fs::metadata(&above)?;
        rusqlite::Connection::open(backup.cfg.join("t.db"))?.execute(
            "INSERT INTO MountPoints (version_id, path, dev, ino) VALUES (?1, ?2, ?3, ?4)",
            rusqlite::params![
                first.version,
                above.as_os_str().as_encoded_bytes(),
                i64::from_ne_bytes(stat.dev().to_ne_bytes()),
                i64::from_ne_bytes(stat.ino().to_ne_bytes())
            ],
        )?;
        fs::set_permissions(&backup.src, fs::Permissions::from_mode(0o000))?;
        let second = backup.run().await;
        fs::set_permissions(&backup.src, fs::Permissions::from_mode(0o755))?;
        let second = second?;
        let catalog = SqliteCatalog::open(&backup.cfg.join("t.db"))?;
        assert_ne!(catalog.unread_roots(second.version)?, Vec::new());
        assert!(catalog.mount_points()?.contains_key(&above));
        Ok(())
    }

    #[tokio::test]
    async fn refused_catalog_keeps_the_previous_skipped_log() -> Result<()> {
        let backup = FileBackup::new()?;
        let log = backup.cfg.join("t-skipped_files.log");
        fs::write(&log, "from the last run\n")?;
        // The catalog is replaced by a database that is not one.
        let db_file = backup.cfg.join("t.db");
        fs::remove_file(&db_file)?;
        for suffix in ["-wal", "-shm"] {
            let side_file = backup.cfg.join(format!("t.db{suffix}"));
            if side_file.exists() {
                fs::remove_file(side_file)?;
            }
        }
        fs::write(&db_file, b"")?;

        let error = backup
            .run()
            .await
            .err()
            .ok_or_else(|| anyhow!("ran on a database that is not a catalog"))?;

        assert!(
            error.to_string().contains("Not a backup catalog"),
            "{error}"
        );
        assert_eq!(fs::read_to_string(&log)?, "from the last run\n");
        assert_eq!(fs::read(&db_file)?, b"");

        Ok(())
    }

    /// A skipped-files log that is there from before with mode 0644 is given
    /// mode 0600 before the run writes a path into it; a link, a directory
    /// or a pipe at its name is refused, nothing is written through the
    /// link, and the run records no version.
    #[tokio::test]
    async fn an_existing_skipped_log_is_made_private_or_refused() -> Result<()> {
        use std::os::unix::fs::PermissionsExt;
        let backup = FileBackup::new()?;
        let first = backup.run().await?;
        let log = backup.cfg.join("t-skipped_files.log");
        fs::write(&log, "from before\n")?;
        fs::set_permissions(&log, fs::Permissions::from_mode(0o644))?;
        fs::remove_file(&backup.configured_file)?;
        let second = backup.run().await?;
        assert_eq!(second.skipped_files_log, log);
        assert_eq!(fs::metadata(&log)?.permissions().mode() & 0o777, 0o600);
        assert_eq!(
            fs::read_to_string(&log)?,
            format!(
                "Missing configured file: {}\n",
                backup.configured_file.display()
            )
        );

        let elsewhere = backup.cfg.join("elsewhere");
        fs::write(&elsewhere, "")?;
        fs::set_permissions(&elsewhere, fs::Permissions::from_mode(0o644))?;
        fs::remove_file(&log)?;
        std::os::unix::fs::symlink(&elsewhere, &log)?;
        let refused = backup.run().await.err().context("ran through a link")?;
        assert!(format!("{refused:#}").contains("is a link"), "{refused:#}");
        assert_eq!(fs::read(&elsewhere)?, b"");
        assert_eq!(
            fs::metadata(&elsewhere)?.permissions().mode() & 0o777,
            0o644
        );

        fs::remove_file(&log)?;
        fs::create_dir(&log)?;
        let refused = backup.run().await.err().context("ran with a directory")?;
        assert!(
            format!("{refused:#}").contains("is not a regular file"),
            "{refused:#}"
        );
        // A pipe that someone reads opens for writing: what it is is told
        // by the open descriptor.
        fs::remove_dir(&log)?;
        let made = std::process::Command::new("mkfifo").arg(&log).status()?;
        anyhow::ensure!(made.success(), "mkfifo failed");
        let reader = {
            use std::os::unix::fs::OpenOptionsExt;
            fs::OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NONBLOCK)
                .open(&log)?
        };
        let refused = backup.run().await.err().context("ran with a pipe")?;
        drop(reader);
        assert!(
            format!("{refused:#}").contains("is not a regular file"),
            "{refused:#}"
        );
        let catalog = SqliteCatalog::open(&backup.cfg.join("t.db"))?;
        assert_eq!(catalog.latest_version()?, Some(second.version));
        assert!(second.version > first.version);
        Ok(())
    }

    /// An existing log is taken when it is the catalog owner's, run by that
    /// owner or by root, or the own log of a user who is not root; root's
    /// own log beside the catalog of another user is refused with words of
    /// its own, and any other user's log is refused.
    #[test]
    fn who_takes_an_existing_skipped_log() {
        let (root, owner, other) = (0, 1000, 2000);
        for (euid, log, catalog) in [
            (owner, owner, owner),
            (root, owner, owner),
            (root, root, root),
            (owner, owner, other),
        ] {
            assert_eq!(takes_existing_log(euid, log, catalog), Ok(()));
        }
        let refused = takes_existing_log(root, root, owner);
        assert!(
            refused.is_err_and(|why| why.contains("belongs to root")),
            "{refused:?}"
        );
        for (euid, log, catalog) in [
            (owner, root, owner),
            (owner, other, owner),
            (root, other, owner),
            (other, owner, owner),
        ] {
            assert_eq!(
                takes_existing_log(euid, log, catalog),
                Err("belongs to another user"),
                "{euid} {log} {catalog}"
            );
        }
    }

    /// A log that is not there is made 0600 for the user who runs (the
    /// catalog's owner here); one of that user's that is there with mode
    /// 0644 is given 0600 through the descriptor, its owner and what it
    /// holds left as they are (a run empties it afterwards). Giving a made
    /// log to another catalog owner, and refusing root's own log beside it,
    /// need root and are told by `who_takes_an_existing_skipped_log`.
    #[test]
    fn a_skipped_log_is_made_or_kept_private_for_its_owner() -> Result<()> {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let tmp = TempRoot::new()?;
        let catalog = tmp.path().join("t.db");
        fs::write(&catalog, b"")?;
        let euid = rustix::process::geteuid().as_raw();
        let made = tmp.path().join("made.log");
        drop(private_log(&made, &catalog)?);
        let seen = fs::metadata(&made)?;
        assert_eq!(
            (seen.mode() & 0o777, seen.uid(), seen.len()),
            (0o600, euid, 0)
        );

        let kept = tmp.path().join("kept.log");
        fs::write(&kept, "from before\n")?;
        fs::set_permissions(&kept, fs::Permissions::from_mode(0o644))?;
        drop(private_log(&kept, &catalog)?);
        let seen = fs::metadata(&kept)?;
        assert_eq!((seen.mode() & 0o777, seen.uid()), (0o600, euid));
        assert_eq!(fs::read_to_string(&kept)?, "from before\n");
        Ok(())
    }

    #[tokio::test]
    async fn skipped_log_keeps_one_line_per_entry() -> Result<()> {
        let tmp = TempRoot::new()?;
        let log = tmp.path().join("skipped.log");

        log_skipped_entry(Some(&log), "Symlink not followed: /a/two\nlines\r").await?;
        log_skipped_entry(Some(&log), "Symlink not followed: /a/b").await?;

        assert_eq!(
            fs::read_to_string(&log)?,
            "Symlink not followed: /a/two\\nlines\\r\nSymlink not followed: /a/b\n"
        );

        Ok(())
    }

    #[tokio::test]
    async fn a_deleted_configured_file_ends_beside_one_that_cannot_be_read() -> Result<()> {
        let backup = FileBackup::new()?;
        let first = backup.run().await?;

        // A second configured path that cannot be backed up (a directory) is an
        // unknown, which covers itself alone.
        SqliteCatalog::open(&backup.cfg.join("t.db"))?
            .set_files(&[backup.configured_file.clone(), backup.dest.clone()])?;
        fs::remove_file(&backup.configured_file)?;
        let second = backup.run().await?;

        assert_eq!(second.scanned_files, 1);
        assert_eq!(second.skipped_entries, 2);
        assert_eq!(
            fs::read_to_string(&second.skipped_files_log)?,
            format!(
                "Missing configured file: {}\nNot a regular file: {}\n",
                backup.configured_file.display(),
                backup.dest.display()
            )
        );
        // The deleted file was told absent: it ends, whatever else could
        // not be read.
        let mut expected = backup.restored_paths(first.version)?;
        expected.retain(|path| *path != backup.configured_file);
        assert_eq!(backup.restored_paths(second.version)?, expected);

        Ok(())
    }

    #[tokio::test]
    async fn only_outermost_sources_inherit_ignore_files_above_them() -> Result<()> {
        use crate::engine::edit::edit;

        let backup = FileBackup::new()?;
        let home = backup.src.join("h");
        let parent = home.join("p");
        let nested = parent.join("n");
        fs::create_dir_all(parent.join("target"))?;
        fs::write(home.join(".backupignore"), "*.log\nsecret\n")?;
        fs::write(home.join(".gitignore"), "target\n")?;
        for name in ["keep", "private.log", "secret", "target/build"] {
            fs::write(parent.join(name), b"source file")?;
        }
        let catalog = backup.catalog()?;
        catalog.set_directories(std::slice::from_ref(&parent))?;
        catalog.set_files(&[])?;

        let normal = backup.run().await?;
        assert_eq!(
            backup.restored_paths(normal.version)?,
            [parent.join("keep"), parent.join("target/build")]
        );
        let mut git = backup.request(None)?;
        git.ignore_rules.gitignore = true;
        let git = run(git).await?;
        assert_eq!(backup.restored_paths(git.version)?, [parent.join("keep")]);

        fs::create_dir(&nested)?;
        fs::write(nested.join("keep"), b"nested file")?;
        fs::write(nested.join("secret"), b"retained only as a nested source")?;
        let mut request = source_edit_request(&backup);
        request.add_directories.push(nested.clone());
        edit(request)?;
        let overlap = backup.run().await?;
        assert_eq!(
            backup.restored_paths(overlap.version)?,
            [
                parent.join("keep"),
                nested.join("keep"),
                nested.join("secret"),
                parent.join("target/build"),
            ]
        );

        let mut request = source_edit_request(&backup);
        request.remove_directories.push(parent);
        edit(request)?;
        let outermost = backup.run().await?;
        assert_eq!(
            backup.restored_paths(outermost.version)?,
            [nested.join("keep")]
        );
        assert_eq!(outermost.changes.deleted, 3);
        Ok(())
    }

    #[tokio::test]
    async fn a_missing_or_replaced_nested_source_stops_the_run() -> Result<()> {
        let backup = FileBackup::new()?;
        let nested = backup.src.join("nested");
        fs::create_dir(&nested)?;
        fs::write(nested.join("file"), b"nested file")?;
        let catalog = backup.catalog()?;
        catalog.set_directories(&[backup.src.clone(), nested.clone()])?;
        let before = backup.run().await?;

        fs::remove_dir_all(&nested)?;
        for expected in ["Directory does not exist", "Source is not a directory"] {
            let Err(error) = backup.run().await else {
                anyhow::bail!("the run accepted an invalid source directory");
            };
            let reason = format!("{error:#}");
            assert!(reason.contains(&format!("{expected}: {}", escaped_path(&nested))));
            assert_eq!(catalog.latest_version()?, Some(before.version));
            if !nested.try_exists()? {
                fs::write(&nested, b"a file in place of the directory")?;
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn a_configured_file_replaces_a_nested_source_under_an_unread_parent() -> Result<()> {
        use crate::engine::edit::edit;
        use std::os::unix::fs::PermissionsExt as _;

        let backup = FileBackup::new()?;
        let nested = backup.src.join("nested");
        let child = nested.join("old-child");
        fs::create_dir(&nested)?;
        fs::write(&child, b"old child")?;
        let mut request = source_edit_request(&backup);
        request.add_directories.push(nested.clone());
        edit(request)?;
        let before = backup.run().await?;
        let catalog = backup.catalog()?;
        catalog.check()?;
        assert!(backup.restored_paths(before.version)?.contains(&child));

        let mut request = source_edit_request(&backup);
        request.remove_directories.push(nested.clone());
        edit(request)?;
        fs::remove_dir_all(&nested)?;
        fs::write(&nested, b"new file at the old source root")?;
        let mut request = source_edit_request(&backup);
        request.add_files.push(nested.clone());
        edit(request)?;

        fs::set_permissions(&backup.src, fs::Permissions::from_mode(0o311))?;
        let rules = backup.src.join(BACKUP_IGNORE_FILE);
        // A privileged test can still list the directory. Broken rules give
        // it the same unread subtree while the configured file stays readable.
        if fs::read_dir(&backup.src).is_ok() {
            fs::write(rules, b"[z-a]\n")?;
        }
        let after = backup.run().await;
        fs::set_permissions(&backup.src, fs::Permissions::from_mode(0o755))?;
        let after = after?;
        catalog.check()?;
        assert!(
            catalog
                .unread_roots(after.version)?
                .iter()
                .any(|root| { root.path == backup.src && root.subtree })
        );
        let kept = backup.restored_paths(after.version)?;
        assert!(kept.contains(&nested));
        assert!(!kept.contains(&child));
        assert!(
            catalog
                .other_entries(after.version)?
                .iter()
                .all(|entry| entry.path != nested)
        );
        Ok(())
    }

    #[tokio::test]
    async fn accepted_scans_of_changing_small_trees_always_pass_the_catalog_check() -> Result<()> {
        use rand::{RngExt as _, SeedableRng as _, rngs::StdRng};
        use std::os::unix::fs::symlink;

        for seed in [17, 81, 293] {
            let mut random = StdRng::seed_from_u64(seed);
            let backup = FileBackup::new()?;
            let catalog = backup.catalog()?;
            let pivot = backup.src.join("pivot");
            let mount = backup.src.join("mount");
            let rules = backup.src.join(BACKUP_IGNORE_FILE);
            fs::create_dir(&pivot)?;
            fs::create_dir(&mount)?;
            fs::write(pivot.join("old"), b"nested source")?;
            fs::write(mount.join("old"), b"mounted file")?;
            let mut branches = Vec::new();
            for index in 0..random.random_range(2..5) {
                branches.push(backup.src.join(format!("branch-{index}")));
            }
            for step in 0..7 {
                let mut directories = vec![backup.src.clone()];
                let mut files = vec![backup.configured_file.clone()];
                if step == 0 {
                    directories.push(pivot.clone());
                } else {
                    files.push(pivot.clone());
                }
                if step == 1 {
                    fs::remove_dir_all(&pivot)?;
                    fs::write(&pivot, b"replacement")?;
                    fs::remove_dir_all(&mount)?;
                }
                fs::write(&rules, if step == 1 { "[z-a]\n" } else { "" })?;

                for branch in &branches {
                    if let Ok(metadata) = fs::symlink_metadata(branch) {
                        if metadata.is_dir() {
                            fs::remove_dir_all(branch)?;
                        } else {
                            fs::remove_file(branch)?;
                        }
                    }
                    match random.random_range(0..5) {
                        0 => {}
                        1 => fs::write(branch, random.random::<[u8; 8]>())?,
                        2 => symlink("missing-target", branch)?,
                        kind => {
                            let deep = branch.join("deep");
                            fs::create_dir_all(&deep)?;
                            fs::write(deep.join("file"), random.random::<[u8; 8]>())?;
                            if kind == 4 {
                                fs::write(branch.join(BACKUP_IGNORE_FILE), b"[z-a]\n")?;
                            }
                            if random.random() {
                                directories.push(branch.clone());
                            }
                            if random.random() {
                                directories.push(deep.clone());
                            }
                            if random.random() {
                                files.push(deep.join("file"));
                            }
                            continue;
                        }
                    }
                    if random.random() {
                        files.push(branch.clone());
                    }
                }
                catalog.set_directories(&directories)?;
                catalog.set_files(&files)?;
                let mut request = backup.request(None)?;
                if step == 3 {
                    request.accept_unmounted.push(mount.clone());
                }
                let result = run(request)
                    .await
                    .with_context(|| format!("seed {seed}, step {step}"))?;
                catalog
                    .check()
                    .with_context(|| format!("seed {seed}, step {step}"))?;
                if step == 0 {
                    record_mount_point(&backup, result.version, &mount)?;
                }
                if step == 2 {
                    assert!(
                        catalog
                            .unread_roots(result.version)?
                            .iter()
                            .any(|root| root.path == mount)
                    );
                }
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn a_stored_exclude_pattern_stops_run_before_recording_a_version() -> Result<()> {
        let backup = FileBackup::new()?;
        let first = backup.run().await?;
        let catalog = backup.catalog()?;
        let db = rusqlite::Connection::open(catalog.db_path())?;
        db.execute(
            "INSERT INTO Excludes (pattern) VALUES (?1)",
            [b"*.log".as_slice()],
        )?;
        let error = backup.run().await.err().context("uninterpreted exclude")?;
        assert!(
            format!("{error:#}").contains("cannot interpret the catalog's stored exclude patterns")
        );
        assert_eq!(catalog.latest_version()?, Some(first.version));
        Ok(())
    }

    #[tokio::test]
    async fn overlapping_sources_keep_their_files_when_the_parent_is_added_or_removed() -> Result<()>
    {
        use crate::engine::{edit::edit, show};

        let backup = FileBackup::new()?;
        let parent = &backup.src;
        let nested = parent.join("nested");
        let file = parent.join("a.txt");
        let kept_link = nested.join("keep.log");
        let ignored = nested.join("discard.log");
        let tag = parent.join("CACHEDIR.TAG");
        fs::create_dir(&nested)?;
        fs::hard_link(&file, &kept_link)?;
        fs::write(&ignored, b"ignored inside the nested source")?;
        fs::write(nested.join(".backupignore"), "*.log\n!keep.log\n")?;
        fs::write(parent.join(".backupignore"), "/a.txt\n/nested/\n")?;
        fs::write(&tag, b"Signature: 8a477f597d28d172789f06886806bc55")?;
        let catalog = backup.catalog()?;
        catalog.set_directories(std::slice::from_ref(&nested))?;
        catalog.set_files(std::slice::from_ref(&file))?;
        let first = backup.run().await?;
        let entries = catalog.restore_entries(first.version)?;
        assert_eq!(entries.len(), 3);
        let link = entries
            .iter()
            .find(|entry| entry.path == file)
            .context("missing file")?;
        assert!(link.link_group.is_some());
        assert_eq!(
            entries
                .iter()
                .find(|entry| entry.path == kept_link)
                .context("missing link")?
                .link_group,
            link.link_group
        );

        let mut request = source_edit_request(&backup);
        request.add_directories.push(parent.clone());
        edit(request)?;
        let (shown, _) = show::named(&backup.cfg, "t")?;
        assert_eq!(shown.directories, [parent.clone(), nested.clone()]);
        assert_eq!(shown.files, [file]);

        let second = backup.run().await?;
        let mut cached = backup.request(None)?;
        cached.ignore_rules.exclude_caches = true;
        let cached = run(cached).await?;
        assert_eq!(cached.excluded_caches, 1);
        assert_eq!(cached.scanned_files, entries.len() + 1);

        let mut unfiltered = backup.request(None)?;
        unfiltered.ignore_rules = IgnoreRules::none();
        let unfiltered = run(unfiltered).await?;
        assert!(
            backup
                .restored_paths(unfiltered.version)?
                .contains(&ignored)
        );
        for result in [&second, &cached, &unfiltered] {
            let current = catalog.restore_entries(result.version)?;
            assert_eq!(result.scanned_files, current.len());
            assert!(entries.iter().all(|entry| current.contains(entry)));
        }
        assert_eq!(second.changes.deleted, 0);
        assert!(!backup.restored_paths(second.version)?.contains(&ignored));

        let mut request = source_edit_request(&backup);
        request.remove_directories.push(parent.clone());
        edit(request)?;
        let last = backup.run().await?;
        assert_eq!(last.changes.new, 0);
        assert_eq!(catalog.restore_entries(last.version)?, entries);
        Ok(())
    }

    fn source_edit_request(backup: &FileBackup) -> crate::engine::edit::EditBackupRequest {
        crate::engine::edit::EditBackupRequest {
            name: "t".into(),
            config_dir: backup.cfg.clone(),
            add_directories: Vec::new(),
            add_files: Vec::new(),
            add_destinations: Vec::new(),
            remove_directories: Vec::new(),
            remove_files: Vec::new(),
            remove_destinations: Vec::new(),
            remove_destination_ids: Vec::new(),
            size_limits: Vec::new(),
            version_edits: Vec::new(),
            retention: Vec::new(),
            ask_phrase: None,
        }
    }

    #[tokio::test]
    async fn a_symlinked_destination_excludes_only_this_backups_namespace() -> Result<()> {
        use crate::engine::edit::edit;

        let backup = FileBackup::new()?;
        let catalog = backup.catalog()?;
        let archive = backup.src.join("nested/archive");
        let namespace = archive.join(Namespace::format1(&catalog.backup_id()?).as_str());
        let old_pack = namespace.join("packs/old-pack");
        let ordinary = archive.join("ordinary");
        let other = archive
            .join(Namespace::format1(&crate::format1::sign::BackupId::parse(&[7; 32])?).as_str())
            .join("ordinary");
        fs::create_dir_all(old_pack.parent().context("missing pack directory")?)?;
        fs::create_dir_all(other.parent().context("missing other directory")?)?;
        fs::write(&old_pack, b"previously scanned pack")?;
        fs::write(&ordinary, b"a file beside the backup")?;
        fs::write(&other, b"a file of another backup")?;
        let before = backup.run().await?;
        assert!(backup.restored_paths(before.version)?.contains(&old_pack));
        // A mount recorded inside the old archival tree must not carry it.
        rusqlite::Connection::open(backup.cfg.join("t.db"))?.execute(
            "INSERT INTO MountPoints (version_id, path, dev, ino) VALUES (?1, ?2, 7, 0)",
            rusqlite::params![before.version, namespace.as_os_str().as_encoded_bytes()],
        )?;

        let alias = backup.tmp.path().join("archive-link");
        std::os::unix::fs::symlink(&archive, &alias)?;
        let mut editing = source_edit_request(&backup);
        editing
            .add_destinations
            .push(alias.to_str().context("destination is not text")?.into());
        editing.add_directories.push(backup.src.join("nested"));
        editing.add_files.push(old_pack.clone());
        let updated = edit(editing)?;
        let [warning] = updated.warnings.as_slice() else {
            anyhow::bail!("expected a destination warning, got {:?}", updated.warnings);
        };
        assert_eq!(
            warning,
            &format!(
                "Destination {} is inside a source directory. Its directory for this backup \
                 is excluded from the scan. A copy on the same disk cannot survive the \
                 loss of that disk.",
                escaped_path(&alias)
            )
        );

        let mut preview = backup.request(None)?;
        preview.dry_run = true;
        let preview = run(preview).await?;
        assert_eq!(preview.excluded_destination_dirs, 1);
        assert_eq!(preview.skipped_entries, 0);

        let after = backup.run().await?;
        assert_eq!(after.excluded_destination_dirs, 1);
        assert_eq!(after.skipped_entries, 0);
        assert_eq!(after.mount_warnings, Vec::<String>::new());
        assert_eq!(after.changes.deleted, 1);
        assert_eq!(
            catalog.unread_roots(after.version)?,
            Vec::<UnreadRoot>::new()
        );
        let paths = backup.restored_paths(after.version)?;
        assert!(paths.contains(&ordinary) && paths.contains(&other));
        assert!(paths.iter().all(|path| !path.starts_with(&namespace)));
        assert!(
            catalog
                .other_entries(after.version)?
                .iter()
                .all(|entry| !entry.path.starts_with(&namespace))
        );
        assert!(backup.restored_paths(before.version)?.contains(&old_pack));
        let repeated = backup.run().await?;
        assert_eq!(repeated.stored_packs, 0);
        assert_eq!(backup.restored_paths(repeated.version)?, paths);
        Ok(())
    }

    #[tokio::test]
    async fn an_absent_disk_does_not_hide_ordinary_files_on_its_mount_point() -> Result<()> {
        let backup = FileBackup::new()?;
        let archive = backup.src.join("archive");
        backup.set_destinations(&[&backup.dest, &archive])?;
        let before = backup.run().await?;
        let namespace = crate::engine::testing::namespace_dir(&archive)?;
        fs::rename(&namespace, backup.tmp.path().join("absent-namespace"))?;
        let ordinary = archive.join("ordinary");
        fs::write(&ordinary, b"on the underlying directory")?;

        let mut request = backup.request(None)?;
        request.allow_absent = true;
        let after = run(request).await?;
        assert!(matches!(
            after.destinations.get(1).map(|dest| &dest.outcome),
            Some(DestinationOutcome::Absent { .. })
        ));
        assert_eq!(after.excluded_destination_dirs, 0);
        assert_eq!(after.skipped_entries, 0);
        assert_eq!(after.mount_warnings, Vec::<String>::new());
        assert!(!backup.restored_paths(before.version)?.contains(&ordinary));
        assert!(backup.restored_paths(after.version)?.contains(&ordinary));
        Ok(())
    }

    #[tokio::test]
    async fn the_scan_excludes_the_namespace_admitted_after_its_configured_path_changes()
    -> Result<()> {
        let backup = FileBackup::new()?;
        let old = crate::engine::testing::namespace_dir(&backup.dest)?;
        let other_base = backup.src.join("other-disk");
        let other = other_base.join(old.file_name().context("namespace name")?);
        fs::create_dir_all(&other)?;
        fs::copy(old.join("destination"), other.join("destination"))?;
        fs::write(other_base.join("ordinary"), b"ordinary file")?;
        fs::write(other.join("in-the-namespace"), b"archival data")?;

        // The scan has looked up the configured path by the time the new disk appears.
        let base = backup.dest.clone();
        let unmounted = backup.tmp.path().join("old-disk");
        let switch_disk = move || {
            fs::rename(&base, &unmounted)?;
            std::os::unix::fs::symlink(&other_base, &base)?;
            Ok(())
        };
        let after = BEFORE_TARGET_ADMISSION
            .scope(Box::new(switch_disk), backup.run())
            .await?;
        assert_eq!(after.excluded_destination_dirs, 1);
        assert_eq!(after.skipped_entries, 0);
        assert!(matches!(after.destinations.as_slice(), [site] if site.sealed));
        let paths = backup.restored_paths(after.version)?;
        assert!(paths.contains(&backup.src.join("other-disk/ordinary")));
        assert!(paths.iter().all(|path| !path.starts_with(&other)));
        Ok(())
    }

    #[test]
    fn linked_reads_keep_content_without_retaining_fork_descriptors() -> Result<()> {
        use crate::utils::attributes::{encoding::test_snapshot, resource};

        let tmp = TempRoot::new()?;
        let outside = tmp.path().join("outside");
        fs::create_dir(&outside)?;
        let mut linked = LinkedReads::default();
        let mut last = None;
        let value = vec![5; 65_537];
        for name in 0..32 {
            let path = tmp.path().join(name.to_string());
            fs::write(&path, b"")?;
            fs::hard_link(&path, outside.join(name.to_string()))?;
            let mut file = ScannedFile::of(&path, ContentId::Empty);
            file.observed = Observed::of(&fs::metadata(&path)?);
            file.racy = false;
            let mut attrs = test_snapshot(b"user.note", b"inline");
            attrs.indirect.insert(
                resource::NAME.to_vec(),
                resource::Staged::capture(
                    tempfile::tempfile_in(tmp.path())?,
                    value.as_slice(),
                    value.len() as u64,
                )?,
            );
            linked.remember(&file, Some(&attrs));
            // The other name has not been visited. Dropping this snapshot
            // must close its scratch descriptor even while the identity is cached.
            assert!(
                !attrs
                    .indirect
                    .get(resource::NAME)
                    .context("Scratch fork")?
                    .is_shared()
            );
            last = Some(file.observed);
        }
        assert_eq!(linked.0.len(), 32);
        let (id, _, attrs) = linked
            .content_of(&last.context("Last linked file")?)
            .context("Missing cached content identity")?;
        assert_eq!(id, ContentId::Empty);
        assert!(attrs.is_none());
        Ok(())
    }

    #[tokio::test]
    async fn an_oversized_walk_path_is_logged_without_carrying_a_deleted_sibling() -> Result<()> {
        let (tmp, catalog) = test_catalog()?;
        let log = tmp.path().join("skipped");
        let parent = PathBuf::from(format!(
            "/{}",
            "a".repeat(crate::db::sqlite::MAX_PATH_BYTES - 7)
        ));
        let deleted = ScannedFile::of(parent.join("a"), ContentId::named("old"));
        record_test_contents(&catalog, std::slice::from_ref(&deleted))?;
        let record = |files: &[ScannedFile], unread: &[UnreadRoot], report_only: &[UnreadRoot]| {
            catalog.record_scan_files(
                &ScanRecord {
                    version: catalog.create_version()?,
                    scanned_files: files,
                    others: &[],
                    unread,
                    mounts: &[],
                    let_go: &[],
                    read_again: &[],
                    admitted: None,
                },
                None,
                &ScanFiles::of_slice(files)?,
                crate::db::sqlite::ScanCounts {
                    files: files.len(),
                    read: files.len(),
                    has_links: false,
                    report_only,
                },
                None,
                None,
            )
        };
        record(std::slice::from_ref(&deleted), &[], &[])?;

        let path = parent.join("too-long").join("child");
        let mut queued = QueuedScan::default();
        queued
            .walk_error(
                path.clone(),
                true,
                UnreadReason::Other("path exceeds the catalog byte limit".into()),
                Some(&log),
            )
            .await?;
        let unread: Vec<_> = queued
            .unread
            .into_iter()
            .map(ScanUnread::into_root)
            .collect();
        let reports = oversized_unread(queued.oversized_roots);
        record(&[], &unread, &reports)?;
        let latest = catalog
            .latest_version()?
            .context("Missing completed scan")?;
        assert_eq!(catalog.restore_entries(latest)?.len(), 0);
        assert_eq!(catalog.restore_entries(latest - 1)?.len(), 1);
        let [unread] = catalog
            .unread_roots(latest)?
            .try_into()
            .map_err(|_| anyhow!("expected one reported ancestor"))?;
        assert_eq!(unread.path, parent);
        assert!(unread.subtree);
        assert!(fs::read_to_string(log)?.contains(&escaped_path(&path)));
        assert_eq!(queued.oversized_paths.as_slice(), [path]);
        assert_eq!(queued.skipped_entries, 1);

        let failure = UnreadRoot {
            path: parent.clone(),
            subtree: false,
            reason: "the filesystem refused this path".to_owned(),
            reason_code: i64::from(libc::ENAMETOOLONG),
            kind: UnreadKind::Other,
        };
        record(&[], std::slice::from_ref(&failure), &reports)?;
        assert_eq!(catalog.unread_roots(latest + 1)?, [failure]);
        Ok(())
    }

    #[tokio::test]
    async fn a_symlink_target_over_the_byte_limit_is_unread_and_carried() -> Result<()> {
        use crate::db::sqlite::MAX_PATH_BYTES;

        let backup = FileBackup::new()?;
        let link = backup.src.join("link");
        std::os::unix::fs::symlink("original", &link)?;
        let target = PathBuf::from("a".repeat(MAX_PATH_BYTES));
        let run = |target: PathBuf| {
            pack_testing::HOOKS.scope(
                pack_testing::Hooks {
                    link_target: Some((link.clone(), target)),
                    ..pack_testing::Hooks::default()
                },
                backup.run(),
            )
        };
        let at_limit = run(target.clone()).await?;
        assert_eq!(
            backup.links(at_limit.version)?,
            [(link.clone(), target.clone())]
        );

        let neighbor = backup.src.join("neighbor");
        fs::write(&neighbor, b"new file")?;
        let oversized = run(PathBuf::from("a".repeat(MAX_PATH_BYTES + 1))).await?;
        let catalog = backup.catalog()?;
        let unread = catalog.unread_roots(oversized.version)?;
        assert!(matches!(unread.as_slice(), [root]
            if root.path == link && root.reason.contains("symlink target exceeds")));
        assert_eq!(backup.links(oversized.version)?, [(link, target)]);
        assert!(
            backup
                .restored_paths(oversized.version)?
                .contains(&neighbor)
        );
        catalog.check()?;
        Ok(())
    }

    #[tokio::test]
    async fn an_empty_link_target_is_unread_and_the_run_completes() -> Result<()> {
        use std::os::unix::fs::symlink;

        let backup = FileBackup::new()?;
        let link = backup.src.join("link");
        symlink("old-target", &link)?;
        backup.run().await?;

        let neighbor = backup.src.join("new-file");
        fs::write(&neighbor, b"read despite the bad link")?;
        let simulated = pack_testing::Hooks {
            link_target: Some((link.clone(), PathBuf::new())),
            ..pack_testing::Hooks::default()
        };
        let after = pack_testing::HOOKS.scope(simulated, backup.run()).await?;
        let catalog = backup.catalog()?;
        let check = |version| -> Result<()> {
            catalog.check()?;
            let unread = catalog.unread_roots(version)?;
            assert!(matches!(unread.as_slice(), [root]
                if root.path == link && root.reason.contains("symlink has an empty target")));
            assert_eq!(
                backup.links(version)?,
                [(link.clone(), PathBuf::from("old-target"))]
            );
            assert!(backup.restored_paths(version)?.contains(&neighbor));
            Ok(())
        };
        check(after.version)?;

        // Exercise the native call as well on filesystems that accept it.
        fs::remove_file(&link)?;
        if symlink("", &link).is_ok() {
            check(backup.run().await?.version)?;
        }
        Ok(())
    }

    #[tokio::test]
    async fn configured_files_are_queued_once_and_bypass_ignore_rules() -> Result<()> {
        let tmp = TempRoot::new()?;
        let src = tmp.path().join("src");
        fs::create_dir_all(&src)?;
        fs::write(src.join(".backupignore"), "ignored*.txt\n")?;
        fs::write(src.join("kept.txt"), b"kept")?;
        fs::write(src.join("ignored.txt"), b"ignored")?;
        // Ignored and not configured: must stay out.
        fs::write(src.join("ignored-too.txt"), b"ignored")?;
        let log = tmp.path().join("skipped.log");
        let absent = tmp.path().join("absent.txt");
        let below_a_file = src.join("kept.txt").join("child");
        // Never looked up, so it does not matter what the working directory holds.
        let relative = PathBuf::from("relative.txt");
        let naming_key: Arc<SealKeys> = crate::utils::hash::test_keys()?;

        // kept.txt is reached by the walk as well, ignored.txt is listed twice, src
        // is the directory walked (recorded as one), absent.txt was deleted from a
        // directory that still exists, and the last two cannot be scanned or
        // told to be deleted.
        let files = [
            src.join("kept.txt"),
            src.join("ignored.txt"),
            src.join("ignored.txt"),
            src.clone(),
            absent.clone(),
            below_a_file.clone(),
            relative.clone(),
        ];
        let mut tasks = ScanTasks::new();
        let queued = queue(
            &mut tasks,
            std::slice::from_ref(&src),
            &files,
            IgnoreRules::backupignore_only(),
            &log,
            &naming_key,
        )
        .await?;

        assert_eq!(queued.queued_files, 3);
        assert_eq!(queued.skipped_entries, 2);
        assert_eq!(queued.reported_entries, 1);
        assert_eq!(
            queued
                .others
                .iter()
                .map(|other| (other.path.clone(), other.special.clone()))
                .collect::<Vec<_>>(),
            vec![(src.clone(), Special::Directory)]
        );

        let scanned = collect_scan_results(&mut tasks, 0, Vec::new()).await?;
        let mut paths: Vec<PathBuf> = scanned
            .files
            .into_iter()
            .map(|file| file.file.path)
            .collect();
        paths.sort();
        assert_eq!(
            paths,
            vec![
                src.join(".backupignore"),
                src.join("ignored.txt"),
                src.join("kept.txt"),
            ]
        );

        let logged = fs::read_to_string(&log)?;
        let mut lines = logged.lines();
        assert_eq!(
            lines.next(),
            Some(format!("Missing configured file: {}", absent.display()).as_str())
        );
        // The operating system's wording follows the path.
        let unreadable = format!("Cannot read configured file {}: ", below_a_file.display());
        assert!(
            lines
                .next()
                .is_some_and(|line| line.starts_with(&unreadable))
        );
        assert_eq!(
            lines.next(),
            Some("Relative configured file skipped, add it again with `edit -f`: relative.txt")
        );
        assert_eq!(lines.next(), None);

        Ok(())
    }

    #[test]
    fn latest_version_only_returns_completed() -> Result<()> {
        let (_temp_dir, catalog) = test_catalog()?;

        // A created-but-not-recorded version (interrupted run) is not "latest".
        let version = catalog.create_version()?;
        assert_eq!(catalog.latest_version()?, None);

        // Recording the scan marks it complete.
        let files = [ScannedFile::of(
            PathBuf::from("/backup/a.txt"),
            ContentId::named("hash-a"),
        )];
        record_test_contents(&catalog, &files)?;
        catalog.record_scan(
            &ScanRecord {
                version,
                scanned_files: &files,
                others: &[],
                unread: &[],
                mounts: &[],
                let_go: &[],
                read_again: &[],
                admitted: None,
            },
            None,
        )?;
        assert_eq!(catalog.latest_version()?, Some(version));

        Ok(())
    }
}
