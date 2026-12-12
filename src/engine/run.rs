mod packs;
#[cfg(test)]
pub(super) use packs::testing as pack_testing;
pub(super) use packs::{RepairTarget, repair as repair_packs};

use crate::{
    db::sqlite::{
        CachedFiles, Carried, Destination, DestinationSeal, Layout, MountPoint, ScanRecord,
        ScannedEntry, ScannedFile, SqliteCatalog, UnreadRoot,
    },
    engine::{
        destination,
        lock::CatalogLock,
        publish::{Outlet, Publisher, Troubles, publish, resume},
        seal::{Sealed, Sealing, Source},
        walk::{
            Listed, MountIdentity, Mounts, Volume, Walked, listing, mount_identity, open_plainly,
            unmounted_above, unmounted_at, volume_gone, volume_of, walk,
        },
        wkey,
        write::{FreshKey, Place, Recorder, Wrote, propose, reconcile, write_blob},
    },
    storage::{
        BlobCopy, BlobId, Namespace, Store, read_blob,
        spool::{Scratch, Spooled},
    },
    utils::{
        format::escaped_path,
        hash::{BlobDigest, ContentId, Hashed, hash_observed, hash_observed_at, open_plain},
        stat::{Observed, Special, Unchecked},
        tag::CatalogKey,
    },
};
use anyhow::{Result, anyhow};
use futures::stream::{FuturesUnordered, StreamExt};
use rustix::io::Errno;
use std::{
    cmp,
    collections::{HashMap, HashSet},
    os::fd::{AsFd, BorrowedFd, OwnedFd},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, OnceLock, PoisonError,
        atomic::{AtomicBool, Ordering},
    },
};
use tokio::{
    fs::{OpenOptions, remove_file, write},
    io::{self, AsyncWriteExt},
    sync::Semaphore,
};
use tracing::{debug, instrument, warn};
use x25519_dalek::PublicKey;
use zeroize::Zeroizing;

/// Per-backup naming key shared across scan workers to key content identifiers.
pub type NamingKey = Arc<Zeroizing<[u8; 32]>>;

pub type ProgressCallback = Arc<dyn Fn(RunProgress) + Send + Sync>;

#[derive(Clone, Debug)]
pub enum RunProgress {
    FilesDiscovered(usize),
    FileFinished,
    /// Scanned content groups that needed no storage work.
    ContentGroupsExamined(usize),
    MetadataFilesWritten(usize),
    MetadataWriteStarted(usize),
    ProcessingFile {
        worker_id: usize,
        path: PathBuf,
    },
    WorkerFinished(usize),
    /// Start of the store phase, with the number of contents to process.
    StorePhaseStarted(usize),
}

pub use crate::engine::walk::IgnoreRules;

#[must_use]
pub fn scan_worker_count() -> usize {
    // Logical parallelism available to this process. `available_parallelism`
    // returns a `NonZeroUsize` (always ≥ 1) and respects the CPU affinity mask;
    // fall back to 1 if it can't be queried. Reserve 2 threads for the async
    // runtime and main thread, and cap the worker-id space at `u8::MAX`.
    let logical = std::thread::available_parallelism().map_or(1, std::num::NonZeroUsize::get);
    cmp::min(logical.saturating_sub(2).max(1), u8::MAX as usize)
}

pub struct RunBackupRequest {
    pub name: String,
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
    /// Where a blob that is too long for memory is kept while it is stored:
    /// the configuration directory when there is none.
    pub temp_dir: Option<PathBuf>,
    pub progress: Option<ProgressCallback>,
    pub naming_key: NamingKey,
    /// Authenticates the markers of the destinations (and the catalogs that
    /// are published there).
    pub catalog_key: Arc<CatalogKey>,
    /// The backup's lock, taken by the caller before anything else is done for
    /// the run (the command line takes it before it asks for the mnemonic). The
    /// run keeps it until its last write is done.
    pub lock: CatalogLock,
}

/// A share of the backup's lock. Whatever writes for a run owns one until it is
/// done, so the lock outlives the run for exactly as long as something of it
/// still writes.
type LockShare = Arc<CatalogLock>;

pub struct RunBackupResult {
    pub version: i64,
    pub scanned_files: usize,
    /// How many of them the scan read for their content: the others were
    /// found as the last scan saw them (see `--rehash`). Reads to seal a
    /// content for a destination are not counted.
    pub read_files: usize,
    /// How many of them changed while they were read: each is recorded as it
    /// was read, named in the skipped-files log, and read again next run.
    pub torn_files: usize,
    pub skipped_entries: usize,
    pub skipped_files_log: PathBuf,
    /// Number of content blobs written this run; one that went to several
    /// destinations counts once.
    pub stored_blobs: usize,
    /// Number of distinct packs created or copied at one or more destinations.
    pub stored_packs: usize,
    /// Number of usable destinations the objects were written to.
    pub destination_count: usize,
    /// What the run did at each configured destination, in the order they were
    /// added. Empty for a dry run.
    pub destinations: Vec<DestinationReport>,
}

/// What a run did at one destination.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DestinationReport {
    pub target: String,
    /// Objects written to it this run.
    pub stored: usize,
    /// Whether it holds every blob of the run's version.
    pub held: bool,
    /// Whether the run's version is sealed there: it holds every blob of the
    /// version and the catalog published there has the version, so the version
    /// can be recovered from this destination alone.
    pub sealed: bool,
    pub outcome: DestinationOutcome,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DestinationOutcome {
    /// The run wrote what it had to write there.
    Supplied,
    /// The destination is detached: a recovery gave its path to the disk it
    /// recovered from, and it is at no path until `edit` points it at one.
    Detached,
    /// The destination did not get everything; this is the first error. After
    /// a blob could not be written the run left the destination alone and went
    /// on with the others. A blob that could not be read from the destinations
    /// holding it is missing here alone: the run went on storing the rest.
    Failed(String),
}

/// A destination the run can write to.
struct Target {
    id: i64,
    name: String,
    store: Store,
    /// The identity in its marker.
    ident: Option<[u8; 16]>,
    /// The highest generation found there when it was admitted.
    seen: u64,
}

/// How the blob of one content id gets to the destinations that lack it.
enum Supply {
    /// The catalog has no key for the content: seal it from its source file.
    Seal,
    /// A key is recorded, but no destination holds a blob under it (the content
    /// was recorded while the backup had no destination, or every copy was
    /// lost). Seal it again: the run cannot open the recorded key to seal under
    /// it. The new key takes its place in the transaction that records the
    /// first copy made under it, and not at all if no copy is made.
    Reseal,
    /// Copy the blob from one of the targets (by index) that hold it. The
    /// copies are the same bytes, so the one recorded key opens all of them.
    Copy(Vec<usize>),
}

/// One blob to bring to the destinations that lack it.
struct Upload {
    hash: ContentId,
    /// The source files with this content, as scanned. To seal the blob, the
    /// first that still has the content is read.
    paths: Vec<PathBuf>,
    supply: Supply,
    /// The targets (by index) that lack the blob.
    to: Vec<usize>,
}

/// What became of one [`Upload`].
struct Supplied {
    hash: ContentId,
    /// The destinations (by id) the blob was written to. Each of these copies
    /// is on record, with the key of the blob, since it was written.
    copies: Vec<i64>,
    /// The source files that could not be read as they were scanned: they are
    /// left out of the version.
    skipped: Vec<PathBuf>,
}

/// What went wrong at the targets (by index).
#[derive(Default)]
struct Trouble {
    /// The first admission or write error of each failed target.
    failed: HashMap<usize, String>,
    /// The first confirmed pack loss at each target that has one. It takes
    /// precedence in the report so the repair command is visible.
    pack_reads: HashMap<usize, String>,
    /// For each target that works but did not get a blob, the first reason: no
    /// copy of the blob could be read. That is about the blob, so the target
    /// still gets the others.
    incomplete: HashMap<usize, String>,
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
    /// The scanned files that can be recorded: all but those whose content
    /// could not be read as scanned.
    storable: Vec<ScannedFile>,
    /// Number of distinct contents written to at least one destination.
    stored_blobs: usize,
    stored_packs: usize,
    /// The scanned files left out because they changed or could not be read
    /// when their content was to be stored: the next run reads them.
    read_again: Vec<PathBuf>,
}

/// What [`store_and_record`] did.
#[derive(Default)]
struct Recorded {
    stored_blobs: usize,
    stored_packs: usize,
    destination_count: usize,
    upload_skipped: usize,
    destinations: Vec<DestinationReport>,
}

type ScanTask = tokio::task::JoinHandle<Result<Result<Scanned, Unscanned>>>;

/// The tasks one phase of a run has started.
type Tasks<T> = FuturesUnordered<tokio::task::JoinHandle<T>>;

/// The hashing tasks of the scan: each returns the file it scanned, unless it
/// was skipped.
/// The tasks of the scan: each gives what it found of one file, or the file
/// when it could not be read.
type ScanTasks = Tasks<Result<Result<Scanned, Unscanned>>>;

/// A file a scan task did not take: its path, and whether what is there now
/// is a directory (what may be below it is not told either).
type Unscanned = (PathBuf, bool);

/// The tasks of the upload phase: each returns what became of one blob.
type UploadTasks = Tasks<Result<Supplied>>;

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

struct QueuedScan {
    queued_files: usize,
    /// The entries that are not regular files, recorded as they were found.
    others: Vec<ScannedEntry>,
    /// Entries that could not be read. Their state is unknown: what the
    /// version before had there is carried (`unread`).
    skipped_entries: usize,
    /// What could not be read, nor told absent.
    unread: Vec<UnreadRoot>,
    /// The mount points found, with the device mounted on each.
    mounts: Vec<MountPoint>,
    /// Entries that are reported in the skipped log although their state is known:
    /// configured files (`-f/--file`) that were deleted, and files of the
    /// configuration directory that are never stored. They do not stop the run from closing deleted files.
    reported_entries: usize,
}

impl QueuedScan {
    /// Count `path` as skipped, and what it had as carried.
    fn unread(&mut self, path: PathBuf, subtree: bool, reason: String) {
        self.skipped_entries += 1;
        self.unread.push(UnreadRoot {
            path,
            subtree,
            reason,
        });
    }
}

struct ScanResults {
    files: Vec<ScannedFile>,
    others: Vec<ScannedEntry>,
    skipped_entries: usize,
    /// What could not be read, nor told absent.
    unread: Vec<UnreadRoot>,
    /// The mount points found, with the device mounted on each.
    mounts: Vec<MountPoint>,
    /// How many of `files` were read for their content.
    read_files: usize,
    /// How many of `files` changed while they were read.
    torn_files: usize,
}

/// A file as the scan has it, and whether it was read for that.
struct Scanned {
    file: ScannedFile,
    read: bool,
}

/// Run a backup metadata scan.
///
/// The run works under the backup's lock, which the request brings, a dry run
/// included: it starts the skipped-files log anew like any other run. Everything
/// that writes for the run holds a share of the lock until it is done: the tasks
/// that hash and store, the thread that commits the metadata, and each step that
/// puts a blob in place or records its copy. The lock is therefore never free while something of this
/// run still writes to the catalog or puts a blob in place, whatever becomes of
/// the run itself: an error (the run also waits for its tasks before it returns
/// one), a caller that stops waiting for the result, or a runtime that is shut
/// down. The skipped-files log is a diagnostics file and is not part of this: a
/// write to it that was already handed to a thread when the run was abandoned
/// still goes through.
///
/// # Errors
/// Returns an error if the lock is not this backup's, if the configured backup
/// cannot be scanned or the metadata database cannot be updated.
#[instrument(skip(request))]
pub async fn run(mut request: RunBackupRequest) -> Result<RunBackupResult> {
    // Absolute from here on, as the lock is: the run works on the backup the lock
    // was taken for, wherever the working directory goes meanwhile.
    request.config_dir = std::path::absolute(&request.config_dir)?;
    request
        .lock
        .ensure_covers(&request.config_dir, &request.name)?;
    let lock: LockShare = Arc::new(request.lock);

    let skipped_files_log = request
        .config_dir
        .join(format!("{}-skipped_files.log", request.name));
    debug!("Skipped files log: {}", escaped_path(&skipped_files_log));

    let catalog = open_catalog(&request.config_dir, &request.name)?;
    let (let_go, nothing_to_let_go) = let_go(&catalog, &request.accept_unmounted)?;
    request.accept_unmounted = let_go;
    // A walk holds a descriptor for each level of the directory it is in.
    crate::engine::walk::raise_descriptor_limit();

    let scratch = scratch_of(
        request.temp_dir.as_ref(),
        &request.config_dir,
        request.dry_run,
    )?;
    // The key caches are left out of the sources. One that cannot be looked
    // at is told before anything is changed too.
    let key_caches = KeyCaches::of(&request.config_dir).await?;

    // Start a new log only once there is a backup to run: a run that is refused
    // keeps the log of the last one.
    write(&skipped_files_log, "").await?;
    tell_nothing_to_let_go(&skipped_files_log, &nothing_to_let_go).await?;
    let backup_version = if request.dry_run {
        0
    } else {
        catalog.create_version()?
    };
    let public_key = catalog.public_key()?;
    debug!("Public Key: {:?}", hex::encode(public_key));

    let stop = Stop::default();
    let directories = catalog.configured_directories()?;
    let files = catalog.configured_files()?;

    let (scan_results, reported_entries) = scan(ScanCtx {
        catalog: &catalog,
        rehash: request.rehash,
        unchecked: request.unchecked,
        accept_unmounted: &request.accept_unmounted,
        directories: &directories,
        files: &files,
        ignore_rules: request.ignore_rules,
        progress: request.progress.as_ref(),
        skipped_files_log: &skipped_files_log,
        key_caches: &key_caches,
        naming_key: &request.naming_key,
        stop: &stop,
        lock: &lock,
    })
    .await?;
    let mut skipped_entries = scan_results.skipped_entries;
    let scanned_file_count = scan_results.files.len();

    let mut recorded = Recorded::default();

    if !request.dry_run {
        recorded = store_and_record(UploadCtx {
            catalog: &catalog,
            config_dir: &request.config_dir,
            name: &request.name,
            public_key,
            naming_key: &request.naming_key,
            catalog_key: &request.catalog_key,
            scratch: &scratch,
            files: scan_results.files,
            others: scan_results.others,
            version: backup_version,
            unread: &scan_results.unread,
            mounts: &scan_results.mounts,
            let_go: &request.accept_unmounted,
            skipped_files_log: &skipped_files_log,
            progress: request.progress.as_ref(),
            stop: &stop,
            lock: &lock,
        })
        .await?;
        skipped_entries += recorded.upload_skipped;
    }

    // Counted after the decision to close deleted files, which they must not block.
    skipped_entries += reported_entries + nothing_to_let_go.len();

    if skipped_entries == 0 {
        cleanup_skipped_log(&skipped_files_log).await?;
    }

    Ok(RunBackupResult {
        version: backup_version,
        scanned_files: scanned_file_count,
        read_files: scan_results.read_files,
        torn_files: scan_results.torn_files,
        skipped_entries,
        skipped_files_log,
        stored_blobs: recorded.stored_blobs,
        stored_packs: recorded.stored_packs,
        destination_count: recorded.destination_count,
        destinations: recorded.destinations,
    })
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

/// Where blobs that are too long for memory are kept while they are on
/// their way. One that cannot be used is told before anything is changed.
fn scratch_of(temp_dir: Option<&PathBuf>, config_dir: &Path, dry_run: bool) -> Result<Scratch> {
    let temp_dir = temp_dir.map_or(config_dir, PathBuf::as_path);
    Ok(if dry_run {
        Scratch::new(temp_dir)
    } else {
        Scratch::ready(std::path::absolute(temp_dir)?)?
    })
}

/// Tell each path given to let go that had no mount point at or below it.
async fn tell_nothing_to_let_go(log: &Path, paths: &[PathBuf]) -> Result<()> {
    for path in paths {
        let message = format!(
            "No mount point of the last version to let go at or below {}",
            escaped_path(path)
        );
        log_skipped_entry(log, &message).await?;
    }
    Ok(())
}

/// The catalog of the backup `name`, which has to be there.
fn open_catalog(config_dir: &Path, name: &str) -> Result<SqliteCatalog> {
    let db_file = config_dir.join(format!("{name}.db"));
    if !db_file.exists() {
        return Err(anyhow!(
            "No backup named \"{name}\" found. Create a new backup first."
        ));
    }
    SqliteCatalog::open(&db_file)
}

/// Inputs to [`scan_sources`].
struct ScanCtx<'a> {
    /// What the last scan saw of each file, so as not to read it again.
    catalog: &'a SqliteCatalog,
    rehash: bool,
    /// What a file is not compared on with the stat cache, on any volume.
    unchecked: Unchecked,
    /// The mount points of the version before that are gone for good.
    accept_unmounted: &'a [PathBuf],
    directories: &'a [PathBuf],
    files: &'a [PathBuf],
    ignore_rules: IgnoreRules,
    progress: Option<&'a ProgressCallback>,
    skipped_files_log: &'a Path,
    /// The key caches, which are never scanned.
    key_caches: &'a KeyCaches,
    naming_key: &'a NamingKey,
    stop: &'a Stop,
    lock: &'a LockShare,
}

/// Hash every source file ([`scan_sources`]); when that fails, the tasks
/// still at work are waited for before the error is returned (see
/// [`settle`]).
async fn scan(ctx: ScanCtx<'_>) -> Result<(ScanResults, usize)> {
    let stop = ctx.stop;
    let mut tasks: ScanTasks = Tasks::new();
    let scanned = scan_sources(&mut tasks, ctx).await;
    if scanned.is_err() {
        settle(stop, &mut tasks).await;
    }
    scanned
}

/// Hash every source file, with the tasks kept in `tasks`: when this fails, the
/// caller waits for the ones still at work (see [`settle`]). Returns the scan
/// results and the number of entries that are only reported.
async fn scan_sources(tasks: &mut ScanTasks, ctx: ScanCtx<'_>) -> Result<(ScanResults, usize)> {
    let queued_scan = queue_scan_tasks(tasks, &ctx).await?;

    if let Some(progress) = ctx.progress {
        progress(RunProgress::FilesDiscovered(queued_scan.queued_files));
    }

    let mut scan_results = collect_scan_results(
        tasks,
        ctx.skipped_files_log,
        queued_scan.skipped_entries,
        queued_scan.unread,
    )
    .await?;
    scan_results.others = queued_scan.others;
    scan_results.mounts = queued_scan.mounts;

    Ok((scan_results, queued_scan.reported_entries))
}

/// Inputs to [`store_and_record`].
struct UploadCtx<'a> {
    catalog: &'a SqliteCatalog,
    config_dir: &'a Path,
    name: &'a str,
    public_key: PublicKey,
    naming_key: &'a NamingKey,
    catalog_key: &'a Arc<CatalogKey>,
    scratch: &'a Scratch,
    files: Vec<ScannedFile>,
    others: Vec<ScannedEntry>,
    version: i64,
    /// What the scan could not read.
    unread: &'a [UnreadRoot],
    /// The mount points the scan found.
    mounts: &'a [MountPoint],
    /// The mount points let go in this run.
    let_go: &'a [PathBuf],
    skipped_files_log: &'a Path,
    progress: Option<&'a ProgressCallback>,
    stop: &'a Stop,
    lock: &'a LockShare,
}

/// Bring every destination up to date with the scan, then record the scan as a
/// version.
///
/// Each copy is recorded as soon as it is at a destination. A run that stops
/// keeps what it stored, so the next one can store the rest and record the version.
///
/// A destination that fails does not stop the run: the others are still
/// supplied, the version is recorded, and it is held where it is complete.
async fn store_and_record(mut ctx: UploadCtx<'_>) -> Result<Recorded> {
    let UploadCtx {
        catalog,
        config_dir,
        name,
        public_key,
        catalog_key,
        scratch,
        version,
        progress,
        stop,
        lock,
        ..
    } = ctx;

    let destinations = catalog.destinations()?;
    let failures = Failures::default();
    let recorder = Recorder::new(catalog.clone(), lock.clone());
    let publisher = Publisher {
        recorder: &recorder,
        config_dir,
        name,
        key: catalog_key,
        public_key,
        scratch,
    };
    let (targets, unopened) =
        usable_targets(&destinations, &Namespace::of(&ctx.public_key), ctx.lock);
    let layout = recorder.call(SqliteCatalog::layout).await?;
    let (targets, admitted, resumed) =
        ready_targets(&ctx, &destinations, targets, &publisher, &failures).await?;
    let targets = Arc::new(targets);

    let upload = match layout {
        Layout::Blobs => store_blobs(&ctx, &targets, &failures, stop).await?,
        Layout::Packs => packs::store(&mut ctx, &targets, &failures, &recorder, &admitted).await?,
    };
    // A failed pack read prevents new holding. Every admitted destination
    // can still receive the catalog it needs to recover the packs it has.
    let holding = match layout {
        Layout::Blobs => admitted.clone(),
        Layout::Packs => active_target_ids(&targets, &failures),
    };
    let stored_blobs = upload.stored_blobs;
    let stored_packs = upload.stored_packs;
    let upload_skipped = upload.read_again.len();

    let progress = progress.cloned();
    if let Some(progress) = &progress {
        progress(RunProgress::MetadataWriteStarted(upload.storable.len()));
    }

    let copies = upload.copies;
    record_version(
        catalog,
        lock,
        progress,
        ScanRecordOwned {
            public_key,
            version,
            scanned_files: upload.storable,
            others: ctx.others,
            unread: ctx.unread.to_vec(),
            mounts: ctx.mounts.to_vec(),
            let_go: ctx.let_go.to_vec(),
            read_again: upload.read_again,
            admitted: holding.clone(),
        },
    )
    .await?;

    // The version is on record: the catalog that has it is published at the
    // destinations, and seals there what they hold of it.
    // What was left pending of an earlier one and could not be taken up is
    // told only where this one did not take its place.
    let outcome = publish(&publisher, &outlets(&targets, &admitted)).await?;
    note_troubles(&targets, &failures, outcome.outstanding(resumed));
    note_troubles(&targets, &failures, outcome.troubles);

    let failures = failures.lock().unwrap_or_else(PoisonError::into_inner);
    let reports = destination_reports(
        &destinations,
        &targets,
        &unopened,
        &copies,
        &failures,
        &catalog.version_seals(version)?,
    );

    Ok(Recorded {
        stored_blobs,
        stored_packs,
        destination_count: match layout {
            Layout::Blobs => targets.len(),
            Layout::Packs => holding.len(),
        },
        upload_skipped,
        destinations: reports,
    })
}

async fn store_blobs(
    ctx: &UploadCtx<'_>,
    targets: &Arc<Vec<Target>>,
    failures: &Failures,
    stop: &Stop,
) -> Result<UploadOutcome> {
    if targets.is_empty() {
        return Ok(UploadOutcome {
            copies: HashMap::new(),
            storable: ctx.files.clone(),
            stored_blobs: 0,
            stored_packs: 0,
            read_again: Vec::new(),
        });
    }
    let mut tasks = Tasks::new();
    let uploaded = supply_destinations(&mut tasks, ctx, targets, failures).await;
    if uploaded.is_err() {
        settle(stop, &mut tasks).await;
    }
    uploaded
}

/// Make the targets of the run ready before anything is planned: each one
/// that has a backend is admitted, what a command that was stopped left of
/// its writes there is reconciled, and the publications pending there are
/// taken up. Gives the targets, those that were admitted (by id), and why a
/// pending publication could not be taken up at one of them.
async fn ready_targets(
    ctx: &UploadCtx<'_>,
    destinations: &[Destination],
    mut targets: Vec<Target>,
    publisher: &Publisher<'_>,
    failures: &Failures,
) -> Result<(Vec<Target>, Vec<i64>, Troubles)> {
    admit_targets(
        ctx.catalog,
        destinations,
        &mut targets,
        ctx.catalog_key,
        failures,
    )
    .await;
    // Taken now: a destination that fails later in the run was admitted, and
    // what is recorded of it is what was stored there.
    let admitted = active_target_ids(&targets, failures);
    reconcile_targets(
        publisher.recorder,
        &targets,
        &admitted,
        ctx.scratch,
        failures,
    )
    .await?;
    let resumed = resume(publisher, &outlets(&targets, &admitted)).await?;
    Ok((targets, admitted, resumed))
}

/// The admitted targets, as a publication reaches them.
fn outlets<'a>(targets: &'a [Target], admitted: &[i64]) -> Vec<Outlet<'a>> {
    targets
        .iter()
        .filter(|target| admitted.contains(&target.id))
        .filter_map(|target| {
            Some(Outlet {
                dest_id: target.id,
                name: &target.name,
                store: &target.store,
                ident: target.ident?,
                seen: target.seen,
            })
        })
        .collect()
}

/// Note at each target why it did not get what it was owed, of `troubles`.
fn note_troubles(targets: &[Target], failures: &Failures, troubles: Troubles) {
    for (dest_id, trouble) in troubles {
        if let Some(index) = targets.iter().position(|target| target.id == dest_id) {
            note_incomplete(failures, index, &trouble);
        }
    }
}

/// What [`record_version`] records: a [`ScanRecord`] that owns what it has.
struct ScanRecordOwned {
    public_key: PublicKey,
    version: i64,
    scanned_files: Vec<ScannedFile>,
    others: Vec<ScannedEntry>,
    unread: Vec<UnreadRoot>,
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
    record: ScanRecordOwned,
) -> Result<()> {
    let catalog = catalog.clone();
    let lock = lock.clone();
    tokio::task::spawn_blocking(move || {
        let _lock = lock;
        let progress_callback = progress.as_ref().map(|progress| -> Box<dyn Fn(usize)> {
            let progress = progress.clone();
            Box::new(move |written| progress(RunProgress::MetadataFilesWritten(written)))
        });

        let started = std::time::Instant::now();
        let recorded = catalog.record_scan(
            &ScanRecord {
                public_key: record.public_key,
                version: record.version,
                scanned_files: &record.scanned_files,
                others: &record.others,
                unread: &record.unread,
                mounts: &record.mounts,
                let_go: &record.let_go,
                read_again: &record.read_again,
                admitted: Some(&record.admitted),
            },
            progress_callback.as_deref(),
        );
        debug!(
            "recorded the scan of version {} in {:?}",
            record.version,
            started.elapsed()
        );
        recorded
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
                name: destination.label(),
                store: store.holding(lock.clone()),
                ident: destination.ident,
                seen: 0,
            }),
            Ok(None) => warn!("{}", crate::storage::skipped(&destination.label())),
            Err(err) => unopened.push((destination.id, format!("{err:#}"))),
        }
    }

    (targets, unopened)
}

/// What each configured destination got from the run, and whether it now holds
/// the whole version.
fn destination_reports(
    destinations: &[Destination],
    targets: &[Target],
    unopened: &[(i64, String)],
    copies: &HashMap<i64, usize>,
    failures: &Trouble,
    seals: &[DestinationSeal],
) -> Vec<DestinationReport> {
    destinations
        .iter()
        .map(|destination| {
            let index = targets
                .iter()
                .position(|target| target.id == destination.id);
            let outcome = match index {
                None if destination.kind == crate::storage::DestinationKind::Detached => {
                    DestinationOutcome::Detached
                }
                None => unopened
                    .iter()
                    .find(|(id, _)| *id == destination.id)
                    .map_or(DestinationOutcome::Detached, |(_, reason)| {
                        DestinationOutcome::Failed(reason.clone())
                    }),
                Some(index) => failures
                    .of(index)
                    .map_or(DestinationOutcome::Supplied, |error| {
                        DestinationOutcome::Failed(error.clone())
                    }),
            };
            DestinationReport {
                target: destination.label(),
                stored: copies.get(&destination.id).copied().unwrap_or_default(),
                held: seals
                    .iter()
                    .any(|seal| seal.dest_id == destination.id && seal.held_at.is_some()),
                sealed: seals
                    .iter()
                    .any(|seal| seal.dest_id == destination.id && seal.sealed),
                outcome,
            }
        })
        .collect()
}

/// Which targets (by index) lack the blob of a content id, and which hold it,
/// given the destinations (by id) recorded as holding it.
///
/// A target that is out of the run is never one that holds: nothing is read
/// from it.
fn lacking_and_holding(
    targets: &[Target],
    holders: &[i64],
    failures: &Failures,
) -> (Vec<usize>, Vec<usize>) {
    let (lacking, holding): (Vec<usize>, Vec<usize>) = (0..targets.len()).partition(|index| {
        targets
            .get(*index)
            .is_some_and(|target| !holders.contains(&target.id))
    });
    let holding = holding
        .into_iter()
        .filter(|index| !has_failed(failures, *index))
        .collect();
    (lacking, holding)
}

/// Decide, for each distinct content id of the scan, which destinations lack
/// its blob and where the blob comes from.
///
/// What a destination holds is what the catalog records, not what happens to
/// be found there: a blob that is at a destination without a record (left by a
/// run that was stopped between writing it and recording it) may be sealed
/// under a key the catalog never got.
fn plan_uploads(
    files: &[ScannedFile],
    recorded: &HashMap<ContentId, Vec<i64>>,
    targets: &[Target],
    failures: &Failures,
) -> Vec<Upload> {
    let mut planned: HashMap<ContentId, Option<usize>> = HashMap::new();
    let mut uploads: Vec<Upload> = Vec::new();

    for file in files {
        // Every file with the content is a source for it.
        if let Some(planned) = planned.get(&file.hash) {
            if let Some(upload) = planned.and_then(|index| uploads.get_mut(index)) {
                upload.paths.push(file.path.clone());
            }
            continue;
        }

        let (supply, to) = match recorded.get(&file.hash) {
            None => (Supply::Seal, (0..targets.len()).collect()),
            Some(holders) => {
                let (lacking, holding) = lacking_and_holding(targets, holders, failures);
                match (holding.is_empty(), holders.is_empty()) {
                    (false, _) => (Supply::Copy(holding), lacking),
                    (true, true) => (Supply::Reseal, lacking),
                    // The blob is held, under the recorded key, only where this
                    // run cannot read: it can neither be copied nor sealed again
                    // without parting that copy from its key.
                    (true, false) => {
                        for index in lacking {
                            note_incomplete(
                                failures,
                                index,
                                &format!(
                                    "the only copies of {} are at destinations that cannot \
                                     be read",
                                    file.hash
                                ),
                            );
                        }
                        planned.insert(file.hash, None);
                        continue;
                    }
                }
            }
        };

        // Every destination holds it already.
        if to.is_empty() {
            planned.insert(file.hash, None);
            continue;
        }
        planned.insert(file.hash, Some(uploads.len()));
        uploads.push(Upload {
            hash: file.hash,
            paths: vec![file.path.clone()],
            supply,
            to,
        });
    }

    uploads
}

/// The blobs of the files that stay in the version although this scan did not
/// read them: a run that had to skip something closes no file, so every file of
/// the version before that is not in `storable` is still there. Their blobs can
/// only be copied: to the destinations that lack them, from one that holds them.
/// A destination that lacks one that nothing holds stays incomplete.
fn plan_kept_uploads(
    catalog: &SqliteCatalog,
    storable: &[ScannedFile],
    others: &[ScannedEntry],
    carried: &Carried,
    targets: &[Target],
    failures: &Failures,
) -> Result<Vec<Upload>> {
    let Some(version) = catalog.latest_version()? else {
        return Ok(Vec::new());
    };
    let recorded = catalog.recorded_copies()?;
    // What the scan has is planned already.
    let mut seen: HashSet<ContentId> = storable.iter().map(|file| file.hash).collect();
    // What the scan saw is in the version as it saw it.
    let scanned: HashSet<&Path> = storable
        .iter()
        .map(|file| file.path.as_path())
        .chain(others.iter().map(|other| other.path.as_path()))
        .collect();
    let entries = catalog.restore_entries(version)?;
    let mut uploads = Vec::new();

    for entry in &entries {
        if scanned.contains(entry.path.as_path())
            || !carried.carries(&entry.path)
            || !seen.insert(entry.hash)
        {
            continue;
        }
        let Some(holders) = recorded.get(&entry.hash) else {
            continue;
        };
        let (lacking, holding) = lacking_and_holding(targets, holders, failures);
        if lacking.is_empty() {
            continue;
        }
        if holding.is_empty() {
            for index in lacking {
                note_incomplete(
                    failures,
                    index,
                    &format!(
                        "there is no copy of {} to store here, and its file was not read \
                         in this run",
                        entry.hash
                    ),
                );
            }
            continue;
        }
        uploads.push(Upload {
            hash: entry.hash,
            paths: vec![entry.path.clone()],
            supply: Supply::Copy(holding),
            to: lacking,
        });
    }

    Ok(uploads)
}

/// Admit each destination before anything recorded of it is trusted (see
/// [`destination::admit`]): one that is not mounted, is not the destination on
/// record, or holds heads that this catalog does not know is out of the run.
/// What it holds cannot be told, so it is neither written to nor read from,
/// its copies stay on record (and keep their keys), and the run reports it as
/// failed even when it lacks nothing. Each one that is admitted is worked
/// with in the namespace that was admitted.
async fn admit_targets(
    catalog: &SqliteCatalog,
    destinations: &[Destination],
    targets: &mut [Target],
    key: &CatalogKey,
    failures: &Failures,
) {
    for (index, target) in targets.iter_mut().enumerate() {
        let Some(destination) = destinations.iter().find(|d| d.id == target.id) else {
            fail(failures, index, "it is not configured any more");
            continue;
        };
        match destination::admit(catalog, destination, &target.store, key).await {
            Ok(admitted) => {
                target.store = admitted.store;
                target.seen = admitted.seen;
            }
            Err(err) => fail(failures, index, &format!("{err:#}")),
        }
    }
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

fn has_failed(failures: &Failures, index: usize) -> bool {
    failures
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .failed
        .contains_key(&index)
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

fn target_at(targets: &[Target], index: usize) -> Result<&Target> {
    targets
        .get(index)
        .ok_or_else(|| anyhow!("destination index {index} out of range"))
}

/// Bring every blob of the version to every destination that lacks it, and
/// record each copy as it is made. Returns the blob copies that were written and
/// the files safe to record (those whose content didn't change since the scan).
///
/// The tasks are kept in `tasks`: when this fails, the caller waits for the ones
/// still at work (see [`settle`]). A destination that cannot be written to is
/// not such a failure: it is noted in `failures` and the run goes on.
async fn supply_destinations(
    tasks: &mut UploadTasks,
    ctx: &UploadCtx<'_>,
    targets: &Arc<Vec<Target>>,
    failures: &Failures,
) -> Result<UploadOutcome> {
    let UploadCtx {
        catalog,
        files,
        unread,
        progress,
        ..
    } = ctx;
    let progress = *progress;

    // One query for what is stored where, rather than a blocking catalog hit per
    // scanned file (which would stall the async runtime on large backups).
    let uploads = plan_uploads(files, &catalog.recorded_copies()?, targets, failures);
    if let Some(progress) = progress {
        progress(RunProgress::StorePhaseStarted(uploads.len()));
    }
    let mut supplied = run_uploads(tasks, ctx, targets, failures, uploads, progress).await?;

    let skipped: HashSet<&Path> = supplied
        .iter()
        .flat_map(|supplied| &supplied.skipped)
        .map(PathBuf::as_path)
        .collect();
    let storable: Vec<ScannedFile> = files
        .iter()
        .filter(|file| !skipped.contains(file.path.as_path()))
        .cloned()
        .collect();
    let read_again: Vec<PathBuf> = skipped.into_iter().map(Path::to_path_buf).collect();

    // A run that skipped something keeps the files it did not read: their blobs
    // belong to the version as well.
    if !unread.is_empty() || !read_again.is_empty() {
        let mut carried = unread.to_vec();
        carried.extend(read_again.iter().map(|path| UnreadRoot {
            path: path.clone(),
            subtree: false,
            reason: String::new(),
        }));
        let carried = Carried::new(&carried, &storable, &ctx.others);
        let kept = plan_kept_uploads(catalog, &storable, &ctx.others, &carried, targets, failures)?;
        supplied.extend(run_uploads(tasks, ctx, targets, failures, kept, None).await?);
    }

    let mut copies = HashMap::new();
    let mut stored_blobs = 0;
    for supplied in supplied {
        if !supplied.copies.is_empty() {
            stored_blobs += 1;
        }
        for dest_id in supplied.copies {
            *copies.entry(dest_id).or_default() += 1;
        }
    }

    Ok(UploadOutcome {
        copies,
        storable,
        stored_blobs,
        stored_packs: 0,
        read_again,
    })
}

/// Carry out `uploads` in parallel with a bounded worker pool (same bound as
/// scanning, so memory/CPU stay in check), and return what became of each.
async fn run_uploads(
    tasks: &mut UploadTasks,
    ctx: &UploadCtx<'_>,
    targets: &Arc<Vec<Target>>,
    failures: &Failures,
    uploads: Vec<Upload>,
    progress: Option<&ProgressCallback>,
) -> Result<Vec<Supplied>> {
    let UploadCtx {
        catalog,
        public_key,
        naming_key,
        scratch,
        skipped_files_log,
        stop,
        lock,
        ..
    } = *ctx;

    let worker_count = scan_worker_count();
    let semaphore = Arc::new(Semaphore::new(worker_count));
    let available_workers = new_worker_pool(worker_count);
    let recorder = Recorder::new(catalog.clone(), lock.clone());

    for upload in uploads {
        let semaphore = semaphore.clone();
        let available_workers = available_workers.clone();
        let progress = progress.cloned();
        let stop = stop.clone();
        let lock = lock.clone();
        let supplier = Supplier {
            recorder: recorder.clone(),
            targets: targets.clone(),
            sealing: Sealing {
                public_key,
                naming_key: naming_key.clone(),
                scratch: scratch.clone(),
            },
            skipped_files_log: skipped_files_log.to_path_buf(),
            failures: failures.clone(),
        };

        tasks.push(tokio::spawn(async move {
            let _lock = lock;
            let _permit = semaphore.acquire_owned().await?;
            if stop.load(Ordering::Relaxed) {
                return Err(anyhow!("The run stopped before this content was stored"));
            }
            // `worker` releases its id to the pool on drop (incl. on panic/error).
            let worker = acquire_worker_id(&available_workers)?;
            if let (Some(progress), Some(path)) = (&progress, upload.paths.first()) {
                progress(RunProgress::ProcessingFile {
                    worker_id: worker.id(),
                    path: path.clone(),
                });
            }

            let result = supplier.supply(upload).await;

            if let Some(progress) = &progress {
                progress(RunProgress::WorkerFinished(worker.id()));
            }

            result
        }));
    }

    let mut supplied = Vec::new();
    while let Some(joined) = tasks.next().await {
        supplied.push(joined??);
        if let Some(progress) = progress {
            progress(RunProgress::FileFinished);
        }
    }

    Ok(supplied)
}

/// What an upload task needs to bring one blob to its destinations.
struct Supplier {
    /// Records the copies, and the keys of the blobs that are sealed now.
    recorder: Recorder,
    targets: Arc<Vec<Target>>,
    sealing: Sealing,
    skipped_files_log: PathBuf,
    failures: Failures,
}

impl Supplier {
    /// Get the blob of one content id (copy it from a destination that holds it,
    /// or seal it from a source file) and write it to every destination that
    /// lacks it, one after the other: each copy is on record, with the key of
    /// the blob, before the next one is begun.
    ///
    /// A destination that cannot be written to, or a copy that cannot be read,
    /// is noted in the failures and is not an error of the run. A copy that
    /// cannot be recorded is one.
    async fn supply(&self, upload: Upload) -> Result<Supplied> {
        let Upload {
            hash,
            paths,
            supply,
            to,
        } = upload;
        let mut supplied = Supplied {
            hash,
            copies: Vec::new(),
            skipped: Vec::new(),
        };
        let hash = supplied.hash;

        // Nothing is read or sealed for destinations that are out of the run.
        let to: Vec<usize> = to
            .into_iter()
            .filter(|index| !has_failed(&self.failures, *index))
            .collect();
        if to.is_empty() {
            return Ok(supplied);
        }
        // The key comes with a blob that is sealed now, and is proposed for
        // the content before the blob is written anywhere. A blob that is
        // copied is opened by the key on record.
        let blob = match supply {
            Supply::Copy(holders) => match self.read_copy(&hash, &holders).await? {
                Ok(blob) => blob,
                Err(reason) => {
                    for index in to {
                        note_incomplete(&self.failures, index, &reason);
                    }
                    return Ok(supplied);
                }
            },
            // A blob on record that no copy is counted of may be where it was
            // left (a destination added again, a write that was not
            // recorded): sealing the content again would part it from its key.
            Supply::Reseal => match self.find_in_place(&hash, &to).await? {
                Ok(Some(blob)) => blob,
                Ok(None) => match self.seal_and_propose(&mut supplied, &paths, &to).await? {
                    Some(blob) => blob,
                    None => return Ok(supplied),
                },
                Err(reason) => {
                    for index in to {
                        note_incomplete(&self.failures, index, &reason);
                    }
                    return Ok(supplied);
                }
            },
            Supply::Seal => match self.seal_and_propose(&mut supplied, &paths, &to).await? {
                Some(blob) => blob,
                None => return Ok(supplied),
            },
        };

        for index in to {
            if has_failed(&self.failures, index) {
                continue;
            }
            let target = target_at(&self.targets, index)?;
            match write_blob(&self.recorder, &target.store, target.id, &hash, &blob).await? {
                Wrote::Copy => supplied.copies.push(target.id),
                Wrote::Refused(reason) => note_incomplete(&self.failures, index, &reason),
                Wrote::Foreign => note_incomplete(
                    &self.failures,
                    index,
                    &format!(
                        "another object is at the name of {hash}, and is left as it is: it is \
                         not a blob this backup stored there. Move it away for the next run to \
                         store {hash} there"
                    ),
                ),
                // The write stays on record: the next run or repair reconciles
                // it with what is there.
                Wrote::Failed(err) => fail(
                    &self.failures,
                    index,
                    &format!("cannot store {hash}: {err}"),
                ),
            }
        }

        Ok(supplied)
    }

    /// Seal the content of `supplied` from the first of `paths` that has it,
    /// and propose its key: the blob, or `None` when there is nothing to store
    /// (no source has the content, or the key on record is still needed, which
    /// is noted for the destinations in `to`).
    async fn seal_and_propose(
        &self,
        supplied: &mut Supplied,
        paths: &[PathBuf],
        to: &[usize],
    ) -> Result<Option<Spooled>> {
        let (sealed, skipped) = self.seal_source(&supplied.hash, paths).await?;
        supplied.skipped = skipped;
        let Some(sealed) = sealed else {
            return Ok(None);
        };
        let key = FreshKey {
            wrapped: sealed.key.wrapped,
            eph: sealed.key.ephemeral_public_key,
            digest: sealed.blob.digest(),
        };
        if let Err(reason) = propose(&self.recorder, &supplied.hash, key).await? {
            for index in to {
                note_incomplete(&self.failures, *index, &reason);
            }
            return Ok(None);
        }
        Ok(Some(sealed.blob))
    }

    /// Look, at the destinations in `to`, for the blob on record of `id`,
    /// which no copy is counted of: found whole at one, it is the blob to
    /// store (taken where it is, and written where it is not). `Ok(None)` when
    /// none has it, or nothing is on record to tell it by; `Err(reason)` when
    /// one of them cannot be read, since what is there may be the blob.
    async fn find_in_place(
        &self,
        hash: &ContentId,
        to: &[usize],
    ) -> Result<std::result::Result<Option<Spooled>, String>> {
        let id = &BlobId::of(hash);
        let Some(digest) = self.digest_of(*hash).await? else {
            return Ok(Ok(None));
        };
        let mut unread = None;
        for index in to {
            let target = target_at(&self.targets, *index)?;
            match read_blob(&target.store, id, digest, &self.sealing.scratch).await? {
                BlobCopy::Blob(blob) => return Ok(Ok(Some(blob))),
                BlobCopy::Damaged | BlobCopy::Gone => {}
                BlobCopy::Unread(err) => {
                    unread.get_or_insert_with(|| {
                        format!(
                            "cannot read what is at the name of {id} at {}: {err:#}. It may \
                             be the blob on record, so {id} is not sealed again",
                            target.name
                        )
                    });
                }
            }
        }
        Ok(unread.map_or(Ok(None), Err))
    }

    /// Read the blob from the first of the destinations holding it that still
    /// gives it as it is on record: a copy is passed on only when its bytes
    /// are those of the blob that was sealed, so a copy that was damaged where
    /// it lies does not take the place of the good ones. The inner error says
    /// why none gave it.
    ///
    /// A copy that is damaged keeps its record here: only `verify --repair`
    /// reconciles the records with the destinations.
    async fn read_copy(
        &self,
        hash: &ContentId,
        holders: &[usize],
    ) -> Result<std::result::Result<Spooled, String>> {
        let id = &BlobId::of(hash);
        let Some(digest) = self.digest_of(*hash).await? else {
            return Ok(Err(format!(
                "cannot copy {id}: the catalog has no digest to check a copy of it against"
            )));
        };
        let mut reason = format!("no destination holds {id}");
        for holder in holders {
            let holder = target_at(&self.targets, *holder)?;
            let scratch = &self.sealing.scratch;
            reason = match read_blob(&holder.store, id, digest, scratch).await? {
                BlobCopy::Blob(blob) => return Ok(Ok(blob)),
                BlobCopy::Damaged => format!(
                    "the copy of {id} at {} is damaged and was not copied. Run `verify \
                     --repair --deep` to restore it there.",
                    holder.name
                ),
                BlobCopy::Gone => format!(
                    "the copy of {id} at {} is gone. Run `verify --repair` to restore it \
                     there.",
                    holder.name
                ),
                BlobCopy::Unread(err) => format!(
                    "cannot copy {id} from {}: {err:#}. Run `verify --repair` to restore it \
                     there.",
                    holder.name
                ),
            };
        }

        Ok(Err(reason))
    }

    /// The digest on record for the blob of a content id.
    async fn digest_of(&self, hash: ContentId) -> Result<Option<BlobDigest>> {
        self.recorder
            .call(move |catalog| catalog.blob_digest(&hash))
            .await
    }

    /// Seal the content from the first of its source files that still has it:
    /// compressed and encrypted under a fresh key, as the file is read. Also
    /// returns the files that were tried and no longer have it (unreadable, or
    /// changed since the scan); the skipped-files log says why for each. No
    /// blob means that none has it.
    async fn seal_source(
        &self,
        hash: &ContentId,
        paths: &[PathBuf],
    ) -> Result<(Option<Sealed>, Vec<PathBuf>)> {
        let mut skipped = Vec::new();
        for path in paths {
            let (sealing, source, id) = (self.sealing.clone(), path.clone(), *hash);
            let seal = move || sealing.seal_file(&source, &id);
            // A path that has become a symlink since the scan is not read
            // through, and what the file has now is compared with the scanned
            // id while it is sealed (changed-during-backup).
            let why = match tokio::task::spawn_blocking(seal).await?? {
                Source::Sealed(sealed) => return Ok((Some(sealed), skipped)),
                Source::Changed => {
                    format!("Changed during backup, skipped: {}", escaped_path(path))
                }
                Source::Unread(err) => format!("Read error for {}: {err}", escaped_path(path)),
            };
            log_skipped_entry(&self.skipped_files_log, &why).await?;
            skipped.push(path.clone());
        }

        Ok((None, skipped))
    }
}

/// Spawns one hashing task per file, bounded by the scan worker count.
struct ScanSpawner {
    /// What the last scan saw; `None` with `--rehash`, which reads every file.
    cache: Option<Arc<StatCacheReader>>,
    /// What the volumes found ask of the comparison with the cache.
    volumes: Arc<Volumes>,
    semaphore: Arc<Semaphore>,
    available_workers: WorkerPool,
    skipped_files_log: PathBuf,
    progress: Option<ProgressCallback>,
    naming_key: NamingKey,
    stop: Stop,
    lock: LockShare,
    /// How many files were handed to it so far.
    found: std::sync::atomic::AtomicUsize,
    /// The device and file number of each key cache: a file opened as one
    /// of them is not taken, whatever name it was reached by.
    key_caches: Arc<HashSet<(u64, u64)>>,
}

/// How many files found a run tells of at a time while it walks.
const FOUND_STEP: usize = 256;

impl ScanSpawner {
    /// Scan the file at `file_path`, from the directory it was listed in when
    /// the walk found it. A place among the workers is taken first: what is
    /// waiting to be scanned, and the directories it holds open, stay as few
    /// as the workers.
    async fn spawn(&self, file_path: PathBuf, directory: Option<Arc<OwnedFd>>) -> Result<ScanTask> {
        let permit = self.semaphore.clone().acquire_owned().await?;
        let log_file = self.skipped_files_log.clone();
        let progress = self.progress.clone();
        // The walk goes on as the files are scanned: what it found so far is
        // the total for now.
        let found = self.found.fetch_add(1, Ordering::Relaxed) + 1;
        if let Some(progress) = progress
            .as_ref()
            .filter(|_| found.is_multiple_of(FOUND_STEP))
        {
            progress(RunProgress::FilesDiscovered(found));
        }
        let available_workers = self.available_workers.clone();
        let naming_key = self.naming_key.clone();
        let stop = self.stop.clone();
        let lock = self.lock.clone();
        let cache = self.cache.clone();
        let key_caches = self.key_caches.clone();

        Ok(tokio::spawn(async move {
            // It appends to the skipped-files log.
            let _lock = lock;
            let _permit = permit;
            if stop.load(Ordering::Relaxed) {
                return Ok(Err((file_path, false)));
            }
            // `worker` releases its id on drop (incl. on panic/error).
            let worker = acquire_worker_id(&available_workers)?;
            let finished = progress.clone();
            let listed = directory.clone();
            let scanned = process_file(
                file_path.clone(),
                directory,
                log_file,
                progress,
                worker.id(),
                (&naming_key, &key_caches),
                cache,
            )
            .await?;
            if let Some(finished) = finished {
                finished(RunProgress::FileFinished);
            }
            // Listed as a file, a directory by now: what is below it was not
            // listed, nor told absent.
            let directory_now = || {
                let (Some(listed), Some(name)) = (&listed, file_path.file_name()) else {
                    return false;
                };
                rustix::fs::statat(listed.as_fd(), name, rustix::fs::AtFlags::SYMLINK_NOFOLLOW)
                    .is_ok_and(|stat| {
                        rustix::fs::FileType::from_raw_mode(stat.st_mode)
                            == rustix::fs::FileType::Directory
                    })
            };
            Ok(scanned.ok_or_else(|| (file_path.clone(), directory_now())))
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
        before: ctx.catalog.mount_points()?,
        accepted: ctx.accept_unmounted.iter().cloned().collect(),
        root_mount: None,
        disks: Arc::default(),
    };
    let volumes = Volumes::new(ctx.unchecked, ctx.catalog.volume_ids()?);
    Ok((mounts, Arc::new(volumes)))
}

/// Queue a hashing task for every file under the configured directories and for
/// every configured file (`-f/--file`) that the directory walks did not reach.
///
/// Ignore rules apply to the directory walks only: a configured file is an
/// explicit choice and is always scanned.
async fn queue_scan_tasks(tasks: &mut ScanTasks, ctx: &ScanCtx<'_>) -> Result<QueuedScan> {
    let ScanCtx {
        directories,
        files,
        skipped_files_log,
        key_caches,
        ..
    } = *ctx;
    let worker_count = scan_worker_count();
    let (mounts, volumes) = mounts_on_record(ctx)?;
    let spawner = ScanSpawner {
        cache: (!ctx.rehash)
            .then(|| Arc::new(StatCacheReader::new(ctx.catalog.clone(), volumes.clone()))),
        volumes,
        semaphore: Arc::new(Semaphore::new(worker_count)),
        available_workers: new_worker_pool(worker_count),
        skipped_files_log: skipped_files_log.to_path_buf(),
        progress: ctx.progress.cloned(),
        naming_key: ctx.naming_key.clone(),
        stop: ctx.stop.clone(),
        lock: ctx.lock.clone(),
        found: std::sync::atomic::AtomicUsize::new(0),
        key_caches: Arc::new(key_caches.files.clone()),
    };
    let mut queued = QueuedScan {
        queued_files: 0,
        others: Vec::new(),
        skipped_entries: 0,
        unread: Vec::new(),
        mounts: Vec::new(),
        reported_entries: 0,
    };
    // Configured files not queued yet; a directory walk that reaches one takes it
    // out, so no file is scanned twice.
    let mut pending_files: HashSet<&Path> = files
        .iter()
        .map(PathBuf::as_path)
        .filter(|file| file.is_absolute())
        .collect();

    for directory in directories {
        walk_source(
            directory,
            &mounts,
            ctx,
            &spawner,
            tasks,
            &mut queued,
            &mut pending_files,
        )
        .await?;
    }

    for file in files {
        // Already queued by a directory walk, or listed twice. A relative path is
        // never matched against the walk, so it is always reported.
        if file.is_absolute() && !pending_files.remove(file.as_path()) {
            continue;
        }
        let mut parent_mount = None;
        if let Some(directory) = file.parent().filter(|_| file.is_absolute()) {
            // Taken first, as for a source (see `walk_source`).
            queued
                .mounts
                .extend(volume_of(directory, &mounts).map(|found| spawner.volumes.found(found)));
            parent_mount = mount_identity(directory);
            let gone = unmounted_above(&mounts, directory);
            if let Some((outermost, ..)) = gone.first() {
                let reason = unmounted_at(outermost);
                let message = format!("Configured file {}: {reason}", escaped_path(file));
                log_skipped_entry(skipped_files_log, &message).await?;
                queued.unread(file.clone(), false, reason);
                queued.mounts.extend(
                    gone.into_iter()
                        .map(|gone| spawner.volumes.not_mounted(gone)),
                );
                continue;
            }
        }
        match configured_file_state(file, parent_mount).await {
            // Known to be a regular file now: whether it is a key cache is
            // told from what is there now too.
            ConfiguredFile::Regular(parent) => {
                if !leave_out_configured(key_caches, file, skipped_files_log, &mut queued).await? {
                    queued.queued_files += 1;
                    tasks.push(spawner.spawn(file.clone(), Some(parent)).await?);
                }
            }
            ConfiguredFile::Deleted => {
                let message = format!("Missing configured file: {}", escaped_path(file));
                log_skipped_entry(skipped_files_log, &message).await?;
                queued.reported_entries += 1;
            }
            ConfiguredFile::Special(parent) => {
                record_other(file, Some(parent), skipped_files_log, &mut queued).await?;
            }
            ConfiguredFile::Unknown(message) => {
                log_skipped_entry(skipped_files_log, &message).await?;
                queued.unread(file.clone(), false, message);
            }
        }
    }

    Ok(queued)
}

/// Queue what the walk of the source `directory` finds (see
/// [`queue_scan_tasks`]), and count what it could not read.
async fn walk_source(
    directory: &Path,
    mounts: &Mounts,
    ctx: &ScanCtx<'_>,
    spawner: &ScanSpawner,
    tasks: &mut ScanTasks,
    queued: &mut QueuedScan,
    pending_files: &mut HashSet<&Path>,
) -> Result<()> {
    let ScanCtx {
        ignore_rules,
        skipped_files_log,
        key_caches,
        ..
    } = *ctx;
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
    let gone = unmounted_above(mounts, directory);
    if let Some((outermost, ..)) = gone.first() {
        let reason = unmounted_at(outermost);
        let message = format!("Walk error: {}: {reason}", escaped_path(directory));
        log_skipped_entry(skipped_files_log, &message).await?;
        queued.unread(directory.to_path_buf(), true, reason);
        queued.mounts.extend(
            gone.into_iter()
                .map(|gone| spawner.volumes.not_mounted(gone)),
        );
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

    let mounts = Mounts {
        root_mount,
        ..mounts.clone()
    };
    for walked in walk(directory, ignore_rules, mounts) {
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
            Walked::Directory { path, attributes } => {
                pending_files.remove(path.as_path());
                // The source itself too, `/` included: its entry is keyed by
                // its own path (see `record_scan`).
                if !key_caches.is_publication_directory(&path) {
                    queued.others.push(ScannedEntry {
                        path,
                        special: Special::Directory,
                        attributes,
                    });
                }
            }
            Walked::Other(Listed { path, directory }) => {
                pending_files.remove(path.as_path());
                if !key_caches.is_publication_directory(&path) {
                    record_other(&path, Some(directory), skipped_files_log, queued).await?;
                }
            }
            Walked::File(Listed {
                path: file_path,
                directory,
            }) => {
                // Reached by the walk: whatever happens to it is reported here.
                pending_files.remove(file_path.as_path());
                // Looked at where the walk listed it, as it is read.
                let looked = look_listed(&directory, &file_path);
                if key_caches.holds(&file_path, looked.unwrap_or_default()) {
                    log_key_cache(skipped_files_log, &file_path).await?;
                    queued.reported_entries += 1;
                } else if key_caches.in_publication_directory(&file_path) {
                    log_publication_file(skipped_files_log, &file_path).await?;
                    queued.reported_entries += 1;
                } else if let Err(err) = looked {
                    not_looked_at(file_path, err, skipped_files_log, queued).await?;
                } else {
                    queued.queued_files += 1;
                    tasks.push(spawner.spawn(file_path, Some(directory)).await?);
                }
            }
            // What could not be read, nor told absent: what it had is
            // carried.
            Walked::Unread {
                path,
                subtree,
                reason,
            } => {
                let message = format!("Walk error: {}: {reason}", escaped_path(&path));
                log_skipped_entry(skipped_files_log, &message).await?;
                pending_files.remove(path.as_path());
                queued.unread(path, subtree, reason);
            }
        }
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
    directory: Option<Arc<OwnedFd>>,
    skipped_files_log: &Path,
    queued: &mut QueuedScan,
) -> Result<()> {
    let Some(name) = path.file_name().map(std::ffi::OsStr::to_os_string) else {
        return Ok(());
    };
    let looked = path.to_path_buf();
    let listed = directory.is_some();
    let found = tokio::task::spawn_blocking(move || match &directory {
        Some(directory) => observe_other_at(directory.as_fd(), &name),
        None => observe_other(&looked),
    })
    .await?;
    match found {
        // Listed as something else, a directory by the look at it: what is
        // below it was not listed, nor told absent.
        Ok(Some((Special::Directory, _))) if listed => {
            let message = format!("Changed during backup, skipped: {}", escaped_path(path));
            log_skipped_entry(skipped_files_log, &message).await?;
            let reason = "it changed as it was looked at".to_string();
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
            let reason = "it changed as it was looked at".to_string();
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
            queued.unread(path.to_path_buf(), listed, err.to_string());
        }
    }
    Ok(())
}

/// What the entry at `path` is, with its attributes, all of one
/// observation: a link's bytes are read between two looks at it that agree
/// (the same file, unchanged), so they are not those of a link that took its
/// place. `None` for a regular file.
fn observe_other(path: &Path) -> io::Result<Option<(Special, crate::utils::stat::Attributes)>> {
    use std::os::unix::fs::MetadataExt;

    let identity = |metadata: &std::fs::Metadata| {
        (
            metadata.dev(),
            metadata.ino(),
            metadata.ctime(),
            metadata.ctime_nsec(),
            metadata.size(),
        )
    };
    for _ in 0..OBSERVATIONS_OF_A_LINK {
        let metadata = std::fs::symlink_metadata(path)?;
        let special = Special::of(path, &metadata)?;
        if !matches!(special, Some(Special::Symlink(_))) {
            return Ok(special.map(|special| (special, Observed::of(&metadata).attributes)));
        }
        let after = std::fs::symlink_metadata(path)?;
        if identity(&after) == identity(&metadata) {
            return Ok(special.map(|special| (special, Observed::of(&after).attributes)));
        }
    }
    Err(io::Error::other("the link changed each time it was read"))
}

/// What the entry `name` of the open `directory` is, as [`observe_other`]
/// tells one at a path: looked at from the directory, never through a link.
fn observe_other_at(
    directory: BorrowedFd<'_>,
    name: &std::ffi::OsStr,
) -> io::Result<Option<(Special, crate::utils::stat::Attributes)>> {
    use rustix::fs::{AtFlags, readlinkat, statat};
    use std::os::unix::ffi::OsStringExt;

    let look = || statat(directory, name, AtFlags::SYMLINK_NOFOLLOW).map_err(io::Error::from);
    let identity = |stat: &rustix::fs::Stat| {
        let observed = Observed::of_stat(stat).signature;
        (observed.dev, observed.ino, observed.ctime_ns, observed.size)
    };
    let read_link = || {
        readlinkat(directory, name, Vec::new())
            .map(|target| PathBuf::from(std::ffi::OsString::from_vec(target.into_bytes())))
            .map_err(io::Error::from)
    };
    for _ in 0..OBSERVATIONS_OF_A_LINK {
        let stat = look()?;
        let special = Special::of_stat(&stat, read_link)?;
        if !matches!(special, Some(Special::Symlink(_))) {
            return Ok(special.map(|special| (special, Observed::of_stat(&stat).attributes)));
        }
        let after = look()?;
        if identity(&after) == identity(&stat) {
            return Ok(special.map(|special| (special, Observed::of_stat(&after).attributes)));
        }
    }
    Err(io::Error::other("the link changed each time it was read"))
}

/// How many times a link is looked at before it is taken for one that keeps
/// changing.
const OBSERVATIONS_OF_A_LINK: usize = 3;

/// The key caches of the configuration directory ([`wkey`]), which a run
/// never stores, not even sealed: they hold the keys a run needs.
struct KeyCaches {
    /// The canonical configuration directory. The scan reaches a source by its
    /// canonical path, so a file in it is a key cache by its name
    /// ([`wkey::is_key_cache_name`]).
    directory: PathBuf,
    /// The device and file number of each key cache in it when the run
    /// started, to know one by another name: a hard link, or the directory
    /// reached another way (a bind mount). A cache made during the run is
    /// known by its own name only.
    files: HashSet<(u64, u64)>,
    /// Those caches, held open while the run lasts: a file that is open keeps
    /// its number even when its name is removed, so no other file takes it,
    /// and a hard link to a cache that was replaced meanwhile is still known.
    _held: Vec<std::fs::File>,
}

impl KeyCaches {
    async fn of(config_dir: &Path) -> Result<Self> {
        use std::os::unix::fs::MetadataExt;

        let directory = tokio::fs::canonicalize(config_dir).await?;
        let mut files = HashSet::new();
        let mut held = Vec::new();
        let mut entries = tokio::fs::read_dir(&directory).await?;
        while let Some(entry) = entries.next_entry().await? {
            if wkey::is_key_cache_name(&entry.file_name()) {
                // A cache that another backup renames into place meanwhile
                // is found under its own name.
                let path = entry.path();
                let cannot = |err: &io::Error| {
                    anyhow!(
                        "Cannot look at the key cache {}, to leave it out of the sources: {err}",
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
            files,
            _held: held,
        })
    }

    /// Whether the file the walk reached at `path`, whose `metadata` the run
    /// has just read, is a key cache.
    fn holds(&self, path: &Path, identity: Option<(u64, u64)>) -> bool {
        (path.parent() == Some(self.directory.as_path())
            && path.file_name().is_some_and(wkey::is_key_cache_name))
            || self.is_one(identity)
    }

    /// Whether `path` is in the publication directory of a backup of the
    /// configuration directory: a catalog that is being sealed, or a sealed
    /// one that is kept until it is published.
    fn in_publication_directory(&self, path: &Path) -> bool {
        path.parent()
            .is_some_and(|parent| self.is_publication_directory(parent))
    }

    /// Whether `path` is the publication directory of a backup of the
    /// configuration directory, which is not recorded either.
    fn is_publication_directory(&self, path: &Path) -> bool {
        use std::os::unix::ffi::OsStrExt;

        path.parent() == Some(self.directory.as_path())
            && path.file_name().is_some_and(|name| {
                let name = name.as_bytes();
                name.starts_with(b".") && name.ends_with(b".publish")
            })
    }

    /// Whether a configured file is in the publication directory of a backup
    /// of the configuration directory, whichever way its directory is named.
    /// What cannot be told (its directory cannot be looked at) is not scanned:
    /// the message says why.
    async fn publishes_configured(&self, file: &Path) -> Result<bool, String> {
        let (Some(directory), Some(name)) = (file.parent(), file.file_name()) else {
            return Ok(false);
        };
        let directory = tokio::fs::canonicalize(directory)
            .await
            .map_err(|err| format!("Cannot read configured file {}: {err}", escaped_path(file)))?;
        Ok(self.in_publication_directory(&directory.join(name)))
    }

    /// Whether a configured file, which was just found to be a regular file,
    /// is a key cache, whichever way it is named. What cannot be told (its
    /// directory or the file cannot be looked at, or the file is not there any
    /// more) is not scanned: the message says why.
    async fn holds_configured(&self, file: &Path) -> Result<bool, String> {
        let cannot =
            |err: &io::Error| format!("Cannot read configured file {}: {err}", escaped_path(file));
        let (Some(directory), Some(name)) = (file.parent(), file.file_name()) else {
            return Ok(false);
        };
        if wkey::is_key_cache_name(name)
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
    skipped_files_log: &Path,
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
        "it was gone when it was looked at".to_string()
    } else {
        err.to_string()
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
    /// Nothing is a key cache.
    #[cfg(test)]
    fn none() -> Self {
        Self {
            directory: PathBuf::from("/no/configuration/directory"),
            files: HashSet::new(),
            _held: Vec::new(),
        }
    }
}

/// Leave a configured file out if it is a key cache, or if that cannot be
/// told, and log it; whether it was left out.
async fn leave_out_configured(
    key_caches: &KeyCaches,
    file: &Path,
    skipped_files_log: &Path,
    queued: &mut QueuedScan,
) -> Result<bool> {
    match key_caches.publishes_configured(file).await {
        Ok(false) => {}
        Ok(true) => {
            log_publication_file(skipped_files_log, file).await?;
            queued.reported_entries += 1;
            return Ok(true);
        }
        Err(message) => {
            log_skipped_entry(skipped_files_log, &message).await?;
            queued.unread(file.to_path_buf(), false, message);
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
            queued.unread(file.to_path_buf(), false, message);
            Ok(true)
        }
    }
}

async fn log_publication_file(skipped_files_log: &Path, path: &Path) -> Result<()> {
    let message = format!("Catalog being published left out: {}", escaped_path(path));
    log_skipped_entry(skipped_files_log, &message).await
}

async fn log_key_cache(skipped_files_log: &Path, path: &Path) -> Result<()> {
    let message = format!("Key cache left out: {}", escaped_path(path));
    log_skipped_entry(skipped_files_log, &message).await
}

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
            return Err(anyhow!(
                "Directory does not exist: {}",
                escaped_path(directory)
            ));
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
async fn is_regular_file(path: &Path) -> bool {
    tokio::fs::symlink_metadata(path)
        .await
        .is_ok_and(|metadata| metadata.is_file())
}

/// Whether `path` is a regular file reached without any symlink on the way, so
/// reading it reads the file the catalog recorded under that path.
pub(crate) async fn is_plain_source_file(path: &Path) -> bool {
    tokio::fs::canonicalize(path)
        .await
        .is_ok_and(|canonical| canonical == path)
        && is_regular_file(path).await
}

/// What the scan found at a configured file's path.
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
    Unknown(String),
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
        return ConfiguredFile::Unknown(format!(
            "Relative configured file skipped, add it again with `edit -f`: {}",
            escaped_path(file)
        ));
    }
    let owned = file.to_path_buf();
    tokio::task::spawn_blocking(move || configured_file_at(&owned, mount))
        .await
        .unwrap_or_else(|err| {
            ConfiguredFile::Unknown(format!(
                "Cannot read configured file {}: {err}",
                escaped_path(file)
            ))
        })
}

/// What [`configured_file_state`] tells, from the directory of the absolute
/// `file` opened the way its path reads (see [`open_plainly`]), on the mount
/// `mount` it was on when its volumes were looked at.
fn configured_file_at(file: &Path, mount: Option<MountIdentity>) -> ConfiguredFile {
    let unreachable = || {
        ConfiguredFile::Unknown(format!(
            "Configured file not reachable: {}",
            escaped_path(file)
        ))
    };
    // Nothing is concluded about the file, least of all that it was deleted,
    // unless its directory is there, reached the way its path reads.
    let (Some(parent), Some(name)) = (file.parent(), file.file_name()) else {
        return unreachable();
    };
    let directory = match open_plainly(parent, false) {
        Ok(directory) => Arc::new(directory),
        // A link on the way: what is there is not the configured file.
        Err(_)
            if parent.ancestors().any(|on_the_way| {
                std::fs::symlink_metadata(on_the_way).is_ok_and(|found| found.is_symlink())
            }) =>
        {
            return ConfiguredFile::Unknown(format!(
                "Configured file is reached through a symlink, add it again with `edit -f`: {}",
                escaped_path(file)
            ));
        }
        Err(err) if err.raw_os_error() == Some(Errno::NOTDIR.raw_os_error()) => {
            return ConfiguredFile::Unknown(format!(
                "Cannot read configured file {}: {err}",
                escaped_path(file)
            ));
        }
        Err(_) => return unreachable(),
    };
    if mount.is_some_and(|mount| !mount.is_that_of(&directory)) {
        return ConfiguredFile::Unknown(format!(
            "Configured file {}: the volume it is on changed as it was read",
            escaped_path(file)
        ));
    }
    if let Some(state) = found_configured_file(&directory, name, file) {
        return state;
    }
    // Not found by its name. That alone does not tell a deleted file from a
    // directory that was away for a moment, so ask the directory itself.
    let (entries, incomplete) = listing(&directory);
    if incomplete.is_some() {
        return unreachable();
    }
    let listed = entries.iter().any(|(entry, _)| entry == name);
    // Look the name up once more: the filesystem, not the byte comparison of
    // the listing, decides which names are the same (on a case-insensitive
    // one the entry may be spelled differently).
    match found_configured_file(&directory, name, file) {
        Some(state) => state,
        // Listed, yet not found: the directory changed again.
        None if listed => unreachable(),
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
                ConfiguredFile::Unknown(format!("Not a regular file: {}", escaped_path(file)))
            }
            _ => ConfiguredFile::Special(directory.clone()),
        }),
        Err(Errno::NOENT) => None,
        Err(err) => Some(ConfiguredFile::Unknown(format!(
            "Cannot read configured file {}: {err}",
            escaped_path(file)
        ))),
    }
}

/// Pool of free worker ids (used only for labelling progress rows). A plain
/// `std::sync::Mutex` is fine: the critical section is just a pop/push, never held
/// across an `.await`.
type WorkerPool = Arc<Mutex<Vec<usize>>>;

#[must_use]
fn new_worker_pool(worker_count: usize) -> WorkerPool {
    Arc::new(Mutex::new((1..=worker_count).rev().collect()))
}

/// A borrowed worker id that returns itself to the pool on drop, so a panicking
/// task can't leak its id (which would shrink the labelled-worker space on a retry
/// within the same process).
struct WorkerId {
    id: usize,
    pool: WorkerPool,
}

impl WorkerId {
    fn id(&self) -> usize {
        self.id
    }
}

impl Drop for WorkerId {
    fn drop(&mut self) {
        // Recover from poisoning: the data (a Vec of ids) is still valid even if a
        // previous holder panicked, and we never hold this lock across a panic point.
        self.pool
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(self.id);
    }
}

fn acquire_worker_id(pool: &WorkerPool) -> Result<WorkerId> {
    let id = pool
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .pop()
        .ok_or_else(|| anyhow!("No scan worker id available"))?;
    Ok(WorkerId {
        id,
        pool: pool.clone(),
    })
}

async fn collect_scan_results(
    tasks: &mut ScanTasks,
    skipped_files_log: &Path,
    initial_skipped_entries: usize,
    mut unread: Vec<UnreadRoot>,
) -> Result<ScanResults> {
    let mut errors = Vec::new();
    let mut scanned_files = Vec::new();
    let mut skipped_entries = initial_skipped_entries;
    let mut read_files = 0;
    let mut torn_files = 0;

    while let Some(result) = tasks.next().await {
        match result? {
            Ok(Ok(scanned)) => {
                read_files += usize::from(scanned.read);
                torn_files += usize::from(scanned.file.torn);
                scanned_files.push(scanned.file);
            }
            Ok(Err((path, subtree))) => {
                skipped_entries += 1;
                let reason = if subtree {
                    "it changed into a directory as it was read"
                } else {
                    "it could not be read"
                };
                unread.push(UnreadRoot {
                    path,
                    subtree,
                    reason: reason.to_string(),
                });
            }
            Err(err) => {
                log_skipped_entry(skipped_files_log, &format!("Task error: {err}")).await?;
                skipped_entries += 1;
                errors.push(err);
            }
        }
    }

    if !errors.is_empty() {
        return Err(anyhow!("Some tasks failed: {errors:?}"));
    }

    Ok(ScanResults {
        files: scanned_files,
        others: Vec::new(),
        skipped_entries,
        unread,
        mounts: Vec::new(),
        read_files,
        torn_files,
    })
}

/// Scan one file: its content id, and what it is. A file that is as the last
/// scan saw it (by the catalog in `cache`) is not read: its content is the one
/// on record. With no cache (`--rehash`) every file is read.
async fn process_file(
    file_path: PathBuf,
    directory: Option<Arc<OwnedFd>>,
    skipped_files_log: PathBuf,
    progress: Option<ProgressCallback>,
    worker_id: usize,
    (naming_key, key_caches): (&NamingKey, &HashSet<(u64, u64)>),
    cache: Option<Arc<StatCacheReader>>,
) -> Result<Option<Scanned>> {
    if let Some(progress) = &progress {
        progress(RunProgress::ProcessingFile {
            worker_id,
            path: file_path.clone(),
        });
    }

    let scanned = if let Some(file) =
        unchanged(cache.clone(), file_path.clone(), directory.clone()).await
    {
        Some(Scanned { file, read: false })
    } else {
        let read = read_file(file_path.clone(), directory, &skipped_files_log, naming_key).await?;
        if let (Some(cache), Some(read)) = (&cache, &read) {
            cache.remember(&read.file);
        }
        read
    };
    // What was opened is a key cache, by whatever name it was reached: it is
    // not taken.
    let scanned = match scanned {
        Some(scanned)
            if key_caches.contains(&(
                scanned.file.observed.signature.dev,
                scanned.file.observed.signature.ino,
            )) =>
        {
            log_key_cache(&skipped_files_log, &file_path).await?;
            None
        }
        scanned => scanned,
    };

    if let Some(progress) = &progress {
        progress(RunProgress::WorkerFinished(worker_id));
    }

    Ok(scanned)
}

/// The file at `path` as the last scan saw it, with the content on record,
/// when its signature says that it is the same file (see
/// [`SqliteCatalog::unchanged_content`]). Anything that cannot be told is
/// `None`: the file is read. It is looked at in `opened`, the directory it
/// was listed in, when there is one.
async fn unchanged(
    cache: Option<Arc<StatCacheReader>>,
    path: PathBuf,
    opened: Option<Arc<OwnedFd>>,
) -> Option<ScannedFile> {
    use rustix::fs::{AtFlags, FileType, statat};

    let cache = cache?;
    let found = tokio::task::spawn_blocking(move || -> Result<Option<ScannedFile>> {
        let (Some(directory), Some(name)) = (path.parent(), path.file_name()) else {
            return Ok(None);
        };
        // Before the look: a file changed since may not show it yet.
        let clock = std::time::SystemTime::now();
        let observed = if let Some(opened) = &opened {
            let stat = statat(opened.as_fd(), name, AtFlags::SYMLINK_NOFOLLOW)?;
            if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile {
                return Ok(None);
            }
            Observed::of_stat(&stat)
        } else {
            let metadata = std::fs::symlink_metadata(&path)?;
            if !metadata.is_file() {
                return Ok(None);
            }
            Observed::of(&metadata)
        };
        let cached = match cache.volumes.unchecked_on(observed.signature.dev) {
            Some(unchecked) => {
                cache
                    .directory(directory)?
                    .unchanged(name, &observed.signature, unchecked)
            }
            // The volume is not the one on record: its cache tells nothing.
            None => None,
        };
        let (hash, weak) = match cached {
            Some(found) => found,
            // Another name of a file this scan read, as it is now (counted
            // there). The other names of a file found unchanged are found so
            // as well: such a file is not kept. What was read was checked on
            // every field.
            None if observed.signature.nlink > 1 && !observed.is_racy(clock) => {
                match cache.linked_content(&observed) {
                    Some(hash) => (hash, Unchecked::NONE),
                    None => return Ok(None),
                }
            }
            None => return Ok(None),
        };
        Ok(Some(ScannedFile {
            path,
            hash,
            observed,
            racy: false,
            torn: false,
            weak,
        }))
    })
    .await;

    match found {
        Ok(Ok(file)) => file,
        Ok(Err(err)) => {
            debug!("the stat cache could not be used, the file is read: {err:#}");
            None
        }
        Err(_) => None,
    }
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
struct LinkedReads(HashMap<(u64, u64), (Observed, ContentId, u64)>);

impl LinkedReads {
    /// Keep the content of `file`, a name read of a file with more than one
    /// name, when it was not changing and not changed while it was read; a
    /// name read of a file kept (by another worker at once) is counted.
    fn remember(&mut self, file: &ScannedFile) {
        let signature = file.observed.signature;
        if signature.nlink < 2 || file.racy || file.torn {
            return;
        }
        let key = (signature.dev, signature.ino);
        if let Some((seen, _, names)) = self.0.get_mut(&key) {
            if seen.signature.matches(&signature) && seen.attributes == file.observed.attributes {
                *names += 1;
                if *names >= signature.nlink.max(seen.signature.nlink) {
                    self.0.remove(&key);
                }
            }
        } else if self.0.len() < LINKED_READS {
            self.0.insert(key, (file.observed, file.hash, 1));
        }
    }

    /// The content of the file seen as `observed`, which is not changing,
    /// under another name: when a name of it was seen as it is now, to the
    /// nanosecond and with the same attributes.
    fn content_of(&mut self, observed: &Observed) -> Option<ContentId> {
        let signature = observed.signature;
        let key = (signature.dev, signature.ino);
        let (seen, hash, names) = self.0.get_mut(&key)?;
        if !signature.matches(&seen.signature) || seen.attributes != observed.attributes {
            return None;
        }
        let found = *hash;
        *names += 1;
        if *names >= signature.nlink.max(seen.signature.nlink) {
            self.0.remove(&key);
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
}

impl Volumes {
    fn new(run: Unchecked, recorded: HashMap<PathBuf, u64>) -> Self {
        Self {
            run,
            recorded,
            any: AtomicBool::new(false),
            by_device: Mutex::new(HashMap::new()),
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
            volumes,
            directories: Mutex::new(CachedDirectories::default()),
            linked: Mutex::new(LinkedReads::default()),
        }
    }

    /// Keep the content of `file` for its other names (see
    /// [`LinkedReads::remember`]).
    fn remember(&self, file: &ScannedFile) {
        if file.observed.signature.nlink > 1 {
            self.linked
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .remember(file);
        }
    }

    /// The content of the file seen as `observed` under another name (see
    /// [`LinkedReads::content_of`]).
    fn linked_content(&self, observed: &Observed) -> Option<ContentId> {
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
            if !directories.by_path.contains_key(directory)
                && directories.by_path.len() >= CACHED_DIRECTORIES
            {
                let oldest = directories
                    .by_path
                    .iter()
                    .min_by_key(|(_, (_, used))| *used)
                    .map(|(path, _)| path.clone());
                if let Some(oldest) = oldest {
                    directories.by_path.remove(&oldest);
                }
            }
            let (slot, used) = directories
                .by_path
                .entry(directory.to_path_buf())
                .or_default();
            *used = tick;
            slot.clone()
        };
        slot.get_or_init(|| match self.catalog.cached_directory(directory) {
            Ok(files) => Some(Arc::new(files)),
            Err(err) => {
                debug!(
                    "the stat cache of {} could not be read: {err:#}",
                    escaped_path(directory)
                );
                None
            }
        })
        .clone()
        .ok_or_else(|| anyhow!("the stat cache could not be read"))
    }
}

/// Read the file at `file_path` for its content id. One that is not a regular
/// file any more, or cannot be read, is logged and left out (`None`).
async fn read_file(
    file_path: PathBuf,
    directory: Option<Arc<OwnedFd>>,
    skipped_files_log: &Path,
    naming_key: &NamingKey,
) -> Result<Option<Scanned>> {
    // The walk saw a regular file; make sure it still is one just before reading
    // it, so a path that became a symlink meanwhile is not read through (one
    // opened from its directory is told as it is opened).
    let hashed = if directory.is_some() || is_regular_file(&file_path).await {
        calculate_hash(file_path.clone(), directory, naming_key)
            .await
            .map_err(|err| format!("Hash error for {}: {err}", escaped_path(&file_path)))
    } else {
        Err(format!(
            "Changed during backup, skipped: {}",
            escaped_path(&file_path)
        ))
    };
    let hashed = match hashed {
        Ok(hashed) => hashed,
        Err(message) => {
            log_skipped_entry(skipped_files_log, &message).await?;
            return Ok(None);
        }
    };
    if hashed.torn {
        let message = format!(
            "Changed while it was read, recorded as read and read again next run: {}",
            escaped_path(&file_path)
        );
        log_skipped_entry(skipped_files_log, &message).await?;
    }

    Ok(Some(Scanned {
        file: ScannedFile {
            path: file_path,
            hash: hashed.id,
            observed: hashed.observed,
            racy: hashed.racy,
            torn: hashed.torn,
            // Read: known on every field.
            weak: Unchecked::NONE,
        },
        read: true,
    }))
}

async fn calculate_hash(
    file_path: PathBuf,
    directory: Option<Arc<OwnedFd>>,
    naming_key: &NamingKey,
) -> Result<Hashed> {
    let file_path_clone = file_path.clone();
    let naming_key = naming_key.clone();
    tokio::task::spawn_blocking(move || match (&directory, file_path.file_name()) {
        (Some(directory), Some(name)) => hash_observed_at(directory.as_fd(), name, &naming_key),
        _ => hash_observed(&file_path, &naming_key),
    })
    .await?
    .map_err(|err| {
        let path = escaped_path(&file_path_clone);
        anyhow!("Hash computation for: {path} failed: {err}")
    })
}

// Check if the log file is empty
async fn is_log_file_empty(log_file: &Path) -> io::Result<bool> {
    let metadata = tokio::fs::metadata(log_file).await?;
    Ok(metadata.len() == 0)
}

async fn cleanup_skipped_log(skipped_files_log: &Path) -> Result<()> {
    if is_log_file_empty(skipped_files_log).await? {
        remove_file(skipped_files_log).await?;
    }

    Ok(())
}

async fn log_skipped_entry(log_file: &Path, message: &str) -> Result<()> {
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(log_file)
        .await?;

    // One entry per line, even for a path with a line break in its name.
    let message = message.replace('\n', "\\n").replace('\r', "\\r");
    file.write_all(format!("{message}\n").as_bytes()).await?;
    // tokio hands the write to a blocking thread: without the flush the entry may
    // land after this returns, and after a later entry.
    file.flush().await?;

    Ok(())
}

#[cfg(test)]
mod tests {
    mod packs;

    use super::*;
    use crate::engine::walk::BACKUP_IGNORE_FILE;
    use crate::{
        db::sqlite::{CopyState, RestoreEntry, SqliteCatalog},
        engine::testing::{Blobs, TempRoot},
        utils::{
            crypto::{backup_keys, content_key_aad, decrypt, generate_file_key},
            hash::blake3_keyed_bytes,
        },
    };
    use anyhow::Context;
    use bip39::{Language, Mnemonic};
    use std::{collections::BTreeMap, fs};
    use x25519_dalek::{PublicKey, StaticSecret};

    /// Queue the scan of `directories` and `files` the way a run does.
    async fn queue(
        tasks: &mut ScanTasks,
        directories: &[PathBuf],
        files: &[PathBuf],
        ignore_rules: IgnoreRules,
        log: &Path,
        naming_key: &NamingKey,
    ) -> Result<QueuedScan> {
        let catalog = SqliteCatalog::initialize(&log.with_extension("db"))?;
        let ctx = ScanCtx {
            catalog: &catalog,
            rehash: false,
            unchecked: Unchecked::NONE,
            accept_unmounted: &[],
            directories,
            files,
            ignore_rules,
            progress: None,
            skipped_files_log: log,
            key_caches: &KeyCaches::none(),
            naming_key,
            stop: &Stop::default(),
            lock: &Arc::new(CatalogLock::try_acquire(
                log.parent().context("no directory for the log")?,
                "queue",
            )?),
        };
        queue_scan_tasks(tasks, &ctx).await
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

    fn public_key() -> PublicKey {
        let private_key = StaticSecret::from([7_u8; 32]);
        PublicKey::from(&private_key)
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
        let id = Some(ContentId::from_bytes([1; 32]));

        let mut reads = LinkedReads::default();
        // One name, changing, or torn: nothing kept.
        reads.remember(&file(observed(1, 3), false, false));
        reads.remember(&file(observed(2, 3), true, false));
        reads.remember(&file(observed(2, 3), false, true));
        assert_eq!(reads.content_of(&observed(2, 3)), None);

        // Three names: the two others get it, then it is let go.
        reads.remember(&file(observed(3, 3), false, false));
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
        reads.remember(&file(observed(3, 3), false, false));
        reads.remember(&file(observed(3, 3), false, false));
        assert_eq!(reads.content_of(&observed(3, 3)), id);
        assert!(reads.0.is_empty());
        // A read of the file changed since is not counted.
        reads.remember(&file(observed(2, 3), false, false));
        reads.remember(&file(observed(2, 4), false, false));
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
        let result = backup.run().await?;
        // With the fixture's two files.
        assert_eq!(result.scanned_files, 23);
        assert!(result.read_files >= 3, "{}", result.read_files);
        let catalog = SqliteCatalog::open(&backup.cfg.join("t.db"))?;
        let entries: Vec<RestoreEntry> = catalog
            .restore_entries(result.version)?
            .into_iter()
            .filter(|entry| entry.path.starts_with(&backup.src) && !entry.path.ends_with("a.txt"))
            .collect();
        assert_eq!(entries.len(), 21);
        let first = entries.first().ok_or_else(|| anyhow!("no entry"))?;
        assert!(first.link_group.is_some());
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
    fn worker_id_guard_returns_id_to_pool_on_drop() -> Result<()> {
        let pool = new_worker_pool(2);

        let a = acquire_worker_id(&pool)?;
        let b = acquire_worker_id(&pool)?;
        let id_a = a.id();

        // Pool exhausted while both guards are held.
        assert!(acquire_worker_id(&pool).is_err());

        // Dropping a guard returns its id; the next acquire reuses it.
        drop(a);
        let c = acquire_worker_id(&pool)?;
        assert_eq!(c.id(), id_a);

        drop(b);
        drop(c);
        Ok(())
    }

    fn hash_content(naming_key: &NamingKey, content: &str) -> ContentId {
        blake3_keyed_bytes(content.as_bytes(), naming_key)
    }

    fn write_test_file(
        expected: &mut BTreeMap<PathBuf, ContentId>,
        path: &Path,
        content: &str,
        naming_key: &NamingKey,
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
        naming_key: &NamingKey,
    ) -> Result<()> {
        let result = run(RunBackupRequest {
            name: name.to_string(),
            config_dir: config_dir.to_path_buf(),
            ignore_rules: IgnoreRules::backupignore_only(),
            dry_run: false,
            rehash: false,
            unchecked: Unchecked::NONE,
            accept_unmounted: Vec::new(),
            temp_dir: None,
            lock: CatalogLock::try_acquire(config_dir, name)?,
            progress: None,
            naming_key: naming_key.clone(),
            catalog_key: wkey::cached_keys(config_dir, name)?.catalog_key,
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

    fn assert_file_key_can_be_unwrapped(
        catalog: &SqliteCatalog,
        mnemonic: &Mnemonic,
    ) -> Result<()> {
        let (hash, encrypted_key, ephemeral_public_key) = catalog.first_wrapped_file_key()?;
        let file_key = decrypt(
            &encrypted_key,
            &ephemeral_public_key,
            mnemonic,
            &content_key_aad(&hash.to_hex()),
        )?;

        assert_eq!(file_key.len(), 32);

        Ok(())
    }

    async fn record_initial_versions(
        root: &Path,
        name: &str,
        paths: &TestPaths,
        expected: &mut BTreeMap<PathBuf, ContentId>,
        expected_versions: &mut Vec<ExpectedVersion>,
        naming_key: &NamingKey,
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
            naming_key,
        )
        .await?;

        run_and_record_expected(
            root,
            name,
            "unchanged scan",
            expected,
            expected_versions,
            naming_key,
        )
        .await
    }

    async fn record_changed_versions(
        root: &Path,
        name: &str,
        paths: &TestPaths,
        expected: &mut BTreeMap<PathBuf, ContentId>,
        expected_versions: &mut Vec<ExpectedVersion>,
        naming_key: &NamingKey,
    ) -> Result<()> {
        write_test_file(expected, &paths.alpha, "alpha modified\n", naming_key)?;
        run_and_record_expected(
            root,
            name,
            "alpha modified",
            expected,
            expected_versions,
            naming_key,
        )
        .await?;

        remove_test_file(expected, &paths.duplicate_b)?;
        run_and_record_expected(
            root,
            name,
            "duplicate removed from source-b",
            expected,
            expected_versions,
            naming_key,
        )
        .await?;

        write_test_file(expected, &paths.new_file, "new file content\n", naming_key)?;
        run_and_record_expected(
            root,
            name,
            "new file added",
            expected,
            expected_versions,
            naming_key,
        )
        .await?;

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
            naming_key,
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
            naming_key,
        )
        .await
    }

    async fn record_deleted_versions(
        root: &Path,
        name: &str,
        paths: &TestPaths,
        expected: &mut BTreeMap<PathBuf, ContentId>,
        expected_versions: &mut Vec<ExpectedVersion>,
        naming_key: &NamingKey,
    ) -> Result<()> {
        remove_test_file(expected, &paths.alpha)?;
        run_and_record_expected(
            root,
            name,
            "alpha deleted",
            expected,
            expected_versions,
            naming_key,
        )
        .await?;

        write_test_file(expected, &paths.alpha, "alpha original\n", naming_key)?;
        run_and_record_expected(
            root,
            name,
            "alpha restored with original content",
            expected,
            expected_versions,
            naming_key,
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
            naming_key,
        )
        .await
    }

    #[tokio::test]
    async fn ten_filesystem_versions_match_restore_snapshots() -> Result<()> {
        for layout in [Layout::Blobs, Layout::Packs] {
            ten_versions(layout).await?;
        }
        Ok(())
    }

    async fn ten_versions(layout: Layout) -> Result<()> {
        use crate::engine::create::{CreateBackupRequest, new_with_layout};

        let temp_dir = TempRoot::new()?;
        let root = temp_dir.path();
        let cfg = root.join("config");
        fs::create_dir(&cfg)?;
        let name = "metadata";
        let paths = TestPaths::new(root);
        let directories = paths.sources();
        for path in &directories {
            fs::create_dir(path)?;
        }
        let created = new_with_layout(
            CreateBackupRequest {
                name: name.into(),
                config_dir: cfg.clone(),
                directories,
                files: Vec::new(),
                destinations: vec![escaped_path(&root.join("destination"))],
            },
            layout,
        )?;
        let catalog = SqliteCatalog::open(&cfg.join(format!("{name}.db")))?;
        let mnemonic = Mnemonic::parse_in_normalized(Language::English, &created.recovery_phrase)?;
        let keys = backup_keys(&mnemonic)?;
        let naming_key: NamingKey = Arc::new(keys.naming_key);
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

        assert_eq!(catalog.count_rows("Files")?, 6);
        assert_eq!(catalog.count_unique_hashes()?, 6);
        assert_eq!(catalog.count_file_entries()?, 10);
        assert_eq!(catalog.count_active_file_names()?, 3);
        assert_eq!(
            contents(catalog.restore_entries(10)?),
            snapshot_from_expected(&expected)
        );

        assert_recovery_material_is_not_stored(&catalog)?;
        if layout == Layout::Blobs {
            assert_file_key_can_be_unwrapped(&catalog, &mnemonic)
                .context("stored file key should unwrap with recovery mnemonic")?;
        }

        Ok(())
    }

    async fn assert_restored_snapshot(
        cfg: &Path,
        name: &str,
        mnemonic: &Mnemonic,
        naming_key: &NamingKey,
        expected: &ExpectedVersion,
        into: PathBuf,
    ) -> Result<()> {
        use crate::engine::restore::{RestoreOptions, restore, select};

        let selection =
            select(cfg, name, None, Some(expected.version))?.context("no completed version")?;
        let report = restore(
            selection,
            mnemonic,
            &RestoreOptions {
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

        catalog.record_scan(
            &ScanRecord {
                public_key: public_key(),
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
        catalog.record_scan(
            &ScanRecord {
                public_key: public_key(),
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
        let mut files = walk(root, ignore_rules, Mounts::default())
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
            engine::{
                create::{CreateBackupRequest, created as create},
                wkey,
            },
            utils::stat::RACY_MARGIN,
        };

        let tmp = TempRoot::new()?;
        let (cfg, src) = (tmp.path().join("cfg"), tmp.path().join("src"));
        fs::create_dir_all(&cfg)?;
        fs::create_dir_all(&src)?;
        fs::write(src.join("a.txt"), b"first")?;
        fs::write(src.join("b.txt"), b"second")?;
        create(CreateBackupRequest {
            name: "t".to_string(),
            config_dir: cfg.clone(),
            directories: vec![src.clone()],
            files: Vec::new(),
            destinations: Vec::new(),
        })?;
        let naming_key: NamingKey =
            Arc::new(wkey::cached_naming_key(&cfg, "t")?.ok_or_else(|| anyhow!("missing wkey"))?);
        let read = |rehash: bool| {
            let (cfg, naming_key) = (cfg.clone(), naming_key.clone());
            async move {
                let result = run(RunBackupRequest {
                    name: "t".to_string(),
                    config_dir: cfg.clone(),
                    ignore_rules: IgnoreRules::backupignore_only(),
                    dry_run: false,
                    rehash,
                    unchecked: Unchecked::NONE,
                    accept_unmounted: Vec::new(),
                    temp_dir: None,
                    lock: CatalogLock::try_acquire(&cfg, "t")?,
                    progress: None,
                    naming_key,
                    catalog_key: wkey::cached_keys(&cfg, "t")?.catalog_key,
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

        // Dated later than the clock: never to be trusted, read every run.
        // Dated back, it is read once more (the cache says it was racy), and
        // not after that.
        let c = src.join("c.txt");
        fs::write(&c, b"third")?;
        let later = std::time::SystemTime::now() + std::time::Duration::from_secs(3600);
        fs::File::options()
            .write(true)
            .open(&c)?
            .set_modified(later)?;
        assert_eq!(read(false).await?, (3, 1));
        assert_eq!(read(false).await?, (3, 1));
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
        naming_key: NamingKey,
    }

    impl CacheBackup {
        fn new(files: &[(&str, &[u8])]) -> Result<Self> {
            use crate::engine::create::{CreateBackupRequest, created as create};

            let tmp = TempRoot::new()?;
            let (cfg, src) = (tmp.path().join("cfg"), tmp.path().join("src"));
            fs::create_dir_all(&cfg)?;
            fs::create_dir_all(&src)?;
            for (name, content) in files {
                fs::write(src.join(name), content)?;
            }
            create(CreateBackupRequest {
                name: "t".to_string(),
                config_dir: cfg.clone(),
                directories: vec![src.clone()],
                files: Vec::new(),
                destinations: Vec::new(),
            })?;
            let naming_key: NamingKey = Arc::new(
                wkey::cached_naming_key(&cfg, "t")?.ok_or_else(|| anyhow!("missing wkey"))?,
            );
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
                name: "t".to_string(),
                config_dir: self.cfg.clone(),
                ignore_rules: IgnoreRules::backupignore_only(),
                dry_run: false,
                rehash,
                unchecked,
                accept_unmounted: Vec::new(),
                temp_dir: None,
                lock: CatalogLock::try_acquire(&self.cfg, "t")?,
                progress: None,
                naming_key: self.naming_key.clone(),
                catalog_key: wkey::cached_keys(&self.cfg, "t")?.catalog_key,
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
                 WHERE Entries.name = ?1 AND Entries.last_version IS NULL",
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
            (PathBuf::from(path), dev, 2, Volume { no_ctime, id })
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
            engine::{
                create::{CreateBackupRequest, created as create},
                testing::Blobs,
                wkey,
            },
            utils::stat::RACY_MARGIN,
        };

        let tmp = TempRoot::new()?;
        let (cfg, src, dest) = (
            tmp.path().join("cfg"),
            tmp.path().join("src"),
            tmp.path().join("dest"),
        );
        fs::create_dir_all(&cfg)?;
        fs::create_dir_all(&src)?;
        let a = src.join("a.txt");
        fs::write(&a, b"first")?;
        create(CreateBackupRequest {
            name: "t".to_string(),
            config_dir: cfg.clone(),
            directories: vec![src.clone()],
            files: Vec::new(),
            destinations: vec![dest.to_string_lossy().into_owned()],
        })?;
        let naming_key: NamingKey =
            Arc::new(wkey::cached_naming_key(&cfg, "t")?.ok_or_else(|| anyhow!("missing wkey"))?);
        let once = || {
            let (cfg, naming_key) = (cfg.clone(), naming_key.clone());
            async move {
                run(RunBackupRequest {
                    name: "t".to_string(),
                    config_dir: cfg.clone(),
                    ignore_rules: IgnoreRules::backupignore_only(),
                    dry_run: false,
                    rehash: false,
                    unchecked: Unchecked::NONE,
                    accept_unmounted: Vec::new(),
                    temp_dir: None,
                    lock: CatalogLock::try_acquire(&cfg, "t")?,
                    progress: None,
                    naming_key,
                    catalog_key: wkey::cached_keys(&cfg, "t")?.catalog_key,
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
        Blobs::new(&dest).remove(&first).await?;
        catalog.record_copy_states(&[(first, dest_id, CopyState::Lost)])?;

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
    async fn run_stores_blobs_that_decrypt_and_dedup() -> Result<()> {
        use crate::{
            engine::{
                create::{CreateBackupRequest, created as create},
                wkey,
            },
            utils::crypto::open_content,
        };

        let tmp = TempRoot::new()?;
        let cfg = tmp.path().join("cfg");
        let src = tmp.path().join("src");
        let dest = tmp.path().join("dest");
        fs::create_dir_all(&cfg)?;
        fs::create_dir_all(&src)?;

        // Two files with identical content (dedup) + one distinct.
        fs::write(src.join("a.txt"), b"hello world")?;
        fs::write(src.join("b.txt"), b"hello world")?;
        fs::write(src.join("c.txt"), b"different")?;

        let created = create(CreateBackupRequest {
            name: "t".to_string(),
            config_dir: cfg.clone(),
            directories: vec![src.clone()],
            files: Vec::new(),
            destinations: vec![dest.to_string_lossy().into_owned()],
        })?;
        let mnemonic = Mnemonic::parse_in_normalized(Language::English, &created.recovery_phrase)?;

        let naming_key: NamingKey =
            Arc::new(wkey::cached_naming_key(&cfg, "t")?.ok_or_else(|| anyhow!("missing wkey"))?);

        let result = run(RunBackupRequest {
            name: "t".to_string(),
            config_dir: cfg.clone(),
            ignore_rules: IgnoreRules::backupignore_only(),
            dry_run: false,
            rehash: false,
            unchecked: Unchecked::NONE,
            accept_unmounted: Vec::new(),
            temp_dir: None,
            lock: CatalogLock::try_acquire(&cfg, "t")?,
            progress: None,
            naming_key: naming_key.clone(),
            catalog_key: wkey::cached_keys(&cfg, "t")?.catalog_key,
        })
        .await?;

        // Three files, two unique contents -> two stored blobs to one destination.
        assert_eq!(result.scanned_files, 3);
        assert_eq!(result.stored_blobs, 2);
        assert_eq!(result.destination_count, 1);

        // The stored blob for "hello world" decrypts byte-for-byte.
        let id = blake3_keyed_bytes(b"hello world", &naming_key);
        let store = Blobs::new(&dest);
        assert!(store.exists(&id).await?);

        let catalog = SqliteCatalog::open(&cfg.join("t.db"))?;
        let (wrapped, eph) = catalog
            .wrapped_content_key(&id)?
            .ok_or_else(|| anyhow!("no wrapped key for content"))?;
        let key_vec = decrypt(&wrapped, &eph, &mnemonic, &content_key_aad(&id.to_hex()))?;
        let key: [u8; 32] = key_vec
            .as_slice()
            .try_into()
            .map_err(|_| anyhow!("bad key length"))?;
        let blob = store.get(&id).await?;
        let plaintext = open_content(&blob, &id.to_hex(), &key)?;
        assert_eq!(plaintext.as_slice(), b"hello world");

        // Re-run with no changes stores nothing new (dedup / idempotent).
        let again = run(RunBackupRequest {
            name: "t".to_string(),
            config_dir: cfg.clone(),
            ignore_rules: IgnoreRules::backupignore_only(),
            dry_run: false,
            rehash: false,
            unchecked: Unchecked::NONE,
            accept_unmounted: Vec::new(),
            temp_dir: None,
            lock: CatalogLock::try_acquire(&cfg, "t")?,
            progress: None,
            naming_key,
            catalog_key: wkey::cached_keys(&cfg, "t")?.catalog_key,
        })
        .await?;
        assert_eq!(again.stored_blobs, 0);

        Ok(())
    }

    /// An object at the name of a blob that this catalog did not write there
    /// (another catalog's, bytes from elsewhere) is left as it is: it is not
    /// written over, the destination does not hold the content, and the
    /// version is not held there. Once it is moved away, the next run stores
    /// the blob.
    #[tokio::test]
    async fn run_leaves_an_object_it_did_not_write() -> Result<()> {
        use crate::{
            engine::{
                create::{CreateBackupRequest, created as create},
                wkey,
            },
            utils::crypto::open_content,
        };

        let tmp = TempRoot::new()?;
        let cfg = tmp.path().join("cfg");
        let src = tmp.path().join("src");
        let dest = tmp.path().join("dest");
        fs::create_dir_all(&cfg)?;
        fs::create_dir_all(&src)?;
        fs::write(src.join("a.txt"), b"hello world")?;

        let created = create(CreateBackupRequest {
            name: "t".to_string(),
            config_dir: cfg.clone(),
            directories: vec![src.clone()],
            files: Vec::new(),
            destinations: vec![dest.to_string_lossy().into_owned()],
        })?;
        let mnemonic = Mnemonic::parse_in_normalized(Language::English, &created.recovery_phrase)?;
        let naming_key: NamingKey =
            Arc::new(wkey::cached_naming_key(&cfg, "t")?.ok_or_else(|| anyhow!("missing wkey"))?);
        let id = blake3_keyed_bytes(b"hello world", &naming_key);
        let store = Blobs::new(&dest);
        store.put(&id, b"not a blob of this catalog").await?;
        let run_once = || async {
            run(RunBackupRequest {
                name: "t".to_string(),
                config_dir: cfg.clone(),
                ignore_rules: IgnoreRules::backupignore_only(),
                dry_run: false,
                rehash: false,
                unchecked: Unchecked::NONE,
                accept_unmounted: Vec::new(),
                temp_dir: None,
                lock: CatalogLock::try_acquire(&cfg, "t")?,
                progress: None,
                naming_key: naming_key.clone(),
                catalog_key: wkey::cached_keys(&cfg, "t")?.catalog_key,
            })
            .await
        };

        let result = run_once().await?;
        assert_eq!(store.get(&id).await?, b"not a blob of this catalog");
        let [report] = result.destinations.as_slice() else {
            return Err(anyhow!("one destination"));
        };
        assert!(!report.held);
        let DestinationOutcome::Failed(reason) = &report.outcome else {
            return Err(anyhow!("the destination was said to be supplied"));
        };
        assert!(reason.contains("left as it is"), "{reason}");
        let catalog = SqliteCatalog::open(&cfg.join("t.db"))?;
        assert_eq!(catalog.recorded_copies()?.get(&id), Some(&Vec::new()));

        // Still there at the next run: still left.
        run_once().await?;
        assert_eq!(store.get(&id).await?, b"not a blob of this catalog");

        // Moved away: the blob is stored, under the key on record.
        store.remove(&id).await?;
        let result = run_once().await?;
        assert!(result.destinations.iter().all(|report| report.held));
        let (wrapped, eph) = catalog
            .wrapped_content_key(&id)?
            .ok_or_else(|| anyhow!("no wrapped key"))?;
        let key_vec = decrypt(&wrapped, &eph, &mnemonic, &content_key_aad(&id.to_hex()))?;
        let key: [u8; 32] = key_vec
            .as_slice()
            .try_into()
            .map_err(|_| anyhow!("bad key length"))?;
        let plaintext = open_content(&store.get(&id).await?, &id.to_hex(), &key)?;
        assert_eq!(plaintext.as_slice(), b"hello world");

        Ok(())
    }

    /// A backup named "t" with one source directory holding `a.txt`, one configured
    /// file outside every directory, and one filesystem destination.
    struct FileBackup {
        tmp: TempRoot,
        cfg: PathBuf,
        src: PathBuf,
        configured_file: PathBuf,
        dest: PathBuf,
        naming_key: NamingKey,
        mnemonic: Mnemonic,
    }

    impl FileBackup {
        fn new() -> Result<Self> {
            use crate::engine::{
                create::{CreateBackupRequest, created as create},
                wkey,
            };

            let tmp = TempRoot::new()?;
            let cfg = tmp.path().join("cfg");
            let src = tmp.path().join("src");
            let extra = tmp.path().join("extra");
            let configured_file = extra.join("only.txt");
            let dest = tmp.path().join("dest");
            fs::create_dir_all(&cfg)?;
            fs::create_dir_all(&src)?;
            fs::create_dir_all(&extra)?;
            fs::write(src.join("a.txt"), b"in the directory")?;
            fs::write(&configured_file, b"only by file")?;

            let created = create(CreateBackupRequest {
                name: "t".to_string(),
                config_dir: cfg.clone(),
                directories: vec![src.clone()],
                files: vec![configured_file.clone()],
                destinations: vec![dest.to_string_lossy().into_owned()],
            })?;
            let mnemonic =
                Mnemonic::parse_in_normalized(Language::English, &created.recovery_phrase)?;
            let naming_key: NamingKey = Arc::new(
                wkey::cached_naming_key(&cfg, "t")?.ok_or_else(|| anyhow!("missing wkey"))?,
            );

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

        /// A run of the backup, with the lock taken for it.
        fn request(&self, progress: Option<ProgressCallback>) -> Result<RunBackupRequest> {
            Ok(RunBackupRequest {
                name: "t".to_string(),
                config_dir: self.cfg.clone(),
                ignore_rules: IgnoreRules::backupignore_only(),
                dry_run: false,
                rehash: false,
                unchecked: Unchecked::NONE,
                accept_unmounted: Vec::new(),
                temp_dir: None,
                lock: CatalogLock::try_acquire(&self.cfg, "t")?,
                progress,
                naming_key: self.naming_key.clone(),
                catalog_key: wkey::cached_keys(&self.cfg, "t")?.catalog_key,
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

        /// The blob copies on record: the content id, and the directory of the
        /// destination that has the copy.
        fn recorded_blobs(catalog: &SqliteCatalog) -> Result<Vec<(ContentId, PathBuf)>> {
            let destinations = catalog.destinations()?;
            let mut blobs = Vec::new();
            for (id, holders) in catalog.recorded_copies()? {
                for holder in holders {
                    let destination = destinations
                        .iter()
                        .find(|destination| destination.id == holder)
                        .ok_or_else(|| anyhow!("a copy at a destination that is not configured"))?;
                    blobs.push((id, PathBuf::from(&destination.target)));
                }
            }
            blobs.sort();

            Ok(blobs)
        }

        /// Whether the key the catalog has for the content `id` opens the blob
        /// at `destination`, and the blob is that content.
        async fn opens(&self, destination: &Path, id: &ContentId) -> Result<bool> {
            use crate::utils::crypto::open_content;

            let Some((wrapped, eph)) = self.catalog()?.wrapped_content_key(id)? else {
                return Ok(false);
            };
            let key: [u8; 32] = decrypt(
                &wrapped,
                &eph,
                &self.mnemonic,
                &content_key_aad(&id.to_hex()),
            )?
            .as_slice()
            .try_into()
            .map_err(|_| anyhow!("bad key length"))?;
            let blob = Blobs::new(destination).get(id).await?;

            Ok(open_content(&blob, &id.to_hex(), &key)
                .is_ok_and(|plain| blake3_keyed_bytes(&plain, &self.naming_key) == *id))
        }

        fn catalog(&self) -> Result<SqliteCatalog> {
            SqliteCatalog::open(&self.cfg.join("t.db"))
        }

        /// Make the backup's destinations these directories, made as `edit`
        /// makes them (what is there already is left as it is).
        fn set_destinations(&self, destinations: &[&Path]) -> Result<()> {
            crate::engine::testing::set_destinations(&self.cfg, "t", destinations)
        }

        /// Whether `destination` holds the blob of `contents` and the key the
        /// catalog has for it opens that blob: what a restore from there needs.
        async fn restores_from(&self, destination: &Path, contents: &[u8]) -> Result<bool> {
            use crate::utils::crypto::open_content;

            let id = blake3_keyed_bytes(contents, &self.naming_key);
            let store = Blobs::new(destination);
            if !store.exists(&id).await? {
                return Ok(false);
            }
            let (wrapped, eph) = self
                .catalog()?
                .wrapped_content_key(&id)?
                .ok_or_else(|| anyhow!("no wrapped key for content"))?;
            let key: [u8; 32] = decrypt(
                &wrapped,
                &eph,
                &self.mnemonic,
                &content_key_aad(&id.to_hex()),
            )?
            .as_slice()
            .try_into()
            .map_err(|_| anyhow!("bad key length"))?;
            let blob = store.get(&id).await?;

            Ok(open_content(&blob, &id.to_hex(), &key)
                .is_ok_and(|plain| plain.as_slice() == contents))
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
        async fn is_stored(&self, contents: &[u8]) -> Result<bool> {
            let id = blake3_keyed_bytes(contents, &self.naming_key);
            let catalog = SqliteCatalog::open(&self.cfg.join("t.db"))?;
            Ok(catalog.is_stored(&id)? || Blobs::new(&self.dest).exists(&id).await?)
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
        assert_eq!(empty_entry.attributes, Observed::of(&metadata).attributes);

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
    async fn configured_file_outside_directories_is_backed_up() -> Result<()> {
        let backup = FileBackup::new()?;

        let result = backup.run().await?;

        assert_eq!(result.scanned_files, 2);
        assert_eq!(result.stored_blobs, 2);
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
        assert!(Blobs::new(&backup.dest).exists(&id).await?);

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
            name: "t".to_string(),
            config_dir: backup.cfg.clone(),
            ignore_rules: IgnoreRules::backupignore_only(),
            dry_run: false,
            rehash: false,
            unchecked: Unchecked::NONE,
            accept_unmounted: Vec::new(),
            temp_dir: None,
            progress: Some(progress),
            naming_key: backup.naming_key.clone(),
            catalog_key: wkey::cached_keys(&backup.cfg, "t")?.catalog_key,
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
            name: "t".to_string(),
            config_dir: backup.cfg.clone(),
            ignore_rules: IgnoreRules::backupignore_only(),
            dry_run: false,
            rehash: false,
            unchecked: Unchecked::NONE,
            accept_unmounted: Vec::new(),
            temp_dir: None,
            progress: None,
            naming_key: backup.naming_key.clone(),
            catalog_key: wkey::cached_keys(&backup.cfg, "t")?.catalog_key,
            lock: CatalogLock::try_acquire(&backup.cfg, "other")?,
        })
        .await;
        let Err(err) = refused else {
            return Err(anyhow!("a run went ahead under the lock of another backup"));
        };
        assert!(err.to_string().contains("not the lock of backup"), "{err}");
        assert!(!backup.is_stored(b"in the directory").await?);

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

        // When the run starts to store, one file changes and the skipped-files log
        // cannot be written any more: the run cannot say what it left out, and
        // fails while its other workers are storing.
        let changed = backup.src.join("f0.txt");
        let log = backup.cfg.join("t-skipped_files.log");
        let progress: ProgressCallback = {
            let (changed, log) = (changed.clone(), log.clone());
            Arc::new(move |event| {
                if matches!(event, RunProgress::StorePhaseStarted(_)) {
                    let _ = fs::write(&changed, b"changed since the scan");
                    let _ = fs::remove_file(&log);
                    let _ = fs::create_dir(&log);
                }
            })
        };

        assert!(backup.run_with(Some(progress)).await.is_err());
        // The lock is free, and nothing is still being written.
        let lock = CatalogLock::try_acquire(&backup.cfg, "t")?;
        let stored = files_below(&backup.dest)?;
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(files_below(&backup.dest)?, stored);
        assert_eq!(backup.catalog()?.latest_version()?, None);
        drop(lock);

        // With the obstacle gone the next run stores everything, and every blob
        // opens with the key the catalog holds for it.
        fs::remove_dir(&log)?;
        let result = backup.run().await?;
        assert_eq!(result.skipped_entries, 0);
        if let Some(first) = contents.first_mut() {
            *first = b"changed since the scan".to_vec();
        }
        for content in &contents {
            assert!(backup.restores_from(&backup.dest, content).await?);
        }

        Ok(())
    }

    /// The run of the issue: content that was recorded while the backup had no
    /// destination is stored once it has one.
    #[tokio::test]
    async fn content_recorded_without_a_destination_is_stored_once_there_is_one() -> Result<()> {
        let backup = FileBackup::new()?;
        backup.set_destinations(&[])?;

        let first = backup.run().await?;
        assert_eq!((first.stored_blobs, first.destination_count), (0, 0));
        assert_eq!(first.destinations, Vec::new());
        // Nothing but what enrollment made: the marker and the directory its
        // temporary file was in.
        let namespace = crate::engine::testing::namespace_dir(&backup.dest)?;
        let mut names = fs::read_dir(namespace)?
            .map(|entry| entry.map(|entry| entry.file_name()))
            .collect::<std::io::Result<Vec<_>>>()?;
        names.sort();
        assert_eq!(names, [".tmp", "destination"]);

        backup.set_destinations(&[&backup.dest])?;
        let second = backup.run().await?;
        assert_eq!((second.stored_blobs, second.destination_count), (2, 1));
        assert_eq!(
            second.destinations,
            vec![DestinationReport {
                target: backup.dest.to_string_lossy().into_owned(),
                stored: 2,
                held: true,
                sealed: true,
                outcome: DestinationOutcome::Supplied,
            }]
        );
        for contents in [&b"in the directory"[..], b"only by file"] {
            assert!(backup.restores_from(&backup.dest, contents).await?);
        }
        // The earlier version has the same files: it is restorable from there too.
        assert_eq!(backup.held(first.version)?, vec![true]);
        assert_eq!(backup.held(second.version)?, vec![true]);

        // Nothing is left to store.
        let third = backup.run().await?;
        assert_eq!(third.stored_blobs, 0);
        assert_eq!(backup.held(third.version)?, vec![true]);

        Ok(())
    }

    /// A destination that is added later gets, on the next run, every blob of
    /// what is backed up now: the same bytes the first destination holds, so the
    /// key in the catalog opens both.
    #[tokio::test]
    async fn a_destination_added_later_is_backfilled() -> Result<()> {
        let backup = FileBackup::new()?;
        let second_dest = backup.tmp.path().join("dest2");

        // Version 1 has a file that version 2 no longer has.
        fs::write(backup.src.join("gone.txt"), b"only in version 1")?;
        let v1 = backup.run().await?;
        fs::remove_file(backup.src.join("gone.txt"))?;
        let v2 = backup.run().await?;
        assert_eq!((v1.stored_blobs, v2.stored_blobs), (3, 0));
        let id = blake3_keyed_bytes(b"in the directory", &backup.naming_key);
        let key = backup.catalog()?.wrapped_content_key(&id)?;

        backup.set_destinations(&[&backup.dest, &second_dest])?;
        // Nothing is there yet, so nothing is restorable from it.
        assert_eq!(backup.held(v2.version)?, vec![true, false]);

        let v3 = backup.run().await?;
        assert_eq!((v3.stored_blobs, v3.destination_count), (2, 2));
        let stored: Vec<(usize, bool)> = v3
            .destinations
            .iter()
            .map(|destination| (destination.stored, destination.held))
            .collect();
        assert_eq!(stored, vec![(0, true), (2, true)]);

        assert_eq!(backup.catalog()?.wrapped_content_key(&id)?, key);
        for contents in [&b"in the directory"[..], b"only by file"] {
            assert!(backup.restores_from(&second_dest, contents).await?);
            let id = blake3_keyed_bytes(contents, &backup.naming_key);
            assert_eq!(
                Blobs::new(&second_dest).get(&id).await?,
                Blobs::new(&backup.dest).get(&id).await?
            );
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
            assert_eq!(result.stored_blobs, 3);
            assert_eq!(backup.held(result.version)?, vec![true]);
            let id = backup
                .catalog()?
                .restore_entries(result.version)?
                .into_iter()
                .find(|entry| entry.path == large)
                .map(|entry| entry.hash)
                .ok_or_else(|| anyhow!("the large file is not in the version"))?;
            assert!(Blobs::new(&backup.dest).exists(&id).await?);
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

    /// A configuration directory below a source: its key caches are not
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
        fs::create_dir_all(&cfg)?;
        fs::write(src.join("a.txt"), b"a")?;
        let linked = tmp.path().join("linked");
        std::os::unix::fs::symlink(&cfg, &linked)?;
        create(CreateBackupRequest {
            name: "other".to_string(),
            config_dir: cfg.clone(),
            directories: Vec::new(),
            files: Vec::new(),
            destinations: Vec::new(),
        })?;
        create(CreateBackupRequest {
            name: "t".to_string(),
            config_dir: cfg.clone(),
            directories: vec![src.clone()],
            files: vec![cfg.join("t.wkey"), linked.join("other.wkey")],
            destinations: vec![dest.to_string_lossy().into_owned()],
        })?;
        // A file of that name elsewhere is an ordinary file; a hard link to a
        // cache, whatever its name, is the cache.
        fs::write(src.join("elsewhere.wkey"), b"not a cache")?;
        fs::create_dir(src.join("sub"))?;
        fs::hard_link(cfg.join("t.wkey"), src.join("sub").join("keys"))?;

        let naming_key: NamingKey =
            Arc::new(wkey::cached_naming_key(&cfg, "t")?.ok_or_else(|| anyhow!("missing wkey"))?);
        let result = run(RunBackupRequest {
            name: "t".to_string(),
            config_dir: cfg.clone(),
            ignore_rules: IgnoreRules::backupignore_only(),
            dry_run: false,
            rehash: false,
            unchecked: Unchecked::NONE,
            accept_unmounted: Vec::new(),
            temp_dir: None,
            lock: CatalogLock::try_acquire(&cfg, "t")?,
            progress: None,
            naming_key,
            catalog_key: wkey::cached_keys(&cfg, "t")?.catalog_key,
        })
        .await?;

        let catalog = SqliteCatalog::open(&cfg.join("t.db"))?;
        let stored: Vec<PathBuf> = catalog
            .restore_entries(result.version)?
            .into_iter()
            .map(|entry| entry.path)
            .collect();
        assert!(stored.contains(&src.join("a.txt")), "{stored:?}");
        assert!(stored.contains(&src.join("elsewhere.wkey")), "{stored:?}");
        assert!(stored.contains(&cfg.join("t.db")), "{stored:?}");
        for cache in ["t.wkey", "other.wkey"] {
            assert!(!stored.contains(&cfg.join(cache)), "{stored:?}");
            assert!(!stored.contains(&linked.join(cache)), "{stored:?}");
        }
        assert!(
            !stored.contains(&src.join("sub").join("keys")),
            "{stored:?}"
        );
        let log = fs::read_to_string(cfg.join("t-skipped_files.log"))?;
        for cache in [
            cfg.join("t.wkey"),
            cfg.join("other.wkey"),
            src.join("sub").join("keys"),
        ] {
            assert!(
                log.contains(&format!("Key cache left out: {}", cache.display())),
                "{log}"
            );
        }
        // A configured file whose directory leads through a link is not the
        // configured file, whatever it is, and is not scanned.
        assert!(
            log.contains(&linked.join("other.wkey").display().to_string()),
            "{log}"
        );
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
        let publishing = cfg.join(".other.publish");
        fs::create_dir_all(&publishing)?;
        fs::write(publishing.join("snapshot"), b"a catalog being sealed")?;
        fs::write(publishing.join("4.catalog"), b"a sealed catalog")?;
        fs::write(src.join("a.txt"), b"a")?;
        create(CreateBackupRequest {
            name: "t".to_string(),
            config_dir: cfg.clone(),
            directories: vec![src.clone()],
            files: vec![publishing.join("snapshot")],
            destinations: Vec::new(),
        })?;

        let naming_key: NamingKey =
            Arc::new(wkey::cached_naming_key(&cfg, "t")?.ok_or_else(|| anyhow!("missing wkey"))?);
        let result = run(RunBackupRequest {
            name: "t".to_string(),
            config_dir: cfg.clone(),
            ignore_rules: IgnoreRules::backupignore_only(),
            dry_run: false,
            rehash: false,
            unchecked: Unchecked::NONE,
            accept_unmounted: Vec::new(),
            temp_dir: None,
            lock: CatalogLock::try_acquire(&cfg, "t")?,
            progress: None,
            naming_key,
            catalog_key: wkey::cached_keys(&cfg, "t")?.catalog_key,
        })
        .await?;

        let stored: Vec<PathBuf> = SqliteCatalog::open(&cfg.join("t.db"))?
            .restore_entries(result.version)?
            .into_iter()
            .map(|entry| entry.path)
            .collect();
        assert!(stored.contains(&src.join("a.txt")), "{stored:?}");
        let log = fs::read_to_string(cfg.join("t-skipped_files.log"))?;
        for file in [publishing.join("snapshot"), publishing.join("4.catalog")] {
            assert!(!stored.contains(&file), "{stored:?}");
            assert!(
                log.contains(&format!(
                    "Catalog being published left out: {}",
                    file.display()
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
        fs::write(cfg.join("t.wkey"), b"keys")?;
        let alias = tmp.path().join("alias");
        fs::hard_link(cfg.join("t.wkey"), &alias)?;
        let ordinary = tmp.path().join("ordinary");
        fs::write(&ordinary, b"data")?;

        let caches = KeyCaches::of(&cfg).await?;
        let metadata = |path: &Path| fs::metadata(path).ok().as_ref().and_then(identity_of);
        assert!(caches.holds(&alias, metadata(&alias)));
        assert!(!caches.holds(&ordinary, metadata(&ordinary)));

        // The cache is replaced, as a write of it does.
        fs::write(cfg.join(".t.tmp.wkey"), b"keys")?;
        fs::rename(cfg.join(".t.tmp.wkey"), cfg.join("t.wkey"))?;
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
                .holds_configured(&tmp.path().join("missing").join("t.wkey"))
                .await
                .is_err()
        );
        Ok(())
    }

    /// A key cache that cannot be looked at fails the run before it changes
    /// anything: the last log is kept and no version is started.
    #[tokio::test]
    async fn a_cache_that_cannot_be_looked_at_stops_the_run_first() -> Result<()> {
        use std::os::unix::fs::PermissionsExt;

        let backup = FileBackup::new()?;
        let skipped = backup.cfg.join("t-skipped_files.log");
        fs::write(&skipped, b"skipped by the last run\n")?;
        let other = backup.cfg.join("other.wkey");
        fs::write(&other, b"keys")?;
        fs::set_permissions(&other, fs::Permissions::from_mode(0o000))?;
        if fs::File::open(&other).is_ok() {
            // Run as root: nothing to see.
            return Ok(());
        }

        let refused = backup.run().await;
        fs::set_permissions(&other, fs::Permissions::from_mode(0o600))?;
        let Err(err) = refused else {
            return Err(anyhow!("ran without looking at every key cache"));
        };
        let message = format!("{err:#}");
        assert!(
            message.contains("Cannot look at the key cache"),
            "{message}"
        );
        assert!(message.contains("other.wkey"), "{message}");
        assert_eq!(fs::read(&skipped)?, b"skipped by the last run\n");
        // No version was started, finished or not: the next run is version 1.
        backup.run().await?;
        assert_eq!(backup.catalog()?.latest_version()?, Some(1));
        Ok(())
    }

    /// A run keeps the blobs that are too long for memory in the temporary
    /// directory it is given. One that cannot be used fails the run before a
    /// version is made, whether or not a blob would have gone there.
    #[tokio::test]
    async fn a_run_keeps_long_blobs_in_its_temporary_directory() -> Result<()> {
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
        assert_eq!(result.stored_blobs, 3);
        assert_eq!(backup.held(result.version)?, vec![true]);
        // Nothing is left of what was kept there.
        assert_eq!(fs::read_dir(&temp)?.count(), 0);

        Ok(())
    }

    /// A copy is passed on to a destination that lacks the blob only when its
    /// bytes are those of the blob that was sealed. A copy that was damaged
    /// where it lies is not copied: the destination stays incomplete, and what
    /// it has without a record (here a good copy, left by a run that was
    /// stopped) is not written over with the damaged bytes.
    #[tokio::test]
    async fn a_damaged_copy_is_not_backfilled() -> Result<()> {
        // Damaged by a bit that changed, or by what was added after the blob:
        // the beginning of such a copy is the blob, and is not taken for it.
        for grown in [false, true] {
            let backup = FileBackup::new()?;
            let second_dest = backup.tmp.path().join("dest2");
            let v1 = backup.run().await?;
            assert_eq!(v1.stored_blobs, 2);
            let id = blake3_keyed_bytes(b"in the directory", &backup.naming_key);
            let other = blake3_keyed_bytes(b"only by file", &backup.naming_key);
            let (first, second) = (Blobs::new(&backup.dest), Blobs::new(&second_dest));
            backup.set_destinations(&[&backup.dest, &second_dest])?;

            // A good copy is at the new destination, which has no record of it.
            let good = first.get(&id).await?;
            let mut damaged = good.clone();
            if grown {
                damaged.extend_from_slice(b"more");
            } else if let Some(last) = damaged.last_mut() {
                *last ^= 1;
            }
            first.put(&id, &damaged).await?;
            second.put(&id, &good).await?;

            let v2 = backup.run().await?;

            // The blob that is whole was copied; the damaged one went nowhere.
            assert_eq!(second.get(&other).await?, first.get(&other).await?);
            assert_eq!(second.get(&id).await?, good);
            assert_eq!(first.get(&id).await?, damaged);
            let report = v2
                .destinations
                .get(1)
                .ok_or_else(|| anyhow!("no second destination"))?;
            assert_eq!((report.stored, report.held), (1, false));
            let DestinationOutcome::Failed(reason) = &report.outcome else {
                return Err(anyhow!("the destination is said to be complete"));
            };
            assert!(reason.contains("is damaged and was not copied"), "{reason}");
            assert_eq!(backup.held(v2.version)?, vec![true, false]);
        }

        Ok(())
    }

    /// A destination that lacks a blob gets it from the first destination
    /// whose copy is the blob on record: one that grew, or that is not there
    /// any more, is passed over, and keeps its record (a run does not
    /// reconcile the records with the destinations).
    #[tokio::test]
    async fn a_good_copy_is_found_behind_the_ones_that_are_not() -> Result<()> {
        let backup = FileBackup::new()?;
        let second_dest = backup.tmp.path().join("dest2");
        let third_dest = backup.tmp.path().join("dest3");
        backup.set_destinations(&[&backup.dest, &second_dest, &third_dest])?;
        let v1 = backup.run().await?;
        assert_eq!(backup.held(v1.version)?, vec![true, true, true]);
        let grown = blake3_keyed_bytes(b"in the directory", &backup.naming_key);
        let gone = blake3_keyed_bytes(b"only by file", &backup.naming_key);
        let (first, second, third) = (
            Blobs::new(&backup.dest),
            Blobs::new(&second_dest),
            Blobs::new(&third_dest),
        );
        let good = [third.get(&grown).await?, third.get(&gone).await?];

        // At the first destination one copy got longer and the other is gone;
        // at the second it is the other way round.
        let mut longer = good.first().cloned().unwrap_or_default();
        longer.extend_from_slice(b"more");
        first.put(&grown, &longer).await?;
        let grown_len = longer.len();
        first.remove(&gone).await?;
        second.remove(&grown).await?;
        let mut longer = good.get(1).cloned().unwrap_or_default();
        longer.extend_from_slice(b"more");
        second.put(&gone, &longer).await?;

        let fourth_dest = backup.tmp.path().join("dest4");
        backup.set_destinations(&[&backup.dest, &second_dest, &third_dest, &fourth_dest])?;
        let v2 = backup.run().await?;

        let fourth = Blobs::new(&fourth_dest);
        assert_eq!([fourth.get(&grown).await?, fourth.get(&gone).await?], good);
        assert_eq!(backup.held(v2.version)?, vec![true, true, true, true]);
        // What is not the blob stays as it was found.
        assert_eq!(first.get(&grown).await?.len(), grown_len);
        assert!(!first.exists(&gone).await?);

        Ok(())
    }

    /// The file of a blob at a filesystem destination.
    fn blob_file(destination: &Path, id: &ContentId) -> Result<PathBuf> {
        crate::engine::testing::blob_path(destination, id)
    }

    /// A run that is stopped while it stores keeps what it stored: each blob it
    /// put on record is opened by the key in the catalog, and the next run
    /// leaves those alone and writes only what is still lacking.
    #[test]
    fn a_run_that_is_stopped_keeps_what_it_stored() -> Result<()> {
        use crate::engine::testing::{Stepper, stepping_runtime};
        use std::os::unix::fs::MetadataExt;

        let backup = FileBackup::new()?;
        let second = backup.tmp.path().join("dest2");
        backup.set_destinations(&[&backup.dest, &second])?;
        let mut contents = vec![b"in the directory".to_vec(), b"only by file".to_vec()];
        for number in 0..10 {
            let content = format!("content {number}").into_bytes();
            fs::write(backup.src.join(format!("{number}.txt")), &content)?;
            contents.push(content);
        }
        // Each of the two destinations is to get every blob.
        let total = 2 * contents.len();
        let catalog = backup.catalog()?;

        // The run is let go a little at a time until a few blobs are on record,
        // and is stopped there.
        let runtime = stepping_runtime()?;
        let stepper = runtime.block_on(async {
            let mut stepper = Stepper::hold().await?;
            let run = tokio::spawn(run(backup.request(None)?));
            while FileBackup::recorded_blobs(&catalog)?.len() < 3 {
                stepper.step().await?;
                if run.is_finished() {
                    return Err(anyhow!("the run ended before it was stopped"));
                }
            }
            Ok(stepper)
        })?;
        stepper.stop(runtime);
        backup.wait_for_lock()?;

        // No version is recorded, and some of the blobs are.
        assert_eq!(catalog.latest_version()?, None);
        let kept = FileBackup::recorded_blobs(&catalog)?;
        assert!((3..total).contains(&kept.len()), "{} copies", kept.len());

        tokio::runtime::Runtime::new()?.block_on(async {
            let mut files = Vec::new();
            for (id, destination) in &kept {
                assert!(backup.opens(destination, id).await?, "{id}");
                files.push(fs::metadata(blob_file(destination, id)?)?.ino());
            }

            let next = backup.run().await?;
            let written: usize = next.destinations.iter().map(|report| report.stored).sum();
            assert_eq!(written, total - kept.len());
            assert_eq!(backup.held(next.version)?, vec![true, true]);

            // What was on record was not written again.
            for ((id, destination), file) in kept.iter().zip(files) {
                assert_eq!(fs::metadata(blob_file(destination, id)?)?.ino(), file);
            }
            for content in &contents {
                assert!(backup.restores_from(&backup.dest, content).await?);
                assert!(backup.restores_from(&second, content).await?);
            }

            Ok(())
        })
    }

    /// A blob that goes to two destinations is on record at the first before it
    /// is written to the second: a run that is stopped in between keeps that
    /// copy.
    #[test]
    fn a_copy_is_on_record_before_the_next_one_is_written() -> Result<()> {
        use crate::engine::testing::{Stepper, stepping_runtime};
        use std::time::Duration;

        let backup = FileBackup::new()?;
        let second = backup.tmp.path().join("dest2");
        backup.set_destinations(&[&backup.dest, &second])?;
        let catalog = backup.catalog()?;
        let id = blake3_keyed_bytes(b"in the directory", &backup.naming_key);

        stepping_runtime()?.block_on(async {
            let mut stepper = Stepper::hold().await?;
            let run = tokio::spawn(run(backup.request(None)?));

            // The run is let go a little at a time, up to the first copy of the
            // blob on record.
            loop {
                stepper.step().await?;
                if run.is_finished() {
                    return Err(anyhow!("the run ended before its first copy was on record"));
                }
                let recorded = catalog.recorded_copies()?;
                if recorded.get(&id).is_some_and(|holders| holders.len() == 1) {
                    break;
                }
            }
            // The other destination is yet to get the blob.
            assert!(blob_file(&backup.dest, &id)?.is_file());
            assert!(!blob_file(&second, &id)?.exists());

            drop(stepper);
            let result = tokio::time::timeout(Duration::from_secs(30), run).await???;
            assert_eq!(backup.held(result.version)?, vec![true, true]);
            assert!(backup.opens(&second, &id).await?);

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
        for contents in [&b"in the directory"[..], b"only by file"] {
            let id = blake3_keyed_bytes(contents, &backup.naming_key);
            let blob = Blobs::new(&backup.dest).get(&id).await?;
            Blobs::new(&second).put(&id, &blob).await?;
            catalog.record_copy_states(&[(id, added, CopyState::Uploaded)])?;
        }
        assert_eq!(backup.held(v1.version)?, vec![true, false]);

        let next = backup.run().await?;
        assert_eq!(next.stored_blobs, 0);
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

        rusqlite::Connection::open(backup.cfg.join("t.db"))?.execute(
            "DELETE FROM HeldVersions
             WHERE dest_id = (SELECT dest_id FROM Destinations WHERE target = ?1)",
            [backup.dest.to_string_lossy()],
        )?;
        let marker = crate::engine::testing::namespace_dir(&backup.dest)?.join("destination");
        let kept = backup.tmp.path().join("marker");
        fs::rename(&marker, &kept)?;

        let second = backup.run().await?;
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

    /// A destination that cannot be written to does not stop the run: the other
    /// one is supplied and holds the version, the failed one is reported and does
    /// not. Once it works again, the next run brings it up to date.
    #[tokio::test]
    async fn a_destination_that_fails_leaves_the_other_sealed() -> Result<()> {
        let backup = FileBackup::new()?;
        let broken = backup.tmp.path().join("broken");
        backup.set_destinations(&[&backup.dest, &broken])?;
        // The disk is taken away, and a file is where its directory has to be.
        let away = backup.tmp.path().join("away");
        fs::rename(&broken, &away)?;
        fs::write(&broken, "in the way")?;

        let first = backup.run().await?;
        assert_eq!((first.stored_blobs, first.destination_count), (2, 2));
        let [healthy, failed] = first.destinations.as_slice() else {
            return Err(anyhow!("expected two destinations"));
        };
        assert_eq!(
            (healthy.stored, healthy.held, &healthy.outcome),
            (2, true, &DestinationOutcome::Supplied)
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
                (2, true, &DestinationOutcome::Supplied)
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
        backup.run().await?;
        let recorded = |backup: &FileBackup| -> Result<usize> {
            Ok(backup
                .catalog()?
                .recorded_copies()?
                .values()
                .map(Vec::len)
                .sum())
        };
        assert_eq!(recorded(&backup)?, 4);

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
                if err.contains("is its disk mounted?")),
            "{:?}",
            unmounted.outcome
        );
        assert_eq!(fs::read_dir(&second)?.count(), 0);
        assert_eq!(recorded(&backup)?, 4);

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

    /// The disk of the only destination is away, a repair found its copies
    /// gone, and nothing can be written where it was. The run seals the content
    /// again and stores it nowhere: the catalog keeps the key, which is the one
    /// that opens the blobs on the disk when it is back.
    #[tokio::test]
    async fn a_run_that_stores_nothing_keeps_the_recorded_key() -> Result<()> {
        use crate::db::sqlite::CopyState;

        let backup = FileBackup::new()?;
        backup.run().await?;
        let away = backup.tmp.path().join("away");
        fs::rename(&backup.dest, &away)?;
        fs::write(&backup.dest, "in the way")?;
        // What a repair records when it finds the copies gone.
        let catalog = backup.catalog()?;
        let lost: Vec<(ContentId, i64, CopyState)> = catalog
            .recorded_copies()?
            .into_iter()
            .flat_map(|(hash, holders)| {
                holders
                    .into_iter()
                    .map(move |dest_id| (hash, dest_id, CopyState::Lost))
            })
            .collect();
        assert_eq!(lost.len(), 2);
        catalog.record_copy_states(&lost)?;

        let second = backup.run().await?;
        assert_eq!(second.stored_blobs, 0);
        assert!(matches!(
            second
                .destinations
                .first()
                .map(|destination| &destination.outcome),
            Some(DestinationOutcome::Failed(_))
        ));

        fs::remove_file(&backup.dest)?;
        fs::rename(&away, &backup.dest)?;
        for contents in [&b"in the directory"[..], b"only by file"] {
            assert!(backup.restores_from(&backup.dest, contents).await?);
        }

        Ok(())
    }

    /// When the only destination fails, the version is still recorded, sealed
    /// nowhere, and the next run stores what it could not: under a key the
    /// catalog holds.
    #[tokio::test]
    async fn content_that_reached_no_destination_is_stored_by_the_next_run() -> Result<()> {
        let backup = FileBackup::new()?;
        // The disk is taken away, and a file is where its directory was.
        let away = backup.tmp.path().join("away");
        fs::rename(&backup.dest, &away)?;
        fs::write(&backup.dest, "in the way")?;

        let first = backup.run().await?;
        assert_eq!(first.stored_blobs, 0);
        assert!(matches!(
            first
                .destinations
                .first()
                .map(|destination| &destination.outcome),
            Some(DestinationOutcome::Failed(_))
        ));
        assert_eq!(backup.held(first.version)?, vec![false]);
        assert_eq!(backup.catalog()?.latest_version()?, Some(first.version));

        // The disk is back.
        fs::remove_file(&backup.dest)?;
        fs::rename(&away, &backup.dest)?;
        let second = backup.run().await?;
        assert_eq!(second.stored_blobs, 2);
        assert_eq!(backup.held(first.version)?, vec![true]);
        assert_eq!(backup.held(second.version)?, vec![true]);
        for contents in [&b"in the directory"[..], b"only by file"] {
            assert!(backup.restores_from(&backup.dest, contents).await?);
        }

        Ok(())
    }

    /// Two files have the same content, and the one the run reads to store it has
    /// changed since the scan: the blob is sealed from the other one, which stays
    /// in the version. Only the changed file is left out, and logged.
    #[tokio::test]
    async fn a_changed_file_does_not_keep_its_twin_out_of_the_version() -> Result<()> {
        let backup = FileBackup::new()?;
        let twins = [backup.src.join("twin1.txt"), backup.src.join("twin2.txt")];
        for twin in &twins {
            fs::write(twin, b"the same in both")?;
        }

        // The file a worker is about to read for the twins' content changes just
        // before it is read.
        let changed = Arc::new(Mutex::new(None::<PathBuf>));
        let progress: ProgressCallback = {
            let (twins, changed) = (twins.clone(), changed.clone());
            let storing = AtomicBool::new(false);
            Arc::new(move |event| match event {
                RunProgress::StorePhaseStarted(_) => storing.store(true, Ordering::Relaxed),
                RunProgress::ProcessingFile { path, .. }
                    if storing.load(Ordering::Relaxed) && twins.contains(&path) =>
                {
                    let mut changed = changed.lock().unwrap_or_else(PoisonError::into_inner);
                    if changed.is_none() {
                        let _ = fs::write(&path, b"changed since the scan");
                        *changed = Some(path);
                    }
                }
                _ => {}
            })
        };
        let result = backup.run_with(Some(progress)).await?;

        let changed = changed
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
            .ok_or_else(|| anyhow!("no twin was read"))?;
        let kept = twins
            .iter()
            .find(|twin| **twin != changed)
            .ok_or_else(|| anyhow!("no other twin"))?;
        assert_eq!(result.skipped_entries, 1);
        assert_eq!(
            fs::read_to_string(&result.skipped_files_log)?,
            format!("Changed during backup, skipped: {}\n", changed.display())
        );
        let paths = backup.restored_paths(result.version)?;
        assert!(paths.contains(kept), "{paths:?}");
        assert!(!paths.contains(&changed), "{paths:?}");
        assert!(
            backup
                .restores_from(&backup.dest, b"the same in both")
                .await?
        );
        assert_eq!(backup.held(result.version)?, vec![true]);

        // The next run has both: the changed file with what it holds now.
        let next = backup.run().await?;
        assert_eq!(next.skipped_entries, 0);
        assert!(backup.restored_paths(next.version)?.contains(&changed));
        assert!(
            backup
                .restores_from(&backup.dest, b"changed since the scan")
                .await?
        );

        Ok(())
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
                (2, true, &DestinationOutcome::Supplied)
            ]
        );
        for contents in [&b"in the directory"[..], b"only by file"] {
            assert!(backup.restores_from(&second_dest, contents).await?);
        }

        Ok(())
    }

    /// Many blobs are sealed again at once, on several threads, and each key is
    /// recorded with its copies: content that was recorded without a
    /// destination is stored in full by one run.
    #[tokio::test(flavor = "multi_thread", worker_threads = 8)]
    async fn content_recorded_without_a_destination_is_stored_in_parallel() -> Result<()> {
        let backup = FileBackup::new()?;
        backup.set_destinations(&[])?;
        for index in 0..300 {
            fs::write(
                backup.src.join(format!("f{index}.txt")),
                format!("content {index}"),
            )?;
        }
        let first = backup.run().await?;
        assert_eq!(first.stored_blobs, 0);

        backup.set_destinations(&[&backup.dest])?;
        let second = backup.run().await?;
        assert_eq!(second.stored_blobs, 302);
        assert_eq!(
            second
                .destinations
                .first()
                .map(|destination| &destination.outcome),
            Some(&DestinationOutcome::Supplied)
        );
        assert_eq!(backup.held(first.version)?, vec![true]);
        assert_eq!(backup.held(second.version)?, vec![true]);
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

    /// A file that could not be read stays in the version, but its content was
    /// never stored and there is nothing to store it from: the destination is
    /// reported as not complete, and the run as not having supplied it.
    #[tokio::test]
    async fn a_kept_file_that_was_never_stored_leaves_the_destination_incomplete() -> Result<()> {
        let backup = FileBackup::new()?;
        backup.set_destinations(&[])?;
        backup.run().await?;

        backup.set_destinations(&[&backup.dest])?;
        fs::remove_file(&backup.configured_file)?;
        fs::create_dir(&backup.configured_file)?;

        let result = backup.run().await?;
        assert_eq!(result.skipped_entries, 1);
        let [destination] = result.destinations.as_slice() else {
            return Err(anyhow!("expected one destination"));
        };
        assert_eq!((destination.stored, destination.held), (1, false));
        let DestinationOutcome::Failed(reason) = &destination.outcome else {
            return Err(anyhow!("the incomplete destination was not reported"));
        };
        assert!(reason.contains("there is no copy of"), "{reason}");
        assert!(
            backup
                .restores_from(&backup.dest, b"in the directory")
                .await?
        );

        Ok(())
    }

    /// A copy that is not there to be read holds back its own blob only: the
    /// destination that was to get it still gets every other blob, and is
    /// reported as not complete.
    #[tokio::test]
    async fn a_copy_that_cannot_be_read_holds_back_only_its_blob() -> Result<()> {
        let backup = FileBackup::new()?;
        let second_dest = backup.tmp.path().join("dest2");
        for index in 0..20 {
            fs::write(
                backup.src.join(format!("f{index}.txt")),
                format!("content {index}"),
            )?;
        }
        backup.run().await?;

        // Where one blob was there is a directory now: no copy is there.
        let id = blake3_keyed_bytes(b"in the directory", &backup.naming_key);
        let blob = blob_file(&backup.dest, &id)?;
        fs::remove_file(&blob)?;
        fs::create_dir(&blob)?;
        backup.set_destinations(&[&backup.dest, &second_dest])?;

        let result = backup.run().await?;
        let [first, second] = result.destinations.as_slice() else {
            return Err(anyhow!("expected two destinations"));
        };
        assert_eq!(first.outcome, DestinationOutcome::Supplied);
        assert_eq!((second.stored, second.held), (21, false));
        let DestinationOutcome::Failed(reason) = &second.outcome else {
            return Err(anyhow!(
                "the destination that lacks a blob was not reported"
            ));
        };
        assert!(reason.contains("is gone"), "{reason}");
        assert!(reason.contains(&id.to_hex()), "{reason}");
        assert!(backup.restores_from(&second_dest, b"only by file").await?);
        assert!(backup.restores_from(&second_dest, b"content 7").await?);
        assert!(
            !backup
                .restores_from(&second_dest, b"in the directory")
                .await?
        );

        Ok(())
    }

    /// A blob that its destination lost is not noticed by a run, which goes by
    /// what the catalog records; a destination that is added then gets its copy
    /// from a destination that still has one.
    #[tokio::test]
    async fn a_copy_comes_from_a_destination_that_still_has_the_blob() -> Result<()> {
        let backup = FileBackup::new()?;
        let second_dest = backup.tmp.path().join("dest2");
        let third_dest = backup.tmp.path().join("dest3");
        backup.set_destinations(&[&backup.dest, &second_dest])?;
        backup.run().await?;

        let id = blake3_keyed_bytes(b"in the directory", &backup.naming_key);
        Blobs::new(&backup.dest).remove(&id).await?;
        backup.set_destinations(&[&backup.dest, &second_dest, &third_dest])?;

        let result = backup.run().await?;
        let supplied: Vec<&DestinationOutcome> = result
            .destinations
            .iter()
            .map(|destination| &destination.outcome)
            .collect();
        assert_eq!(supplied, vec![&DestinationOutcome::Supplied; 3]);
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
        assert_eq!(third.stored_blobs, 0);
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
        assert_eq!(result.stored_blobs, 2);
        assert_eq!(result.skipped_entries, 0);
        assert!(!result.skipped_files_log.exists());
        assert_eq!(backup.links(result.version)?, vec![(link, outside.clone())]);
        assert_eq!(
            backup.restored_paths(result.version)?,
            vec![backup.configured_file.clone(), backup.src.join("a.txt")]
        );
        assert!(!backup.is_stored(b"outside the backup").await?);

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
        assert!(!backup.is_stored(b"outside the backup").await?);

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
        assert!(!backup.is_stored(b"outside the backup").await?);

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
        for walked in walk(&root, IgnoreRules::backupignore_only(), Mounts::default()) {
            match walked {
                Walked::File(file) => files.push(file.path),
                Walked::Other(Listed { path, .. }) | Walked::Directory { path, .. } => {
                    others.push(path);
                }
                Walked::Mount { .. } | Walked::Within { .. } => {}
                Walked::Unread { path, reason, .. } => {
                    return Err(anyhow!("{} was not read: {reason}", path.display()));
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
        let naming_key: NamingKey = Arc::new(generate_file_key());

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
        collect_scan_results(&mut tasks, &log, 0, Vec::new()).await?;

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
        assert!(!backup.is_stored(b"outside the backup").await?);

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
        assert_eq!(result.stored_blobs, 6);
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
            assert!(backup.is_stored(contents).await?);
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
        assert!(backup.is_stored(b"first invalid name, changed").await?);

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
        let catalog = SqliteCatalog::open(&backup.cfg.join("t.db"))?;

        let second = backup.run().await?;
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
        let third = run(request).await?;
        assert_eq!(third.skipped_entries, 0);
        assert!(
            !backup
                .restored_paths(third.version)?
                .contains(&mount.join("on-the-volume"))
        );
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

    #[tokio::test]
    async fn skipped_log_keeps_one_line_per_entry() -> Result<()> {
        let tmp = TempRoot::new()?;
        let log = tmp.path().join("skipped.log");

        log_skipped_entry(&log, "Symlink not followed: /a/two\nlines\r").await?;
        log_skipped_entry(&log, "Symlink not followed: /a/b").await?;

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
        let naming_key: NamingKey = Arc::new(generate_file_key());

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

        let scanned = collect_scan_results(&mut tasks, &log, 0, Vec::new()).await?;
        let mut paths: Vec<PathBuf> = scanned.files.into_iter().map(|file| file.path).collect();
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
        catalog.record_scan(
            &ScanRecord {
                public_key: public_key(),
                version,
                scanned_files: &[ScannedFile::of(
                    PathBuf::from("/backup/a.txt"),
                    ContentId::named("hash-a"),
                )],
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
