use crate::{
    db::sqlite::{ScannedFile, SealedKeys, SqliteCatalog},
    engine::lock::CatalogLock,
    storage::local::LocalStore,
    utils::{
        crypto::seal_content,
        format::escaped_path,
        hash::{blake3_keyed, blake3_keyed_bytes},
    },
};
use anyhow::{Result, anyhow};
use futures::stream::{FuturesUnordered, StreamExt};
use ignore::WalkBuilder;
use std::{
    cmp,
    collections::HashSet,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, PoisonError,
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

const BACKUP_IGNORE_FILE: &str = ".backupignore";

pub type ProgressCallback = Arc<dyn Fn(RunProgress) + Send + Sync>;

#[derive(Clone, Debug)]
pub enum RunProgress {
    FilesDiscovered(usize),
    FileFinished,
    MetadataFilesWritten(usize),
    MetadataWriteStarted(usize),
    ProcessingFile {
        worker_id: usize,
        path: PathBuf,
    },
    WorkerFinished(usize),
    /// Start of the compress/encrypt/store phase, with the number of new blobs.
    StorePhaseStarted(usize),
}

#[derive(Clone, Copy, Debug)]
pub struct IgnoreRules {
    pub backupignore: bool,
    pub gitignore: bool,
}

impl IgnoreRules {
    #[must_use]
    pub const fn backupignore_only() -> Self {
        Self {
            backupignore: true,
            gitignore: false,
        }
    }

    #[must_use]
    pub const fn none() -> Self {
        Self {
            backupignore: false,
            gitignore: false,
        }
    }
}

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
    pub progress: Option<ProgressCallback>,
    pub naming_key: NamingKey,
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
    pub skipped_entries: usize,
    pub skipped_files_log: PathBuf,
    /// Number of new content blobs sealed and written this run.
    pub stored_blobs: usize,
    /// Number of usable destinations the blobs were written to.
    pub destination_count: usize,
}

/// Result of the upload phase.
struct UploadOutcome {
    sealed: SealedKeys,
    storable: Vec<ScannedFile>,
    stored_blobs: usize,
    skipped: usize,
}

type ScanTask = tokio::task::JoinHandle<Result<Option<ScannedFile>>>;

/// The tasks one phase of a run has started.
type Tasks<T> = FuturesUnordered<tokio::task::JoinHandle<T>>;

/// The hashing tasks of the scan: each returns the file it scanned, unless it
/// was skipped.
type ScanTasks = Tasks<Result<Option<ScannedFile>>>;

/// The tasks of the upload phase: each returns its content id, and the wrapped
/// key unless the content was skipped.
type UploadTasks = Tasks<Result<(String, Option<WrappedKey>)>>;

/// Set when a run is on its way out with an error: tasks that have not begun
/// their work give it up.
type Stop = Arc<AtomicBool>;

/// A wrapped content key and the ephemeral public key it was wrapped with.
type WrappedKey = (Vec<u8>, [u8; 32]);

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
    /// Entries that could not be read. Their state is unknown, so the run must
    /// not record anything as deleted.
    skipped_entries: usize,
    /// Entries that are reported in the skipped log although their state is known:
    /// symlinks, which are not followed, and configured files (`-f/--file`) that
    /// were deleted. They do not stop the run from closing deleted files.
    reported_entries: usize,
}

struct ScanResults {
    files: Vec<ScannedFile>,
    skipped_entries: usize,
}

/// Run a backup metadata scan.
///
/// The run works under the backup's lock, which the request brings, a dry run
/// included: it starts the skipped-files log anew like any other run. Everything
/// that writes for the run holds a share of the lock until it is done: the tasks
/// that hash and store, the thread that commits the metadata, and each step that
/// puts a blob in place. The lock is therefore never free while something of this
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

    debug!("Skipped files log: {}", skipped_files_log.display());

    let db_file = request.config_dir.join(format!("{}.db", request.name));

    if !db_file.exists() {
        return Err(anyhow!(
            "No backup named \"{}\" found. Create a new backup first.",
            request.name
        ));
    }

    let catalog = SqliteCatalog::open(&db_file)?;

    // Start a new log only once there is a backup to run: a run that is refused
    // keeps the log of the last one.
    write(&skipped_files_log, "").await?;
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

    let mut scan_tasks = Tasks::new();
    let scanned = scan_sources(
        &mut scan_tasks,
        ScanCtx {
            directories: &directories,
            files: &files,
            ignore_rules: request.ignore_rules,
            progress: request.progress.as_ref(),
            skipped_files_log: &skipped_files_log,
            naming_key: &request.naming_key,
            stop: &stop,
            lock: &lock,
        },
    )
    .await;
    let (scan_results, reported_entries) = match scanned {
        Ok(scanned) => scanned,
        Err(err) => {
            settle(&stop, &mut scan_tasks).await;
            return Err(err);
        }
    };
    let mut skipped_entries = scan_results.skipped_entries;
    let scanned_file_count = scan_results.files.len();

    let mut stored_blobs = 0;
    let mut destination_count = 0;

    if !request.dry_run {
        let (sb, dc, upload_skipped) = store_and_record(UploadCtx {
            catalog: &catalog,
            public_key,
            naming_key: &request.naming_key,
            files: &scan_results.files,
            version: backup_version,
            scan_skipped: skipped_entries,
            skipped_files_log: &skipped_files_log,
            progress: request.progress.as_ref(),
            stop: &stop,
            lock: &lock,
        })
        .await?;
        stored_blobs = sb;
        destination_count = dc;
        skipped_entries += upload_skipped;
    }

    // Reported with the other skipped entries, after the decision to close
    // deleted files, which they must not block.
    skipped_entries += reported_entries;

    if skipped_entries == 0 {
        cleanup_skipped_log(&skipped_files_log).await?;
    }

    Ok(RunBackupResult {
        version: backup_version,
        scanned_files: scanned_file_count,
        skipped_entries,
        skipped_files_log,
        stored_blobs,
        destination_count,
    })
}

/// Inputs to [`scan_sources`].
struct ScanCtx<'a> {
    directories: &'a [PathBuf],
    files: &'a [PathBuf],
    ignore_rules: IgnoreRules,
    progress: Option<&'a ProgressCallback>,
    skipped_files_log: &'a Path,
    naming_key: &'a NamingKey,
    stop: &'a Stop,
    lock: &'a LockShare,
}

/// Hash every source file, with the tasks kept in `tasks`: when this fails, the
/// caller waits for the ones still at work (see [`settle`]). Returns the scan
/// results and the number of entries that are only reported.
async fn scan_sources(tasks: &mut ScanTasks, ctx: ScanCtx<'_>) -> Result<(ScanResults, usize)> {
    let queued_scan = queue_scan_tasks(tasks, &ctx).await?;

    if let Some(progress) = ctx.progress {
        progress(RunProgress::FilesDiscovered(queued_scan.queued_files));
    }

    let scan_results = collect_scan_results(
        tasks,
        ctx.progress,
        ctx.skipped_files_log,
        queued_scan.skipped_entries,
    )
    .await?;

    Ok((scan_results, queued_scan.reported_entries))
}

/// Inputs to [`store_and_record`].
struct UploadCtx<'a> {
    catalog: &'a SqliteCatalog,
    public_key: PublicKey,
    naming_key: &'a NamingKey,
    files: &'a [ScannedFile],
    version: i64,
    scan_skipped: usize,
    skipped_files_log: &'a Path,
    progress: Option<&'a ProgressCallback>,
    stop: &'a Stop,
    lock: &'a LockShare,
}

/// Seal + store new content to all destinations, then record the scan metadata.
/// Returns `(stored_blobs, destination_count, upload_skipped)`.
async fn store_and_record(ctx: UploadCtx<'_>) -> Result<(usize, usize, usize)> {
    let UploadCtx {
        catalog,
        public_key,
        files,
        version,
        scan_skipped,
        progress,
        stop,
        lock,
        ..
    } = ctx;

    // Build a store per usable (filesystem) destination; S3 is not wired yet.
    let mut stores = Vec::new();
    for dest in catalog.configured_destinations()? {
        if dest.starts_with("s3://") {
            warn!("S3 destination not yet supported, skipping: {dest}");
        } else {
            stores.push(LocalStore::new(dest).holding(lock.clone()));
        }
    }
    let destination_count = stores.len();

    // Upload phase: seal + store new content; metadata-only if no destinations.
    let upload = if stores.is_empty() {
        UploadOutcome {
            sealed: SealedKeys::new(),
            storable: files.to_vec(),
            stored_blobs: 0,
            skipped: 0,
        }
    } else {
        let mut upload_tasks = Tasks::new();
        let uploaded = upload_new_content(&mut upload_tasks, &ctx, &stores).await;
        match uploaded {
            Ok(upload) => upload,
            Err(err) => {
                settle(stop, &mut upload_tasks).await;
                return Err(err);
            }
        }
    };
    let stored_blobs = upload.stored_blobs;
    let upload_skipped = upload.skipped;

    let catalog = catalog.clone();
    let progress = progress.cloned();
    if let Some(progress) = &progress {
        progress(RunProgress::MetadataWriteStarted(upload.storable.len()));
    }

    let sealed = upload.sealed;
    let storable = upload.storable;
    let close_missing = scan_skipped == 0 && upload_skipped == 0;
    let lock = lock.clone();
    tokio::task::spawn_blocking(move || {
        // The transaction goes through on this thread even when the run is no
        // longer there to wait for it.
        let _lock = lock;
        let progress_callback = progress.as_ref().map(|progress| -> Box<dyn Fn(usize)> {
            let progress = progress.clone();
            Box::new(move |written| progress(RunProgress::MetadataFilesWritten(written)))
        });

        catalog.record_scan(
            public_key,
            &sealed,
            version,
            &storable,
            close_missing,
            progress_callback.as_deref(),
        )
    })
    .await??;

    Ok((stored_blobs, destination_count, upload_skipped))
}

/// Seal + store every new content id (one not already in the catalog) to all
/// destinations, in parallel with a bounded worker pool (same bound as scanning,
/// so memory/CPU stay in check). Returns the wrapped keys to record and the files
/// safe to record (those whose content didn't change since the scan).
///
/// The tasks are kept in `tasks`: when this fails, the caller waits for the ones
/// still at work (see [`settle`]).
async fn upload_new_content(
    tasks: &mut UploadTasks,
    ctx: &UploadCtx<'_>,
    stores: &[LocalStore],
) -> Result<UploadOutcome> {
    let UploadCtx {
        catalog,
        public_key,
        naming_key,
        files,
        skipped_files_log,
        progress,
        stop,
        lock,
        ..
    } = *ctx;

    // Distinct content ids not yet stored, with a source path to read. Load the
    // set of already-stored ids in one query rather than a blocking catalog hit
    // per scanned file (which would stall the async runtime on large backups).
    let stored_ids: HashSet<String> = catalog.all_content_ids()?.into_iter().collect();
    let mut seen = HashSet::new();
    let mut new_content: Vec<(String, PathBuf)> = Vec::new();
    for file in files {
        if seen.insert(file.hash.clone()) && !stored_ids.contains(&file.hash) {
            new_content.push((file.hash.clone(), file.path.clone()));
        }
    }

    if let Some(progress) = progress {
        progress(RunProgress::StorePhaseStarted(new_content.len()));
    }

    let worker_count = scan_worker_count();
    let semaphore = Arc::new(Semaphore::new(worker_count));
    let available_workers = new_worker_pool(worker_count);
    let stores = Arc::new(stores.to_vec());

    for (hash, path) in new_content {
        let semaphore = semaphore.clone();
        let available_workers = available_workers.clone();
        let stores = stores.clone();
        let naming_key = naming_key.clone();
        let log = skipped_files_log.to_path_buf();
        let progress = progress.cloned();
        let stop = stop.clone();
        let lock = lock.clone();

        tasks.push(tokio::spawn(async move {
            let _lock = lock;
            let _permit = semaphore.acquire_owned().await?;
            if stop.load(Ordering::Relaxed) {
                return Err(anyhow!("The run stopped before this content was stored"));
            }
            // `worker` releases its id to the pool on drop (incl. on panic/error).
            let worker = acquire_worker_id(&available_workers)?;
            if let Some(progress) = &progress {
                progress(RunProgress::ProcessingFile {
                    worker_id: worker.id(),
                    path: path.clone(),
                });
            }

            let result = seal_one(&stores, public_key, &naming_key, &hash, &path, &log).await;

            if let Some(progress) = &progress {
                progress(RunProgress::WorkerFinished(worker.id()));
            }

            result.map(|wrapped| (hash, wrapped))
        }));
    }

    let mut sealed = SealedKeys::new();
    let mut skipped_hashes = HashSet::new();
    while let Some(joined) = tasks.next().await {
        let (hash, wrapped) = joined??;
        match wrapped {
            Some(wrapped) => {
                sealed.insert(hash, wrapped);
            }
            None => {
                skipped_hashes.insert(hash);
            }
        }
        if let Some(progress) = progress {
            progress(RunProgress::FileFinished);
        }
    }

    let stored_blobs = sealed.len();
    let storable = files
        .iter()
        .filter(|file| !skipped_hashes.contains(&file.hash))
        .cloned()
        .collect();

    Ok(UploadOutcome {
        sealed,
        storable,
        stored_blobs,
        skipped: skipped_hashes.len(),
    })
}

/// Read, verify, compress+encrypt, and store one content id to every store.
/// `Ok(None)` means the file was skipped (unreadable or changed since the scan).
async fn seal_one(
    stores: &[LocalStore],
    public_key: PublicKey,
    naming_key: &NamingKey,
    hash: &str,
    path: &Path,
    skipped_files_log: &Path,
) -> Result<Option<WrappedKey>> {
    // Same check as before hashing: never read through a path that has become a
    // symlink since the scan.
    if !is_regular_file(path).await {
        log_skipped_entry(
            skipped_files_log,
            &format!("Changed during backup, skipped: {}", escaped_path(path)),
        )
        .await?;
        return Ok(None);
    }

    let bytes = match tokio::fs::read(path).await {
        Ok(bytes) => bytes,
        Err(err) => {
            log_skipped_entry(
                skipped_files_log,
                &format!("Read error for {}: {err}", escaped_path(path)),
            )
            .await?;
            return Ok(None);
        }
    };

    // Verify the bytes still match the scanned id (changed-during-backup).
    if blake3_keyed_bytes(&bytes, naming_key) != hash {
        log_skipped_entry(
            skipped_files_log,
            &format!("Changed during backup, skipped: {}", escaped_path(path)),
        )
        .await?;
        return Ok(None);
    }

    let seal_id = hash.to_string();
    let sealed =
        tokio::task::spawn_blocking(move || seal_content(&bytes, &public_key, &seal_id)).await??;

    // Write to every destination. If a later destination fails, earlier ones keep
    // the blob: that's a tolerated orphan, not corruption — the run aborts before
    // `record_scan`, so the version is never completed, a re-run overwrites the
    // blob (LocalStore replaces), and a future `prune` reclaims any leftovers.
    for store in stores {
        store.put(hash, &sealed.blob).await?;
    }

    Ok(Some((sealed.wrapped_key, sealed.ephemeral_public_key)))
}

/// Spawns one hashing task per file, bounded by the scan worker count.
struct ScanSpawner {
    semaphore: Arc<Semaphore>,
    available_workers: WorkerPool,
    skipped_files_log: PathBuf,
    progress: Option<ProgressCallback>,
    naming_key: NamingKey,
    stop: Stop,
    lock: LockShare,
}

impl ScanSpawner {
    fn spawn(&self, file_path: PathBuf) -> ScanTask {
        let semaphore = self.semaphore.clone();
        let log_file = self.skipped_files_log.clone();
        let progress = self.progress.clone();
        let available_workers = self.available_workers.clone();
        let naming_key = self.naming_key.clone();
        let stop = self.stop.clone();
        let lock = self.lock.clone();

        tokio::spawn(async move {
            // It appends to the skipped-files log.
            let _lock = lock;
            let _permit = semaphore.acquire_owned().await?;
            if stop.load(Ordering::Relaxed) {
                return Ok(None);
            }
            // `worker` releases its id on drop (incl. on panic/error).
            let worker = acquire_worker_id(&available_workers)?;
            process_file(file_path, log_file, progress, worker.id(), &naming_key).await
        })
    }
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
        ignore_rules,
        skipped_files_log,
        ..
    } = *ctx;
    let worker_count = scan_worker_count();
    let spawner = ScanSpawner {
        semaphore: Arc::new(Semaphore::new(worker_count)),
        available_workers: new_worker_pool(worker_count),
        skipped_files_log: skipped_files_log.to_path_buf(),
        progress: ctx.progress.cloned(),
        naming_key: ctx.naming_key.clone(),
        stop: ctx.stop.clone(),
        lock: ctx.lock.clone(),
    };
    let mut queued = QueuedScan {
        queued_files: 0,
        skipped_entries: 0,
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
        check_source_directory(directory).await?;

        for file_result in walk_directory(directory, ignore_rules) {
            match file_result {
                Ok(Walked::Symlink(link)) => {
                    pending_files.remove(link.as_path());
                    let message = format!("Symlink not followed: {}", escaped_path(&link));
                    log_skipped_entry(skipped_files_log, &message).await?;
                    queued.reported_entries += 1;
                }
                Ok(Walked::File(file_path)) => {
                    // Reached by the walk: whatever happens to it is reported here.
                    pending_files.remove(file_path.as_path());
                    if file_path.exists() {
                        queued.queued_files += 1;
                        tasks.push(spawner.spawn(file_path));
                    } else {
                        log_skipped_entry(
                            skipped_files_log,
                            &format!("Missing file: {}", escaped_path(&file_path)),
                        )
                        .await?;
                        queued.skipped_entries += 1;
                    }
                }
                Err(err) => {
                    let message = format!("Walk error: {}", walk_error_message(&err));
                    log_skipped_entry(skipped_files_log, &message).await?;
                    queued.skipped_entries += 1;
                }
            }
        }
    }

    for file in files {
        // Already queued by a directory walk, or listed twice. A relative path is
        // never matched against the walk, so it is always reported.
        if file.is_absolute() && !pending_files.remove(file.as_path()) {
            continue;
        }

        match configured_file_state(file).await {
            ConfiguredFile::Regular => {
                queued.queued_files += 1;
                tasks.push(spawner.spawn(file.clone()));
            }
            ConfiguredFile::Deleted => {
                let message = format!("Missing configured file: {}", escaped_path(file));
                log_skipped_entry(skipped_files_log, &message).await?;
                queued.reported_entries += 1;
            }
            ConfiguredFile::Symlink => {
                let message = format!("Symlink not followed: {}", escaped_path(file));
                log_skipped_entry(skipped_files_log, &message).await?;
                queued.reported_entries += 1;
            }
            ConfiguredFile::Unknown(message) => {
                log_skipped_entry(skipped_files_log, &message).await?;
                queued.skipped_entries += 1;
            }
        }
    }

    Ok(queued)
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
    /// A regular file: scan it.
    Regular,
    /// A symlink, which is not followed.
    Symlink,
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
async fn configured_file_state(file: &Path) -> ConfiguredFile {
    if !file.is_absolute() {
        return ConfiguredFile::Unknown(format!(
            "Relative configured file skipped, add it again with `edit -f`: {}",
            escaped_path(file)
        ));
    }

    let unreachable = || {
        ConfiguredFile::Unknown(format!(
            "Configured file not reachable: {}",
            escaped_path(file)
        ))
    };

    // Nothing is concluded about the file, least of all that it was deleted,
    // unless its directory is there and is still its own canonical path.
    let Some(parent) = file.parent() else {
        return unreachable();
    };
    match tokio::fs::canonicalize(parent).await {
        Ok(canonical) if canonical == parent => {}
        Ok(_) => {
            return ConfiguredFile::Unknown(format!(
                "Configured file is reached through a symlink, add it again with `edit -f`: {}",
                escaped_path(file)
            ));
        }
        Err(_) => return unreachable(),
    }

    if let Some(state) = found_configured_file(file).await {
        return state;
    }

    // Not found by its path. That alone does not tell a deleted file from a
    // directory that was away for a moment, so ask the directory itself.
    let Some(listed) = directory_lists(file).await else {
        return unreachable();
    };

    // The directory is there. Look the path up once more: the filesystem, not the
    // byte comparison of the listing, decides which names are the same (on a
    // case-insensitive one the entry may be spelled differently).
    match found_configured_file(file).await {
        Some(state) => state,
        // Listed, yet not found: the directory left again.
        None if listed => unreachable(),
        None => ConfiguredFile::Deleted,
    }
}

/// Whether the directory that holds `file` lists an entry with its name, read
/// from one open handle on that directory. `None` if the directory cannot be read.
async fn directory_lists(file: &Path) -> Option<bool> {
    let name = file.file_name()?;
    let mut entries = tokio::fs::read_dir(file.parent()?).await.ok()?;
    loop {
        match entries.next_entry().await {
            Ok(Some(entry)) if entry.file_name() == name => return Some(true),
            Ok(Some(_)) => {}
            Ok(None) => return Some(false),
            Err(_) => return None,
        }
    }
}

/// What is at `file` itself (a symlink is not followed), or `None` when nothing is.
async fn found_configured_file(file: &Path) -> Option<ConfiguredFile> {
    match tokio::fs::symlink_metadata(file).await {
        Ok(metadata) if metadata.is_file() => Some(ConfiguredFile::Regular),
        Ok(metadata) if metadata.is_symlink() => Some(ConfiguredFile::Symlink),
        Ok(_) => Some(ConfiguredFile::Unknown(format!(
            "Not a regular file: {}",
            escaped_path(file)
        ))),
        Err(err) if err.kind() == io::ErrorKind::NotFound => None,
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
    progress: Option<&ProgressCallback>,
    skipped_files_log: &Path,
    initial_skipped_entries: usize,
) -> Result<ScanResults> {
    let mut errors = Vec::new();
    let mut scanned_files = Vec::new();
    let mut skipped_entries = initial_skipped_entries;

    while let Some(result) = tasks.next().await {
        match result? {
            Ok(Some(scanned_file)) => {
                scanned_files.push(scanned_file);
                if let Some(progress) = progress {
                    progress(RunProgress::FileFinished);
                }
            }
            Ok(None) => {
                skipped_entries += 1;
                if let Some(progress) = progress {
                    progress(RunProgress::FileFinished);
                }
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
        skipped_entries,
    })
}

/// A walk error as text. The walker formats the path it failed on lossily, more
/// than once, so the path is taken out and spelled like every other one (see
/// [`escaped_path`]) and only the cause is kept of the rest.
fn walk_error_message(error: &ignore::Error) -> String {
    match error {
        ignore::Error::WithPath { path, err } => {
            format!("{}: {}", escaped_path(path), walk_error_message(err))
        }
        ignore::Error::WithDepth { err, .. } => walk_error_message(err),
        ignore::Error::Io(err) => {
            // The walker wraps the operating system's error in one of its own
            // that names the path again: go down to what actually failed.
            let mut cause: &dyn std::error::Error = err;
            while let Some(source) = cause.source() {
                cause = source;
            }
            cause.to_string()
        }
        ignore::Error::Loop { ancestor, child } => format!(
            "File system loop found: {} points to an ancestor {}",
            escaped_path(child),
            escaped_path(ancestor)
        ),
        other => other.to_string(),
    }
}

/// An entry the directory walk reports.
enum Walked {
    /// A regular file to scan.
    File(PathBuf),
    /// A symlink. It is not followed: its target is neither read nor descended
    /// into, whether it lies inside or outside the backed-up directory.
    Symlink(PathBuf),
}

/// Walk a directory with the backup's ignore rules (`.backupignore` by default),
/// yielding its regular files and its symlinks. Directories are descended into
/// and special files (sockets, devices, pipes) are left out. An entry that the
/// ignore rules exclude is not reported at all, symlink or not.
fn walk_directory(
    base_dir: &Path,
    ignore_rules: IgnoreRules,
) -> impl Iterator<Item = Result<Walked, ignore::Error>> {
    let mut builder = WalkBuilder::new(base_dir);

    builder
        .follow_links(false)
        .hidden(false)
        // `.ignore` files are another tool's convention: only the rules that the
        // options name are read.
        .ignore(false)
        .git_exclude(false)
        .git_global(false)
        .git_ignore(ignore_rules.gitignore)
        .require_git(false)
        .parents(true);

    if ignore_rules.backupignore {
        builder.add_custom_ignore_filename(BACKUP_IGNORE_FILE);
    }

    builder.build().filter_map(|entry| match entry {
        Ok(entry) => {
            // The type of the entry itself: the walk does not follow links.
            let file_type = entry.file_type()?;
            if file_type.is_file() {
                Some(Ok(Walked::File(entry.into_path())))
            } else if file_type.is_symlink() {
                Some(Ok(Walked::Symlink(entry.into_path())))
            } else {
                None
            }
        }
        Err(err) => Some(Err(err)),
    })
}

async fn process_file(
    file_path: PathBuf,
    skipped_files_log: PathBuf,
    progress: Option<ProgressCallback>,
    worker_id: usize,
    naming_key: &NamingKey,
) -> Result<Option<ScannedFile>> {
    if let Some(progress) = &progress {
        progress(RunProgress::ProcessingFile {
            worker_id,
            path: file_path.clone(),
        });
    }

    // The walk saw a regular file; make sure it still is one just before reading
    // it, so a path that became a symlink meanwhile is not read through.
    let hashed = if is_regular_file(&file_path).await {
        calculate_hash(file_path.clone(), naming_key)
            .await
            .map_err(|err| format!("Hash error for {}: {err}", escaped_path(&file_path)))
    } else {
        Err(format!(
            "Changed during backup, skipped: {}",
            escaped_path(&file_path)
        ))
    };
    let hash = match hashed {
        Ok(hash) => hash,
        Err(message) => {
            log_skipped_entry(&skipped_files_log, &message).await?;
            if let Some(progress) = &progress {
                progress(RunProgress::WorkerFinished(worker_id));
            }
            return Ok(None);
        }
    };

    if let Some(progress) = &progress {
        progress(RunProgress::WorkerFinished(worker_id));
    }

    Ok(Some(ScannedFile {
        path: file_path,
        hash,
    }))
}

async fn calculate_hash(file_path: PathBuf, naming_key: &NamingKey) -> Result<String> {
    let file_path_clone = file_path.clone();
    let naming_key = naming_key.clone();
    tokio::task::spawn_blocking(move || blake3_keyed(&file_path, &naming_key))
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
    use super::*;
    use crate::{
        db::sqlite::{RestoreEntry, SqliteCatalog},
        engine::testing::TempRoot,
        utils::crypto::{
            content_key_aad, content_keypair, decrypt, generate_naming_key, seal_naming_key,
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
        let ctx = ScanCtx {
            directories,
            files,
            ignore_rules,
            progress: None,
            skipped_files_log: log,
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
        entries: Vec<RestoreEntry>,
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

    fn recovery_keypair() -> Result<(Mnemonic, PublicKey)> {
        let mnemonic = Mnemonic::generate_in(Language::English, bip39::WordCount::Words12)?;
        let (_, public_key) = content_keypair(&mnemonic)?;

        Ok((mnemonic, public_key))
    }

    fn hash_content(naming_key: &NamingKey, content: &str) -> String {
        let mut hasher = ::blake3::Hasher::new_keyed(naming_key);
        hasher.update(content.as_bytes());
        hasher.finalize().to_hex().to_string()
    }

    fn write_test_file(
        expected: &mut BTreeMap<PathBuf, String>,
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

    fn remove_test_file(expected: &mut BTreeMap<PathBuf, String>, path: &Path) -> Result<()> {
        fs::remove_file(path)?;
        expected.remove(path);

        Ok(())
    }

    fn snapshot_from_expected(expected: &BTreeMap<PathBuf, String>) -> Vec<RestoreEntry> {
        expected
            .iter()
            .map(|(path, hash)| RestoreEntry {
                path: path.clone(),
                hash: hash.clone(),
            })
            .collect()
    }

    async fn run_and_record_expected(
        config_dir: &Path,
        name: &str,
        label: &'static str,
        expected: &BTreeMap<PathBuf, String>,
        expected_versions: &mut Vec<ExpectedVersion>,
        naming_key: &NamingKey,
    ) -> Result<()> {
        let result = run(RunBackupRequest {
            name: name.to_string(),
            config_dir: config_dir.to_path_buf(),
            ignore_rules: IgnoreRules::backupignore_only(),
            dry_run: false,
            lock: CatalogLock::try_acquire(config_dir, name)?,
            progress: None,
            naming_key: naming_key.clone(),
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

    fn format_entries(root: &Path, entries: &[RestoreEntry]) -> String {
        let mut output = String::new();

        for entry in entries {
            if !output.is_empty() {
                output.push('\n');
            }

            let path = entry.path.strip_prefix(root).unwrap_or(&entry.path);
            output.push_str(&path.display().to_string());
            output.push(' ');
            output.push_str(&entry.hash);
        }

        output
    }

    fn assert_restore_entries(
        catalog: &SqliteCatalog,
        root: &Path,
        expected: &ExpectedVersion,
    ) -> Result<()> {
        let actual = catalog.restore_entries(expected.version)?;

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
            &content_key_aad(&hash),
        )?;

        assert_eq!(file_key.len(), 32);

        Ok(())
    }

    async fn record_initial_versions(
        root: &Path,
        name: &str,
        paths: &TestPaths,
        expected: &mut BTreeMap<PathBuf, String>,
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
        expected: &mut BTreeMap<PathBuf, String>,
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
        expected: &mut BTreeMap<PathBuf, String>,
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
        let temp_dir = TempRoot::new()?;
        let name = "metadata";
        let catalog = SqliteCatalog::initialize(&temp_dir.path().join(format!("{name}.db")))?;
        let paths = TestPaths::new(temp_dir.path());
        let (mnemonic, public_key) = recovery_keypair()?;
        let naming_key: NamingKey = Arc::new(generate_naming_key());
        let mut expected = BTreeMap::new();
        let mut expected_versions = Vec::new();

        catalog.save_public_key(&public_key)?;
        catalog.save_sealed_naming_key(&seal_naming_key(&naming_key, &public_key)?)?;
        catalog.save_directories(&paths.sources())?;

        record_initial_versions(
            temp_dir.path(),
            name,
            &paths,
            &mut expected,
            &mut expected_versions,
            &naming_key,
        )
        .await?;
        record_changed_versions(
            temp_dir.path(),
            name,
            &paths,
            &mut expected,
            &mut expected_versions,
            &naming_key,
        )
        .await?;
        record_deleted_versions(
            temp_dir.path(),
            name,
            &paths,
            &mut expected,
            &mut expected_versions,
            &naming_key,
        )
        .await?;

        for expected_version in &expected_versions {
            assert_restore_entries(&catalog, temp_dir.path(), expected_version)?;
        }

        assert_eq!(catalog.count_rows("Files")?, 6);
        assert_eq!(catalog.count_unique_hashes()?, 6);
        assert_eq!(catalog.count_rows("FileNames")?, 10);
        assert_eq!(catalog.count_active_file_names()?, 3);
        assert_eq!(
            catalog.restore_entries(10)?,
            snapshot_from_expected(&expected)
        );

        assert_recovery_material_is_not_stored(&catalog)?;
        assert_file_key_can_be_unwrapped(&catalog, &mnemonic)
            .context("stored file key should unwrap with recovery mnemonic")?;

        Ok(())
    }

    fn test_catalog() -> Result<(TempRoot, SqliteCatalog)> {
        let temp_dir = TempRoot::new()?;
        let catalog = SqliteCatalog::initialize(&temp_dir.path().join("test.db"))?;

        Ok((temp_dir, catalog))
    }

    fn scan_files(catalog: &SqliteCatalog, version: i64, files: &[(&str, &str)]) -> Result<()> {
        let scanned_files = files
            .iter()
            .map(|(name, hash)| ScannedFile {
                path: PathBuf::from(format!("/backup/{name}")),
                hash: (*hash).to_string(),
            })
            .collect::<Vec<_>>();

        catalog.record_scan(
            public_key(),
            &SealedKeys::new(),
            version,
            &scanned_files,
            true,
            None,
        )
    }

    fn restore_hashes(catalog: &SqliteCatalog, version: i64) -> Result<Vec<String>> {
        Ok(catalog
            .restore_entries(version)?
            .into_iter()
            .map(|entry| entry.hash)
            .collect())
    }

    fn relative_walked_files(root: &Path, ignore_rules: IgnoreRules) -> Result<Vec<PathBuf>> {
        let mut files = walk_directory(root, ignore_rules)
            .collect::<Result<Vec<_>, _>>()?
            .into_iter()
            .filter_map(|walked| match walked {
                Walked::File(path) => Some(path),
                Walked::Symlink(_) => None,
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

        assert_eq!(catalog.count_rows("FileNames")?, 1);
        assert_eq!(catalog.count_active_file_names()?, 1);
        assert_eq!(restore_hashes(&catalog, 2)?, vec!["hash-a".to_string()]);

        Ok(())
    }

    #[test]
    fn modified_file_restores_only_current_content() -> Result<()> {
        let (_temp_dir, catalog) = test_catalog()?;

        scan_files(&catalog, 1, &[("file.txt", "hash-a")])?;
        scan_files(&catalog, 2, &[("file.txt", "hash-b")])?;

        assert_eq!(restore_hashes(&catalog, 1)?, vec!["hash-a".to_string()]);
        assert_eq!(restore_hashes(&catalog, 2)?, vec!["hash-b".to_string()]);

        Ok(())
    }

    #[test]
    fn missing_file_is_closed_as_deleted() -> Result<()> {
        let (_temp_dir, catalog) = test_catalog()?;

        scan_files(&catalog, 1, &[("file.txt", "hash-a")])?;
        scan_files(&catalog, 2, &[])?;

        assert_eq!(restore_hashes(&catalog, 1)?, vec!["hash-a".to_string()]);
        assert_eq!(restore_hashes(&catalog, 2)?, Vec::<String>::new());

        Ok(())
    }

    #[test]
    fn reverted_content_keeps_separate_intervals() -> Result<()> {
        let (_temp_dir, catalog) = test_catalog()?;

        scan_files(&catalog, 1, &[("file.txt", "hash-a")])?;
        scan_files(&catalog, 2, &[("file.txt", "hash-b")])?;
        scan_files(&catalog, 3, &[("file.txt", "hash-a")])?;

        assert_eq!(catalog.count_rows("FileNames")?, 3);
        assert_eq!(restore_hashes(&catalog, 1)?, vec!["hash-a".to_string()]);
        assert_eq!(restore_hashes(&catalog, 2)?, vec!["hash-b".to_string()]);
        assert_eq!(restore_hashes(&catalog, 3)?, vec!["hash-a".to_string()]);

        Ok(())
    }

    #[tokio::test]
    async fn run_stores_blobs_that_decrypt_and_dedup() -> Result<()> {
        use crate::{
            engine::{
                create::{CreateBackupRequest, create},
                wkey,
            },
            storage::local::LocalStore,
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
            Arc::new(wkey::load_naming_key(&cfg, "t")?.ok_or_else(|| anyhow!("missing wkey"))?);

        let result = run(RunBackupRequest {
            name: "t".to_string(),
            config_dir: cfg.clone(),
            ignore_rules: IgnoreRules::backupignore_only(),
            dry_run: false,
            lock: CatalogLock::try_acquire(&cfg, "t")?,
            progress: None,
            naming_key: naming_key.clone(),
        })
        .await?;

        // Three files, two unique contents -> two stored blobs to one destination.
        assert_eq!(result.scanned_files, 3);
        assert_eq!(result.stored_blobs, 2);
        assert_eq!(result.destination_count, 1);

        // The stored blob for "hello world" decrypts byte-for-byte.
        let id = blake3_keyed_bytes(b"hello world", &naming_key);
        let store = LocalStore::new(&dest);
        assert!(store.exists(&id).await?);

        let catalog = SqliteCatalog::open(&cfg.join("t.db"))?;
        let (wrapped, eph) = catalog
            .wrapped_content_key(&id)?
            .ok_or_else(|| anyhow!("no wrapped key for content"))?;
        let key_vec = decrypt(&wrapped, &eph, &mnemonic, &content_key_aad(&id))?;
        let key: [u8; 32] = key_vec
            .as_slice()
            .try_into()
            .map_err(|_| anyhow!("bad key length"))?;
        let blob = store.get(&id).await?;
        let plaintext = open_content(&blob, &id, &key)?;
        assert_eq!(plaintext.as_slice(), b"hello world");

        // Re-run with no changes stores nothing new (dedup / idempotent).
        let again = run(RunBackupRequest {
            name: "t".to_string(),
            config_dir: cfg.clone(),
            ignore_rules: IgnoreRules::backupignore_only(),
            dry_run: false,
            lock: CatalogLock::try_acquire(&cfg, "t")?,
            progress: None,
            naming_key,
        })
        .await?;
        assert_eq!(again.stored_blobs, 0);

        Ok(())
    }

    #[tokio::test]
    async fn run_overwrites_orphan_blob_from_interrupted_run() -> Result<()> {
        use crate::{
            engine::{
                create::{CreateBackupRequest, create},
                wkey,
            },
            storage::local::LocalStore,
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
            Arc::new(wkey::load_naming_key(&cfg, "t")?.ok_or_else(|| anyhow!("missing wkey"))?);

        // Simulate an interrupted run: an orphan blob exists at the content id
        // (bytes from a lost key), but there is no Files row for it.
        let id = blake3_keyed_bytes(b"hello world", &naming_key);
        let store = LocalStore::new(&dest);
        store.put(&id, b"garbage from a cancelled run").await?;

        run(RunBackupRequest {
            name: "t".to_string(),
            config_dir: cfg.clone(),
            ignore_rules: IgnoreRules::backupignore_only(),
            dry_run: false,
            lock: CatalogLock::try_acquire(&cfg, "t")?,
            progress: None,
            naming_key,
        })
        .await?;

        // The run must overwrite the orphan so the stored blob matches the key
        // it recorded — i.e. it decrypts to the real content.
        let catalog = SqliteCatalog::open(&cfg.join("t.db"))?;
        let (wrapped, eph) = catalog
            .wrapped_content_key(&id)?
            .ok_or_else(|| anyhow!("no wrapped key"))?;
        let key_vec = decrypt(&wrapped, &eph, &mnemonic, &content_key_aad(&id))?;
        let key: [u8; 32] = key_vec
            .as_slice()
            .try_into()
            .map_err(|_| anyhow!("bad key length"))?;
        let blob = store.get(&id).await?;
        let plaintext = open_content(&blob, &id, &key)?;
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
                create::{CreateBackupRequest, create},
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
            let naming_key: NamingKey =
                Arc::new(wkey::load_naming_key(&cfg, "t")?.ok_or_else(|| anyhow!("missing wkey"))?);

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
            run(RunBackupRequest {
                name: "t".to_string(),
                config_dir: self.cfg.clone(),
                ignore_rules: IgnoreRules::backupignore_only(),
                dry_run: false,
                lock: CatalogLock::try_acquire(&self.cfg, "t")?,
                progress: None,
                naming_key: self.naming_key.clone(),
            })
            .await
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
            Ok(catalog.is_stored(&id)? || LocalStore::new(&self.dest).exists(&id).await?)
        }

        fn restored_paths(&self, version: i64) -> Result<Vec<PathBuf>> {
            let catalog = SqliteCatalog::open(&self.cfg.join("t.db"))?;
            Ok(catalog
                .restore_entries(version)?
                .into_iter()
                .map(|entry| entry.path)
                .collect())
        }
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
            catalog.restore_entries(result.version)?,
            vec![
                RestoreEntry {
                    path: backup.configured_file.clone(),
                    hash: id.clone(),
                },
                RestoreEntry {
                    path: backup.src.join("a.txt"),
                    hash: blake3_keyed_bytes(b"in the directory", &backup.naming_key),
                },
            ]
        );
        assert!(LocalStore::new(&backup.dest).exists(&id).await?);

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
            progress: Some(progress),
            naming_key: backup.naming_key.clone(),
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
            progress: None,
            naming_key: backup.naming_key.clone(),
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
        use crate::utils::crypto::open_content;
        use std::time::Duration;

        let backup = FileBackup::new()?;
        let mnemonic = backup.mnemonic.clone();
        let mut contents = Vec::new();
        for index in 0..200 {
            let content = format!("content {index}").into_bytes();
            fs::write(backup.src.join(format!("f{index}.txt")), &content)?;
            contents.push(content);
        }

        // One content cannot be stored: a file is where its directory has to be.
        let blocked = blake3_keyed_bytes(b"content 0", &backup.naming_key);
        let shard = backup
            .dest
            .join(blocked.get(0..2).ok_or_else(|| anyhow!("short id"))?);
        fs::create_dir_all(&backup.dest)?;
        fs::write(&shard, "in the way")?;

        assert!(backup.run().await.is_err());
        // The lock is free, and nothing is still being written.
        let lock = CatalogLock::try_acquire(&backup.cfg, "t")?;
        let stored = files_below(&backup.dest)?;
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(files_below(&backup.dest)?, stored);
        drop(lock);

        // With the obstacle gone the next run stores everything, and every blob
        // opens with the key the catalog holds for it.
        fs::remove_file(&shard)?;
        let result = backup.run().await?;
        assert_eq!(result.skipped_entries, 0);

        let catalog = SqliteCatalog::open(&backup.cfg.join("t.db"))?;
        let store = LocalStore::new(&backup.dest);
        for content in &contents {
            let id = blake3_keyed_bytes(content, &backup.naming_key);
            let (wrapped, eph) = catalog
                .wrapped_content_key(&id)?
                .ok_or_else(|| anyhow!("no wrapped key for content"))?;
            let key: [u8; 32] = decrypt(&wrapped, &eph, &mnemonic, &content_key_aad(&id))?
                .as_slice()
                .try_into()
                .map_err(|_| anyhow!("bad key length"))?;
            let blob = store.get(&id).await?;
            assert_eq!(open_content(&blob, &id, &key)?.as_slice(), content);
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
    async fn unreadable_configured_file_keeps_deleted_files_open() -> Result<()> {
        let backup = FileBackup::new()?;
        let first = backup.run().await?;

        // The configured path is now a directory: it exists but cannot be backed up
        // as a file, so its state is unknown and nothing may be recorded as deleted.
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
        assert_eq!(
            backup.restored_paths(second.version)?,
            backup.restored_paths(first.version)?
        );

        Ok(())
    }

    #[tokio::test]
    async fn unreachable_configured_file_keeps_deleted_files_open() -> Result<()> {
        let backup = FileBackup::new()?;
        let first = backup.run().await?;

        // The directory that held the configured file is gone as well (as with a
        // volume that is not mounted): the file may still exist, so nothing may be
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
        assert_eq!(
            backup.restored_paths(second.version)?,
            backup.restored_paths(first.version)?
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

        // The link is reported; only the two regular files are scanned and stored.
        assert_eq!(result.scanned_files, 2);
        assert_eq!(result.stored_blobs, 2);
        assert_eq!(result.skipped_entries, 1);
        assert_eq!(
            fs::read_to_string(&result.skipped_files_log)?,
            format!("Symlink not followed: {}\n", link.display())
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
        assert_eq!(result.skipped_entries, 2);
        let logged = fs::read_to_string(&result.skipped_files_log)?;
        let mut lines: Vec<&str> = logged.lines().collect();
        lines.sort_unstable();
        assert_eq!(
            lines,
            vec![
                format!("Symlink not followed: {}", loops.display()),
                format!("Symlink not followed: {}", leaves.display()),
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
    async fn file_replaced_by_a_symlink_is_closed_like_a_deleted_file() -> Result<()> {
        use std::os::unix::fs::symlink;

        let backup = FileBackup::new()?;
        let first = backup.run().await?;

        // Both the directory file and the configured file become symlinks, and a
        // third file is deleted outright: the links must not keep it open.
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
        assert_eq!(third.skipped_entries, 2);
        assert_eq!(
            fs::read_to_string(&third.skipped_files_log)?,
            format!(
                "Symlink not followed: {}\nSymlink not followed: {}\n",
                backup.src.join("a.txt").display(),
                backup.configured_file.display()
            )
        );
        assert_eq!(backup.restored_paths(third.version)?, Vec::<PathBuf>::new());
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
        let mut links = Vec::new();
        for walked in walk_directory(&root, IgnoreRules::backupignore_only()) {
            match walked? {
                Walked::File(path) => files.push(path),
                Walked::Symlink(path) => links.push(path),
            }
        }
        files.sort();
        links.sort();

        assert_eq!(
            files,
            vec![
                root.join(".backupignore"),
                root.join(".ignore"),
                root.join("f.txt"),
                root.join("sub").join("g.txt"),
            ]
        );
        assert_eq!(
            links,
            vec![
                root.join("dangling"),
                root.join("link-to-dir"),
                root.join("link-to-file"),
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
        let naming_key: NamingKey = Arc::new(generate_naming_key());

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
        collect_scan_results(&mut tasks, None, &log, 0).await?;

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
        // Its state is unknown: nothing is recorded as deleted, nothing is read.
        assert_eq!(
            backup.restored_paths(second.version)?,
            backup.restored_paths(first.version)?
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
        // Only the symlink is reported, with its bytes spelled out.
        assert_eq!(result.skipped_entries, 1);
        assert_eq!(
            fs::read_to_string(&result.skipped_files_log)?,
            format!("Symlink not followed: {}/l\\xFF\n", backup.src.display())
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

    #[cfg(unix)]
    #[test]
    fn walk_error_spells_out_the_path_it_is_about() {
        use std::{ffi::OsStr, os::unix::ffi::OsStrExt};

        let denied = |bytes: &[u8]| ignore::Error::WithDepth {
            depth: 1,
            err: Box::new(ignore::Error::WithPath {
                path: PathBuf::from(OsStr::from_bytes(bytes)),
                err: Box::new(ignore::Error::Io(io::Error::other("denied"))),
            }),
        };

        assert_eq!(
            walk_error_message(&denied(b"/src/bad\xFE")),
            "/src/bad\\xFE: denied"
        );
        assert_eq!(
            walk_error_message(&denied(b"/src/bad\xFF")),
            "/src/bad\\xFF: denied"
        );
        assert_eq!(
            walk_error_message(&ignore::Error::Loop {
                ancestor: PathBuf::from("/src"),
                child: PathBuf::from(OsStr::from_bytes(b"/src/l\xFF")),
            }),
            "File system loop found: /src/l\\xFF points to an ancestor /src"
        );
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
    async fn missing_configured_file_stays_open_when_another_entry_is_skipped() -> Result<()> {
        let backup = FileBackup::new()?;
        let first = backup.run().await?;

        // A second configured path that cannot be backed up (a directory) is an
        // unknown: with it in the same run, even a deleted file stays open.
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
        assert_eq!(
            backup.restored_paths(second.version)?,
            backup.restored_paths(first.version)?
        );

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
        let naming_key: NamingKey = Arc::new(generate_naming_key());

        // kept.txt is reached by the walk as well, ignored.txt is listed twice, src
        // is a directory, absent.txt was deleted from a directory that still exists,
        // and the last two cannot be scanned or told to be deleted.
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
        assert_eq!(queued.skipped_entries, 3);
        assert_eq!(queued.reported_entries, 1);

        let scanned = collect_scan_results(&mut tasks, None, &log, 0).await?;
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
            Some(format!("Not a regular file: {}", src.display()).as_str())
        );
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
            public_key(),
            &SealedKeys::new(),
            version,
            &[ScannedFile {
                path: PathBuf::from("/backup/a.txt"),
                hash: "hash-a".to_string(),
            }],
            true,
            None,
        )?;
        assert_eq!(catalog.latest_version()?, Some(version));

        Ok(())
    }
}
