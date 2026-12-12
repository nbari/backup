//! Supply a pack catalog from recorded packs and from the scanned sources.

use super::{
    Carried, ContentId, Failures, HashMap, HashSet, PathBuf, Recorder, Result, RunProgress,
    ScannedFile, SqliteCatalog, Supplier, Target, Tasks, UnreadRoot, UploadCtx, UploadOutcome,
    Wrote, acquire_worker_id, active_target_ids, escaped_path, fail, log_skipped_entry,
    new_worker_pool, note_incomplete, settle,
};
use crate::{
    db::sqlite::{PackSource, Recorded},
    engine::{
        pack::pool::{FinishedPack, PackPool, PackReceiver},
        seal::{Sealing, chunks::Chunked},
        write::write_pack,
    },
    storage::{BlobCopy, PackHash, read_pack, spool::Spooled},
    utils::chunk::ChunkHash,
};
use anyhow::{Context, anyhow};
use futures::StreamExt;
use std::{
    path::Path,
    sync::{Arc, Mutex, PoisonError, atomic::Ordering, mpsc},
    thread,
};
use tokio::{runtime::Handle, sync::oneshot};

const CONTENT_BATCH: usize = 256;
const SEAL_WORKERS: usize = 8;
const QUEUED_PACKS: usize = 2;

struct ContentPlan {
    hash: ContentId,
    recorded: Option<i64>,
    paths: Vec<PathBuf>,
}

struct PackRun {
    supplier: Supplier,
    catalog: SqliteCatalog,
    /// Serializes pack copies and writes, so one pack cannot be copied while
    /// its proposal is being written to the same targets.
    writer: tokio::sync::Mutex<PackWrites>,
}

#[derive(Default)]
struct PackWrites {
    attempted: HashSet<PackHash>,
    copies: HashMap<i64, usize>,
    stored: usize,
}

pub(super) async fn store(
    ctx: &UploadCtx<'_>,
    targets: &Arc<Vec<Target>>,
    failures: &Failures,
    recorder: &Recorder,
) -> Result<UploadOutcome> {
    let run = Arc::new(PackRun {
        supplier: Supplier {
            recorder: recorder.clone(),
            targets: targets.clone(),
            sealing: Sealing {
                public_key: ctx.public_key,
                naming_key: ctx.naming_key.clone(),
                scratch: ctx.scratch.clone(),
            },
            skipped_files_log: ctx.skipped_files_log.to_path_buf(),
            failures: failures.clone(),
        },
        catalog: ctx.catalog.clone(),
        writer: tokio::sync::Mutex::default(),
    });
    let initial = run.active();
    let plans = plan_scanned(ctx.files, &run).await?;
    if let Some(progress) = ctx.progress {
        progress(RunProgress::StorePhaseStarted(plans.len()));
    }
    let (read_again, lost) = run.seal_plans(ctx, plans).await?;
    let skipped: HashSet<&Path> = read_again.iter().map(PathBuf::as_path).collect();
    let storable = ctx
        .files
        .iter()
        .filter(|file| !skipped.contains(file.path.as_path()))
        .cloned()
        .collect::<Vec<_>>();

    if lost {
        run.fail_lost(&initial);
    } else {
        run.supply_carried(ctx, &storable, &read_again).await?;
    }
    let mut writes = run.writer.lock().await;
    Ok(UploadOutcome {
        copies: std::mem::take(&mut writes.copies),
        stored_blobs: 0,
        stored_packs: writes.stored,
        storable,
        read_again,
    })
}

async fn plan_scanned(files: &[ScannedFile], run: &PackRun) -> Result<Vec<ContentPlan>> {
    let hashes: HashSet<_> = files.iter().map(|file| file.hash).collect();
    let mut needed = run.plan(hashes).await?;
    let mut by_hash = HashMap::new();
    let mut plans: Vec<ContentPlan> = Vec::new();
    for file in files {
        if let Some(recorded) = needed.remove(&file.hash) {
            by_hash.insert(file.hash, plans.len());
            plans.push(ContentPlan {
                hash: file.hash,
                recorded,
                paths: vec![file.path.clone()],
            });
        } else if let Some(plan) = by_hash.get(&file.hash).and_then(|&i| plans.get_mut(i)) {
            plan.paths.push(file.path.clone());
        }
    }
    Ok(plans)
}

impl PackRun {
    fn active(&self) -> Vec<i64> {
        active_target_ids(&self.supplier.targets, &self.supplier.failures)
    }

    fn fail_lost(&self, initial: &[i64]) {
        for (index, target) in self.supplier.targets.iter().enumerate() {
            if initial.contains(&target.id) {
                fail(
                    &self.supplier.failures,
                    index,
                    "The pack pool lost sealed chunks",
                );
            }
        }
    }

    async fn plan(&self, hashes: HashSet<ContentId>) -> Result<HashMap<ContentId, Option<i64>>> {
        let active = self.active();
        self.supplier
            .recorder
            .call(move |catalog| {
                let mut needed = HashMap::new();
                let previous_held = catalog.latest_held_at_all(&active)?;
                let mut hashes = hashes.into_iter();
                let mut batch = Vec::with_capacity(CONTENT_BATCH);
                loop {
                    batch.extend(hashes.by_ref().take(CONTENT_BATCH));
                    if batch.is_empty() {
                        break;
                    }
                    needed.extend(catalog.contents_to_supply(&batch, &active, previous_held)?);
                    batch.clear();
                }
                Ok(needed)
            })
            .await
    }

    async fn seal_plans(
        self: &Arc<Self>,
        ctx: &UploadCtx<'_>,
        plans: Vec<ContentPlan>,
    ) -> Result<(Vec<PathBuf>, bool)> {
        if plans.is_empty() {
            return Ok((Vec::new(), false));
        }
        let workers = super::scan_worker_count()
            .min(SEAL_WORKERS)
            .min(plans.len());
        let (pool, receiver) =
            PackPool::new(ctx.scratch.clone(), ctx.public_key, workers, QUEUED_PACKS);
        let sealers = SealThreads::start(workers)?;
        let writer = tokio::spawn(self.clone().drain(receiver));
        let mut tasks = Tasks::new();
        let result = self
            .run_plans(ctx, &mut tasks, plans, &pool, &sealers, workers)
            .await;
        if result.is_err() {
            settle(ctx.stop, &mut tasks).await;
        }
        let finishing = pool.clone();
        let finish = seal_job(&sealers.send, move || finish_workers(&finishing, workers)).await;
        drop(pool);
        let drained = writer.await;
        sealers.join().await?;
        let lost = drained??;
        if !lost {
            finish?;
        }
        Ok((result?, lost))
    }

    async fn run_plans(
        self: &Arc<Self>,
        ctx: &UploadCtx<'_>,
        tasks: &mut Tasks<Result<Vec<PathBuf>>>,
        plans: Vec<ContentPlan>,
        pool: &Arc<PackPool>,
        sealers: &SealThreads,
        workers: usize,
    ) -> Result<Vec<PathBuf>> {
        let available = new_worker_pool(workers);
        let mut plans = plans.into_iter();
        let mut skipped = Vec::new();
        loop {
            while tasks.len() < workers {
                let Some(plan) = plans.next() else { break };
                let run = self.clone();
                let pool = pool.clone();
                let sender = sealers.send.clone();
                let stop = ctx.stop.clone();
                let progress = ctx.progress.cloned();
                let available = available.clone();
                tasks.push(tokio::spawn(async move {
                    anyhow::ensure!(
                        !stop.load(Ordering::Relaxed),
                        "The run stopped before storing the content"
                    );
                    let worker = acquire_worker_id(&available)?;
                    if let (Some(progress), Some(path)) = (&progress, plan.paths.first()) {
                        progress(RunProgress::ProcessingFile {
                            worker_id: worker.id(),
                            path: path.clone(),
                        });
                    }
                    let result = run.supplier.supply_packed(&run, plan, &pool, &sender).await;
                    if let Some(progress) = progress {
                        progress(RunProgress::WorkerFinished(worker.id()));
                        progress(RunProgress::FileFinished);
                    }
                    result
                }));
            }
            let Some(joined) = tasks.next().await else {
                return Ok(skipped);
            };
            skipped.extend(joined??);
        }
    }

    async fn backfill(&self, content: i64) -> Result<Vec<i64>> {
        let mut after = -1;
        loop {
            let active = self.active();
            let page = self
                .supplier
                .recorder
                .call(move |catalog| catalog.copyable_chunks(content, after, &active))
                .await?;
            if page.is_empty() {
                break;
            }
            for (seq, hash) in page {
                after = seq;
                self.copy_chunk(hash).await?;
            }
        }
        let active = self.active();
        self.supplier
            .recorder
            .call(move |catalog| catalog.lacking_content(content, &active))
            .await
    }

    async fn copy_chunk(&self, hash: ChunkHash) -> Result<()> {
        let mut writes = self.writer.lock().await;
        let recorder = &self.supplier.recorder;
        let mut after = 0;
        loop {
            let active = self.active();
            let next = recorder
                .call(move |catalog| {
                    if catalog.chunk_needed(hash, &active)? {
                        catalog.next_pack_source(hash, after, &active)
                    } else {
                        Ok(None)
                    }
                })
                .await?;
            let Some(source) = next else { return Ok(()) };
            after = source.id;
            self.copy_pack(&mut writes, source).await?;
        }
    }

    async fn copy_pack(&self, writes: &mut PackWrites, source: PackSource) -> Result<()> {
        if writes.attempted.contains(&source.hash) {
            return Ok(());
        }
        let active = self.active();
        let plan = self
            .supplier
            .recorder
            .call(move |catalog| catalog.plan_pack_copy(source.id, &active))
            .await?;
        if plan.lacking.is_empty() {
            return Ok(());
        }
        for id in plan.holders {
            let holder = self
                .supplier
                .targets
                .iter()
                .find(|target| target.id == id)
                .context("Missing pack holder")?;
            match read_pack(
                &holder.store,
                source.hash,
                source.len,
                &self.supplier.sealing.scratch,
            )
            .await?
            {
                BlobCopy::Blob(pack) => {
                    return self.write_copies(writes, &pack, &plan.lacking).await;
                }
                BlobCopy::Gone | BlobCopy::Damaged | BlobCopy::Unread(_) => {}
            }
        }
        writes.attempted.insert(source.hash);
        Ok(())
    }

    async fn drain(self: Arc<Self>, mut receiver: PackReceiver) -> Result<bool> {
        while let Some(FinishedPack {
            spool,
            proposal,
            claims,
        }) = receiver.recv().await
        {
            let mut writes = self.writer.lock().await;
            let at = self.active();
            if !at.is_empty() {
                let proposed_at = at.clone();
                self.supplier
                    .recorder
                    .call(move |catalog| {
                        catalog.propose_pack(&proposal, &proposed_at)?;
                        Ok(())
                    })
                    .await?;
                self.write_copies(&mut writes, &spool, &at).await?;
            }
            claims.release();
        }
        Ok(receiver.lost())
    }

    async fn write_copies(
        &self,
        writes: &mut PackWrites,
        pack: &Spooled,
        to: &[i64],
    ) -> Result<()> {
        let hash = PackHash::from_bytes(pack.digest().hash);
        let mut stored = false;
        for (index, target) in self.supplier.targets.iter().enumerate() {
            if !to.contains(&target.id) {
                continue;
            }
            let why =
                match write_pack(&self.supplier.recorder, &target.store, target.id, pack).await? {
                    Wrote::Copy => {
                        *writes.copies.entry(target.id).or_default() += 1;
                        stored = true;
                        continue;
                    }
                    Wrote::Refused(reason) => reason,
                    Wrote::Foreign => format!("another object is at the name of pack {hash}"),
                    Wrote::Failed(err) => format!("cannot store pack {hash}: {err:#}"),
                };
            fail(&self.supplier.failures, index, &why);
        }
        writes.stored += usize::from(stored);
        Ok(())
    }

    // A new content has no manifest to plan from. Its chunk hashes can still
    // select a recorded pack as soon as they are known.
    fn need_encoding(&self, hash: ChunkHash, new: bool, handle: &Handle) -> Result<bool> {
        let active = self.active();
        if active.is_empty() || !self.catalog.chunk_needed(hash, &active)? {
            return Ok(false);
        }
        if new && self.catalog.next_pack_source(hash, 0, &active)?.is_some() {
            handle.block_on(self.copy_chunk(hash))?;
            return self.catalog.chunk_needed(hash, &self.active());
        }
        Ok(true)
    }

    async fn supply_carried(
        &self,
        ctx: &UploadCtx<'_>,
        storable: &[ScannedFile],
        read_again: &[PathBuf],
    ) -> Result<()> {
        if (ctx.unread.is_empty() && read_again.is_empty()) || self.active().is_empty() {
            return Ok(());
        }
        let left_out = read_again
            .iter()
            .map(|path| UnreadRoot {
                path: path.clone(),
                subtree: false,
                reason: String::new(),
            })
            .collect::<Vec<_>>();
        let carried = Carried::new(ctx.unread.iter().chain(&left_out), storable, ctx.others);
        let seen: HashSet<_> = storable.iter().map(|file| file.hash).collect();
        let entries = self
            .supplier
            .recorder
            .call(|catalog| {
                catalog
                    .latest_version()?
                    .map_or(Ok(Vec::new()), |version| catalog.restore_entries(version))
            })
            .await?;
        let hashes = entries
            .into_iter()
            .filter(|entry| carried.carries(&entry.path) && !seen.contains(&entry.hash))
            .map(|entry| entry.hash)
            .collect();

        for (hash, content) in self.plan(hashes).await? {
            let content = content.context("Carried content has no manifest")?;
            for id in self.backfill(content).await? {
                if let Some(index) = self
                    .supplier
                    .targets
                    .iter()
                    .position(|target| target.id == id)
                {
                    note_incomplete(
                        &self.supplier.failures,
                        index,
                        &format!("missing chunks of {hash} whose file was not read in this run"),
                    );
                }
            }
        }
        Ok(())
    }
}

impl Supplier {
    async fn supply_packed(
        &self,
        run: &Arc<PackRun>,
        plan: ContentPlan,
        pool: &Arc<PackPool>,
        sender: &mpsc::Sender<SealJob>,
    ) -> Result<Vec<PathBuf>> {
        if let Some(content) = plan.recorded
            && run.backfill(content).await?.is_empty()
        {
            return Ok(Vec::new());
        }

        let mut skipped = Vec::new();
        for path in plan.paths {
            let (run, source, file_pool) = (run.clone(), path.clone(), pool.clone());
            let handle = Handle::current();
            let outcome = seal_job(sender, move || {
                let mut worker = file_pool.checkout().context("No pack worker available")?;
                let needed = |hash| run.need_encoding(hash, plan.recorded.is_none(), &handle);
                let chunks =
                    run.supplier
                        .sealing
                        .seal_chunks(&source, &plan.hash, needed, &mut worker)?;
                worker.check_in();
                Ok(chunks)
            })
            .await;
            let why = match outcome {
                Ok(Chunked::Manifest(manifest)) => {
                    if plan.recorded.is_none() {
                        match self
                            .recorder
                            .call(move |catalog| {
                                catalog.record_content(&plan.hash, manifest.size(), manifest)
                            })
                            .await?
                        {
                            // Holding uses the manifest on record in either case.
                            Recorded::New | Recorded::AlreadyOnRecord => {}
                        }
                    }
                    break;
                }
                Ok(Chunked::Changed) => {
                    format!("Changed during backup, skipped: {}", escaped_path(&path))
                }
                Ok(Chunked::Unread(err)) => {
                    format!("Read error for {}: {err}", escaped_path(&path))
                }
                Err(err) if pool.lost() => format!("Cannot seal {}: {err:#}", escaped_path(&path)),
                Err(err) => return Err(err),
            };
            log_skipped_entry(&self.skipped_files_log, &why).await?;
            skipped.push(path);
        }
        Ok(skipped)
    }
}

fn finish_workers(pool: &Arc<PackPool>, workers: usize) -> Result<()> {
    let mut result = Ok(());
    for _ in 0..workers {
        let finished = pool
            .checkout()
            .context("No pack worker to finish")?
            .finish();
        result = result.and(finished);
    }
    result
}

type SealJob = Box<dyn FnOnce() + Send>;

/// Builders can wait for disk queue space while the writer needs the
/// runtime's blocking threads to commit copies. Give them their own threads.
struct SealThreads {
    send: mpsc::Sender<SealJob>,
    threads: Vec<thread::JoinHandle<()>>,
}

impl SealThreads {
    fn start(count: usize) -> Result<Self> {
        let (send, receive) = mpsc::channel::<SealJob>();
        let receive = Arc::new(Mutex::new(receive));
        let mut threads = Vec::with_capacity(count);
        for _ in 0..count {
            let receive = receive.clone();
            threads.push(
                thread::Builder::new()
                    .name("backup-pack".into())
                    .spawn(move || {
                        loop {
                            let next = receive
                                .lock()
                                .unwrap_or_else(PoisonError::into_inner)
                                .recv();
                            let Ok(job) = next else { break };
                            job();
                        }
                    })?,
            );
        }
        Ok(Self { send, threads })
    }

    async fn join(self) -> Result<()> {
        drop(self.send);
        tokio::task::spawn_blocking(move || {
            let mut result = Ok(());
            for thread in self.threads {
                result = result.and(
                    thread
                        .join()
                        .map_err(|_| anyhow!("A pack builder stopped unexpectedly")),
                );
            }
            result
        })
        .await?
    }
}

async fn seal_job<T: Send + 'static>(
    sender: &mpsc::Sender<SealJob>,
    job: impl FnOnce() -> Result<T> + Send + 'static,
) -> Result<T> {
    let (done, answer) = oneshot::channel();
    sender
        .send(Box::new(move || {
            let _ = done.send(job());
        }))
        .map_err(|_| anyhow!("The pack builders stopped"))?;
    answer.await?
}

#[cfg(test)]
mod tests;
