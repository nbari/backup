//! Supply a pack catalog from recorded packs and from the scanned sources.

use super::{
    Carried, ContentId, Failures, HashMap, NamingKey, PathBuf, PreparedTargets, Publisher,
    Recorder, Result, RunProgress, Scanned, ScannedEntry, ScannedFile, Special, SqliteCatalog,
    Stop, Target, Tasks, UnreadRoot, UploadCtx, UploadOutcome, Wrote, acquire_worker_id,
    active_target_ids, escaped_path, fail, log_skipped_entry, new_worker_pool, note_incomplete,
    settle,
};
use crate::{
    db::sqlite::{PackEntry, PackProposal, PackSource, Recorded, Supply},
    engine::{
        pack::{
            pool::{FinishedPack, PackPool, PackReceiver},
            repack,
        },
        seal::{
            Sealing,
            chunks::{Manifest, Resealed},
        },
        write::{Place, propose_repack, write_pack_or_repack},
    },
    storage::{BlobCopy, ObjectKey, PackHash, read_pack, spool::Spooled},
    utils::chunk::ChunkHash,
};
use anyhow::{Context, anyhow};
use futures::StreamExt;
use std::{
    collections::HashSet,
    ops::Range,
    path::Path,
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread,
};
use tokio::{runtime::Handle, sync::oneshot};

mod repair;
pub(in crate::engine) use repair::{RepairTarget, repair};

const CONTENT_BATCH: usize = 256;
const SEAL_WORKERS: usize = 8;
const QUEUED_PACKS: usize = 2;

struct ContentPlan {
    hash: ContentId,
    recorded: i64,
    files: Arc<Vec<Scanned>>,
    range: Range<usize>,
}

pub(super) struct PackRun {
    recorder: Recorder,
    targets: Arc<Vec<Target>>,
    sealing: Sealing,
    failures: Failures,
    repair: bool,
    blocked: Vec<i64>,
    catalog: SqliteCatalog,
    admitted: Arc<[i64]>,
    /// Serializes pack copies and writes, so one pack cannot be copied while
    /// its proposal is being written to the same targets.
    writer: tokio::sync::Mutex<PackWrites>,
    backfills: tokio::sync::Mutex<()>,
    #[cfg(test)]
    hooks: testing::Hooks,
}

#[derive(Default)]
struct PackWrites {
    copies: HashMap<i64, usize>,
    stored: usize,
    lost_copies: usize,
    damaged_copies: usize,
    /// A run avoids retrying a confirmed bad copy. A repair removes its record.
    bad_copies: HashSet<(i64, i64)>,
    unreadable_holders: HashSet<i64>,
    late_loss: Option<i64>,
    conflicts: crate::engine::verify::Sample,
}

pub(super) fn for_scan(
    ready: &PreparedTargets,
    publisher: &Publisher<'_>,
    naming_key: &NamingKey,
    catalog: &SqliteCatalog,
) -> Arc<PackRun> {
    Arc::new(PackRun::new(
        publisher.recorder.clone(),
        ready.targets.clone(),
        Sealing {
            public_key: publisher.public_key,
            naming_key: naming_key.clone(),
            scratch: publisher.scratch.clone(),
        },
        ready.failures.clone(),
        catalog.clone(),
        &ready.admitted,
        false,
    ))
}

impl PackRun {
    pub(super) async fn store(self: &Arc<Self>, ctx: &mut UploadCtx<'_>) -> Result<UploadOutcome> {
        let mut files = std::mem::take(&mut ctx.files);
        let show_progress = ctx.progress.is_some();
        let (files, groups) = tokio::task::spawn_blocking(move || {
            files.sort_unstable_by_key(|file| file.file.hash);
            let groups = if show_progress {
                files.chunk_by(|a, b| a.file.hash == b.file.hash).count()
            } else {
                0
            };
            (Arc::new(files), groups)
        })
        .await?;
        let mut read_again = self.seal_plans(ctx, &files, groups).await?;
        let mut storable = tokio::task::spawn_blocking(move || {
            let files = Arc::try_unwrap(files).map_err(|_| anyhow!("Scan is still in use"))?;
            Ok::<_, anyhow::Error>(
                files
                    .into_iter()
                    .map(|scanned| scanned.file)
                    .collect::<Vec<_>>(),
            )
        })
        .await??;
        if !read_again.is_empty() {
            (storable, read_again) = tokio::task::spawn_blocking(move || {
                read_again.sort_unstable();
                storable.retain(|file| read_again.binary_search(&file.path).is_err());
                (storable, read_again)
            })
            .await?;
        }

        if (!ctx.unread.is_empty() || !read_again.is_empty()) && !self.active().is_empty() {
            storable = self.supply_carried(ctx, storable, &read_again).await?;
        }
        let mut writes = self.writer.lock().await;
        Ok(UploadOutcome {
            copies: std::mem::take(&mut writes.copies),
            stored_packs: writes.stored,
            storable,
            read_again,
        })
    }
}

/// Plan at most 256 content groups at a time. Alternate paths are ranges in
/// the scan sorted in place, so even a group with many paths needs one plan.
async fn plan_scanned(
    files: &Arc<Vec<Scanned>>,
    next: &mut usize,
    run: &PackRun,
) -> Result<(Vec<ContentPlan>, usize)> {
    let mut examined = 0;
    while let Some(tail) = files.get(*next..).filter(|tail| !tail.is_empty()) {
        let mut hashes = Vec::with_capacity(CONTENT_BATCH);
        let mut ranges = HashMap::with_capacity(CONTENT_BATCH);
        let mut tail = tail;
        for _ in 0..CONTENT_BATCH {
            let Some(first) = tail.first() else { break };
            let hash = first.file.hash;
            let len = if tail.get(1).is_some_and(|file| file.file.hash == hash) {
                tail.partition_point(|file| file.file.hash == hash)
            } else {
                1
            };
            hashes.push(hash);
            ranges.insert(hash, *next..*next + len);
            *next += len;
            tail = tail.get(len..).context("Invalid content group")?;
        }
        let needed = run.plan(hashes).await?;
        let plans = needed
            .into_iter()
            .map(|(hash, recorded)| {
                Ok(ContentPlan {
                    hash,
                    recorded: recorded.context("Scanned content has no manifest")?,
                    files: files.clone(),
                    range: ranges.remove(&hash).context("Missing content group")?,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        examined += ranges.len();
        if !plans.is_empty() {
            return Ok((plans, examined));
        }
    }
    Ok((Vec::new(), examined))
}

impl PackRun {
    fn new(
        recorder: Recorder,
        targets: Arc<Vec<Target>>,
        sealing: Sealing,
        failures: Failures,
        catalog: SqliteCatalog,
        admitted: &[i64],
        repair: bool,
    ) -> Self {
        Self {
            recorder,
            targets,
            sealing,
            failures,
            catalog,
            admitted: Arc::from(admitted),
            writer: tokio::sync::Mutex::default(),
            backfills: tokio::sync::Mutex::default(),
            repair,
            blocked: Vec::new(),
            #[cfg(test)]
            hooks: testing::HOOKS.try_with(Clone::clone).unwrap_or_default(),
        }
    }

    fn active(&self) -> Vec<i64> {
        let mut active = active_target_ids(&self.targets, &self.failures);
        active.retain(|id| !self.blocked.contains(id));
        active
    }

    fn fail_lost(&self, at: &[i64]) {
        for (index, target) in self.targets.iter().enumerate() {
            if at.contains(&target.id) {
                fail(&self.failures, index, "The pack pool lost sealed chunks");
            }
        }
    }

    async fn plan(&self, hashes: Vec<ContentId>) -> Result<Vec<(ContentId, Option<i64>)>> {
        let active = self.active();
        self.recorder
            .call(move |catalog| {
                let previously_unheld = catalog.latest_unheld(&active)?;
                catalog.contents_to_supply(&hashes, &active, &previously_unheld)
            })
            .await
    }

    async fn seal_plans(
        self: &Arc<Self>,
        ctx: &UploadCtx<'_>,
        files: &Arc<Vec<Scanned>>,
        groups: usize,
    ) -> Result<Vec<PathBuf>> {
        let mut next = 0;
        let (plans, examined) = plan_scanned(files, &mut next, self).await?;
        if let Some(progress) = ctx.progress {
            progress(RunProgress::StorePhaseStarted(groups));
            progress(RunProgress::ContentGroupsExamined(examined));
        }
        if plans.is_empty() {
            return Ok(Vec::new());
        }
        let workers = super::scan_worker_count()
            .min(SEAL_WORKERS)
            .min(files.len());
        let writers = self.start_writers(workers, None)?;
        let mut tasks = Tasks::new();
        let result = async {
            let mut skipped = Vec::new();
            let mut page = plans;
            while !page.is_empty() {
                skipped.extend(
                    self.run_plans(ctx, &mut tasks, page, &writers, workers)
                        .await?,
                );
                let examined;
                (page, examined) = plan_scanned(files, &mut next, self).await?;
                if let Some(progress) = ctx.progress {
                    progress(RunProgress::ContentGroupsExamined(examined));
                }
            }
            Ok::<_, anyhow::Error>(skipped)
        }
        .await;
        if result.is_err() {
            settle(ctx.stop, &mut tasks).await;
        }
        writers.finish().await?;
        result
    }

    async fn run_plans(
        self: &Arc<Self>,
        ctx: &UploadCtx<'_>,
        tasks: &mut Tasks<Result<Vec<PathBuf>>>,
        plans: Vec<ContentPlan>,
        writers: &PackWriters,
        workers: usize,
    ) -> Result<Vec<PathBuf>> {
        let available = new_worker_pool(workers);
        let mut plans = plans.into_iter();
        let mut skipped = Vec::new();
        loop {
            while tasks.len() < workers {
                let Some(plan) = plans.next() else { break };
                let run = self.clone();
                let pool = writers.packing.pool.clone();
                let sender = writers.sealers.send.clone();
                let stop = ctx.stop.clone();
                let progress = ctx.progress.cloned();
                let available = available.clone();
                let skipped_log = ctx.skipped_files_log.to_path_buf();
                tasks.push(tokio::spawn(async move {
                    anyhow::ensure!(
                        !stop.load(Ordering::Relaxed),
                        "The run stopped before storing the content"
                    );
                    let worker = acquire_worker_id(&available)?;
                    if let (Some(progress), Some(path)) = (
                        &progress,
                        plan.files.get(plan.range.start).map(|file| &file.file.path),
                    ) {
                        progress(RunProgress::ProcessingFile {
                            worker_id: worker.id(),
                            path: path.clone(),
                        });
                    }
                    let result = run.supply_packed(plan, &pool, &sender, &skipped_log).await;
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
            let admitted = self.admitted.clone();
            let page = self
                .recorder
                .call(move |catalog| catalog.copyable_chunks(content, after, &active, &admitted))
                .await?;
            if page.is_empty() {
                break;
            }
            for (chunk, hash) in page {
                after = chunk;
                if let Some(hash) = hash {
                    self.copy_chunk(hash, Supply::Content(content)).await?;
                }
            }
        }
        let active = self.active();
        self.recorder
            .call(move |catalog| catalog.lacking_content(content, &active))
            .await
    }

    async fn copy_chunk(&self, hash: ChunkHash, supply: Supply) -> Result<()> {
        let _backfill = self.backfills.lock().await;
        let recorder = &self.recorder;
        let mut after = 0;
        loop {
            let active = self.active();
            let admitted = self.admitted.clone();
            #[cfg(test)]
            let lookups = self.hooks.source_lookups.clone();
            let next = recorder
                .call(move |catalog| {
                    if catalog.chunk_needed(hash, &active)? {
                        #[cfg(test)]
                        if let Some(lookups) = lookups {
                            lookups.fetch_add(1, Ordering::Relaxed);
                        }
                        catalog.next_pack_source(hash, after, &admitted)
                    } else {
                        Ok(None)
                    }
                })
                .await?;
            let Some(source) = next else { return Ok(()) };
            after = source.id;
            Box::pin(self.copy_pack(&source, supply)).await?;
        }
    }

    async fn copy_pack(&self, source: &PackSource, supply: Supply) -> Result<()> {
        let active = self.active();
        let admitted = self.admitted.clone();
        let pack = source.id;
        let holders = self
            .recorder
            .call(move |catalog| catalog.pack_holders(pack, &admitted))
            .await?;
        if holders.is_empty() {
            return Ok(());
        }
        let mut whole_targets = Vec::new();
        for dest in active {
            let entries = self
                .recorder
                .call(move |catalog| catalog.pack_entries(pack, dest, supply))
                .await?;
            if entries.is_empty() {
                continue;
            }
            if repack::covers_pack(&entries, source.len) {
                whole_targets.push(dest);
            } else if let Some((spool, proposal)) =
                self.read_copy(source, &holders, &entries).await?
            {
                self.write_repack(dest, spool, proposal.context("No proposal for the repack")?)
                    .await?;
            }
        }
        if !whole_targets.is_empty()
            && let Some((spool, _)) = self.read_copy(source, &holders, &[]).await?
        {
            let mut writes = self.writer.lock().await;
            let active = self.active();
            whole_targets.retain(|dest| active.contains(dest));
            self.write_copies(&mut writes, &spool, &whole_targets)
                .await?;
        }
        Ok(())
    }

    // An empty selection requests the original pack. Keep one checked
    // spool at a time and leave the writer free while a holder is read.
    async fn read_copy(
        &self,
        source: &PackSource,
        holders: &[i64],
        entries: &[PackEntry],
    ) -> Result<Option<(Spooled, Option<PackProposal>)>> {
        for &holder in holders {
            let writes = self.writer.lock().await;
            if writes.unreadable_holders.contains(&holder)
                || writes.bad_copies.contains(&(source.id, holder))
            {
                continue;
            }
            drop(writes);
            let (index, holder) = self
                .targets
                .iter()
                .enumerate()
                .find(|(_, target)| target.id == holder)
                .context("Missing pack holder")?;
            #[cfg(test)]
            if let Some(attempts) = &self.hooks.read_attempts {
                attempts.fetch_add(1, Ordering::Relaxed);
            }
            let scratch = &self.sealing.scratch;
            let found = if entries.is_empty() {
                read_pack(&holder.store, source.hash, source.len, scratch)
                    .await?
                    .map(|spool| Some((spool, None)))
            } else {
                repack::fetch(
                    &holder.store,
                    &ObjectKey::Pack(source.hash, source.len),
                    entries,
                    scratch,
                    false,
                )
                .await?
                .map(|pack| pack.map(|(spool, proposal)| (spool, Some(proposal))))
            };
            match found {
                BlobCopy::Blob(pack) => return Ok(pack),
                found => self.holder_failed(source, index, holder, found).await?,
            }
        }
        Ok(None)
    }

    async fn write_repack(&self, dest: i64, spool: Spooled, proposal: PackProposal) -> Result<()> {
        let mut writes = self.writer.lock().await;
        if self.active().contains(&dest) {
            propose_repack(&self.recorder, dest, proposal).await?;
            self.write_copies(&mut writes, &spool, &[dest]).await?;
        }
        Ok(())
    }

    async fn holder_failed<T: Send>(
        &self,
        source: &PackSource,
        index: usize,
        holder: &Target,
        found: BlobCopy<T>,
    ) -> Result<()> {
        let hash = source.hash;
        let damaged = matches!(found, BlobCopy::Damaged);
        let (reason, lost) = match found {
            BlobCopy::Blob(_) => return Ok(()),
            BlobCopy::Gone => (format!("pack {hash} is gone. Run verify --repair"), true),
            BlobCopy::Damaged => (
                format!("pack {hash} is damaged. Run verify --repair --deep"),
                true,
            ),
            BlobCopy::Unread(err) => (format!("read error for pack {hash}: {err:#}"), false),
        };
        if self.repair && lost {
            let dest_id = holder.id;
            if damaged {
                if !self.active().contains(&dest_id) {
                    let mut writes = self.writer.lock().await;
                    writes.bad_copies.insert((source.id, dest_id));
                    writes.damaged_copies += 1;
                    writes.lost_copies += 1;
                    return Ok(());
                }
                match repack::salvage(
                    &self.recorder,
                    &self.sealing.scratch,
                    &holder.store,
                    source.id,
                    &ObjectKey::Pack(hash, source.len),
                )
                .await?
                {
                    BlobCopy::Blob(Some((spool, proposal))) => {
                        self.write_repack(dest_id, spool, proposal).await?;
                    }
                    BlobCopy::Unread(err) => {
                        fail(
                            &self.failures,
                            index,
                            &format!("cannot salvage pack {hash}: {err:#}"),
                        );
                        self.writer.lock().await.unreadable_holders.insert(dest_id);
                        return Ok(());
                    }
                    _ => {}
                }
                if !self.active().contains(&dest_id) {
                    return Ok(());
                }
            }
            self.recorder
                .call(move |catalog| catalog.record_pack_lost(hash, dest_id))
                .await?;
            let mut writes = self.writer.lock().await;
            writes.late_loss = Some(source.id);
            writes.bad_copies.insert((source.id, dest_id));
            writes.lost_copies += 1;
            writes.damaged_copies += usize::from(damaged);
            return Ok(());
        }

        let mut writes = self.writer.lock().await;
        tracing::warn!("{}: {reason}", holder.name);
        if lost {
            self.failures
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .pack_reads
                .entry(index)
                .or_insert(reason);
        } else {
            let reason = if self.repair {
                format!("{}: {reason}", holder.name)
            } else {
                reason
            };
            fail(&self.failures, index, &reason);
        }
        if lost {
            writes.bad_copies.insert((source.id, holder.id));
        } else {
            writes.unreadable_holders.insert(holder.id);
        }
        Ok(())
    }

    async fn drain(self: Arc<Self>, receiver: PackReceiver) -> Result<bool> {
        self.drain_scan_or_store(receiver, false).await
    }

    async fn drain_scan_or_store(
        self: Arc<Self>,
        mut receiver: PackReceiver,
        scanning: bool,
    ) -> Result<bool> {
        #[cfg(test)]
        let mut queue_full = scanning.then(|| self.hooks.queue_full.clone()).flatten();
        let _ = scanning;
        while let Some(FinishedPack {
            spool,
            proposal,
            claims,
        }) = receiver.recv().await
        {
            #[cfg(test)]
            if let Some(signal) = queue_full.take() {
                signal.notified().await;
            }
            let mut writes = self.writer.lock().await;
            let at = self.active();
            if !at.is_empty() {
                let repair = self.repair;
                let at = self
                    .recorder
                    .call(move |catalog| {
                        let at = if repair {
                            catalog.repair_pack_destinations(&proposal.entries, at)?
                        } else {
                            at
                        };
                        if !at.is_empty() {
                            catalog.propose_pack(&proposal, &at)?;
                        }
                        Ok(at)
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
        for (index, target) in self.targets.iter().enumerate() {
            if !to.contains(&target.id) {
                continue;
            }
            let place = Place {
                dest_id: target.id,
                name: &target.name,
                store: &target.store,
            };
            let (wrote, repacked) = write_pack_or_repack(
                &self.recorder,
                &place,
                &self.sealing.scratch,
                pack,
                |hash| {
                    let _ = hash;
                    #[cfg(test)]
                    if let Some(hook) = &self.hooks.before_write {
                        hook(target.id, hash)?;
                    }
                    Ok(())
                },
            )
            .await?;
            if repacked && self.repair {
                writes
                    .conflicts
                    .push(crate::engine::write::pack_conflict(hash, &target.name));
            }
            let why = match wrote {
                Wrote::Copy => {
                    *writes.copies.entry(target.id).or_default() += 1;
                    if repacked {
                        writes.stored += 1;
                    } else {
                        stored = true;
                    }
                    continue;
                }
                Wrote::Refused(reason) => reason,
                Wrote::Foreign => format!("another object is at the name of pack {hash}"),
                Wrote::Failed(err) => format!("cannot store pack {hash}: {err:#}"),
            };
            fail(&self.failures, index, &why);
        }
        writes.stored += usize::from(stored);
        Ok(())
    }

    fn need_encoding(&self, hash: ChunkHash) -> Result<bool> {
        let active = self.active();
        if self.repair {
            self.catalog.repair_chunk_needed(hash, &active)
        } else {
            self.catalog.chunk_needed(hash, &active)
        }
    }

    /// Keep one page of at most 128 preceding file entries and their content
    /// ids, plus the unread roots. Use the scan itself for path membership.
    async fn supply_carried(
        &self,
        ctx: &mut UploadCtx<'_>,
        mut storable: Vec<ScannedFile>,
        read_again: &[PathBuf],
    ) -> Result<Vec<ScannedFile>> {
        let mut others = std::mem::take(&mut ctx.others);
        let left_out = read_again
            .iter()
            .map(|path| UnreadRoot {
                path: path.clone(),
                subtree: false,
                reason: String::new(),
            })
            .collect::<Vec<_>>();
        let roots = Arc::new(Carried::new(ctx.unread.iter().chain(&left_out), &[], &[]));
        let (files, others) = tokio::task::spawn_blocking(move || {
            storable.sort_unstable_by(|a, b| a.path.cmp(&b.path));
            others.sort_unstable_by(|a, b| a.path.cmp(&b.path));
            (Arc::new(storable), Arc::new(others))
        })
        .await?;
        let mut after = (0, 0);
        let mut last_carried = 0;
        while !self.active().is_empty() {
            let (roots, files, others) = (roots.clone(), files.clone(), others.clone());
            let (next, last, hashes) = self
                .recorder
                .call(move |catalog| {
                    let page = catalog.active_files_page(after)?;
                    let mut hashes = Vec::new();
                    for file in page {
                        after = (file.content, file.entry);
                        if file.content != last_carried
                            && roots.carries(&file.path)
                            && still_carried(&file.path, &files, &others)
                        {
                            last_carried = file.content;
                            hashes.push(file.hash);
                        }
                    }
                    Ok((after, last_carried, hashes))
                })
                .await?;
            if next == after {
                break;
            }
            (after, last_carried) = (next, last);
            self.copy_carried(hashes).await?;
        }
        ctx.others = Arc::try_unwrap(others).map_err(|_| anyhow!("Scan is still in use"))?;
        Arc::try_unwrap(files).map_err(|_| anyhow!("Scan is still in use"))
    }

    async fn copy_carried(&self, hashes: Vec<ContentId>) -> Result<()> {
        if hashes.is_empty() {
            return Ok(());
        }
        for (hash, content) in self.plan(hashes).await? {
            let content = content.context("Carried content has no manifest")?;
            for id in self.backfill(content).await? {
                if let Some(index) = self.targets.iter().position(|target| target.id == id) {
                    note_incomplete(
                        &self.failures,
                        index,
                        &format!("missing chunks of {hash} whose file was not read in this run"),
                    );
                }
            }
        }
        Ok(())
    }
}

fn still_carried(path: &Path, files: &[ScannedFile], others: &[ScannedEntry]) -> bool {
    path.ancestors().enumerate().all(|(depth, at)| {
        files
            .binary_search_by(|file| file.path.as_path().cmp(at))
            .is_err()
            && others
                .binary_search_by(|entry| entry.path.as_path().cmp(at))
                .ok()
                .and_then(|index| others.get(index))
                .is_none_or(|entry| depth > 0 && entry.special == Special::Directory)
    })
}

impl PackRun {
    async fn seal_source(
        self: &Arc<Self>,
        source: PathBuf,
        id: ContentId,
        pool: &Arc<PackPool>,
        sender: &mpsc::Sender<SealJob>,
    ) -> Result<Resealed> {
        let (run, pool) = (self.clone(), pool.clone());
        seal_job(sender, move || {
            let mut worker = pool.checkout().context("No pack worker available")?;
            let needed = |hash| {
                #[cfg(test)]
                if let Some(hook) = &run.hooks.before_seal_lookup {
                    hook()?;
                }
                run.need_encoding(hash)
            };
            let chunks =
                run.sealing
                    .reseal(&source, &id, &run.catalog, needed, &mut worker, || {
                        #[cfg(test)]
                        run.source_opened(&source)?;
                        Ok(())
                    })?;
            worker.check_in();
            Ok(chunks)
        })
        .await
    }

    async fn supply_packed(
        self: &Arc<Self>,
        plan: ContentPlan,
        pool: &Arc<PackPool>,
        sender: &mpsc::Sender<SealJob>,
        skipped_log: &Path,
    ) -> Result<Vec<PathBuf>> {
        let lacking = self.backfill(plan.recorded).await?;
        if lacking.is_empty() {
            return Ok(Vec::new());
        }

        let mut skipped = Vec::new();
        let paths = plan
            .files
            .get(plan.range)
            .context("Missing scanned paths")?;
        // A read at the recorded cuts already offered every needed chunk.
        if paths.iter().any(|scanned| scanned.sealed) {
            let reason = format!(
                "missing chunks of {} after scanning and backfill",
                plan.hash
            );
            for id in lacking {
                if let Some(index) = self.targets.iter().position(|target| target.id == id) {
                    note_incomplete(&self.failures, index, &reason);
                }
            }
            return Ok(skipped);
        }
        for file in paths {
            let path = &file.file.path;
            let outcome = self
                .seal_source(path.clone(), plan.hash, pool, sender)
                .await?;
            let why = match outcome {
                Resealed::Matched => break,
                Resealed::Changed if file.read => {
                    format!(
                        "Changed before its recorded chunks could be supplied: {}",
                        escaped_path(path)
                    )
                }
                Resealed::Changed => {
                    format!("Changed during backup, skipped: {}", escaped_path(path))
                }
                Resealed::Unread(err) => {
                    format!("Read error for {}: {err}", escaped_path(path))
                }
            };
            log_skipped_entry(skipped_log, &why).await?;
            // Keep a completed scan observation even if the source changes
            // again before the recorded cuts can be supplied.
            if !file.read {
                skipped.push(path.clone());
            }
        }
        Ok(skipped)
    }
}

#[derive(Clone)]
pub(super) struct ScanPacking {
    run: Arc<PackRun>,
    pool: Arc<PackPool>,
    sender: mpsc::Sender<SealJob>,
    handle: Handle,
}

impl ScanPacking {
    pub(super) async fn read<T: Send + 'static>(
        &self,
        read: impl FnOnce(&Self) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        let packing = self.clone();
        seal_job(&self.sender, move || read(&packing)).await
    }

    pub(super) fn chunk_opened(
        &self,
        file: &std::fs::File,
        stop: &AtomicBool,
    ) -> Result<std::io::Result<(ContentId, Manifest)>> {
        let mut worker = self.pool.checkout().context("No pack worker available")?;
        let needed = |hash| {
            #[cfg(test)]
            if let Some(hook) = &self.run.hooks.before_seal_lookup {
                hook()?;
            }
            self.run.need_encoding(hash)
        };
        let backfill = |hash| {
            let active = self.run.active();
            if !active.is_empty()
                && self
                    .run
                    .catalog
                    .can_backfill(hash, &active, &self.run.admitted)?
            {
                self.handle
                    .block_on(self.run.copy_chunk(hash, Supply::Chunk(hash)))?;
            }
            Ok(())
        };
        let chunked = self
            .run
            .sealing
            .chunk_opened(file, backfill, needed, &mut worker, stop)?;
        worker.check_in();
        Ok(chunked)
    }

    pub(super) fn record(&self, id: ContentId, mut manifest: Manifest) -> Result<bool> {
        let recorded = self
            .handle
            .block_on(self.run.recorder.call(move |catalog| {
                let recorded = catalog.record_content(&id, manifest.size(), &mut manifest)?;
                Ok((recorded == Recorded::AlreadyOnRecord).then_some(manifest))
            }))?;
        match recorded {
            None => Ok(true),
            Some(_) if self.run.admitted.is_empty() => Ok(false),
            Some(manifest) => manifest.matches_recorded(&self.run.catalog, &id),
        }
    }

    #[cfg(test)]
    pub(super) fn opened(&self, path: &Path) -> Result<()> {
        self.run.source_opened(path)
    }
}

pub(super) struct PackWriters {
    packing: ScanPacking,
    workers: usize,
    writer: tokio::task::JoinHandle<Result<bool>>,
    sealers: SealThreads,
}

impl PackWriters {
    pub(super) fn files(&self) -> ScanPacking {
        self.packing.clone()
    }

    /// Flush the partial packs after all file tasks return their workers.
    /// The writer keeps draining while they finish and reports any loss.
    pub(super) async fn finish(self) -> Result<()> {
        let Self {
            packing,
            workers,
            writer,
            sealers,
        } = self;
        let pool = packing.pool.clone();
        let finish = seal_job(&sealers.send, move || finish_workers(&pool, workers)).await;
        let run = packing.run.clone();
        drop(packing);
        let drained = writer.await;
        sealers.join().await?;
        let lost = drained??;
        if lost {
            run.fail_lost(&run.admitted);
        }
        finish
    }
}

impl PackRun {
    pub(super) fn start_scan(self: &Arc<Self>, stop: &Stop) -> Result<PackWriters> {
        self.start_writers(super::scan_worker_count().min(SEAL_WORKERS), Some(stop))
    }

    fn start_writers(self: &Arc<Self>, workers: usize, stop: Option<&Stop>) -> Result<PackWriters> {
        let (pool, receiver) = PackPool::new(
            self.sealing.scratch.clone(),
            self.sealing.public_key,
            workers,
            QUEUED_PACKS,
        );
        #[cfg(test)]
        let pool = {
            let mut pool = pool;
            if stop.is_some() {
                Arc::get_mut(&mut pool)
                    .context("Pack pool already in use")?
                    .test_queue_full = self.hooks.queue_full.clone();
            }
            pool
        };
        let sealers = SealThreads::start(workers)?;
        let (run, stop) = (self.clone(), stop.cloned());
        let writer = tokio::spawn(async move {
            let result = run.drain_scan_or_store(receiver, stop.is_some()).await;
            if result.is_err()
                && let Some(stop) = stop
            {
                stop.store(true, Ordering::Relaxed);
            }
            result
        });
        Ok(PackWriters {
            packing: ScanPacking {
                run: self.clone(),
                pool,
                sender: sealers.send.clone(),
                handle: Handle::current(),
            },
            workers,
            writer,
            sealers,
        })
    }

    #[cfg(test)]
    fn source_opened(&self, path: &Path) -> Result<()> {
        if let Some(hook) = &self.hooks.source_opened {
            hook(path)?;
        }
        Ok(())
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

#[cfg(test)]
pub(in crate::engine) mod testing {
    use super::{Arc, PackHash, Result};
    use std::{path::Path, sync::atomic::AtomicUsize};
    use tokio::sync::Notify;

    type BeforeWrite = Arc<dyn Fn(i64, PackHash) -> Result<()> + Send + Sync>;

    type SourceOpened = Arc<dyn Fn(&Path) -> Result<()> + Send + Sync>;

    #[derive(Clone, Default)]
    pub(in crate::engine) struct Hooks {
        pub source_opened: Option<SourceOpened>,
        pub before_write: Option<BeforeWrite>,
        pub before_seal_lookup: Option<Arc<dyn Fn() -> Result<()> + Send + Sync>>,
        pub source_lookups: Option<Arc<AtomicUsize>>,
        pub read_attempts: Option<Arc<AtomicUsize>>,
        pub queue_full: Option<Arc<Notify>>,
    }

    tokio::task_local! {
        pub(in crate::engine) static HOOKS: Hooks;
    }
}
