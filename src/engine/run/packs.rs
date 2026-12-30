//! Supply a pack catalog from recorded packs and from the scanned sources.

use super::{
    Carried, ContentId, Failures, HashMap, NamingKey, PathBuf, PreparedTargets, Publisher,
    Recorder, Result, RunProgress, ScanFiles, ScanWork, ScannedEntry, Special, SqliteCatalog, Stop,
    Target, Tasks, UnreadRoot, UploadCtx, UploadOutcome, Wrote, active_target_ids, escaped_path,
    fail, log_skipped_entry, note_incomplete, settle,
};
use crate::{
    db::sqlite::Recorded,
    engine::{
        pack::pool::{FinishedPack, PackPool, PackReceiver},
        scratch::PackPlan,
        seal::{
            Sealing,
            chunks::{Manifest, Resealed},
        },
        write::{DESTINATION_WRITES, Place, write_pack_or_repack},
    },
    storage::{PackHash, spool::Spooled},
    utils::{chunk::ChunkHash, cutter::gear_table},
};
use anyhow::{Context, anyhow, ensure};
use futures::{StreamExt, future::join_all};
use std::{
    collections::HashSet,
    path::Path,
    sync::{
        Arc, Mutex, OnceLock, PoisonError,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread,
};
use tokio::{runtime::Handle, sync::oneshot};
use zeroize::Zeroizing;

mod backfill;
mod repair;
pub(in crate::engine) use repair::{RepairPacks, RepairTarget, repair};

const CONTENT_BATCH: usize = 256;
pub(super) const SEAL_WORKERS: usize = 8;
const QUEUED_PACKS: usize = 2;

struct ContentPlan {
    hash: ContentId,
    recorded: i64,
    files: Arc<ScanWork>,
}

pub(super) struct PackRun {
    recorder: Recorder,
    targets: Arc<Vec<Target>>,
    sealing: Sealing,
    failures: Failures,
    repair: bool,
    repair_details: bool,
    pub(super) work: Arc<PackPlan>,
    blocked: Vec<i64>,
    catalog: SqliteCatalog,
    admitted: Arc<[i64]>,
    /// Serializes pack copies and writes, so one pack cannot be copied while
    /// its proposal is being written to the same targets.
    writer: tokio::sync::Mutex<PackWrites>,
    backfills: tokio::sync::Mutex<backfill::Batches>,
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
    conflicts: crate::engine::verify::Sample,
    repair_issues: HashMap<i64, crate::engine::verify::ObjectIssues>,
    unreadable_sources: crate::engine::verify::Sample<PathBuf>,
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
            naming_key: naming_key.clone(),
            scratch: publisher.scratch.clone(),
        },
        ready.failures.clone(),
        catalog.clone(),
        &ready.admitted,
        None,
    ))
}

impl PackRun {
    pub(super) async fn store(self: &Arc<Self>, ctx: &UploadCtx<'_>) -> Result<UploadOutcome> {
        let mut read_again = self.supply_scan(ctx).await?;
        if !read_again.is_empty() {
            read_again.sort_unstable_by(|left, right| left.path.cmp(&right.path));
            let files = ctx.files.clone();
            read_again = tokio::task::spawn_blocking(move || {
                let paths: Vec<_> = read_again.iter().map(|root| root.path.clone()).collect();
                files.remove(&paths)?;
                Ok::<_, anyhow::Error>(read_again)
            })
            .await??;
        }
        if (!ctx.unread.is_empty() || !read_again.is_empty()) && !self.active().is_empty() {
            self.supply_carried(ctx, &read_again).await?;
        }
        let mut writes = self.writer.lock().await;
        Ok(UploadOutcome {
            copies: std::mem::take(&mut writes.copies),
            stored_packs: writes.stored,
            warnings: std::mem::take(&mut writes.conflicts),
            read_again,
        })
    }

    async fn supply_scan(self: &Arc<Self>, ctx: &UploadCtx<'_>) -> Result<Vec<UnreadRoot>> {
        let show_progress = ctx.progress.is_some() || ctx.meter.is_some();
        if ctx.all_cached {
            let active = self.active();
            let unheld = self
                .recorder
                .call(move |catalog| catalog.latest_unheld(&active))
                .await?;
            // A cache hit has an active entry and manifest. The preceding
            // version already proves coverage at every remaining target.
            if unheld.is_empty() {
                self.flush_backfills().await?;
                if let Some(progress) = ctx.progress {
                    progress(RunProgress::StorePhaseStarted(0));
                }
                if let Some(meter) = ctx.meter {
                    meter.start(super::Phase::Contents, Some(0), None);
                }
                return Ok(Vec::new());
            }
        }
        let files = ctx.files.clone();
        let groups = tokio::task::spawn_blocking(move || {
            files.index_contents()?;
            if show_progress {
                files.content_count()
            } else {
                Ok(0)
            }
        })
        .await??;
        self.seal_plans(ctx, &ctx.files, groups).await
    }
}

/// Read content ids in index order. Paths are read only for content that
/// still needs to be supplied after backfill.
async fn plan_scanned(
    files: &Arc<ScanWork>,
    after: &mut Option<ContentId>,
    run: &PackRun,
) -> Result<(Vec<ContentPlan>, usize)> {
    let mut examined = 0;
    loop {
        let scan = files.clone();
        let start = *after;
        let active = run.active();
        let (last, count, needed) = run
            .recorder
            .call(move |catalog| {
                let hashes = scan.hashes(start, CONTENT_BATCH)?;
                let previously_unheld = catalog.latest_unheld(&active)?;
                let needed = if hashes.is_empty() {
                    Vec::new()
                } else {
                    catalog.contents_to_supply(&hashes, &active, &previously_unheld)?
                };
                Ok((hashes.last().copied(), hashes.len(), needed))
            })
            .await?;
        let Some(last) = last else {
            return Ok((Vec::new(), examined));
        };
        *after = Some(last);
        examined += count - needed.len();
        if !needed.is_empty() {
            let plans = needed
                .into_iter()
                .map(|(hash, recorded)| {
                    Ok(ContentPlan {
                        hash,
                        recorded: recorded.context("Scanned content has no manifest")?,
                        files: files.clone(),
                    })
                })
                .collect::<Result<Vec<_>>>()?;
            return Ok((plans, examined));
        }
    }
}

impl PackRun {
    fn new(
        recorder: Recorder,
        targets: Arc<Vec<Target>>,
        sealing: Sealing,
        failures: Failures,
        catalog: SqliteCatalog,
        admitted: &[i64],
        repair_plan: Option<Arc<PackPlan>>,
    ) -> Self {
        let repair = repair_plan.is_some();
        let work =
            repair_plan.unwrap_or_else(|| Arc::new(PackPlan::new(&sealing.scratch, &catalog)));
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
            repair_details: false,
            work,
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
        files: &Arc<ScanWork>,
        groups: usize,
    ) -> Result<Vec<UnreadRoot>> {
        let mut next = None;
        let (plans, examined) = plan_scanned(files, &mut next, self).await?;
        if let Some(progress) = ctx.progress {
            progress(RunProgress::StorePhaseStarted(groups));
        }
        if let Some(meter) = ctx.meter {
            meter.start(super::Phase::Contents, Some(groups as u64), None);
        }
        if plans.is_empty() {
            self.flush_backfills().await?;
            if let Some(meter) = ctx.meter {
                meter.advance(examined as u64, 0);
            }
            if let Some(progress) = ctx.progress {
                progress(RunProgress::ContentGroupsExamined(examined));
            }
            return Ok(Vec::new());
        }
        self.backfill_scanned(files, plans, next).await?;
        next = None;
        let (plans, examined) = plan_scanned(files, &mut next, self).await?;
        if let Some(meter) = ctx.meter {
            meter.advance(examined as u64, 0);
        }
        if let Some(progress) = ctx.progress {
            progress(RunProgress::ContentGroupsExamined(examined));
        }
        if plans.is_empty() {
            return Ok(Vec::new());
        }
        let workers = super::scan_worker_count()
            .min(SEAL_WORKERS)
            .min(ctx.file_count);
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
                if let Some(meter) = ctx.meter {
                    meter.advance(examined as u64, 0);
                }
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

    async fn backfill_scanned(
        &self,
        files: &Arc<ScanWork>,
        mut plans: Vec<ContentPlan>,
        mut next: Option<ContentId>,
    ) -> Result<()> {
        while !plans.is_empty() {
            for plan in plans {
                self.backfill_content(plan.recorded).await?;
            }
            (plans, _) = plan_scanned(files, &mut next, self).await?;
        }
        self.flush_backfills().await
    }

    async fn run_plans(
        self: &Arc<Self>,
        ctx: &UploadCtx<'_>,
        tasks: &mut Tasks<Result<Vec<UnreadRoot>>>,
        plans: Vec<ContentPlan>,
        writers: &PackWriters,
        workers: usize,
    ) -> Result<Vec<UnreadRoot>> {
        let mut plans = plans.into_iter();
        let mut skipped = Vec::new();
        loop {
            while tasks.len() < workers {
                let Some(plan) = plans.next() else { break };
                let run = self.clone();
                let pool = writers.pool.clone();
                let sender = writers.sealers.send.clone();
                let stop = ctx.stop.clone();
                let progress = ctx.progress.cloned();
                let meter = ctx.meter.cloned();
                let skipped_log = ctx.skipped_files_log.to_path_buf();
                tasks.push(tokio::spawn(async move {
                    anyhow::ensure!(
                        !stop.load(Ordering::Relaxed),
                        "The run stopped before storing the content"
                    );
                    let result = run.supply_packed(plan, &pool, &sender, &skipped_log).await;
                    if let Some(meter) = meter {
                        meter.advance(1, 0);
                    }
                    if let Some(progress) = progress {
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
        let mut targets = self
            .targets
            .iter()
            .enumerate()
            .filter(|(_, target)| to.contains(&target.id));
        loop {
            let batch =
                targets
                    .by_ref()
                    .take(DESTINATION_WRITES)
                    .map(|(index, target)| async move {
                        #[cfg(test)]
                        if let Some(hold) = &self.hooks.hold_write
                            && let Err(err) = hold(target.id, hash).await
                        {
                            return (index, target, Err(err));
                        }
                        let place = Place {
                            dest_id: target.id,
                            name: &target.name,
                            store: &target.store,
                        };
                        let result = write_pack_or_repack(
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
                        .await;
                        (index, target, result)
                    });
            // Even a hard error must not cancel the other writes in this batch.
            let replies = join_all(batch).await;
            if replies.is_empty() {
                break;
            }
            let mut first_error = None;
            for (index, target, result) in replies {
                let (wrote, repacked) = match result {
                    Ok(wrote) => wrote,
                    Err(err) => {
                        first_error.get_or_insert(err);
                        continue;
                    }
                };
                if repacked {
                    writes
                        .conflicts
                        .push(crate::engine::write::pack_conflict(hash, &target.name));
                }
                let why = match wrote {
                    Wrote::Copy => {
                        *writes.copies.entry(target.id).or_default() += 1;
                        writes.stored += usize::from(repacked || !stored);
                        stored |= !repacked;
                        continue;
                    }
                    Wrote::Refused(reason) => reason,
                    Wrote::Foreign => format!("another object is at the name of pack {hash}"),
                    Wrote::Failed(err) => pack_write_failure(hash, &err),
                };
                fail(&self.failures, index, &why);
            }
            if let Some(err) = first_error {
                return Err(err);
            }
        }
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
    async fn supply_carried(&self, ctx: &UploadCtx<'_>, read_again: &[UnreadRoot]) -> Result<()> {
        let roots = Carried::new(ctx.unread.iter().chain(read_again), &[]);
        self.carried_pass(&roots, &ctx.files, &ctx.others, true)
            .await?;
        self.carried_attributes(&roots, &ctx.files, &ctx.others, true)
            .await?;
        self.flush_backfills().await?;
        self.carried_pass(&roots, &ctx.files, &ctx.others, false)
            .await?;
        self.carried_attributes(&roots, &ctx.files, &ctx.others, false)
            .await
    }

    async fn carried_attributes(
        &self,
        roots: &Carried,
        files: &ScanFiles,
        others: &[ScannedEntry],
        copy: bool,
    ) -> Result<()> {
        let mut after = (0, -1);
        while !self.active().is_empty() {
            let page = self
                .recorder
                .call(move |catalog| catalog.active_indirect_page(after))
                .await?;
            if page.is_empty() {
                break;
            }
            let mut hashes = Vec::new();
            for (entry, item, path, hash) in page {
                after = (entry, item);
                if roots.carries(&path) && still_carried(&path, files, others)? {
                    hashes.push(hash);
                }
            }
            hashes.sort_unstable();
            hashes.dedup();
            self.copy_carried(hashes, copy).await?;
        }
        Ok(())
    }

    async fn carried_pass(
        &self,
        roots: &Carried,
        files: &ScanFiles,
        others: &[ScannedEntry],
        copy: bool,
    ) -> Result<()> {
        let mut after = (0, 0);
        let mut last_carried = 0;
        while !self.active().is_empty() {
            let page = self
                .recorder
                .call(move |catalog| catalog.active_files_page(after))
                .await?;
            if page.is_empty() {
                break;
            }
            let mut hashes = Vec::new();
            for file in page {
                after = (file.content, file.entry);
                if file.content != last_carried
                    && roots.carries(&file.path)
                    && still_carried(&file.path, files, others)?
                {
                    last_carried = file.content;
                    hashes.push(file.hash);
                }
            }
            self.copy_carried(hashes, copy).await?;
        }
        Ok(())
    }

    async fn copy_carried(&self, hashes: Vec<ContentId>, copy: bool) -> Result<()> {
        if hashes.is_empty() {
            return Ok(());
        }
        for (hash, content) in self.plan(hashes).await? {
            let content = content.context("Carried content has no manifest")?;
            if copy {
                self.backfill_content(content).await?;
                continue;
            }
            for id in self.lacking_content(content).await? {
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

fn still_carried(path: &Path, files: &ScanFiles, others: &[ScannedEntry]) -> Result<bool> {
    for (depth, at) in path.ancestors().enumerate() {
        if files.contains(at)?
            || others
                .binary_search_by(|entry| entry.path.as_path().cmp(at))
                .ok()
                .and_then(|index| others.get(index))
                .is_some_and(|entry| depth == 0 || entry.special != Special::Directory)
        {
            return Ok(false);
        }
    }
    Ok(true)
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
    ) -> Result<Vec<UnreadRoot>> {
        let lacking = self.lacking_content(plan.recorded).await?;
        if lacking.is_empty() {
            return Ok(Vec::new());
        }

        let mut skipped = Vec::new();
        // A read at the recorded cuts already offered every needed chunk.
        if plan.files.any_sealed(plan.hash)? {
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
        let mut after = None;
        loop {
            let paths = plan.files.sources(plan.hash, after.as_deref())?;
            if paths.is_empty() {
                break;
            }
            for (path, read) in paths {
                let outcome = self
                    .seal_source(path.clone(), plan.hash, pool, sender)
                    .await?;
                let (code, why) = match outcome {
                    Resealed::Matched => return Ok(skipped),
                    Resealed::Changed if read => (
                        0,
                        format!(
                            "Changed before its recorded chunks could be supplied: {}",
                            escaped_path(&path)
                        ),
                    ),
                    Resealed::Changed => (
                        0,
                        format!("Changed during backup, skipped: {}", escaped_path(&path)),
                    ),
                    Resealed::Unread(err) => (
                        i64::from(err.raw_os_error().unwrap_or_default()),
                        format!("Read error for {}: {err}", escaped_path(&path)),
                    ),
                };
                log_skipped_entry(Some(skipped_log), &why).await?;
                // Keep a completed scan observation even if the source changes
                // again before the recorded cuts can be supplied.
                if !read {
                    skipped.push(UnreadRoot {
                        path: path.clone(),
                        subtree: false,
                        reason: why,
                        reason_code: code,
                        kind: crate::db::sqlite::UnreadKind::Other,
                    });
                }
                after = Some(path);
            }
        }
        Ok(skipped)
    }
}

pub(super) struct ScanPacking {
    run: Arc<PackRun>,
    gear: OnceLock<Zeroizing<[u64; 256]>>,
    pool: Arc<PackPool>,
    sender: mpsc::Sender<SealJob>,
    handle: Handle,
}

impl ScanPacking {
    pub(super) async fn read<T: Send + 'static>(
        self: &Arc<Self>,
        read: impl FnOnce(&Self) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        let packing = self.clone();
        seal_job(&self.sender, move || read(&packing)).await
    }

    pub(super) fn chunk_opened(
        &self,
        file: impl std::io::Read,
        stop: &AtomicBool,
    ) -> Result<std::io::Result<(ContentId, Manifest)>> {
        let mut worker = self.pool.checkout().context("No pack worker available")?;
        let supply = |hash, bytes: &[u8]| {
            let source = worker.seal_or_backfill(hash, bytes, || {
                #[cfg(test)]
                if let Some(hook) = &self.run.hooks.before_seal_lookup {
                    hook()?;
                }
                let (lacking, source) = self.run.chunk_supply(hash, (i64::MIN, 0))?;
                Ok(match source {
                    Some(source) => std::ops::ControlFlow::Break((lacking, source)),
                    None => std::ops::ControlFlow::Continue(!lacking.is_empty()),
                })
            })?;
            if let Some((lacking, source)) = source
                && self
                    .handle
                    .block_on(self.run.copy_chunk(hash, lacking, source))?
            {
                worker.seal(hash, bytes, &self.run.sealing.naming_key, |hash| {
                    self.run.need_encoding(hash)
                })?;
            }
            Ok(())
        };
        let gear = self
            .gear
            .get_or_init(|| Zeroizing::new(gear_table(&self.run.sealing.naming_key)));
        let chunked = self.run.sealing.chunk_opened(file, gear, supply, stop)?;
        worker.check_in();
        Ok(chunked)
    }

    pub(super) fn record(&self, id: ContentId, mut manifest: Manifest) -> Result<()> {
        let existing = self
            .handle
            .block_on(self.run.recorder.call(move |catalog| {
                let recorded = catalog.record_content(&id, manifest.size(), &mut manifest)?;
                Ok((recorded == Recorded::AlreadyOnRecord).then_some(manifest))
            }))?;
        if let Some(manifest) = existing {
            let differs =
                || format!("The manifest on record for content {id} differs from its bytes");
            ensure!(
                manifest
                    .matches_recorded(&self.run.catalog, &id)
                    .with_context(differs)?,
                "{}",
                differs()
            );
        }
        Ok(())
    }

    pub(super) fn scratch(&self) -> &crate::storage::spool::Scratch {
        &self.run.sealing.scratch
    }

    pub(super) fn store_attribute(
        &self,
        value: &mut dyn std::io::Read,
        stop: &AtomicBool,
    ) -> Result<(i64, ContentId)> {
        let (identity, manifest) = self.chunk_opened(value, stop)??;
        self.record(identity, manifest)?;
        Ok((self.run.catalog.content_number(&identity)?, identity))
    }

    #[cfg(test)]
    pub(super) fn source_read(&self, path: &Path) -> Result<()> {
        if let Some(hook) = &self.run.hooks.source_read {
            hook(path)?;
        }
        Ok(())
    }

    #[cfg(test)]
    pub(super) fn same_source_tick(&self, path: &Path) -> bool {
        self.run
            .hooks
            .same_source_tick
            .as_ref()
            .is_some_and(|hook| hook(path))
    }

    #[cfg(test)]
    pub(super) fn source_midread(&self) -> Option<&testing::SourceMidread> {
        self.run.hooks.source_midread.as_ref()
    }

    #[cfg(test)]
    pub(super) fn opened(&self, path: &Path) -> Result<()> {
        self.run.source_opened(path)
    }
}

pub(super) struct PackWriters {
    run: Arc<PackRun>,
    pool: Arc<PackPool>,
    workers: usize,
    writer: tokio::task::JoinHandle<Result<bool>>,
    sealers: SealThreads,
}

impl PackWriters {
    pub(super) fn files(&self) -> Arc<ScanPacking> {
        Arc::new(ScanPacking {
            run: self.run.clone(),
            gear: OnceLock::new(),
            pool: self.pool.clone(),
            sender: self.sealers.send.clone(),
            handle: Handle::current(),
        })
    }

    /// Merge the partial packs after all file tasks return their workers.
    /// The writer keeps draining while they finish and reports any loss.
    pub(super) async fn finish(self) -> Result<()> {
        let Self {
            run,
            pool,
            workers,
            writer,
            sealers,
        } = self;
        #[cfg(test)]
        let before_copy = run.hooks.before_merge_copy.clone();
        let finish = seal_job(&sealers.send, move || {
            pool.finish(workers, || {
                #[cfg(test)]
                if let Some(hook) = &before_copy {
                    hook()?;
                }
                Ok(())
            })
        })
        .await;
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
            self.catalog.wrap_recipients()?.into(),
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
            run: self.clone(),
            pool,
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
    use tokio::sync::{Notify, Semaphore};

    type BeforeWrite = Arc<dyn Fn(i64, PackHash) -> Result<()> + Send + Sync>;

    /// Awaited before a destination's write, which leaves the others going.
    type HoldWrite =
        Arc<dyn Fn(i64, PackHash) -> futures::future::BoxFuture<'static, Result<()>> + Send + Sync>;

    pub(in crate::engine::run) type SourceMidread =
        Arc<dyn Fn(&Path) -> std::io::Result<()> + Send + Sync>;
    type RetryRound = Arc<dyn Fn(usize, std::time::Duration, &super::super::Stop) + Send + Sync>;
    type SourceTick = Arc<dyn Fn(&Path) -> bool + Send + Sync>;
    type SourceOpened = Arc<dyn Fn(&Path) -> Result<()> + Send + Sync>;
    pub(in crate::engine) type AttributeOpen =
        Arc<dyn Fn(&Path) -> std::io::Result<()> + Send + Sync>;
    pub(in crate::engine) type AttributeCapture =
        Arc<dyn Fn(&Path) -> Option<crate::utils::attributes::Snapshot> + Send + Sync>;
    type DirectoryWait =
        Arc<dyn Fn(&Path) -> futures::future::BoxFuture<'static, ()> + Send + Sync>;

    #[derive(Clone, Default)]
    pub(in crate::engine) struct Hooks {
        pub scratch: Option<crate::storage::spool::Scratch>,
        pub source_opened: Option<SourceOpened>,
        pub source_read: Option<SourceOpened>,
        pub source_midread: Option<SourceMidread>,
        pub retry_round: Option<RetryRound>,
        pub retry_bytes: Option<u64>,
        pub retry_clock: Option<std::time::SystemTime>,
        pub after_first_scan: Option<Arc<dyn Fn() -> Result<()> + Send + Sync>>,
        pub same_source_tick: Option<SourceTick>,
        pub attribute_open: Option<AttributeOpen>,
        pub attribute_capture: Option<AttributeCapture>,
        pub before_directory_attributes: Option<DirectoryWait>,
        pub trust_attributes: bool,
        pub link_target: Option<(std::path::PathBuf, std::path::PathBuf)>,
        pub before_write: Option<BeforeWrite>,
        pub hold_write: Option<HoldWrite>,
        pub before_merge_copy: Option<Arc<dyn Fn() -> Result<()> + Send + Sync>>,
        pub scan_workers: Option<usize>,
        pub before_seal_lookup: Option<Arc<dyn Fn() -> Result<()> + Send + Sync>>,
        pub pack_plans: Option<Arc<AtomicUsize>>,
        pub read_attempts: Option<Arc<AtomicUsize>>,
        pub queue_full: Option<Arc<Notify>>,
    }

    /// Hold each write at `dest` until `gate` has a permit.
    pub(in crate::engine) fn held_at(dest: i64, gate: &Arc<Semaphore>) -> Hooks {
        let gate = gate.clone();
        Hooks {
            hold_write: Some(Arc::new(move |at, _| {
                let gate = gate.clone();
                Box::pin(async move {
                    if at == dest {
                        drop(gate.acquire().await?);
                    }
                    Ok(())
                })
            })),
            ..Hooks::default()
        }
    }

    tokio::task_local! {
        pub(in crate::engine) static HOOKS: Hooks;
    }
}

fn pack_write_failure(hash: PackHash, err: &anyhow::Error) -> String {
    format!("cannot store pack {hash}: {err:#}")
}

#[cfg(test)]
#[test]
fn pack_write_failure_keeps_the_cause_and_its_details_together() {
    let hash = PackHash::from_bytes([1; 32]);
    for cause in [
        "access denied",
        "cannot create directory: Permission denied. Check access:\n/disk/packs\nCheck its owner.",
    ] {
        let err = anyhow!("{cause}");
        assert_eq!(
            pack_write_failure(hash, &err),
            format!("cannot store pack {hash}: {cause}")
        );
    }
}
