//! Supply the chunks owed to recorded versions after checking their copies.

use super::{
    PackPool, PackRun, SealThreads, Target, backfill::Batches, fail, finish_workers,
    log_skipped_entry, seal_job,
};
use crate::{
    db::sqlite::{PackSource, RepairWork, SqliteCatalog, Supply},
    engine::{
        seal::{Sealing, chunks::Resealed},
        verify::Sample,
        write::Recorder,
    },
    storage::{BlobCopy, BlobStore, ObjectKey, Store, read_pack},
    utils::format::escaped_path,
};
use anyhow::Result;
use std::{path::Path, sync::Arc};

pub(in crate::engine) struct RepairTarget {
    pub id: i64,
    pub name: String,
    pub store: Store,
    pub writable: bool,
    pub readable: bool,
}

#[derive(Default)]
pub(in crate::engine) struct RepairPacks {
    pub copied: usize,
    pub taken: usize,
    pub resealed: usize,
    pub failed: Vec<(i64, String)>,
    pub unreadable: std::collections::HashSet<i64>,
    pub lost_copies: usize,
    pub damaged_copies: usize,
    pub conflicts: Sample,
    pub unrecoverable: Sample,
}

pub(in crate::engine) async fn repair(
    catalog: &SqliteCatalog,
    recorder: &Recorder,
    sealing: Sealing,
    targets: Vec<RepairTarget>,
    skipped_log: &Path,
) -> Result<RepairPacks> {
    let admitted: Vec<_> = targets.iter().map(|target| target.id).collect();
    let blocked: Vec<_> = targets
        .iter()
        .filter(|target| !target.writable)
        .map(|target| target.id)
        .collect();
    let unreadable_holders = targets
        .iter()
        .filter(|target| !target.readable)
        .map(|target| target.id)
        .collect();
    let targets = targets
        .into_iter()
        .map(|target| Target {
            id: target.id,
            name: target.name,
            store: target.store,
            ident: None,
            seen: 0,
        })
        .collect();
    let mut run = PackRun::new(
        recorder.clone(),
        Arc::new(targets),
        sealing,
        Arc::default(),
        catalog.clone(),
        &admitted,
        true,
    );
    run.blocked = blocked;
    run.writer.get_mut().unreadable_holders = unreadable_holders;
    let run = Arc::new(run);
    let mut result = RepairPacks::default();
    if run.has_missing().await? {
        run.repair_missing(&mut result, skipped_log).await?;
    } else {
        result.taken = run.check_orphans().await?;
        result.copied = result.taken;
    }
    let mut writes = run.writer.lock().await;
    result.resealed = writes.copies.values().sum::<usize>() - result.copied;
    result.lost_copies = writes.lost_copies;
    result.damaged_copies = writes.damaged_copies;
    result.conflicts = std::mem::take(&mut writes.conflicts);
    result.failed = run.repair_failures();
    result.unreadable = std::mem::take(&mut writes.unreadable_holders);
    Ok(result)
}

impl PackRun {
    async fn repair_missing(
        self: &Arc<Self>,
        result: &mut RepairPacks,
        skipped_log: &Path,
    ) -> Result<()> {
        let mut work = self.recorder.call(SqliteCatalog::pack_repair_work).await?;
        self.copy_counted(&mut work).await?;
        result.taken = self.check_orphans().await?;
        if result.taken != 0 && self.has_missing().await? {
            // A surviving orphan can supply chunks that had no readable
            // counted copy when repair first planned them.
            self.copy_counted(&mut work).await?;
        }
        if self.has_missing().await? {
            result.taken += self.copy_for_repair(&mut work, None, true).await?;
        }
        result.copied = self.copied().await;
        if self.has_missing().await? {
            for latest in [true, false] {
                work = self.collect_contents(work, latest).await?;
                self.reseal_for_repair(&mut work, skipped_log, latest)
                    .await?;
                if !self.has_missing().await? {
                    return Ok(());
                }
            }
            work = self.collect_contents(work, false).await?;
            let mut after = 0;
            loop {
                let page = work.content_page(after)?;
                if page.is_empty() {
                    break;
                }
                for (content, hash) in page {
                    after = content;
                    result.unrecoverable.push(hash.to_hex());
                }
            }
        }
        Ok(())
    }

    async fn copy_counted(&self, work: &mut RepairWork) -> Result<()> {
        self.copy_for_repair(work, None, false).await?;
        while let Some(pack) = work.next_loss()? {
            self.copy_for_repair(work, Some(pack), false).await?;
        }
        self.flush_backfills().await
    }

    async fn collect_contents(&self, mut work: RepairWork, latest: bool) -> Result<RepairWork> {
        let active = self.active();
        self.recorder
            .call(move |catalog| {
                work.collect_contents(catalog, &active, latest)?;
                Ok(work)
            })
            .await
    }

    async fn has_missing(&self) -> Result<bool> {
        let active = self.active();
        self.recorder
            .call(move |catalog| {
                for id in active {
                    if !catalog.missing_chunks_page(id, i64::MIN, 1)?.is_empty() {
                        return Ok(true);
                    }
                }
                Ok(false)
            })
            .await
    }

    fn repair_failures(&self) -> Vec<(i64, String)> {
        let failures = self
            .failures
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.targets
            .iter()
            .enumerate()
            .filter_map(|(index, target)| Some((target.id, failures.of(index)?.clone())))
            .collect()
    }

    async fn copy_for_repair(
        &self,
        work: &mut RepairWork,
        affected: Option<(i64, i64)>,
        unrecorded: bool,
    ) -> Result<usize> {
        let mut after = 0;
        let before = self.copied().await;
        loop {
            let mut active = self.active();
            if let Some((_, dest)) = affected {
                active.retain(|target| *target == dest);
            }
            if active.is_empty() {
                break;
            }
            let page = self
                .recorder
                .call(move |catalog| {
                    catalog.repair_packs_page(after, &active, affected.map(|(pack, _)| pack))
                })
                .await?;
            if page.is_empty() {
                break;
            }
            for pack in page {
                after = pack.id;
                let mut batches = self.backfills.lock().await;
                if unrecorded {
                    self.take_pack(&mut batches, &pack, None).await?;
                } else {
                    let supply = Supply::Repair(affected.map(|(_, dest)| dest));
                    Box::pin(self.copy_pack(&mut batches, &pack, supply)).await?;
                    let mut writes = self.writer.lock().await;
                    for (lost, dest) in writes.late_losses.drain() {
                        work.queue_loss(lost, dest)?;
                    }
                }
            }
        }
        if unrecorded {
            self.flush_backfills().await?;
        }
        Ok(self.copied().await - before)
    }

    async fn copied(&self) -> usize {
        self.writer.lock().await.copies.values().sum()
    }

    async fn check_orphans(&self) -> Result<usize> {
        let all_configured = self.catalog.destinations()?.len() == self.targets.len();
        let mut after = 0;
        let before = self.copied().await;
        loop {
            let page = self
                .recorder
                .call(move |catalog| catalog.orphan_packs_page(after))
                .await?;
            if page.is_empty() {
                break;
            }
            for pack in page {
                after = pack.id;
                let mut batches = self.backfills.lock().await;
                let mut can_reclaim = all_configured && self.active().len() == self.admitted.len();
                self.take_pack(&mut batches, &pack, Some(&mut can_reclaim))
                    .await?;
                if can_reclaim {
                    self.recorder
                        .call(move |catalog| catalog.reclaim_orphan_pack(pack.id))
                        .await?;
                }
            }
        }
        self.flush_backfills().await?;
        Ok(self.copied().await - before)
    }

    async fn take_pack(
        &self,
        batches: &mut Batches,
        pack: &PackSource,
        mut reclaim_orphan: Option<&mut bool>,
    ) -> Result<()> {
        let active = self.active();
        let admitted = self.admitted.clone();
        let id = pack.id;
        let plan = self
            .recorder
            .call(move |catalog| catalog.plan_pack_copy(id, &active, &admitted))
            .await?;
        if reclaim_orphan.is_none() && plan.lacking.is_empty() {
            return Ok(());
        }
        let mut lacking = plan.lacking;
        let mut checked = None;
        let mut confirmed = Vec::new();
        let targets = self.targets.iter().enumerate();
        for (index, target) in targets
            .clone()
            .filter(|(_, target)| lacking.contains(&target.id))
            .chain(targets.filter(|(_, target)| !lacking.contains(&target.id)))
        {
            if plan.holders.contains(&target.id) {
                continue;
            }
            let owed = lacking.contains(&target.id);
            if checked.is_some() && !owed {
                break;
            }
            if self
                .writer
                .lock()
                .await
                .unreadable_holders
                .contains(&target.id)
            {
                if let Some(absent) = reclaim_orphan.as_deref_mut() {
                    *absent = false;
                }
                continue;
            }
            match self.probe_pack(pack, target).await? {
                BlobCopy::Blob(spool) => {
                    let orphan = reclaim_orphan.is_some();
                    if let Some(absent) = reclaim_orphan.as_deref_mut() {
                        *absent = false;
                    }
                    if owed || orphan {
                        self.write_backfill(&spool, vec![target.id]).await?;
                        confirmed.push(target.id);
                    }
                    checked.get_or_insert(spool);
                }
                BlobCopy::Damaged
                    if reclaim_orphan.is_some() && self.active().contains(&target.id) =>
                {
                    // A previous repair may have recorded the loss while this
                    // destination was unable to write the surviving extents.
                    if let Err(err) = self.salvage_holder(pack, target).await {
                        fail(
                            &self.failures,
                            index,
                            &format!(
                                "cannot salvage pack {} at {}: {err:#}",
                                pack.hash, target.name
                            ),
                        );
                    }
                    if !self.active().contains(&target.id)
                        && let Some(absent) = reclaim_orphan.as_deref_mut()
                    {
                        *absent = false;
                    }
                }
                BlobCopy::Gone | BlobCopy::Damaged => {}
                BlobCopy::Unread(err) => {
                    if let Some(absent) = reclaim_orphan.as_deref_mut() {
                        *absent = false;
                    }
                    fail(
                        &self.failures,
                        index,
                        &format!(
                            "cannot check pack {} at {}: {err:#}",
                            pack.hash, target.name
                        ),
                    );
                    self.writer
                        .lock()
                        .await
                        .unreadable_holders
                        .insert(target.id);
                }
            }
        }
        if let Some(spool) = checked {
            // Recompute the selection after counting the copies already in place.
            let active = self.active();
            lacking.retain(|id| active.contains(id) && !confirmed.contains(id));
            self.supply_unrecorded(batches, spool, pack, lacking)
                .await?;
        }
        Ok(())
    }

    async fn supply_unrecorded(
        &self,
        batches: &mut Batches,
        spool: crate::storage::spool::Spooled,
        pack: &PackSource,
        targets: Vec<i64>,
    ) -> Result<()> {
        let (whole, partial) = self
            .selections(batches, pack, targets, Supply::Repair(None))
            .await?;
        self.write_backfill(&spool, whole).await?;
        for selection in partial {
            for dest in selection.targets {
                self.batch_repack(batches, dest, spool.clone(), selection.entries.clone())
                    .await?;
            }
        }
        Ok(())
    }

    async fn probe_pack(
        &self,
        pack: &PackSource,
        target: &Target,
    ) -> Result<BlobCopy<crate::storage::spool::Spooled>> {
        match target
            .store
            .head(&ObjectKey::Pack(pack.hash, pack.len))
            .await
        {
            Ok(Some(_)) => {
                read_pack(&target.store, pack.hash, pack.len, &self.sealing.scratch).await
            }
            Ok(None) => Ok(BlobCopy::Gone),
            Err(err) => Ok(BlobCopy::Unread(err)),
        }
    }

    async fn reseal_for_repair(
        self: &Arc<Self>,
        work: &mut RepairWork,
        skipped_log: &Path,
        latest: bool,
    ) -> Result<()> {
        let (pool, receiver) = PackPool::new(
            self.sealing.scratch.clone(),
            self.sealing.public_key,
            1,
            super::QUEUED_PACKS,
        );
        let sealers = SealThreads::start(1)?;
        let writer = tokio::spawn(self.clone().drain(receiver));
        let result = self
            .reseal_sources(&pool, &sealers, work, skipped_log, latest)
            .await;
        let finishing = pool.clone();
        let finished = seal_job(&sealers.send, move || finish_workers(&finishing, 1)).await;
        drop(pool);
        let drained = writer.await;
        sealers.join().await?;
        let lost = drained??;
        result?;
        finished?;
        if lost {
            self.fail_lost(&self.active());
        }
        Ok(())
    }

    async fn reseal_sources(
        self: &Arc<Self>,
        pool: &Arc<PackPool>,
        sealers: &SealThreads,
        work: &mut RepairWork,
        skipped_log: &Path,
        latest: bool,
    ) -> Result<()> {
        let mut after = 0;
        loop {
            let page = work.content_page(after)?;
            if page.is_empty() {
                return Ok(());
            }
            for (content, _) in page {
                after = content;
                let active = self.active();
                if active.is_empty() {
                    return Ok(());
                }
                let lacking = self
                    .recorder
                    .call(move |catalog| catalog.lacking_content(content, &active))
                    .await?;
                if !lacking.is_empty() {
                    self.reseal_content(content, pool, sealers, skipped_log, latest)
                        .await?;
                }
            }
        }
    }

    async fn reseal_content(
        self: &Arc<Self>,
        content: i64,
        pool: &Arc<PackPool>,
        sealers: &SealThreads,
        skipped_log: &Path,
        latest: bool,
    ) -> Result<()> {
        let mut after = 0;
        loop {
            let page = self
                .recorder
                .call(move |catalog| catalog.files_for_repair(content, after, latest))
                .await?;
            if page.is_empty() {
                return Ok(());
            }
            for file in page {
                after = file.entry;
                // A file that has changed can still supply exact chunks at
                // the recorded offsets.
                let why = match self
                    .seal_source(file.path.clone(), file.hash, pool, &sealers.send)
                    .await?
                {
                    Resealed::Matched => return Ok(()),
                    Resealed::Changed => format!(
                        "Changed before resealing, skipped: {}",
                        escaped_path(&file.path)
                    ),
                    Resealed::Unread(err) => {
                        format!("Read error for {}: {err}", escaped_path(&file.path))
                    }
                };
                log_skipped_entry(skipped_log, &why).await?;
            }
        }
    }
}
