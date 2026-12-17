//! Supply the chunks owed to recorded versions after checking their copies.

use super::{
    PackPool, PackRun, SealThreads, Target, backfill::Batches, fail, finish_workers,
    log_skipped_entry, seal_job,
};
use crate::{
    db::sqlite::{PackSource, SqliteCatalog, Supply},
    engine::{
        scratch::PackPlan,
        seal::{Sealing, chunks::Resealed},
        verify::Sample,
        write::Recorder,
    },
    storage::{BlobCopy, BlobStore, ObjectKey, PackEvidence, Store, read_pack, read_pack_evidence},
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
    work: Arc<PackPlan>,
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
        Some(work),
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
        self.copy_counted().await?;
        result.taken = self.check_orphans().await?;
        if result.taken != 0 && self.has_missing().await? {
            // A surviving orphan can supply chunks that had no readable
            // counted copy when repair first planned them.
            self.copy_counted().await?;
        }
        if self.has_missing().await? {
            result.taken += self.copy_unrecorded().await?;
        }
        result.copied = self.copied().await;
        if self.has_missing().await? {
            for latest in [true, false] {
                self.collect_contents(latest).await?;
                self.reseal_for_repair(skipped_log, latest).await?;
                if !self.has_missing().await? {
                    return Ok(());
                }
            }
            self.collect_contents(false).await?;
            let mut after = 0;
            loop {
                let page = self.work.with(|work| work.content_page(after))?;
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

    async fn copy_counted(&self) -> Result<()> {
        let mut after = 0;
        loop {
            let through = self.recorder.call(SqliteCatalog::last_pack_id).await?;
            if through <= after {
                break;
            }
            self.copy_in_phases(None, after, through).await?;
            while let Some((lost, dest)) = self
                .work
                .if_open(crate::db::sqlite::PackWork::next_loss)?
                .flatten()
            {
                self.work.with(|work| work.prepare_alternatives(lost))?;
                self.copy_in_phases(Some(dest), 0, i64::MAX).await?;
            }
            after = through;
        }
        self.flush_backfills().await
    }

    async fn collect_contents(&self, latest: bool) -> Result<()> {
        let active = self.active();
        let work = self.work.clone();
        self.recorder
            .call(move |catalog| work.with(|work| work.collect_contents(catalog, &active, latest)))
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

    async fn copy_in_phases(&self, affected: Option<i64>, after: i64, through: i64) -> Result<()> {
        // Try whole packs at every reader before repacking any ranges.
        for holder in self.targets.iter() {
            self.copy_whole_from_reader(holder, affected, after, through)
                .await?;
        }
        // Failed whole reads are still sources until their owed ranges have
        // been tried. Removing a damaged copy sooner could lose those bytes.
        for (index, holder) in self.targets.iter().enumerate() {
            self.copy_ranges_from_reader(index, holder, affected)
                .await?;
        }
        self.work
            .if_open(crate::db::sqlite::PackWork::clear_ranges)?;
        Ok(())
    }

    fn repair_targets(&self, affected: Option<i64>, reader: i64) -> Vec<i64> {
        let mut active = self.active();
        active.retain(|&target| target != reader && affected.is_none_or(|dest| target == dest));
        active
    }

    async fn copy_whole_from_reader(
        &self,
        holder: &Target,
        affected: Option<i64>,
        mut after: i64,
        through: i64,
    ) -> Result<()> {
        let reader = holder.id;
        if self
            .writer
            .lock()
            .await
            .unreadable_holders
            .contains(&reader)
        {
            return Ok(());
        }
        loop {
            let active = self.repair_targets(affected, reader);
            if active.is_empty() {
                break;
            }
            let work = self.work.clone();
            let page = self
                .recorder
                .call(move |catalog| {
                    if affected.is_some() {
                        work.with(|work| work.alternatives_page(reader, after, &active))
                    } else {
                        catalog.counted_packs_page(reader, after, through, &active)
                    }
                })
                .await?;
            if page.is_empty() {
                break;
            }
            for pack in page {
                after = pack.id;
                self.copy_whole_for_repair(holder, &pack, affected).await?;
            }
        }
        Ok(())
    }

    async fn copy_whole_for_repair(
        &self,
        holder: &Target,
        pack: &PackSource,
        affected: Option<i64>,
    ) -> Result<()> {
        let batches = self.backfills.lock().await;
        let targets = self.repair_targets(affected, holder.id);
        let selections = self
            .selections(&batches, pack, targets, Supply::Repair)
            .await?;
        if selections.is_empty() {
            return Ok(());
        }
        #[cfg(test)]
        self.count_read();
        match read_pack(&holder.store, pack.hash, pack.len, &self.sealing.scratch).await? {
            BlobCopy::Blob(spool) => {
                self.note_checked(pack, holder)?;
                let targets = selections
                    .into_iter()
                    .flat_map(|selection| selection.targets)
                    .collect();
                self.write_backfill(&spool, targets).await
            }
            BlobCopy::Gone => self.lose_holder(pack, holder, None).await,
            failure => self.work.with(|work| {
                work.queue_range(holder.id, pack.id, matches!(failure, BlobCopy::Damaged))
            }),
        }
    }

    async fn copy_ranges_from_reader(
        &self,
        index: usize,
        holder: &Target,
        affected: Option<i64>,
    ) -> Result<()> {
        let mut after = 0;
        loop {
            let page = self
                .work
                .if_open(|work| work.range_page(holder.id, after))?;
            let Some(page) = page.filter(|page| !page.is_empty()) else {
                break;
            };
            for (pack, damaged) in page {
                after = pack.id;
                self.copy_ranges_for_repair(index, holder, &pack, damaged, affected)
                    .await?;
            }
        }
        Ok(())
    }

    async fn copy_ranges_for_repair(
        &self,
        index: usize,
        holder: &Target,
        pack: &PackSource,
        damaged: bool,
        affected: Option<i64>,
    ) -> Result<()> {
        let mut batches = self.backfills.lock().await;
        let targets = self.repair_targets(affected, holder.id);
        let mut selections = self
            .selections(&batches, pack, targets, Supply::Repair)
            .await?;
        for selection in &mut selections {
            // A successful whole retry can still be written at its original name.
            selection.whole = true;
        }
        let mut failure = damaged.then_some(BlobCopy::Damaged);
        self.read_ranges(&mut batches, pack, holder, &mut selections, &mut failure)
            .await?;
        if let Some(found) = failure
            && let Some(spool) = self.holder_failed(pack, index, holder, found).await?
        {
            let targets = selections
                .into_iter()
                .flat_map(|selection| selection.targets)
                .collect();
            self.write_backfill(&spool, targets).await?;
        }
        Ok(())
    }

    async fn copy_unrecorded(&self) -> Result<usize> {
        let mut after = 0;
        let before = self.copied().await;
        loop {
            let active = self.active();
            if active.is_empty() {
                break;
            }
            let page = self
                .recorder
                .call(move |catalog| catalog.unrecorded_packs_page(after, &active))
                .await?;
            if page.is_empty() {
                break;
            }
            for pack in page {
                after = pack.id;
                self.take_pack(&mut *self.backfills.lock().await, &pack, None)
                    .await?;
            }
        }
        self.flush_backfills().await?;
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
            let decided = self
                .work
                .if_open(|work| work.salvaged(pack.hash, target.id))?
                .flatten();
            if decided == Some(true) {
                continue;
            }
            if decided == Some(false)
                || self
                    .writer
                    .lock()
                    .await
                    .unreadable_holders
                    .contains(&target.id)
            {
                if let Some(reclaim) = reclaim_orphan.as_deref_mut() {
                    *reclaim = false;
                }
                continue;
            }
            match self.probe_pack(pack, target).await? {
                PackEvidence::Intact(spool) => {
                    self.note_checked(pack, target)?;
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
                PackEvidence::Damaged(bytes) => {
                    let complete = (owed || reclaim_orphan.is_some())
                        && self.active().contains(&target.id)
                        && self.salvage_holder(pack, target, false, bytes).await?;
                    if !complete && let Some(reclaim) = reclaim_orphan.as_deref_mut() {
                        *reclaim = false;
                    }
                }
                PackEvidence::Gone => {}
                PackEvidence::Unread(err) => {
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

    pub(super) fn note_checked(&self, pack: &PackSource, target: &Target) -> Result<()> {
        self.work
            .if_open(|work| work.checked(pack.hash, target.id))?;
        Ok(())
    }

    async fn supply_unrecorded(
        &self,
        batches: &mut Batches,
        spool: crate::storage::spool::Spooled,
        pack: &PackSource,
        targets: Vec<i64>,
    ) -> Result<()> {
        for selection in self
            .selections(batches, pack, targets, Supply::Repair)
            .await?
        {
            self.supply_selection(batches, &spool, selection).await?;
        }
        Ok(())
    }

    async fn probe_pack(&self, pack: &PackSource, target: &Target) -> Result<PackEvidence> {
        match target
            .store
            .head(&ObjectKey::Pack(pack.hash, pack.len))
            .await
        {
            Ok(Some(_)) => {
                read_pack_evidence(&target.store, pack.hash, pack.len, &self.sealing.scratch).await
            }
            Ok(None) => Ok(PackEvidence::Gone),
            Err(err) => Ok(PackEvidence::Unread(err)),
        }
    }

    async fn reseal_for_repair(self: &Arc<Self>, skipped_log: &Path, latest: bool) -> Result<()> {
        let (pool, receiver) = PackPool::new(
            self.sealing.scratch.clone(),
            self.sealing.public_key,
            1,
            super::QUEUED_PACKS,
        );
        let sealers = SealThreads::start(1)?;
        let writer = tokio::spawn(self.clone().drain(receiver));
        let result = self
            .reseal_sources(&pool, &sealers, skipped_log, latest)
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
        skipped_log: &Path,
        latest: bool,
    ) -> Result<()> {
        let mut after = 0;
        loop {
            let page = self.work.with(|work| work.content_page(after))?;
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
