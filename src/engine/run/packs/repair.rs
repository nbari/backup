//! Supply the chunks owed to recorded versions after checking their copies.

use super::{
    PackPool, PackRun, PackWrites, SealThreads, Target, fail, finish_workers, log_skipped_entry,
    seal_job,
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
    Ok(result)
}

impl PackRun {
    async fn repair_missing(
        self: &Arc<Self>,
        result: &mut RepairPacks,
        skipped_log: &Path,
    ) -> Result<()> {
        let mut work = self.recorder.call(SqliteCatalog::pack_repair_work).await?;
        self.copy_for_repair(&mut work, None, false).await?;
        while let Some(pack) = work.next_loss()? {
            self.copy_for_repair(&mut work, Some(pack), false).await?;
        }
        result.taken = self.check_orphans().await?;
        let lacking = self.has_missing().await?;
        if lacking {
            result.taken += self.copy_for_repair(&mut work, None, true).await?;
        }
        result.copied = self.writer.lock().await.copies.values().sum();
        if lacking && self.has_missing().await? {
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
        affected: Option<i64>,
        unrecorded: bool,
    ) -> Result<usize> {
        let mut after = 0;
        let mut taken = 0;
        loop {
            let active = self.active();
            if active.is_empty() {
                return Ok(taken);
            }
            let page = self
                .recorder
                .call(move |catalog| catalog.repair_packs_page(after, &active, affected))
                .await?;
            if page.is_empty() {
                return Ok(taken);
            }
            for pack in page {
                after = pack.id;
                if unrecorded {
                    let mut writes = self.writer.lock().await;
                    taken += self.take_pack(&mut writes, &pack, None).await?;
                } else {
                    Box::pin(self.copy_pack(&pack, Supply::Repair)).await?;
                    if let Some(lost) = self.writer.lock().await.late_loss.take() {
                        work.queue_loss(lost)?;
                    }
                }
            }
        }
    }

    async fn check_orphans(&self) -> Result<usize> {
        let all_configured = self.catalog.destinations()?.len() == self.targets.len();
        let mut after = 0;
        let mut taken = 0;
        loop {
            let page = self
                .recorder
                .call(move |catalog| catalog.orphan_packs_page(after))
                .await?;
            if page.is_empty() {
                return Ok(taken);
            }
            for pack in page {
                after = pack.id;
                let mut writes = self.writer.lock().await;
                let mut can_reclaim = all_configured && self.blocked.is_empty();
                taken += self
                    .take_pack(&mut writes, &pack, Some(&mut can_reclaim))
                    .await?;
                if can_reclaim {
                    self.recorder
                        .call(move |catalog| catalog.reclaim_orphan_pack(pack.id))
                        .await?;
                }
            }
        }
    }

    async fn take_pack(
        &self,
        writes: &mut PackWrites,
        pack: &PackSource,
        mut reclaim_orphan: Option<&mut bool>,
    ) -> Result<usize> {
        let active = self.active();
        let admitted = self.admitted.clone();
        let id = pack.id;
        let mut plan = self
            .recorder
            .call(move |catalog| catalog.plan_pack_copy(id, &active, &admitted))
            .await?;
        if reclaim_orphan.is_none() && plan.lacking.is_empty() {
            return Ok(0);
        }
        for (index, target) in self.targets.iter().enumerate() {
            if plan.holders.contains(&target.id) {
                continue;
            }
            let found = if writes.unreadable_holders.contains(&target.id) {
                if let Some(absent) = reclaim_orphan.as_deref_mut() {
                    *absent = false;
                }
                continue;
            } else {
                self.probe_pack(pack, target).await?
            };
            match found {
                BlobCopy::Blob(spool) => {
                    let before = writes.copies.values().sum::<usize>();
                    if let Some(absent) = reclaim_orphan.as_deref_mut() {
                        *absent = false;
                        // Count the surviving object first, even when another
                        // pack already supplies all of its chunks there.
                        if self.active().contains(&target.id) {
                            self.write_copies(writes, &spool, &[target.id]).await?;
                            plan.lacking.retain(|&id| id != target.id);
                        }
                    }
                    let active = self.active();
                    plan.lacking.retain(|id| active.contains(id));
                    self.supply_unrecorded(writes, &spool, pack.id, &plan.lacking)
                        .await?;
                    let taken = writes.copies.values().sum::<usize>() - before;
                    if taken != 0 || reclaim_orphan.is_none() {
                        return Ok(taken);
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
                    writes.unreadable_holders.insert(target.id);
                }
            }
        }
        Ok(0)
    }

    async fn supply_unrecorded(
        &self,
        writes: &mut PackWrites,
        spool: &crate::storage::spool::Spooled,
        pack: i64,
        targets: &[i64],
    ) -> Result<()> {
        for &dest in targets {
            let entries = self
                .recorder
                .call(move |catalog| catalog.pack_entries(pack, dest, Supply::Repair))
                .await?;
            if entries.is_empty() {
                continue;
            }
            if super::repack::covers_pack(&entries, spool.digest().len) {
                self.write_copies(writes, spool, &[dest]).await?;
            } else {
                let (repacked, proposal) =
                    super::repack::resalt(self.sealing.scratch.clone(), spool.clone(), entries)
                        .await?;
                super::propose_repack(&self.recorder, dest, proposal).await?;
                self.write_copies(writes, &repacked, &[dest]).await?;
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
