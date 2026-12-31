//! Supply the chunks owed to recorded versions after checking their copies.

use super::{
    PackPool, PackRun, SealThreads, Target, backfill::Batches, fail, finish_workers,
    log_skipped_entry, seal_job,
};
use crate::{
    db::sqlite::{PackSource, SqliteCatalog, Supply, format1::SessionSealer},
    engine::{
        scratch::PackPlan,
        seal::{Sealing, chunks::Resealed},
        verify::{ObjectIssues, Sample},
        write::Recorder,
    },
    storage::{BlobStore, ObjectKey, PackEvidence, Store, read_pack_evidence},
    utils::format::escaped_path,
};
use anyhow::{Context, Result};
use std::{
    collections::{HashMap, HashSet},
    path::{Path, PathBuf},
    sync::Arc,
};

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
    pub unreadable: HashSet<i64>,
    pub lost_copies: usize,
    pub damaged_copies: usize,
    pub conflicts: Sample,
    pub unrecoverable: Sample,
    pub repaired: HashMap<i64, usize>,
    pub issues: HashMap<i64, ObjectIssues>,
    pub unreadable_sources: Option<Sample<PathBuf>>,
}

/// `sealing` names and cuts chunks to reseal from sources, and its session
/// gives each new pack its key.
pub(in crate::engine) async fn repair(
    catalog: &SqliteCatalog,
    recorder: &Recorder,
    sealing: (Sealing, Arc<SessionSealer>),
    targets: Vec<RepairTarget>,
    work: Arc<PackPlan>,
    skipped_log: &Path,
    details: bool,
) -> Result<RepairPacks> {
    let admitted: Vec<_> = targets.iter().map(|target| target.id).collect();
    let sample_sources = details && !admitted.is_empty();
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
    run.repair_details = details;
    run.writer.get_mut().unreadable_holders = unreadable_holders;
    let run = Arc::new(run);
    let mut result = RepairPacks::default();
    if run.has_missing().await? {
        run.repair_missing(&mut result, skipped_log).await?;
    } else {
        result.taken = run.check_orphans().await?;
        result.copied = result.taken;
    }
    run.reclaim_absent_orphans().await?;
    let mut writes = run.writer.lock().await;
    result.resealed = writes.copies.values().sum::<usize>() - result.copied;
    result.lost_copies = writes.lost_copies;
    result.damaged_copies = writes.damaged_copies;
    result.repaired = std::mem::take(&mut writes.copies);
    result.issues = std::mem::take(&mut writes.repair_issues);
    result.unreadable_sources =
        sample_sources.then(|| std::mem::take(&mut writes.unreadable_sources));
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
        if self.has_missing().await? {
            self.copy_retiring().await?;
        }
        result.taken = self.check_orphans().await?;
        if result.taken != 0 && self.has_missing().await? {
            // A surviving orphan can supply chunks that had no readable
            // counted copy when repair first planned them.
            self.copy_counted().await?;
        }
        if self.has_missing().await? {
            result.taken += self.copy_for_repair(None, true).await?;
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
        self.copy_for_repair(None, false).await?;
        while let Some(pack) = self
            .work
            .if_open(crate::db::sqlite::PackWork::next_loss)?
            .flatten()
        {
            self.copy_for_repair(Some(pack), false).await?;
        }
        self.flush_backfills().await
    }

    async fn copy_retiring(&self) -> Result<()> {
        for (index, &reader) in self.admitted.iter().enumerate() {
            let mut after = 0;
            loop {
                let active = self.active();
                if active.is_empty() {
                    return self.flush_backfills().await;
                }
                let earlier = self.admitted.get(..index).unwrap_or_default().to_vec();
                let page = self
                    .recorder
                    .call(move |catalog| {
                        catalog.retiring_packs_page(after, &active, reader, &earlier)
                    })
                    .await?;
                if page.is_empty() {
                    break;
                }
                for pack in page {
                    after = pack.id;
                    self.copy_retiring_pack(&pack).await?;
                }
            }
        }
        self.flush_backfills().await
    }

    async fn copy_retiring_pack(&self, pack: &PackSource) -> Result<()> {
        let active = self.active();
        let admitted = self.admitted.clone();
        let id = pack.id;
        let plan = self
            .recorder
            .call(move |catalog| catalog.plan_pack_copy(id, &active, &admitted))
            .await?;
        let mut batches = self.backfills.lock().await;
        let mut selections = self
            .selections(&batches, pack, plan.lacking, Supply::Repair(None))
            .await?;
        if selections.is_empty() {
            return Ok(());
        }
        // The verified whole spool supplies only the selected live entries
        // through fresh salted batches. No retiring row changes on failure.
        for reader in plan.retiring {
            let Some(target) = self.targets.iter().find(|target| target.id == reader) else {
                continue;
            };
            // A holder with an uncertain read, of its marker or of another
            // object, is no reader for the rest of this repair, here as in
            // every other pass: the next repair reads it.
            if self
                .writer
                .lock()
                .await
                .unreadable_holders
                .contains(&reader)
            {
                continue;
            }
            if let PackEvidence::Intact(spool) = self.probe_pack(pack, target).await? {
                for mut selection in selections.drain(..) {
                    selection.whole = false;
                    self.supply_selection(&mut batches, &spool, selection)
                        .await?;
                }
                break;
            }
        }
        Ok(())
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

    async fn copy_for_repair(
        &self,
        affected: Option<(i64, i64)>,
        unrecorded: bool,
    ) -> Result<usize> {
        let before = self.copied().await;
        if unrecorded {
            self.copy_repair_pages(affected, None).await?;
            self.flush_backfills().await?;
        } else {
            // Finish the pack ID cursor for one holder before moving to the next.
            for (index, &holder) in self.admitted.iter().enumerate() {
                self.copy_repair_pages(affected, Some((index, holder)))
                    .await?;
            }
        }
        Ok(self.copied().await - before)
    }

    async fn copy_repair_pages(
        &self,
        affected: Option<(i64, i64)>,
        holder: Option<(usize, i64)>,
    ) -> Result<()> {
        let mut after = 0;
        loop {
            let mut active = self.active();
            if let Some((_, dest)) = affected {
                active.retain(|target| *target == dest);
            }
            if active.is_empty() {
                break;
            }
            let admitted = self.admitted.clone();
            let page = self
                .recorder
                .call(move |catalog| {
                    catalog.repair_packs_page(
                        after,
                        &active,
                        holder.map(|(index, id)| (id, admitted.get(..index).unwrap_or_default())),
                        affected.map(|(pack, _)| pack),
                    )
                })
                .await?;
            if page.is_empty() {
                break;
            }
            for pack in page {
                after = pack.id;
                let mut batches = self.backfills.lock().await;
                if holder.is_none() {
                    self.take_pack(&mut batches, &pack, None).await?;
                } else {
                    let supply = Supply::Repair(affected.map(|(_, dest)| dest));
                    Box::pin(self.copy_repair_pack(&mut batches, &pack, supply)).await?;
                }
            }
        }
        Ok(())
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
                    self.work
                        .with(|work| work.remember_absent_orphan(pack.id))?;
                }
            }
        }
        self.flush_backfills().await?;
        Ok(self.copied().await - before)
    }

    /// Reclaim after checked backfill and source reseals have supplied any
    /// replacement maps. The absence checks belong to this repair only.
    async fn reclaim_absent_orphans(&self) -> Result<()> {
        // When an original pack and a later abandoned write are both absent,
        // discard the later attempt first and preserve the original map.
        let mut through = i64::MAX;
        loop {
            let page = self
                .work
                .if_open(|work| work.absent_orphans_page(through))?
                .unwrap_or_default();
            let Some(&last) = page.last() else {
                return Ok(());
            };
            self.recorder
                .call(move |catalog| {
                    for pack in page {
                        catalog.reclaim_orphan_pack(pack)?;
                    }
                    Ok(())
                })
                .await?;
            through = last - 1;
        }
    }

    async fn take_pack(
        &self,
        batches: &mut Batches,
        pack: &PackSource,
        mut reclaim_orphan: Option<&mut bool>,
    ) -> Result<()> {
        let (active, admitted, id) = (self.active(), self.admitted.clone(), pack.id);
        let plan = self
            .recorder
            .call(move |catalog| catalog.plan_pack_copy(id, &active, &admitted))
            .await?;
        if plan.lacking.is_empty() {
            if let Some(reclaim) = reclaim_orphan.as_deref_mut() {
                *reclaim = *reclaim && self.orphan_absent(pack).await;
            }
            return Ok(());
        }
        let lacking = plan.lacking;
        let targets = self.targets.iter().enumerate();
        for (index, target) in targets
            .clone()
            .filter(|(_, target)| lacking.contains(&target.id))
            .chain(targets.filter(|(_, target)| !lacking.contains(&target.id)))
        {
            if plan.holders.contains(&target.id) || plan.retiring.contains(&target.id) {
                continue;
            }
            let owed = lacking.contains(&target.id);
            let decided = self
                .work
                .if_open(|work| work.salvaged(pack.hash, target.id))?
                .flatten();
            if decided == Some(true) {
                if let Some(reclaim) = reclaim_orphan.as_deref_mut() {
                    *reclaim = false;
                }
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
                    if let Some(absent) = reclaim_orphan.as_deref_mut() {
                        *absent = false;
                    }
                    // An off-record object is only a reader. Finish its checked
                    // replacements before another object's probe can fail.
                    self.supply_unrecorded(batches, spool, pack, lacking)
                        .await?;
                    self.flush_selected(batches).await?;
                    return Ok(());
                }
                PackEvidence::Damaged(bytes) => {
                    let _complete = (owed || reclaim_orphan.is_some())
                        && self.active().contains(&target.id)
                        && self.salvage_holder(pack, target, false, bytes).await?;
                    // The old object remains for the delete journal even after salvage.
                    if let Some(reclaim) = reclaim_orphan.as_deref_mut() {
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
        Ok(())
    }

    // With no live debt, existence alone decides whether the old map stays.
    async fn orphan_absent(&self, pack: &PackSource) -> bool {
        for target in self.targets.iter() {
            if !matches!(
                target
                    .store
                    .head(&ObjectKey::Pack(pack.hash, pack.len))
                    .await,
                Ok(None)
            ) {
                return false;
            }
        }
        true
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
        for mut selection in self
            .selections(batches, pack, targets, Supply::Repair(None))
            .await?
        {
            selection.whole = false;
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
            Arc::clone(&self.sessions),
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
            for (content, identity) in page {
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
                    self.reseal_content(content, identity, pool, sealers, skipped_log, latest)
                        .await?;
                }
            }
        }
    }

    async fn reseal_content(
        self: &Arc<Self>,
        content: i64,
        identity: crate::utils::hash::ContentId,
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
                break;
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
                        if self.repair_details {
                            self.writer
                                .lock()
                                .await
                                .unreadable_sources
                                .push(file.path.clone());
                        }
                        format!("Read error for {}: {err}", escaped_path(&file.path))
                    }
                };
                log_skipped_entry(Some(skipped_log), &why).await?;
            }
        }
        self.reseal_attributes(content, identity, pool, sealers, skipped_log, latest)
            .await
    }

    async fn reseal_attributes(
        self: &Arc<Self>,
        content: i64,
        identity: crate::utils::hash::ContentId,
        pool: &Arc<PackPool>,
        sealers: &SealThreads,
        skipped_log: &Path,
        latest: bool,
    ) -> Result<()> {
        let mut after = (0, 0, 0);
        loop {
            let page = self
                .recorder
                .call(move |catalog| catalog.attributes_for_repair(content, after, latest))
                .await?;
            if page.is_empty() {
                return Ok(());
            }
            for candidate in page {
                after = candidate.cursor;
                let (run, pool) = (self.clone(), pool.clone());
                let path = candidate.path.clone();
                let result = seal_job(&sealers.send, move || {
                    use crate::engine::walk::open_plainly;
                    use crate::utils::{attributes, hash::open_plain_at};
                    use std::os::fd::AsFd;

                    let Some((name, size)) = run.catalog.repair_attribute_item(&candidate)? else {
                        return Ok(None);
                    };
                    let opened = if candidate.directory {
                        open_plainly(&candidate.path, true).map(|fd| Some(std::fs::File::from(fd)))
                    } else if let Some((parent, name)) =
                        candidate.path.parent().zip(candidate.path.file_name())
                    {
                        open_plainly(parent, false).and_then(|dir| open_plain_at(dir.as_fd(), name))
                    } else {
                        Ok(None)
                    };
                    let fd = match opened {
                        Ok(Some(fd)) => fd,
                        Ok(None) => return Ok(Some(Resealed::Changed)),
                        Err(err) => return Ok(Some(Resealed::Unread(err))),
                    };
                    #[cfg(test)]
                    let captured = run
                        .hooks
                        .attribute_capture
                        .as_ref()
                        .and_then(|hook| hook(&candidate.path));
                    #[cfg(test)]
                    let injected = captured
                        .as_ref()
                        .and_then(|snapshot| attributes::encoding::test_value(snapshot, &name));
                    #[cfg(not(test))]
                    let injected: Option<&[u8]> = None;
                    let input = if let Some(bytes) = injected {
                        Box::new(bytes) as Box<dyn std::io::Read>
                    } else {
                        match attributes::read_native(fd.as_fd(), &name, size) {
                            Ok(input) => input,
                            Err(err) => return Ok(Some(Resealed::Unread(err))),
                        }
                    };
                    let mut worker = pool.checkout().context("No pack worker available")?;
                    let result = run.sealing.reseal_attribute(
                        input,
                        &identity,
                        &run.catalog,
                        |hash| run.need_encoding(hash),
                        &mut worker,
                    )?;
                    worker.check_in();
                    Ok(Some(result))
                })
                .await?;
                match result {
                    Some(Resealed::Matched) => return Ok(()),
                    Some(Resealed::Changed) => {
                        log_skipped_entry(
                            Some(skipped_log),
                            &format!(
                                "Attribute changed before resealing, skipped: {}",
                                escaped_path(&path)
                            ),
                        )
                        .await?;
                    }
                    Some(Resealed::Unread(err)) => {
                        if self.repair_details {
                            self.writer
                                .lock()
                                .await
                                .unreadable_sources
                                .push(path.clone());
                        }
                        log_skipped_entry(
                            Some(skipped_log),
                            &format!("Attribute read error for {}: {err}", escaped_path(&path)),
                        )
                        .await?;
                    }
                    None => {}
                }
            }
        }
    }
}
