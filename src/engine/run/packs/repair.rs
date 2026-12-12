//! Supply the chunks owed to recorded versions after checking their copies.

use super::{PackPool, PackRun, SealThreads, Target, finish_workers, seal_job};
use crate::{
    db::sqlite::{PackSource, SqliteCatalog},
    engine::{
        seal::{Sealing, chunks::Chunked},
        write::Recorder,
    },
    storage::{BlobCopy, BlobStore, ObjectKey, Store, read_pack},
};
use anyhow::Result;
use std::sync::Arc;

pub(in crate::engine) struct RepairTarget {
    pub id: i64,
    pub name: String,
    pub store: Store,
    pub writable: bool,
}

#[derive(Default)]
pub(in crate::engine) struct RepairPacks {
    pub copied: usize,
    pub taken: usize,
    pub resealed: usize,
    pub failed: Vec<(i64, String)>,
    pub lost_copies: usize,
    pub damaged_copies: usize,
}

pub(in crate::engine) async fn repair(
    catalog: &SqliteCatalog,
    recorder: &Recorder,
    sealing: Sealing,
    targets: Vec<RepairTarget>,
) -> Result<RepairPacks> {
    let admitted: Vec<_> = targets.iter().map(|target| target.id).collect();
    let blocked: Vec<_> = targets
        .iter()
        .filter(|target| !target.writable)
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
    let run = Arc::new(run);
    let mut result = RepairPacks::default();
    if run.has_missing().await? {
        // Passing on a shallow-checked pack can reveal another loss, even
        // one that makes chunks of a pack already visited necessary again.
        loop {
            let before = recorder.call(SqliteCatalog::losses).await?;
            run.copy_for_repair(false).await?;
            if recorder.call(SqliteCatalog::losses).await? == before {
                break;
            }
        }
        result.taken = run.copy_for_repair(true).await?;
        result.copied = run.writer.lock().await.copies.values().sum();
        if run.has_missing().await? {
            run.reseal_for_repair().await?;
        }
        let writes = run.writer.lock().await;
        result.resealed = writes.copies.values().sum::<usize>() - result.copied;
        result.lost_copies = writes.lost_copies;
        result.damaged_copies = writes.damaged_copies;
        result.failed = run.repair_failures();
    }
    Ok(result)
}

impl PackRun {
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

    async fn copy_for_repair(&self, unrecorded: bool) -> Result<usize> {
        let mut after = 0;
        let mut taken = 0;
        loop {
            let active = self.active();
            if active.is_empty() {
                return Ok(taken);
            }
            let page = self
                .recorder
                .call(move |catalog| catalog.repair_packs_page(after, &active))
                .await?;
            if page.is_empty() {
                return Ok(taken);
            }
            for pack in page {
                after = pack.id;
                let mut writes = self.writer.lock().await;
                if unrecorded {
                    taken += usize::from(self.take_pack(&mut writes, &pack).await?);
                } else {
                    self.copy_pack(&mut writes, pack).await?;
                }
            }
        }
    }

    async fn take_pack(&self, writes: &mut super::PackWrites, pack: &PackSource) -> Result<bool> {
        let active = self.active();
        let admitted = self.admitted.clone();
        let id = pack.id;
        let plan = self
            .recorder
            .call(move |catalog| catalog.plan_pack_copy(id, &active, &admitted))
            .await?;
        if plan.lacking.is_empty() {
            return Ok(false);
        }
        // Prefer the destination that needs the pack, but another place
        // without a counted copy may have the bytes to supply it.
        let candidates = self
            .targets
            .iter()
            .filter(|target| !plan.holders.contains(&target.id));
        for target in candidates
            .clone()
            .filter(|target| plan.lacking.contains(&target.id))
            .chain(candidates.filter(|target| !plan.lacking.contains(&target.id)))
        {
            let key = ObjectKey::Pack(pack.hash, pack.len);
            if !matches!(target.store.head(&key).await, Ok(Some(meta)) if meta.size == pack.len) {
                continue;
            }
            if let BlobCopy::Blob(spool) =
                read_pack(&target.store, pack.hash, pack.len, &self.sealing.scratch).await?
            {
                let before = writes.stored;
                self.write_copies(writes, &spool, &plan.lacking).await?;
                return Ok(writes.stored != before);
            }
        }
        Ok(false)
    }

    async fn reseal_for_repair(self: &Arc<Self>) -> Result<()> {
        let (pool, receiver) = PackPool::new(
            self.sealing.scratch.clone(),
            self.sealing.public_key,
            1,
            super::QUEUED_PACKS,
        );
        let sealers = SealThreads::start(1)?;
        let writer = tokio::spawn(self.clone().drain(receiver));
        let result = self.reseal_sources(&pool, &sealers).await;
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
    ) -> Result<()> {
        let mut after = (0, 0);
        let mut supplied = 0;
        while !self.active().is_empty() {
            let page = self
                .recorder
                .call(move |catalog| catalog.active_files_page(after))
                .await?;
            if page.is_empty() {
                break;
            }
            for file in page {
                after = (file.content, file.entry);
                if supplied == file.content {
                    continue;
                }
                let active = self.active();
                let lacking = self
                    .recorder
                    .call(move |catalog| catalog.lacking_content(file.content, &active))
                    .await?;
                if lacking.is_empty()
                    || matches!(
                        self.seal_source(file.path, file.hash, false, pool, &sealers.send)
                            .await?,
                        Chunked::Manifest(_)
                    )
                {
                    supplied = file.content;
                }
            }
        }
        Ok(())
    }
}
