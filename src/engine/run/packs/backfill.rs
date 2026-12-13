//! Plan at source-pack granularity and combine partial copies for each target.

use super::{PackRun, Target, fail};
use crate::{
    db::sqlite::{PackEntry, PackProposal, PackSource, Supply},
    engine::{
        pack::repack::{self, Repack},
        write::propose_repack,
    },
    storage::{BlobCopy, ObjectKey, PackHash, read_pack, spool::Spooled},
    utils::chunk::ChunkHash,
};
use anyhow::{Context, Result};
use std::{
    collections::{HashMap, HashSet},
    sync::PoisonError,
};

#[derive(Default)]
pub(super) struct Batches {
    planned: HashSet<i64>,
    repair_plans: HashSet<(PackHash, i64)>,
    builders: HashMap<i64, Repack>,
}

impl Batches {
    fn pending(&self, dest: i64, hash: ChunkHash) -> bool {
        self.builders
            .get(&dest)
            .is_some_and(|pack| pack.contains(hash))
    }
}

impl PackRun {
    pub(super) async fn backfill_content(&self, content: i64) -> Result<()> {
        let mut after = -1;
        loop {
            let active = self.active();
            if active.is_empty() {
                return Ok(());
            }
            let admitted = self.admitted.clone();
            let page = self
                .recorder
                .call(move |catalog| catalog.copyable_chunks(content, after, &active, &admitted))
                .await?;
            if page.is_empty() {
                return Ok(());
            }
            for (chunk, hash) in page {
                after = chunk;
                if let Some(hash) = hash {
                    let (lacking, source) = self.chunk_supply_async(hash, 0).await?;
                    if let Some(source) = source {
                        self.copy_chunk(hash, lacking, source).await?;
                    }
                }
            }
        }
    }

    pub(super) async fn lacking_content(&self, content: i64) -> Result<Vec<i64>> {
        let active = self.active();
        self.recorder
            .call(move |catalog| catalog.lacking_content(content, &active))
            .await
    }

    pub(super) fn chunk_supply(
        &self,
        hash: ChunkHash,
        after: i64,
    ) -> Result<(Vec<i64>, Option<PackSource>)> {
        self.catalog
            .chunk_supply(hash, after, &self.active(), &self.admitted)
    }

    async fn chunk_supply_async(
        &self,
        hash: ChunkHash,
        after: i64,
    ) -> Result<(Vec<i64>, Option<PackSource>)> {
        let active = self.active();
        let admitted = self.admitted.clone();
        self.recorder
            .call(move |catalog| catalog.chunk_supply(hash, after, &active, &admitted))
            .await
    }

    /// Try counted packs before sealing. The chunk can wait for a batch
    /// that already has its checked bytes, even before that batch is written.
    pub(super) async fn copy_chunk(
        &self,
        hash: ChunkHash,
        mut lacking: Vec<i64>,
        first: PackSource,
    ) -> Result<bool> {
        let mut batches = self.backfills.lock().await;
        let mut source = Some(first);
        loop {
            let active = self.active();
            lacking.retain(|dest| active.contains(dest) && !batches.pending(*dest, hash));
            if lacking.is_empty() {
                return Ok(false);
            }
            let Some(pack) = source else {
                return Ok(true);
            };
            Box::pin(self.copy_pack(&mut batches, &pack, Supply::Live(Some(hash)))).await?;
            let active = self.active();
            if lacking
                .iter()
                .all(|dest| !active.contains(dest) || batches.pending(*dest, hash))
            {
                return Ok(false);
            }
            (lacking, source) = self.chunk_supply_async(hash, pack.id).await?;
        }
    }

    pub(super) async fn copy_pack(
        &self,
        batches: &mut Batches,
        source: &PackSource,
        supply: Supply,
    ) -> Result<()> {
        let repairing = matches!(supply, Supply::Repair(_));
        if !repairing && !batches.planned.insert(source.id) {
            return Ok(());
        }
        #[cfg(test)]
        if let Some(plans) = &self.hooks.pack_plans {
            plans.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        let admitted = self.admitted.clone();
        let pack = source.id;
        let holders = self
            .recorder
            .call(move |catalog| catalog.pack_holders(pack, &admitted))
            .await?;
        if holders.is_empty() {
            return Ok(());
        }
        let mut targets = self.active();
        match supply {
            Supply::Repair(None) => {
                targets.retain(|dest| !batches.repair_plans.contains(&(source.hash, *dest)));
            }
            Supply::Repair(Some(dest)) => {
                // Only the destination that lost a copy has new debt.
                targets.retain(|target| *target == dest);
            }
            _ => {}
        }
        let (whole, partial) = self.selections(batches, source, targets, supply).await?;
        if repairing {
            batches.repair_plans.extend(
                whole
                    .iter()
                    .chain(partial.iter().flat_map(|selection| &selection.targets))
                    .map(|dest| (source.hash, *dest)),
            );
        }
        for selection in partial {
            if let Some((spool, proposal)) =
                self.read_copy(source, &holders, &selection.entries).await?
            {
                let entries = proposal.context("Missing repack map")?.entries;
                for dest in selection.targets {
                    self.batch_repack(batches, dest, spool.clone(), entries.clone())
                        .await?;
                }
            }
        }
        if !whole.is_empty()
            && let Some((spool, _)) = self.read_copy(source, &holders, &[]).await?
        {
            self.write_backfill(&spool, whole).await?;
        }
        Ok(())
    }

    pub(super) async fn selections(
        &self,
        batches: &Batches,
        source: &PackSource,
        targets: Vec<i64>,
        supply: Supply,
    ) -> Result<(Vec<i64>, Vec<Selection>)> {
        let mut whole = Vec::new();
        let mut partial: Vec<Selection> = Vec::new();
        let pack = source.id;
        for dest in targets {
            let mut entries = self
                .recorder
                .call(move |catalog| catalog.pack_entries(pack, dest, supply))
                .await?;
            let mut chunks = HashSet::new();
            entries
                .retain(|entry| !batches.pending(dest, entry.chunk) && chunks.insert(entry.chunk));
            if entries.is_empty() {
                continue;
            }
            if repack::needs_most(&entries, source.len) {
                whole.push(dest);
            } else if let Some(same) = partial.iter_mut().find(|selection| {
                selection.entries.len() == entries.len()
                    && selection
                        .entries
                        .iter()
                        .zip(&entries)
                        .all(|(a, b)| a.offset == b.offset)
            }) {
                same.targets.push(dest);
            } else {
                partial.push(Selection {
                    entries,
                    targets: vec![dest],
                });
            }
        }
        Ok((whole, partial))
    }

    pub(super) async fn batch_repack(
        &self,
        batches: &mut Batches,
        dest: i64,
        spool: Spooled,
        entries: Vec<PackEntry>,
    ) -> Result<()> {
        let builder = batches.builders.remove(&dest);
        if self.active().contains(&dest) {
            let (builder, ready) =
                repack::batch(self.sealing.scratch.clone(), builder, spool, entries).await?;
            batches
                .builders
                .extend(builder.map(|builder| (dest, builder)));
            for (spool, proposal) in ready {
                self.write_repack(dest, spool, proposal).await?;
            }
        }
        Ok(())
    }

    pub(super) async fn flush_backfills(&self) -> Result<()> {
        let mut batches = self.backfills.lock().await;
        for (dest, builder) in batches.builders.drain() {
            if let Some((spool, proposal)) = builder.finish() {
                self.write_repack(dest, spool, proposal).await?;
            }
        }
        Ok(())
    }

    async fn write_repack(&self, dest: i64, spool: Spooled, proposal: PackProposal) -> Result<()> {
        let mut writes = self.writer.lock().await;
        if self.active().contains(&dest) {
            propose_repack(&self.recorder, dest, proposal).await?;
            self.write_copies(&mut writes, &spool, &[dest]).await?;
        }
        Ok(())
    }

    pub(super) async fn write_backfill(&self, spool: &Spooled, mut to: Vec<i64>) -> Result<()> {
        let mut writes = self.writer.lock().await;
        let active = self.active();
        to.retain(|dest| active.contains(dest));
        self.write_copies(&mut writes, spool, &to).await
    }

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
                || (!entries.is_empty() && writes.bad_ranges.contains(&(source.id, holder)))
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
                attempts.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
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
            BlobCopy::Unread(err) if err.is::<repack::BadRange>() => {
                let mut writes = self.writer.lock().await;
                writes.bad_ranges.insert((source.id, holder.id));
                writes.conflicts.push(format!(
                    "{}: range read failed for pack {hash}: {err:#}",
                    holder.name
                ));
                return Ok(());
            }
            BlobCopy::Unread(err) => (format!("read error for pack {hash}: {err:#}"), false),
        };
        if self.repair && lost {
            return self.lose_holder(source, index, holder, damaged).await;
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
            writes.bad_copies.insert((source.id, holder.id));
        } else {
            let reason = if self.repair {
                format!("{}: {reason}", holder.name)
            } else {
                reason
            };
            fail(&self.failures, index, &reason);
            writes.unreadable_holders.insert(holder.id);
        }
        Ok(())
    }

    async fn lose_holder(
        &self,
        source: &PackSource,
        index: usize,
        holder: &Target,
        damaged: bool,
    ) -> Result<()> {
        let dest = holder.id;
        let hash = source.hash;
        let salvage = if damaged && self.active().contains(&dest) {
            self.salvage_holder(source, holder).await
        } else {
            Ok(())
        };
        self.recorder
            .call(move |catalog| catalog.record_pack_lost(hash, dest))
            .await?;
        let mut writes = self.writer.lock().await;
        writes.late_losses.insert((source.id, dest));
        writes.bad_copies.insert((source.id, dest));
        writes.lost_copies += 1;
        writes.damaged_copies += usize::from(damaged);
        if let Err(err) = salvage {
            fail(
                &self.failures,
                index,
                &format!("cannot salvage pack {hash}: {err:#}"),
            );
        }
        Ok(())
    }

    pub(super) async fn salvage_holder(&self, source: &PackSource, holder: &Target) -> Result<()> {
        let key = ObjectKey::Pack(source.hash, source.len);
        match repack::salvage(
            &self.recorder,
            &self.sealing.scratch,
            &holder.store,
            source.id,
            holder.id,
            &key,
        )
        .await?
        {
            BlobCopy::Blob(Some((spool, proposal))) => {
                self.write_repack(holder.id, spool, proposal).await
            }
            BlobCopy::Unread(err) => Err(err),
            _ => Ok(()),
        }
    }
}

pub(super) struct Selection {
    pub entries: Vec<PackEntry>,
    pub targets: Vec<i64>,
}
