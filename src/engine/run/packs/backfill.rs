//! Plan at source-pack granularity and combine partial copies for each target.

use super::{PackRun, Target, fail};
use crate::{
    db::sqlite::{PackEntry, PackLocation, PackProposal, PackSource, PackWork, Supply},
    engine::{
        pack::repack::{self, Fetched, Repack},
        write::propose_repack,
    },
    storage::{
        BlobCopy, ObjectKey, PackEvidence, PackHash, read_pack, read_pack_evidence, spool::Spooled,
    },
    utils::chunk::ChunkHash,
};
use anyhow::Result;
use std::{
    collections::{HashMap, HashSet},
    sync::PoisonError,
};

const FIRST_LOCATION: (i64, i64) = (i64::MIN, 0);

#[derive(Default)]
pub(super) struct Batches {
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
                    let (lacking, source) = self.chunk_supply_async(hash, FIRST_LOCATION).await?;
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
        after: (i64, i64),
    ) -> Result<(Vec<i64>, Option<PackLocation>)> {
        self.catalog
            .chunk_supply(hash, after, &self.active(), &self.admitted)
    }

    async fn chunk_supply_async(
        &self,
        hash: ChunkHash,
        after: (i64, i64),
    ) -> Result<(Vec<i64>, Option<PackLocation>)> {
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
        lacking: Vec<i64>,
        first: PackLocation,
    ) -> Result<bool> {
        let mut batches = self.backfills.lock().await;
        let needs_sealing = self
            .copy_chunk_from(&mut batches, hash, lacking, Some(first))
            .await?;
        let mut retried = false;
        if !self.repair {
            while let Some(retry) = self.work.with(PackWork::next_backfill)? {
                // This chunk might have a different pack even at an earlier
                // destination. The saved plans skip locations already tried.
                let (lacking, source) = self.chunk_supply_async(retry, FIRST_LOCATION).await?;
                self.copy_chunk_from(&mut batches, retry, lacking, source)
                    .await?;
                retried = true;
            }
        }
        if needs_sealing && retried {
            // A retry can also supply the chunk the scan asked for.
            let (lacking, _) = self.chunk_supply_async(hash, FIRST_LOCATION).await?;
            return Ok(lacking.iter().any(|dest| !batches.pending(*dest, hash)));
        }
        Ok(needs_sealing)
    }

    async fn copy_chunk_from(
        &self,
        batches: &mut Batches,
        hash: ChunkHash,
        mut lacking: Vec<i64>,
        mut source: Option<PackLocation>,
    ) -> Result<bool> {
        loop {
            let active = self.active();
            lacking.retain(|dest| active.contains(dest) && !batches.pending(*dest, hash));
            if lacking.is_empty() {
                return Ok(false);
            }
            let Some(PackLocation { dest, pack }) = source else {
                return Ok(true);
            };
            Box::pin(self.copy_pack(batches, dest, &pack, hash)).await?;
            let active = self.active();
            if lacking
                .iter()
                .all(|dest| !active.contains(dest) || batches.pending(*dest, hash))
            {
                return Ok(false);
            }
            (lacking, source) = self.chunk_supply_async(hash, (dest, pack.id)).await?;
        }
    }

    async fn copy_pack(
        &self,
        batches: &mut Batches,
        reader: i64,
        source: &PackSource,
        chunk: ChunkHash,
    ) -> Result<()> {
        let Some(holder) = self.targets.iter().find(|at| at.id == reader) else {
            return Ok(());
        };
        if !self.can_read(source, holder).await {
            return Ok(());
        }
        let mut targets = self.active();
        if !targets.is_empty() {
            self.work
                .with(|work| work.new_plans(source.hash, reader, &mut targets))?;
        }
        self.copy_counted_pack(
            batches,
            source,
            targets,
            Supply::Live(Some(chunk)),
            Some(reader),
        )
        .await
    }

    pub(super) async fn copy_repair_pack(
        &self,
        batches: &mut Batches,
        source: &PackSource,
        supply: Supply,
    ) -> Result<()> {
        let mut targets = self.active();
        if let Supply::Repair(Some(dest)) = supply {
            targets.retain(|target| *target == dest);
        }
        self.copy_counted_pack(batches, source, targets, supply, None)
            .await
    }

    async fn copy_counted_pack(
        &self,
        batches: &mut Batches,
        source: &PackSource,
        mut targets: Vec<i64>,
        supply: Supply,
        first_reader: Option<i64>,
    ) -> Result<()> {
        if targets.is_empty() {
            return Ok(());
        }
        #[cfg(test)]
        if let Some(plans) = &self.hooks.pack_plans {
            plans.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        let holders = self
            .work
            .with(|work| work.pack_holders(source.id, &self.admitted))?;
        if holders.is_empty() {
            return Ok(());
        }
        let mut planned = Vec::new();
        if first_reader.is_some() && holders.len() > 1 {
            targets.retain(|dest| {
                if holders.iter().any(|(holder, _)| holder == dest) {
                    // This target already holds every entry in the pack.
                    planned.push(*dest);
                    false
                } else {
                    true
                }
            });
        }
        let mut selections = self.selections(batches, source, targets, supply).await?;
        if matches!(supply, Supply::Repair(None)) {
            self.work.with(|work| {
                for selection in &mut selections {
                    // This selection tries all holders of the pack.
                    work.new_plans(source.hash, 0, &mut selection.targets)?;
                }
                Ok(())
            })?;
            selections.retain(|selection| !selection.targets.is_empty());
        }
        let mut readers = Vec::new();
        for (index, holder) in self.targets.iter().enumerate() {
            if first_reader.is_none_or(|first| holder.id >= first)
                && holders.contains(&(holder.id, false))
                && self.can_read(source, holder).await
            {
                readers.push((index, holder, None));
            }
        }
        if !selections.is_empty() {
            if first_reader.is_some() && holders.len() > 1 {
                planned.extend(selections.iter().flat_map(|selection| &selection.targets));
            }
            self.copy_selections(batches, source, &mut readers, &mut selections, first_reader)
                .await?;
        }
        if let (Supply::Live(Some(chunk)), Some(reader)) = (supply, first_reader) {
            self.finish_live_plan(source, chunk, reader, &holders, &planned, &selections)?;
        }
        Ok(())
    }

    fn finish_live_plan(
        &self,
        source: &PackSource,
        chunk: ChunkHash,
        reader: i64,
        holders: &[(i64, bool)],
        planned: &[i64],
        remaining: &[Selection],
    ) -> Result<()> {
        if planned.is_empty() && remaining.is_empty() {
            return Ok(());
        }
        self.work.with(|work| {
            for &dest in planned {
                if remaining
                    .iter()
                    .all(|selection| !selection.targets.contains(&dest))
                {
                    // A complete selection needs no further reads of this
                    // pack, even when later chunks have no manifest yet.
                    for &(holder, _) in holders {
                        if holder != reader {
                            work.plan(source.hash, holder, dest)?;
                        }
                    }
                }
            }
            if !self.repair {
                for entry in remaining.iter().flat_map(|selection| &selection.entries) {
                    if entry.chunk != chunk {
                        // The scan might never ask for this chunk on its own.
                        work.queue_backfill(entry.chunk)?;
                    }
                }
            }
            Ok(())
        })
    }

    async fn copy_selections(
        &self,
        batches: &mut Batches,
        source: &PackSource,
        readers: &mut [(usize, &Target, Option<BlobCopy<()>>)],
        selections: &mut Vec<Selection>,
        first_reader: Option<i64>,
    ) -> Result<()> {
        if selections.iter().any(|selection| selection.whole) {
            for (_, holder, failure) in &mut *readers {
                self.note_reader_plan(source, holder.id, selections, first_reader)?;
                #[cfg(test)]
                self.count_read();
                let found = read_pack(
                    &holder.store,
                    source.hash,
                    source.len,
                    &self.sealing.scratch,
                )
                .await?;
                match found {
                    BlobCopy::Blob(spool) => {
                        self.note_checked(source, holder)?;
                        self.supply_checked(batches, &spool, std::mem::take(selections))
                            .await?;
                        break;
                    }
                    found => *failure = Some(found.map(|_| ())),
                }
            }
        }
        for (index, holder, failure) in readers {
            let mut failure = failure.take();
            // Keep every selection when the whole copy could not be read.
            // An intact extent can still be supplied from a damaged pack.
            if !selections.is_empty() && !matches!(failure, Some(BlobCopy::Gone)) {
                if failure.is_none() {
                    self.note_reader_plan(source, holder.id, selections, first_reader)?;
                }
                self.read_ranges(batches, source, holder, selections, &mut failure)
                    .await?;
            }
            if let Some(found) = failure
                && let Some(spool) = self.holder_failed(source, *index, holder, found).await?
            {
                self.supply_checked(batches, &spool, std::mem::take(selections))
                    .await?;
            }
        }
        Ok(())
    }

    fn note_reader_plan(
        &self,
        source: &PackSource,
        reader: i64,
        selections: &[Selection],
        first_reader: Option<i64>,
    ) -> Result<()> {
        if first_reader.is_some_and(|first| reader > first) {
            self.work.with(|work| {
                for dest in selections.iter().flat_map(|selection| &selection.targets) {
                    // The chunk cursor can encounter this holder again.
                    work.plan(source.hash, reader, *dest)?;
                }
                Ok(())
            })?;
        }
        Ok(())
    }

    async fn can_read(&self, source: &PackSource, holder: &Target) -> bool {
        let writes = self.writer.lock().await;
        !writes.unreadable_holders.contains(&holder.id)
            && !writes.bad_copies.contains(&(source.id, holder.id))
    }

    #[cfg(test)]
    fn count_read(&self) {
        if let Some(attempts) = &self.hooks.read_attempts {
            attempts.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
    }

    async fn read_ranges(
        &self,
        batches: &mut Batches,
        source: &PackSource,
        holder: &Target,
        selections: &mut Vec<Selection>,
        failure: &mut Option<BlobCopy<()>>,
    ) -> Result<()> {
        let scratch = &self.sealing.scratch;
        let mut whole = None;
        for mut selection in std::mem::take(selections) {
            if let Some(spool) = &whole {
                self.supply_selection(batches, spool, selection).await?;
                continue;
            }
            #[cfg(test)]
            self.count_read();
            match Box::pin(repack::fetch(
                &holder.store,
                source.hash,
                source.len,
                &selection.entries,
                scratch,
            ))
            .await?
            {
                Fetched::Ranges {
                    packs,
                    remaining,
                    failure: found,
                } => {
                    for (spool, proposal) in packs {
                        self.batch_selection(
                            batches,
                            &spool,
                            &selection.targets,
                            &proposal.entries,
                        )
                        .await?;
                        selection.whole = false;
                    }
                    if !remaining.is_empty() {
                        selection.entries = remaining;
                        selections.push(selection);
                    }
                    if let Some(found) = found
                        && (failure.is_none()
                            || matches!(found, BlobCopy::Damaged | BlobCopy::Gone))
                    {
                        *failure = Some(found);
                    }
                }
                Fetched::Whole(spool, err) => {
                    self.writer.lock().await.conflicts.push(format!(
                        "{}: range read failed for pack {}: {err:#}",
                        holder.name, source.hash
                    ));
                    self.supply_selection(batches, &spool, selection).await?;
                    whole = Some(spool);
                    *failure = None;
                }
            }
        }
        if let Some(spool) = whole {
            self.note_checked(source, holder)?;
            for selection in std::mem::take(selections) {
                self.supply_selection(batches, &spool, selection).await?;
            }
        }
        Ok(())
    }

    pub(super) async fn supply_selection(
        &self,
        batches: &mut Batches,
        spool: &Spooled,
        selection: Selection,
    ) -> Result<()> {
        if selection.whole && self.repair {
            let hash = PackHash::from_bytes(spool.digest().hash);
            let targets = selection.targets.clone();
            let old_name = self
                .recorder
                .call(move |catalog| catalog.old_name_pack_targets(hash, &targets))
                .await?;
            let ordinary = selection
                .targets
                .iter()
                .copied()
                .filter(|target| !old_name.contains(target))
                .collect::<Vec<_>>();
            self.batch_selection(batches, spool, &old_name, &selection.entries)
                .await?;
            self.resalt_backfill(spool, &ordinary).await
        } else if selection.whole {
            self.resalt_backfill(spool, &selection.targets).await
        } else {
            self.batch_selection(batches, spool, &selection.targets, &selection.entries)
                .await
        }
    }

    async fn supply_checked(
        &self,
        batches: &mut Batches,
        spool: &Spooled,
        selections: Vec<Selection>,
    ) -> Result<()> {
        // All whole transfers can share one fresh name, regardless of
        // which extents each destination needed to trigger the read.
        let mut whole_targets = Vec::new();
        for selection in selections {
            if selection.whole && !self.repair {
                whole_targets.extend(selection.targets);
            } else {
                self.supply_selection(batches, spool, selection).await?;
            }
        }
        self.resalt_backfill(spool, &whole_targets).await
    }

    async fn resalt_backfill(&self, spool: &Spooled, targets: &[i64]) -> Result<()> {
        let Some(&entry_at) = targets.first() else {
            return Ok(());
        };
        let hash = PackHash::from_bytes(spool.digest().hash);
        let entries = self
            .recorder
            .call(move |catalog| {
                let source = catalog.pack_source(hash)?;
                catalog.pack_entries(source.id, entry_at, Supply::All)
            })
            .await?;
        let (spool, proposal) =
            repack::resalt(self.sealing.scratch.clone(), spool.clone(), entries).await?;
        self.write_repack(targets, spool, proposal).await
    }

    async fn batch_selection(
        &self,
        batches: &mut Batches,
        spool: &Spooled,
        targets: &[i64],
        entries: &[PackEntry],
    ) -> Result<()> {
        for &dest in targets {
            self.batch_repack(batches, dest, spool.clone(), entries.to_vec())
                .await?;
        }
        Ok(())
    }

    pub(super) async fn selections(
        &self,
        batches: &Batches,
        source: &PackSource,
        targets: Vec<i64>,
        supply: Supply,
    ) -> Result<Vec<Selection>> {
        let mut selections: Vec<Selection> = Vec::new();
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
            if let Some(same) = selections.iter_mut().find(|selection| {
                selection.entries.len() == entries.len()
                    && selection
                        .entries
                        .iter()
                        .zip(&entries)
                        .all(|(a, b)| a.offset == b.offset)
            }) {
                same.targets.push(dest);
            } else {
                selections.push(Selection {
                    whole: repack::needs_most(&entries, source.len),
                    entries,
                    targets: vec![dest],
                });
            }
        }
        Ok(selections)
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
                self.write_repack(&[dest], spool, proposal).await?;
            }
        }
        Ok(())
    }

    pub(super) async fn flush_backfills(&self) -> Result<()> {
        let mut batches = self.backfills.lock().await;
        self.flush_selected(&mut batches).await
    }

    pub(super) async fn flush_selected(&self, batches: &mut Batches) -> Result<()> {
        for (dest, builder) in batches.builders.drain() {
            if let Some((spool, proposal)) = builder.finish()? {
                self.write_repack(&[dest], spool, proposal).await?;
            }
        }
        Ok(())
    }

    async fn write_repack(
        &self,
        targets: &[i64],
        spool: Spooled,
        proposal: PackProposal,
    ) -> Result<()> {
        let mut writes = self.writer.lock().await;
        let active = self.active();
        let to: Vec<_> = targets
            .iter()
            .copied()
            .filter(|dest| active.contains(dest))
            .collect();
        if let Some(&first) = to.first() {
            propose_repack(&self.recorder, first, proposal).await?;
            self.write_copies(&mut writes, &spool, &to).await?;
        }
        Ok(())
    }

    async fn holder_failed(
        &self,
        source: &PackSource,
        index: usize,
        holder: &Target,
        mut found: BlobCopy<()>,
    ) -> Result<Option<Spooled>> {
        let hash = source.hash;
        if self.repair && matches!(found, BlobCopy::Damaged) {
            found = match read_pack_evidence(&holder.store, hash, source.len, &self.sealing.scratch)
                .await?
            {
                PackEvidence::Damaged(bytes) => {
                    self.lose_holder(source, holder, Some(bytes)).await?;
                    return Ok(None);
                }
                PackEvidence::Intact(spool) => {
                    self.note_checked(source, holder)?;
                    return Ok(Some(spool));
                }
                PackEvidence::Gone => BlobCopy::Gone,
                PackEvidence::Unread(err) => BlobCopy::Unread(err),
            };
        }
        if self.repair && matches!(found, BlobCopy::Gone) {
            self.lose_holder(source, holder, None).await?;
            return Ok(None);
        }
        let (reason, lost) = match found {
            BlobCopy::Blob(()) => return Ok(None),
            BlobCopy::Gone => (format!("pack {hash} is gone. Run verify --repair"), true),
            BlobCopy::Damaged => (
                format!("pack {hash} is damaged. Run verify --repair --deep"),
                true,
            ),
            BlobCopy::Unread(err) => (format!("read error for pack {hash}: {err:#}"), false),
        };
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
            if self.repair_details {
                let issues = writes.repair_issues.entry(holder.id).or_default();
                issues
                    .unreadable
                    .push(holder.store.report_path(&ObjectKey::Pack(hash, source.len)));
            }
        }
        Ok(None)
    }

    async fn lose_holder(
        &self,
        source: &PackSource,
        holder: &Target,
        evidence: Option<Spooled>,
    ) -> Result<()> {
        let dest = holder.id;
        let hash = source.hash;
        let damaged = evidence.is_some();
        let salvage = match evidence {
            Some(bytes) if self.active().contains(&dest) => {
                self.salvage_holder(source, holder, true, bytes).await
            }
            _ => Ok(false),
        };
        self.recorder
            .call(move |catalog| catalog.record_pack_lost(hash, dest))
            .await?;
        self.work.with(|work| work.queue_loss(source.id, dest))?;
        let mut writes = self.writer.lock().await;
        writes.lost_copies += 1;
        writes.damaged_copies += usize::from(damaged);
        if self.repair_details {
            let issues = writes.repair_issues.entry(dest).or_default();
            let paths = if damaged {
                &mut issues.damaged
            } else {
                &mut issues.missing
            };
            paths.push(holder.store.report_path(&ObjectKey::Pack(hash, source.len)));
        }
        salvage?;
        Ok(())
    }

    pub(super) async fn salvage_holder(
        &self,
        source: &PackSource,
        holder: &Target,
        counted: bool,
        evidence: Spooled,
    ) -> Result<bool> {
        let (pack, dest, hash) = (source.id, holder.id, source.hash);
        let work = self.work.clone();
        let (entries, pending_cover) = self
            .recorder
            .call(move |_| {
                work.with(|work| {
                    let entries = work.salvage_entries(pack, dest, counted)?;
                    Ok((entries, !counted && work.unchecked_cover(pack, dest)?))
                })
            })
            .await?;
        if let Some((spool, proposal)) =
            repack::salvage(&self.sealing.scratch, evidence, entries).await?
        {
            self.write_repack(&[dest], spool, proposal).await?;
        }
        let complete = !pending_cover && self.active().contains(&dest);
        self.work
            .with(|work| work.record_salvage(hash, dest, complete))?;
        Ok(complete)
    }
}

pub(super) struct Selection {
    pub(super) whole: bool,
    entries: Vec<PackEntry>,
    targets: Vec<i64>,
}
