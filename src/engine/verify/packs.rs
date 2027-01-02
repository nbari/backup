//! Check the recorded pack copies and count chunks with no copy on record.

use super::{
    CONTENTS_PAGE, Depth, Dest, ObjectIssues, PackCopiesChecked, Repair, Sample, VerifyReport,
    scan_worker_count,
};
use crate::{
    db::sqlite::{
        PackToCheck, SqliteCatalog,
        pack_reads::{PendingReads, Reading},
    },
    engine::{
        pack::repack,
        progress::{Phase, Progress},
        run::{RepairTarget, cleanup_skipped_log, keep_log_private, repair_packs},
        scratch::PackPlan,
        write::{Place, Wrote, pack_conflict, propose_repack, write_pack_or_repack},
    },
    storage::{
        BlobCopy, BlobStore, ObjectKey, PackEvidence, PackHash, check_pack_with_read,
        read_pack_evidence, spool::Spooled,
    },
};
use anyhow::Result;
use futures::{StreamExt, stream};
use std::{collections::HashSet, path::Path, sync::Arc, time::Instant};

/// `work` shown as repair, its time left out of the rate of the checks.
async fn as_repair<T>(progress: Option<&Progress>, work: impl Future<Output = T>) -> T {
    let Some(progress) = progress else {
        return work.await;
    };
    progress.show(Phase::Repair);
    let since = Instant::now();
    let done = work.await;
    progress.resume_after(since.elapsed());
    done
}

#[derive(Clone, Copy)]
pub(super) struct Checks<'a> {
    pub depth: Depth,
    pub progress: Option<&'a Progress>,
    pub details: bool,
}

impl Checks<'_> {
    #[cfg(test)]
    pub(super) const fn plain() -> Self {
        Self {
            depth: Depth::Size,
            progress: None,
            details: false,
        }
    }

    async fn look(
        self,
        store: &impl BlobStore,
        pack: &PackToCheck,
    ) -> Result<(BlobCopy<bool>, Option<u64>)> {
        let found = look(store, pack, self.depth).await?;
        if let Some(progress) = self.progress {
            let bytes = if matches!(self.depth, Depth::Part(_)) {
                found.1.unwrap_or(0)
            } else {
                // Copy work retired, including copies found gone.
                pack.len
            };
            progress.advance(1, bytes);
        }
        Ok(found)
    }
}

pub(super) async fn check(
    catalog: &SqliteCatalog,
    checks: Checks<'_>,
    stores: &[Dest],
    report: &mut VerifyReport,
) -> Result<()> {
    let mut outcomes: Vec<Outcome> = Vec::with_capacity(stores.len());
    let mut reads = PendingReads::default();
    for dest in stores {
        let found = check_destination(catalog, checks, dest, None, false, Some(&mut reads)).await;
        let mut outcome = match found {
            Ok(outcome) => outcome,
            Err(err) => {
                for earlier in outcomes {
                    report.troubles.merge(earlier.troubles);
                }
                return Err(err);
            }
        };
        outcome.report_site(report, dest.id, false);
        outcomes.push(outcome);
    }

    report.unqueued_pack_reads = reads.append(catalog);

    // An edit can delete a destination and its copies while the check runs.
    // Leave it out of the counts. The final check still reports the edit.
    let configured = match catalog.destinations() {
        Ok(configured) => configured,
        Err(err) => {
            for outcome in outcomes {
                report.troubles.merge(outcome.troubles);
            }
            return Err(err);
        }
    };
    let mut copies = PackCopiesChecked::default();
    for (dest, outcome) in stores.iter().zip(outcomes) {
        if !configured
            .iter()
            .any(|current| current.id == dest.id && current.ident == dest.ident)
        {
            report.destinations -= 1;
            report.sites.retain(|site| site.id != dest.id);
            continue;
        }
        copies.checked += outcome.copies.checked;
        copies.missing += outcome.copies.missing;
        copies.read.merge(outcome.copies.read);
        copies.size_only.merge(outcome.copies.size_only);
        report.missing += outcome.missing_chunks.unwrap_or_default();
        report.damaged += outcome.damaged;
        report.lost_copies.merge(outcome.lost);
        report.troubles.merge(outcome.troubles);
    }
    report.pack_copies = copies;
    Ok(())
}

pub(super) async fn repair(
    repair: Repair<'_>,
    checks: Checks<'_>,
    stores: &[Dest],
    identified: &[Dest],
    report: &mut VerifyReport,
    unresolved: &mut HashSet<i64>,
    skipped_log: &Path,
) -> Result<()> {
    // The log names paths: private before the repair writes into it, and
    // gone again when the repair leaves it empty.
    keep_log_private(skipped_log, repair.catalog.db_path()).await?;
    let work = Arc::new(PackPlan::new(repair.scratch, repair.catalog));
    // Keep whole checks from the start when orphan reclamation can use them.
    if !repair.catalog.orphan_packs_page(0)?.is_empty() {
        work.with(|_| Ok(()))?;
    }
    let mut copies = PackCopiesChecked::default();
    let mut targets = Vec::with_capacity(stores.len());
    let mut checked = Vec::new();
    // A destination whose marker was read but that was refused for writes is
    // checked and read from, and gets nothing.
    for (dest, admitted) in stores
        .iter()
        .map(|dest| (dest, true))
        .chain(identified.iter().map(|dest| (dest, false)))
    {
        let writable = admitted && !unresolved.contains(&dest.id);
        let repairing = Some((&repair, &work));
        let mut outcome =
            check_destination(repair.catalog, checks, dest, repairing, writable, None).await?;
        outcome.report_site(report, dest.id, writable);
        report.repaired_by_copy += outcome.salvaged;
        report.troubles.merge(outcome.conflicts);
        copies.checked += outcome.copies.checked;
        copies.missing += outcome.copies.missing;
        report.damaged += outcome.damaged;
        report.lost_copies.merge(outcome.lost);
        if outcome.readable {
            checked.push(dest.id);
        }
        if !outcome.troubles.is_empty() {
            unresolved.insert(dest.id);
            report.troubles.merge(outcome.troubles);
        }
        // A refused one still gives what it has to the others: its marker is
        // the one on record, and a pack counts only once its bytes match.
        if admitted || !targets.is_empty() {
            targets.push(RepairTarget {
                id: dest.id,
                name: dest.display_name(),
                store: dest.store.clone(),
                writable: admitted && !unresolved.contains(&dest.id),
                readable: outcome.readable,
            });
        }
    }
    if let Some(progress) = checks.progress {
        progress.show(Phase::Repair);
    }
    let supplied = async {
        let supplied = repair_packs(
            repair.catalog,
            repair.recorder,
            (repair.sealing.clone(), repair.sessions.clone()),
            targets,
            work.clone(),
            skipped_log,
            checks.details,
        )
        .await?;
        cleanup_skipped_log(skipped_log).await?;
        anyhow::Ok(supplied)
    }
    .await;
    if let Some(progress) = checks.progress {
        progress.show(Phase::Idle);
    }
    let mut supplied = supplied?;
    copies.missing += supplied.lost_copies;
    report.pack_copies = copies;
    report.damaged += supplied.damaged_copies;
    report.repaired_by_copy += supplied.copied;
    report.from_unrecorded = supplied.taken;
    report.repaired_by_reseal = supplied.resealed;
    supplied.report_details(report);
    report.troubles.merge(supplied.conflicts);
    report.unrecoverable = supplied.unrecoverable;
    for (id, trouble) in supplied.failed {
        if let Some(site) = report.site(id) {
            site.reason.get_or_insert("Pack repair did not finish");
        }
        unresolved.insert(id);
        report.troubles.push(trouble);
    }

    // Count the debt that remains after supply. A destination whose copies
    // could not be checked is reported by its trouble.
    for dest in checked {
        if !supplied.unreadable.contains(&dest) {
            let missing = missing_chunks(repair.catalog, dest)?;
            report.missing += missing;
            if let Some(site) = report.site(dest) {
                site.owed_chunks = Some(missing);
            }
        }
    }
    report.scratch_warnings.extend(work.finish());
    Ok(())
}

impl super::super::run::RepairPacks {
    fn report_details(&mut self, report: &mut VerifyReport) {
        report.unreadable_sources = self.unreadable_sources.take();
        for (id, copies) in std::mem::take(&mut self.repaired) {
            if let Some(site) = report.site(id) {
                *site.repaired.get_or_insert(0) += copies;
            }
        }
        for (id, issues) in std::mem::take(&mut self.issues) {
            if let Some(site) = report.site(id) {
                site.pack_issues.merge(issues);
            }
        }
    }
}

#[derive(Default)]
struct Outcome {
    copies: PackCopiesChecked,
    damaged: usize,
    /// The copies found gone or damaged, by object name.
    lost: Sample,
    missing_chunks: Option<usize>,
    issues: ObjectIssues,
    marker: ObjectIssues,
    marker_state: MarkerState,
    salvaged: usize,
    readable: bool,
    conflicts: Sample,
    troubles: Sample,
}

#[derive(Default, PartialEq, Eq)]
enum MarkerState {
    #[default]
    Present,
    Missing,
    Unreadable,
    Absent,
}

impl Outcome {
    fn count_read(&mut self, found: &BlobCopy<bool>, read: Option<u64>, len: u64) {
        if let Some(bytes) = read {
            self.copies.read.count(bytes);
        } else if matches!(found, BlobCopy::Blob(false)) {
            self.copies.size_only.count(len);
        }
    }

    fn report_site(&mut self, report: &mut VerifyReport, id: i64, writable: bool) {
        if let Some(site) = report.site(id) {
            site.packs = (self.marker_state == MarkerState::Present).then_some(self.copies);
            site.repaired = (site.packs.is_some() && writable).then_some(self.salvaged);
            site.owed_chunks = self.missing_chunks;
            if self.marker_state == MarkerState::Absent {
                site.unavailable = true;
                site.refused = true;
            }
            let reason = match self.marker_state {
                MarkerState::Absent => Some(super::DISK_ABSENT),
                MarkerState::Missing => Some("Destination marker is missing"),
                MarkerState::Unreadable => Some("Destination marker could not be read"),
                MarkerState::Present if !self.conflicts.is_empty() || !self.troubles.is_empty() => {
                    Some("Pack checks or repairs could not finish")
                }
                MarkerState::Present => None,
            };
            if let Some(reason) = reason {
                site.reason.get_or_insert(reason);
            }
            site.catalog.marker_checked = self.marker_state != MarkerState::Absent;
            site.pack_issues = std::mem::take(&mut self.issues);
            site.catalog.issues.merge(std::mem::take(&mut self.marker));
        }
    }

    fn issue(
        &mut self,
        checks: Checks<'_>,
        dest: &Dest,
        pack: &PackToCheck,
        found: &BlobCopy<bool>,
    ) {
        let paths = match found {
            BlobCopy::Blob(_) => return,
            BlobCopy::Gone => &mut self.issues.missing,
            BlobCopy::Damaged => &mut self.issues.damaged,
            BlobCopy::Unread(_) => &mut self.issues.unreadable,
        };
        if checks.details {
            paths.push(
                dest.store
                    .report_path(&ObjectKey::Pack(pack.hash, pack.len)),
            );
        }
    }
}

async fn check_destination(
    catalog: &SqliteCatalog,
    checks: Checks<'_>,
    dest: &Dest,
    repair: Option<(&Repair<'_>, &Arc<PackPlan>)>,
    writable: bool,
    reads: Option<&mut PendingReads>,
) -> Result<Outcome> {
    let mut outcome = Outcome::default();
    // Even a destination with no counted copies must be reachable before
    // it can be reported as lacking all its owed chunks.
    match dest.store.head(&ObjectKey::Format1Marker).await {
        Ok(Some(_)) => {
            let readable =
                check_copies(catalog, checks, dest, &mut outcome, repair, writable, reads).await;
            if let Some(progress) = checks.progress {
                progress.show(Phase::Idle);
            }
            outcome.readable = readable?;
            if outcome.readable && repair.is_none() {
                outcome.missing_chunks = Some(missing_chunks(catalog, dest.id)?);
            }
        }
        Ok(None) => {
            outcome.marker_state = MarkerState::Missing;
            if checks.details {
                outcome
                    .marker
                    .missing
                    .push(dest.store.report_path(&ObjectKey::Format1Marker));
            }
            outcome.troubles.push(format!(
                "{}: the destination marker is missing",
                dest.display_name()
            ));
        }
        Err(err) => {
            outcome.marker_state = if crate::storage::not_mounted(&err) {
                MarkerState::Absent
            } else {
                MarkerState::Unreadable
            };
            if checks.details && outcome.marker_state == MarkerState::Unreadable {
                outcome
                    .marker
                    .unreadable
                    .push(dest.store.report_path(&ObjectKey::Format1Marker));
            }
            outcome
                .troubles
                .push(format!("cannot look at {}: {err:#}", dest.display_name()));
        }
    }
    Ok(outcome)
}

fn check_page(
    catalog: &SqliteCatalog,
    dest: i64,
    range: std::ops::RangeInclusive<i64>,
    start: Option<&Progress>,
    depth: Depth,
) -> Result<Vec<PackToCheck>> {
    let (first, last) = range.into_inner();
    let mut page = if let Some(progress) = start {
        let (page, total) =
            catalog.packs_page_with_total(dest, first, CONTENTS_PAGE, Some(last))?;
        let (items, bytes) = total.unzip();
        progress.start(
            Phase::Verify(dest),
            items,
            if matches!(depth, Depth::Part(_)) {
                None
            } else {
                bytes
            },
        );
        page
    } else {
        catalog.packs_page(dest, first, CONTENTS_PAGE)?
    };
    page.retain(|pack| pack.id <= last);
    Ok(page)
}

fn remember_whole(
    dest: &Dest,
    hash: PackHash,
    reads: &mut Vec<Reading>,
    repair: Option<(&Repair<'_>, &Arc<PackPlan>)>,
) -> Result<()> {
    if let Some(destination) = dest.ident {
        reads.push(Reading {
            destination,
            pack: hash,
            at: jiff::Timestamp::now().as_second(),
        });
    }
    // A healthy repair needs no scratch. Encodings checked
    // before it opens remain eligible for salvage.
    if let Some((_, work)) = repair {
        work.if_open(|work| work.checked(hash, dest.id))?;
    }
    Ok(())
}

async fn check_copies(
    catalog: &SqliteCatalog,
    checks: Checks<'_>,
    dest: &Dest,
    outcome: &mut Outcome,
    repair: Option<(&Repair<'_>, &Arc<PackPlan>)>,
    mut writable: bool,
    mut pending_reads: Option<&mut PendingReads>,
) -> Result<bool> {
    let mut readable = true;
    let mut first = i64::MIN;
    let last = if repair.is_some() {
        catalog.last_counted_pack(dest.id)?
    } else {
        i64::MAX
    };
    let mut start = checks.progress;
    loop {
        let page = check_page(catalog, dest.id, first..=last, start.take(), checks.depth)?;
        let next = page.last().and_then(|pack| pack.id.checked_add(1));
        // Look by name. A full listing would take memory for every pack and
        // could not confirm absence or damage.
        let mut checked = stream::iter(page)
            .map(|pack| async move {
                let found = checks.look(&dest.store, &pack).await;
                (pack, found)
            })
            .buffer_unordered(scan_worker_count());
        let mut reads = Vec::new();
        while let Some((pack, found)) = checked.next().await {
            if repair.is_none() && !catalog.copy_still_counted(&pack, dest.id)? {
                continue;
            }
            let (hash, len) = (pack.hash, pack.len);
            let (mut found, read) = found?;
            if repair.is_none() || checks.details {
                outcome.count_read(&found, read, len);
            }
            if matches!(found, BlobCopy::Damaged)
                && let Some((repair, work)) = repair
            {
                let repaired = Box::pin(repair_damaged(
                    repair,
                    work,
                    dest,
                    &pack,
                    outcome,
                    &mut writable,
                ));
                found = as_repair(checks.progress, repaired).await?;
            }
            outcome.issue(checks, dest, &pack, &found);
            match found {
                BlobCopy::Unread(err) => {
                    readable = false;
                    writable = false;
                    outcome.troubles.push(unread_pack(dest, &pack, &err));
                }
                BlobCopy::Blob(whole) => {
                    outcome.copies.checked += 1;
                    if whole {
                        remember_whole(dest, hash, &mut reads, repair)?;
                    }
                }
                copy => {
                    let damaged = matches!(copy, BlobCopy::Damaged);
                    if !damaged && let Some((repair, _)) = repair {
                        as_repair(checks.progress, lose(repair, hash, dest.id)).await?;
                    }
                    outcome.copies.checked += 1;
                    outcome.copies.missing += 1;
                    outcome.damaged += usize::from(damaged);
                    outcome.lost.push(format!(
                        "{}: {} ({})",
                        dest.display_name(),
                        dest.store.object_name(&ObjectKey::Pack(hash, len)),
                        if damaged { "damaged" } else { "gone" }
                    ));
                }
            }
        }
        if let Some(pending) = pending_reads.as_deref_mut() {
            pending.remember(catalog, dest.id, &reads);
        } else if let Err(error) = catalog.record_pack_reads(&reads, writable) {
            tracing::warn!(%error, "Could not remember full pack reads");
        }
        let Some(next) = next else {
            break;
        };
        first = next;
    }
    Ok(readable)
}

fn unread_pack(dest: &Dest, pack: &PackToCheck, err: &anyhow::Error) -> String {
    let why = format!(
        "cannot check pack {} at {}: {err:#}",
        pack.hash,
        dest.display_name()
    );
    if matches!(dest.store, crate::storage::Store::Local(_)) && super::search::bad_sector(err) {
        let path = dest
            .store
            .object_name(&ObjectKey::Pack(pack.hash, pack.len));
        return format!(
            "{why}. This copy stays on record. Copy the whole disk block by block with a rescue tool, not file by file, and keep the original. The pack file is {path}. Before you move it, read the guide on unreadable packs."
        );
    }
    why
}

async fn repair_damaged(
    repair: &Repair<'_>,
    work: &Arc<PackPlan>,
    dest: &Dest,
    pack: &PackToCheck,
    outcome: &mut Outcome,
    writable: &mut bool,
) -> Result<BlobCopy<bool>> {
    let evidence = read_pack_evidence(&dest.store, pack.hash, pack.len, repair.scratch).await?;
    let bytes = match evidence {
        PackEvidence::Damaged(bytes) => bytes,
        PackEvidence::Intact(_) => return Ok(BlobCopy::Blob(true)),
        PackEvidence::Gone => return Ok(BlobCopy::Gone),
        PackEvidence::Unread(err) => return Ok(BlobCopy::Unread(err)),
    };
    let salvaged = if *writable {
        salvage(repair, work, dest, pack, outcome, bytes).await
    } else {
        Ok(None)
    };
    lose(repair, pack.hash, dest.id).await?;
    if let Some(err) = salvaged? {
        *writable = false;
        outcome.troubles.push(format!(
            "cannot salvage pack {} at {}: {err:#}",
            pack.hash,
            dest.display_name()
        ));
    }
    Ok(BlobCopy::Damaged)
}

async fn salvage(
    repair: &Repair<'_>,
    work: &Arc<PackPlan>,
    dest: &Dest,
    pack: &PackToCheck,
    outcome: &mut Outcome,
    evidence: Spooled,
) -> Result<Option<anyhow::Error>> {
    let hash = pack.hash;
    let (id, at) = (pack.id, dest.id);
    let selections = work.clone();
    let entries = repair
        .recorder
        .call(move |_| selections.with(|work| work.salvage_entries(id, at, true)))
        .await?;
    let Some((spool, proposal)) = repack::salvage(repair.scratch, evidence, entries).await? else {
        work.with(|work| work.record_salvage(hash, at, true))?;
        return Ok(None);
    };
    let new = proposal.hash;
    propose_repack(repair.recorder, dest.id, proposal).await?;
    let place = Place {
        dest_id: dest.id,
        name: &dest.name,
        store: &dest.store,
    };
    let (wrote, conflict) =
        write_pack_or_repack(repair.recorder, &place, repair.scratch, &spool, |_| Ok(())).await?;
    if conflict {
        outcome.conflicts.push(pack_conflict(new, &dest.name));
    }
    match wrote {
        Wrote::Copy => outcome.salvaged += 1,
        Wrote::Refused(reason) => return Ok(Some(anyhow::anyhow!("{reason}"))),
        Wrote::Foreign => return Ok(Some(anyhow::anyhow!("{}", pack_conflict(new, &dest.name)))),
        Wrote::Failed(err) => return Ok(Some(err)),
    }
    work.with(|work| work.record_salvage(hash, at, true))?;
    Ok(None)
}

async fn lose(repair: &Repair<'_>, hash: PackHash, dest_id: i64) -> Result<()> {
    repair
        .recorder
        .call(move |catalog| catalog.record_pack_lost(hash, dest_id))
        .await
}

pub(crate) async fn look(
    store: &impl BlobStore,
    pack: &PackToCheck,
    depth: Depth,
) -> Result<(BlobCopy<bool>, Option<u64>)> {
    let read_whole = match depth {
        Depth::Size => false,
        Depth::Bytes => true,
        Depth::Part(part) => part.contains(pack.hash),
    };
    if !read_whole {
        match store.head(&ObjectKey::Pack(pack.hash, pack.len)).await {
            Ok(Some(meta)) if meta.size == pack.len => return Ok((BlobCopy::Blob(false), None)),
            Ok(Some(_)) => {}
            Ok(None) => return Ok((BlobCopy::Gone, None)),
            Err(err) => return Ok((BlobCopy::Unread(err), None)),
        }
    }
    // A size from HEAD alone does not establish damage.
    let (found, bytes) = check_pack_with_read(store, pack.hash, pack.len).await?;
    Ok((found.map(|()| true), bytes))
}

fn missing_chunks(catalog: &SqliteCatalog, dest_id: i64) -> Result<usize> {
    let mut count = 0;
    let mut first = i64::MIN;
    loop {
        let page = catalog.missing_chunks_page(dest_id, first, CONTENTS_PAGE)?;
        count += page.len();
        let Some(next) = page.last().and_then(|&id| id.checked_add(1)) else {
            return Ok(count);
        };
        first = next;
    }
}

#[cfg(test)]
mod tests;
