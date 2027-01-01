//! Prepare checked survivors, publish their baseline and commit retention.

use crate::{
    db::sqlite::{
        OrphanSummary, PackChecks, PackListing, PackToCheck, RepackLimits, RetentionMark,
    },
    engine::{
        pack::repack::{Repack, Repacked, prune::gather},
        prune::{Context as PruneContext, Outlet},
        write::{Place, Wrote, propose_repack, reconcile_for_retention, write_pack_or_repack},
    },
    storage::{BlobCopy, BlobStore, ObjectFamily, ObjectKey, PackHash, check_pack},
};
use anyhow::{Context, Result, ensure};
use futures::{StreamExt, stream};
use std::sync::{Arc, Mutex};

#[cfg(test)]
mod tests;

/// What this prune knows of the packs at the destinations.
#[derive(Clone, Copy, Default)]
pub(super) struct Evidence<'a> {
    pub checks: Option<&'a PackChecks>,
    pub listing: Option<&'a PackListing>,
}

pub(super) async fn retire(
    build_mark: impl FnOnce() -> Result<RetentionMark>,
    limits: &RepackLimits,
    publisher: &PruneContext<'_>,
    outlets: &[Outlet<'_>],
    evidence: Evidence<'_>,
    before_write: impl Fn(PackHash) -> Result<()>,
    orphans: &mut OrphanSummary,
) -> Result<u64> {
    let checks = evidence.checks;
    let mut mark = build_mark()?;
    mark.select_repack(limits)?;
    if let Some(checks) = checks {
        checks.use_for_retention(&mark)?;
    }
    for outlet in outlets {
        check_copies(&mark, outlet, evidence)
            .await
            .with_context(|| {
                format!(
                    "Checking packs at {}",
                    crate::utils::format::escaped_text(outlet.name)
                )
            })?;
    }
    mark.check_current()?;
    for outlet in outlets {
        check_unlisted(&mark, outlet).await?;
    }
    *orphans = mark.check_orphan_survivors()?;
    let replacing = Replacing {
        publisher,
        outlets,
        before_write,
        evidence,
    };
    for outlet in outlets {
        Box::pin(replacing.at(&mut mark, outlet)).await?;
    }
    if let Some(listing) = evidence.listing {
        for outlet in outlets {
            Box::pin(check_targets(
                &mark,
                outlet,
                listing,
                checks.is_some(),
                orphans,
            ))
            .await?;
        }
    }
    baseline(&mut mark, publisher, outlets).await?;
    #[cfg(test)]
    super::fault::check(super::fault::Point::BeforeMark)?;
    if checks.is_some() {
        for outlet in outlets {
            recheck_inventory(&mark, outlet, evidence.listing).await?;
        }
    }
    // Once more right before the commit: no version expires while a head that
    // is not on record may need what it has.
    let catalog = publisher.recorder.lock.read_catalog()?;
    for outlet in outlets {
        super::heads::fence_at(&catalog, publisher, outlet).await?;
    }
    let expired = mark.expired()?;
    mark.commit()?;
    Ok(expired)
}

async fn check_unlisted(mark: &RetentionMark, at: &Outlet<'_>) -> Result<()> {
    let mut after = 0;
    loop {
        let page = mark.unlisted_siblings(at.dest_id, after)?;
        if page.is_empty() {
            return Ok(());
        }
        for pack in page {
            after = pack.id;
            if !matches!(
                at.store.head(&ObjectKey::Pack(pack.hash, pack.len)).await,
                Ok(None)
            ) {
                mark.keep_orphan(pack.id)?;
            }
        }
    }
}

async fn check_targets(
    mark: &RetentionMark,
    at: &Outlet<'_>,
    listing: &PackListing,
    whole: bool,
    report: &mut OrphanSummary,
) -> Result<()> {
    let mut after = 0;
    loop {
        let page = mark.targets(at.dest_id, after)?;
        if page.is_empty() {
            return Ok(());
        }
        let mut targets = Vec::new();
        for (pack, checked) in page {
            after = pack.id;
            let (hash, len) = (pack.hash, pack.len);
            if listing.verified_target(at.dest_id, hash, len)? {
                continue;
            }
            if whole && checked {
                listing.verify_target(at.dest_id, hash, len)?;
                continue;
            }
            targets.push(pack);
        }
        let mut reads = stream::iter(targets)
            .map(|pack| async move {
                let result = check_pack(at.store, pack.hash, pack.len).await;
                (pack, result)
            })
            .buffer_unordered(crate::engine::run::scan_worker_count());
        while let Some((pack, result)) = reads.next().await {
            let (hash, len) = (pack.hash, pack.len);
            match result.unwrap_or_else(BlobCopy::Unread) {
                BlobCopy::Blob(()) => listing.verify_target(at.dest_id, hash, len)?,
                BlobCopy::Gone => mark.exclude_target(at.dest_id, pack.id)?,
                issue @ (BlobCopy::Unread(_) | BlobCopy::Damaged) => {
                    let why = if let BlobCopy::Unread(error) = issue {
                        mark.defer_target(at.dest_id, pack.id)?;
                        format!("it could not be read: {error:#}")
                    } else {
                        mark.exclude_target(at.dest_id, pack.id)?;
                        "its bytes differ".into()
                    };
                    if report.conflicts.len() < 100 {
                        report.conflicts.push(format!("{}: pack {} kept because {why}. Check access, run verify --deep --repair and inspect the conflicting object before removing it manually.",crate::utils::format::escaped_text(at.name),at.store.object_name(&ObjectKey::Pack(hash,len))));
                    } else {
                        report.more += 1;
                    }
                }
            }
        }
    }
}

pub(super) async fn settle(
    publisher: &PruneContext<'_>,
    outlets: &[Outlet<'_>],
) -> Result<super::Troubles> {
    let mut troubles = Vec::new();
    for at in outlets {
        let place = Place {
            dest_id: at.dest_id,
            name: at.name,
            store: at.store,
        };
        if let Err(error) =
            reconcile_for_retention(publisher.recorder, &place, publisher.scratch).await
        {
            troubles.push((at.dest_id, format!("stopped pack write: {error:#}")));
        }
    }
    publisher.turned_away.add_all(&troubles);
    let db = publisher.recorder.lock.read_catalog()?;
    if outlets
        .iter()
        .filter(|at| !troubles.iter().any(|(id, _)| *id == at.dest_id))
        .map(|at| Ok(db.has_pending_publication(at.dest_id)? || db.prune_late_head(at.dest_id)?))
        .collect::<Result<Vec<_>>>()?
        .contains(&true)
    {
        troubles.extend(publisher.publish(false).await?.troubles);
    }
    Ok(troubles)
}

/// List the packs at `outlet` into `inventory`, and into `listing` for the
/// proof before the first delete there.
pub(super) async fn inventory(
    inventory: rusqlite::Connection,
    outlet: &Outlet<'_>,
    listing: Option<&PackListing>,
) -> Result<()> {
    let inventory = Arc::new(Mutex::new(inventory));
    let writer = inventory.clone();
    let visit = move |hash, size| {
        let conn = writer
            .lock()
            .map_err(|_| anyhow::anyhow!("Pack inventory stopped"))?;
        RetentionMark::inventory_size(&conn, hash, size)
    };
    match listing {
        Some(listing) => list_into(listing, outlet, visit).await?,
        None => visit_packs(outlet, visit).await?,
    }
    inventory
        .lock()
        .map_err(|_| anyhow::anyhow!("Pack inventory stopped"))?
        .execute_batch("COMMIT")?;
    Ok(())
}

/// List the packs at `outlet` for the proof before the first delete alone.
pub(super) async fn list(listing: &PackListing, outlet: &Outlet<'_>) -> Result<()> {
    list_into(listing, outlet, |_, _| Ok(())).await
}

#[derive(Debug)]
pub(super) struct ListingFailure;

impl std::fmt::Display for ListingFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Cannot record the pack listing")
    }
}

async fn list_into(
    listing: &PackListing,
    outlet: &Outlet<'_>,
    mut visit: impl FnMut(PackHash, u64) -> Result<()> + Send + 'static,
) -> Result<()> {
    let (id, noted) = (outlet.dest_id, listing.clone());
    listing.begin(id).context(ListingFailure)?;
    let listed = visit_packs(outlet, move |hash, size| {
        visit(hash, size)?;
        noted.note(id, hash, size).context(ListingFailure)
    })
    .await;
    listing.end(id, listed.is_ok()).context(ListingFailure)?;
    listed
}

async fn visit_packs(
    outlet: &Outlet<'_>,
    mut visit: impl FnMut(PackHash, u64) -> Result<()> + Send + 'static,
) -> Result<()> {
    outlet
        .store
        .inventory(ObjectFamily::Packs, move |entry| {
            let ObjectKey::Pack(hash, _) = entry.key else {
                anyhow::bail!("Unexpected object in pack inventory");
            };
            visit(hash, entry.size)
        })
        .await
}

async fn check_copies(
    mark: &RetentionMark,
    outlet: &Outlet<'_>,
    evidence: Evidence<'_>,
) -> Result<()> {
    inventory(mark.inventory()?, outlet, evidence.listing).await?;
    mark.identify_orphan_objects(outlet.dest_id)?;
    if evidence.checks.is_some() {
        return mark.require_listed_checks(outlet.dest_id);
    }
    let mut after = i64::MIN;
    loop {
        let page = mark.witness_page(outlet.dest_id, after)?;
        if page.is_empty() {
            return Ok(());
        }
        let mut checked = Vec::with_capacity(page.len());
        for (pack, size_matches) in page {
            after = pack.id;
            if size_matches
                || matches!(
                    check_pack(outlet.store, pack.hash, pack.len).await?,
                    BlobCopy::Blob(())
                )
            {
                checked.push(pack.hash);
            }
        }
        mark.checked_copies(outlet.dest_id, checked)?;
    }
}

async fn recheck_inventory(
    mark: &RetentionMark,
    outlet: &Outlet<'_>,
    listing: Option<&PackListing>,
) -> Result<()> {
    async {
        inventory(mark.inventory()?, outlet, listing).await?;
        mark.require_listed_checks(outlet.dest_id)
    }
    .await
    .with_context(|| {
        format!(
            "Checking packs at {}",
            crate::utils::format::escaped_text(outlet.name)
        )
    })
}

struct Replacing<'a, F> {
    publisher: &'a PruneContext<'a>,
    outlets: &'a [Outlet<'a>],
    before_write: F,
    evidence: Evidence<'a>,
}

impl<F: Fn(PackHash) -> Result<()>> Replacing<'_, F> {
    async fn at(&self, mark: &mut RetentionMark, outlet: &Outlet<'_>) -> Result<()> {
        let label = crate::utils::format::escaped_text(outlet.name);
        mark.prepare_needed(outlet.dest_id, &label, self.evidence.checks.is_some())?;
        if !mark.needs_repack()? {
            return Ok(());
        }
        mark.generation_room(3)?;
        let mut builder = None;
        let mut after = i64::MIN;
        while mark.needs_repack()? {
            let page = mark.local_sources(outlet.dest_id, after, self.evidence.checks.is_some())?;
            if page.is_empty() {
                break;
            }
            for source in page {
                after = source.id;
                self.feed(mark, outlet, outlet, &source, &mut builder)
                    .await?;
            }
        }
        if mark.needs_repack()? {
            self.alternatives(mark, outlet, &mut builder).await?;
        }
        ensure!(
            !mark.needs_repack()?,
            "The kept versions lack checked pack coverage at {label}. Run verify --deep --repair."
        );
        if let Some(pack) = builder.map(Repack::finish).transpose()?.flatten() {
            self.write(mark, outlet, pack).await?;
        }
        Ok(())
    }

    async fn alternatives(
        &self,
        mark: &mut RetentionMark,
        outlet: &Outlet<'_>,
        builder: &mut Option<Repack>,
    ) -> Result<()> {
        mark.prepare_alternatives(outlet.dest_id, self.evidence.checks.is_some())?;
        let mut after = (i64::MIN, i64::MIN);
        while mark.needs_repack()? {
            let page = mark.alternatives(after)?;
            if page.is_empty() {
                break;
            }
            for (dest, source) in page {
                after = (dest, source.id);
                let reader = self
                    .outlets
                    .iter()
                    .find(|at| at.dest_id == dest)
                    .context("Replacement source was not admitted")?;
                self.feed(mark, outlet, reader, &source, builder).await?;
            }
        }
        Ok(())
    }

    async fn feed(
        &self,
        mark: &mut RetentionMark,
        outlet: &Outlet<'_>,
        reader: &Outlet<'_>,
        source: &PackToCheck,
        builder: &mut Option<Repack>,
    ) -> Result<()> {
        let entries = mark.replacement_entries(source.id)?;
        if !entries.is_empty() {
            let gathered = Box::pin(gather(
                reader.store,
                source,
                self.publisher.scratch,
                &entries,
                builder.take(),
            ))
            .await?;
            if gathered.verified_whole
                && let Some(listing) = self.evidence.listing
            {
                listing.verify_target(reader.dest_id, source.hash, source.len)?;
            }
            mark.supplied(gathered.chunks)?;
            *builder = gathered.builder;
            for pack in gathered.ready {
                self.write(mark, outlet, pack).await?;
            }
        }
        Ok(())
    }

    async fn write(
        &self,
        mark: &mut RetentionMark,
        outlet: &Outlet<'_>,
        (spool, proposal): Repacked,
    ) -> Result<()> {
        mark.check_current()?;
        let place = Place {
            dest_id: outlet.dest_id,
            name: outlet.name,
            store: outlet.store,
        };
        let mut written = proposal.hash;
        propose_repack(self.publisher.recorder, outlet.dest_id, proposal).await?;
        let (result, _) = write_pack_or_repack(
            self.publisher.recorder,
            &place,
            self.publisher.scratch,
            &spool,
            |hash| {
                written = hash;
                (self.before_write)(hash)?;
                Ok(())
            },
        )
        .await?;
        let label = crate::utils::format::escaped_text(outlet.name);
        match result {
            Wrote::Copy => {}
            Wrote::Failed(err) => {
                return Err(err.context(format!("Writing replacement at {label}")));
            }
            Wrote::Foreign => anyhow::bail!("Replacement conflicts at {label}"),
            Wrote::Refused(reason) => {
                anyhow::bail!("Replacement refused at {label}: {reason}")
            }
        }
        mark.after_repack_writes()?;
        mark.checked_copies(outlet.dest_id, [written])?;
        let len = spool.digest().len;
        if let Some(checks) = self.evidence.checks {
            checks.record(outlet.dest_id, written, len, true)?;
        }
        if let Some(listing) = self.evidence.listing {
            listing.note(outlet.dest_id, written, len)?;
        }
        Ok(())
    }
}

/// Destinations that did not take the baseline of a new mark. Nothing of the
/// mark is committed.
#[derive(Debug)]
pub(super) struct BaselineRefused(pub(super) super::Troubles);

impl std::fmt::Display for BaselineRefused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        for (at, (_, reason)) in self.0.iter().enumerate() {
            let before = if at == 0 { "" } else { "; " };
            write!(f, "{before}{reason}")?;
        }
        Ok(())
    }
}

impl std::error::Error for BaselineRefused {}

async fn baseline(
    mark: &mut RetentionMark,
    publisher: &PruneContext<'_>,
    outlets: &[Outlet<'_>],
) -> Result<()> {
    let catalog = publisher.recorder.lock.read_catalog()?;
    let mut publish = false;
    for at in outlets {
        if let Some(too_old) = mark.publication_needed(at.dest_id)? {
            let dest = super::heads::fence_at(&catalog, publisher, at).await?;
            if too_old || dest.heads.floor.is_none() {
                publish = true;
            }
        }
    }
    if publish {
        mark.check_current()?;
        mark.generation_room(3)?;
        let outcome = publisher.publish(false).await?;
        if !outcome.troubles.is_empty() {
            return Err(BaselineRefused(outcome.troubles).into());
        }
        ensure!(
            outlets
                .iter()
                .all(|at| outcome.reached.contains(&at.dest_id)),
            "Retention needs a confirmed baseline publication"
        );
        mark.after_repack_writes()?;
    }
    for at in outlets {
        if mark.publication_needed(at.dest_id)?.is_some() {
            super::heads::verify_latest(&catalog, publisher, at).await?;
        }
    }
    Ok(())
}
