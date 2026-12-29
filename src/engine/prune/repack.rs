//! Prepare checked survivors, publish their baseline and commit retention.

use crate::{
    db::sqlite::{
        CreditedPublication, Destination, OrphanSummary, PackChecks, PackToCheck, RepackLimits,
        RetentionMark, SqliteCatalog,
    },
    engine::{
        destination::{Tip, pin_for_prune},
        pack::repack::{Repack, Repacked, prune::gather},
        publish::{Outlet, Publisher, publish},
        verify::checked_retention_credit,
        write::{Place, Wrote, propose_repack, reconcile_for_retention, write_pack_or_repack},
    },
    storage::{BlobCopy, BlobStore, ObjectFamily, ObjectKey, PackHash, check_pack},
};
use anyhow::{Context, Result, ensure};
use std::sync::{Arc, Mutex};

#[cfg(test)]
mod tests;

pub(super) async fn retire(
    build_mark: impl FnOnce() -> Result<RetentionMark>,
    limits: &RepackLimits,
    publisher: &Publisher<'_>,
    outlets: &[Outlet<'_>],
    checks: Option<&PackChecks>,
    before_write: impl Fn(PackHash) -> Result<()>,
    orphans: &mut OrphanSummary,
) -> Result<u64> {
    let mut mark = build_mark()?;
    mark.select_repack(limits)?;
    if let Some(checks) = checks {
        checks.use_for_retention(&mark)?;
    }
    for outlet in outlets {
        check_copies(&mark, outlet, checks.is_some())
            .await
            .with_context(|| {
                format!(
                    "Checking packs at {}",
                    crate::utils::format::escaped_text(outlet.name)
                )
            })?;
    }
    mark.check_current()?;
    *orphans = mark.check_orphan_survivors()?;
    let replacing = Replacing {
        publisher,
        outlets,
        before_write,
        checks,
    };
    for outlet in outlets {
        replacing.at(&mut mark, outlet).await?;
    }
    baseline(&mut mark, publisher, outlets).await?;
    #[cfg(test)]
    super::fault::check(super::fault::Point::BeforeMark)?;
    if checks.is_some() {
        for outlet in outlets {
            recheck_inventory(&mark, outlet).await?;
        }
    }
    let expired = mark.expired()?;
    mark.commit()?;
    Ok(expired)
}

pub(super) async fn settle(
    publisher: &Publisher<'_>,
    outlets: &[Outlet<'_>],
) -> Result<crate::engine::publish::Troubles> {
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
    for (id, reason) in crate::engine::publish::resume(publisher, outlets).await? {
        troubles.push((id, reason));
    }
    Ok(troubles)
}

pub(super) async fn inventory(inventory: rusqlite::Connection, outlet: &Outlet<'_>) -> Result<()> {
    let inventory = Arc::new(Mutex::new(inventory));
    let writer = inventory.clone();
    outlet
        .store
        .inventory(ObjectFamily::Packs, move |entry| {
            let ObjectKey::Pack(hash, _) = entry.key else {
                anyhow::bail!("Unexpected object in pack inventory");
            };
            let conn = writer
                .lock()
                .map_err(|_| anyhow::anyhow!("Pack inventory stopped"))?;
            RetentionMark::inventory_size(&conn, hash, entry.size)
        })
        .await?;
    inventory
        .lock()
        .map_err(|_| anyhow::anyhow!("Pack inventory stopped"))?
        .execute_batch("COMMIT")?;
    Ok(())
}

async fn check_copies(mark: &RetentionMark, outlet: &Outlet<'_>, whole: bool) -> Result<()> {
    inventory(mark.inventory()?, outlet).await?;
    mark.identify_orphan_objects(outlet.dest_id)?;
    if whole {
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

async fn recheck_inventory(mark: &RetentionMark, outlet: &Outlet<'_>) -> Result<()> {
    async {
        inventory(mark.inventory()?, outlet).await?;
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
    publisher: &'a Publisher<'a>,
    outlets: &'a [Outlet<'a>],
    before_write: F,
    checks: Option<&'a PackChecks>,
}

impl<F: Fn(PackHash) -> Result<()>> Replacing<'_, F> {
    async fn at(&self, mark: &mut RetentionMark, outlet: &Outlet<'_>) -> Result<()> {
        let label = crate::utils::format::escaped_text(outlet.name);
        mark.prepare_needed(outlet.dest_id, &label, self.checks.is_some())?;
        if !mark.needs_repack()? {
            return Ok(());
        }
        mark.generation_room(3)?;
        let mut builder = None;
        let mut after = i64::MIN;
        while mark.needs_repack()? {
            let page = mark.local_sources(outlet.dest_id, after, self.checks.is_some())?;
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
        if let Some(pack) = builder.and_then(Repack::finish) {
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
        mark.prepare_alternatives(outlet.dest_id, self.checks.is_some())?;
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
            let gathered = gather(
                reader.store,
                source,
                self.publisher.scratch,
                &entries,
                builder.take(),
            )
            .await?;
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
        if let Some(checks) = self.checks {
            checks.record(outlet.dest_id, written, spool.digest().len, true)?;
        }
        Ok(())
    }
}

async fn baseline(
    mark: &mut RetentionMark,
    publisher: &Publisher<'_>,
    outlets: &[Outlet<'_>],
) -> Result<()> {
    let catalog = publisher.recorder.lock.read_catalog()?;
    let credits = catalog.credited_publications()?;
    let destinations = catalog.destinations()?;
    let mut needed = Vec::new();
    for outlet in outlets {
        let Some(too_old) = mark.publication_needed(outlet.dest_id)? else {
            continue;
        };
        let credit = credits
            .iter()
            .find(|credit| credit.dest_id == outlet.dest_id);
        let tip = fenced_tip(&catalog, publisher, &destinations, outlet).await?;
        let current = credit
            .zip(tip.as_ref())
            .filter(|(credit, tip)| tip_matches(credit, tip) && !credit.fresh_required);
        if too_old
            || !checked_retention_credit(publisher, outlet, current.map(|(credit, _)| credit))
                .await?
        {
            needed.push(Outlet {
                seen: tip.as_ref().map_or(0, |tip| tip.generation.get()),
                ..*outlet
            });
        }
    }
    if needed.is_empty() {
        return Ok(());
    }
    mark.check_current()?;
    mark.generation_room(3)?;
    for at in &needed {
        let dest = at.dest_id;
        publisher
            .recorder
            .call(move |catalog| catalog.require_fresh_publication(dest))
            .await?;
    }
    let reported = publish(publisher, &needed).await?;
    if let Some((_, err)) = reported.troubles.first() {
        anyhow::bail!("{err}");
    }
    ensure!(
        reported.reached.len() == needed.len(),
        "Retention needs a confirmed baseline publication"
    );
    let credits = catalog.credited_publications()?;
    let destinations = catalog.destinations()?;
    for at in needed {
        let tip = fenced_tip(&catalog, publisher, &destinations, &at).await?;
        ensure!(
            tip.as_ref().is_some_and(|tip| credits
                .iter()
                .any(|credit| credit.dest_id == at.dest_id && tip_matches(credit, tip))),
            "The baseline is no longer the highest catalog at {}",
            crate::utils::format::escaped_text(at.name)
        );
    }
    mark.after_repack_writes()
}

fn tip_matches(credit: &CreditedPublication, tip: &Tip) -> bool {
    credit.generation == tip.generation.get() && credit.head == tip.digest
}

async fn fenced_tip(
    catalog: &SqliteCatalog,
    publisher: &Publisher<'_>,
    destinations: &[Destination],
    outlet: &Outlet<'_>,
) -> Result<Option<Tip>> {
    let dest = destinations
        .iter()
        .find(|dest| dest.id == outlet.dest_id)
        .context("Retention destination disappeared")?;
    let (_, tip) = pin_for_prune(catalog, dest, outlet.store, publisher.key).await?;
    Ok(tip)
}
