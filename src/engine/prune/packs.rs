//! Prove and dispatch retiring pack copies under the backup lock.

use super::{delete, heads::HeadCleanupReport};
use crate::{
    db::sqlite::{
        DeleteIntent, Destination, PackChecks, PackListing, PackRetirements, SqliteCatalog,
    },
    engine::{
        pack::repack::prune::prove_survivor,
        prune::{Context as PruneContext, Outlet},
        scratch::SCRATCH_PREFIX,
    },
    storage::{BlobCopy, ObjectKey},
};
use anyhow::{Context, Result};
use std::{fs::Permissions, os::unix::fs::PermissionsExt};

/// Counts and the first reason at each stage of this marker's pack cleanup.
#[derive(Debug, Default)]
pub(crate) struct PackDeleteReport {
    #[cfg(test)]
    pub dest_id: i64,
    pub deleted: u64,
    pub deleted_bytes: u64,
    pub settled: u64,
    absent_bytes: u64,
    pub kept: u64,
    pub preserved: u64,
    pub kept_reason: Option<String>,
    pub deferred: u64,
    pub deferred_reason: Option<String>,
    /// A fence refused, or a delete or its journal failed, after the proof.
    pub failed: bool,
    pub unbound: delete::Unbound,
    pub intents_given_up: u64,
    pub publication_asked_for: Option<u64>,
}

enum Gate {
    Ready(i64),
    Kept(String),
    Deferred(String),
    Publish(u64),
}

#[derive(Default)]
pub(super) struct Preconditions<'a> {
    pub head: Option<&'a HeadCleanupReport>,
    pub blocked: Option<&'a str>,
    pub headless: bool,
    pub checks: Option<&'a PackChecks>,
    /// Where the listing made here replaces the earlier one.
    pub listing: Option<&'a PackListing>,
}

pub(super) async fn prepare_at<'a>(
    publisher: &'a PruneContext<'a>,
    catalog: &'a SqliteCatalog,
    outlet: &'a Outlet<'a>,
    gate: Preconditions<'_>,
    report: &mut PackDeleteReport,
) -> Result<Option<Prepared<'a>>> {
    if !catalog.pack_cleanup_pending(outlet.dest_id, outlet.ident)? {
        return Ok(None);
    }
    let dest = catalog
        .destinations()?
        .into_iter()
        .find(|dest| dest.id == outlet.dest_id && dest.ident == Some(outlet.ident))
        .context("pack cleanup destination is no longer enrolled")?;
    let directory = tempfile::Builder::new()
        .prefix(SCRATCH_PREFIX)
        .permissions(Permissions::from_mode(0o700))
        .tempdir_in(publisher.scratch.directory())?;
    let file = tempfile::NamedTempFile::new_in(directory.path())?;
    let work = catalog.pack_retirements(file.path(), dest.id)?;
    if let Some(listing) = gate.listing {
        listing.bind_pins(&work)?;
    }
    if let Some(checks) = gate.checks {
        let inventory = rusqlite::Connection::open(file.path())?;
        inventory.execute_batch(
            "PRAGMA journal_mode = OFF; PRAGMA synchronous = OFF;
                                 PRAGMA cache_size = -2048; BEGIN",
        )?;
        super::repack::inventory(inventory, outlet, gate.listing).await?;
        work.exclude_failed_reads(checks, dest.id)?;
    }
    let cleanup = Cleanup {
        listing: gate.listing.cloned(),
        publisher,
        outlet,
        catalog,
        dest,
        work,
        _file: file,
        _directory: directory,
    };
    Ok(cleanup
        .prove(gate.head, gate.blocked, gate.headless, report)
        .await?
        .map(|barrier| Prepared { cleanup, barrier }))
}

pub(super) struct Prepared<'a> {
    cleanup: Cleanup<'a>,
    barrier: i64,
}

impl Prepared<'_> {
    pub(super) async fn dispatch(
        self,
        report: &mut PackDeleteReport,
        history: Option<&super::preflight::history::Gate>,
    ) -> Result<()> {
        self.cleanup.dispatch(self.barrier, report, history).await
    }

    pub(super) fn defer(self, reason: &str, report: &mut PackDeleteReport) -> Result<()> {
        report.deferred = self
            .cleanup
            .work
            .deferred(self.cleanup.outlet.ident, self.cleanup.work.counts(0)?.0)?;
        report.deferred_reason = Some(reason.into());
        Ok(())
    }
}

#[cfg(test)]
pub(crate) async fn remove_retiring_packs(
    publisher: &PruneContext<'_>,
    outlets: &[Outlet<'_>],
    heads: &[HeadCleanupReport],
) -> Result<Vec<PackDeleteReport>> {
    let mut reports = Vec::new();
    for outlet in outlets {
        let mut report = PackDeleteReport {
            dest_id: outlet.dest_id,
            ..Default::default()
        };
        let head = heads.iter().find(|head| head.dest_id == outlet.dest_id);
        let catalog =
            SqliteCatalog::open(&publisher.config_dir.join(format!("{}.db", publisher.name)))?;
        if let Some(prepared) = prepare_at(
            publisher,
            &catalog,
            outlet,
            Preconditions {
                head,
                ..Default::default()
            },
            &mut report,
        )
        .await?
        {
            prepared.dispatch(&mut report, None).await?;
        }
        reports.push(report);
    }
    Ok(reports)
}

struct Cleanup<'a> {
    listing: Option<PackListing>,
    publisher: &'a PruneContext<'a>,
    outlet: &'a Outlet<'a>,
    catalog: &'a SqliteCatalog,
    dest: Destination,
    work: PackRetirements,
    _file: tempfile::NamedTempFile,
    _directory: tempfile::TempDir,
}

impl Cleanup<'_> {
    async fn prove(
        &self,
        head: Option<&HeadCleanupReport>,
        blocked: Option<&str>,
        headless: bool,
        report: &mut PackDeleteReport,
    ) -> Result<Option<i64>> {
        let (total, _) = self.work.counts(0)?;
        let pending = self.catalog.pending_pack_deletes(self.outlet.ident)?;
        if let Some(reason) = blocked {
            report.deferred = self.work.deferred(self.outlet.ident, total)?;
            report.deferred_reason = Some(reason.into());
            return Ok(None);
        }
        let gate = if headless {
            // The head cleanup fenced an empty tip before allowing this
            // stopped first run's packs to go.
            if !head.is_some_and(|head| head.headless(self.outlet))
                || !self.catalog.never_published()?
            {
                anyhow::bail!("pack cleanup needs proof of an empty history and tip");
            }
            Gate::Ready(i64::try_from(self.catalog.catalog_generation()?)?.saturating_add(1))
        } else {
            self.gate(head, total, pending).await?
        };
        match gate {
            Gate::Ready(barrier) => return Ok(Some(barrier)),
            Gate::Kept(reason) => {
                report.intents_given_up = self.recheck_pending(0, Some(&reason))?;
                report.kept = total;
                report.kept_reason = Some(reason);
            }
            Gate::Deferred(reason) => {
                report.deferred = self.work.deferred(self.outlet.ident, total)?;
                report.deferred_reason = Some(reason);
            }
            Gate::Publish(generation) => {
                let reason = "counted survivors or kept seals need newer retained publications";
                let id = self.dest.id;
                self.publisher
                    .recorder
                    .call(move |db| db.advance_prune_barrier(id, generation))
                    .await?;
                report.deferred = self.work.deferred(self.outlet.ident, total)?;
                report.intents_given_up = self.recheck_pending(0, Some(reason))?;
                report.deferred_reason = Some(reason.into());
                report.publication_asked_for = Some(generation);
            }
        }
        Ok(None)
    }

    async fn gate(
        &self,
        head: Option<&HeadCleanupReport>,
        total: u64,
        pending: u64,
    ) -> Result<Gate> {
        let id = self.dest.id;
        let pair = self.catalog.prune_witnesses(id)?;
        let [newer, older] = pair.as_slice() else {
            return Ok(Gate::Kept(
                "two valid retained acknowledgments are required".into(),
            ));
        };
        let Some(head) = head.filter(|at| at.matches(self.outlet, &pair)) else {
            return Ok(Gate::Deferred(
                "head cleanup and publication must finish for this retained pair".into(),
            ));
        };
        head.bind_retirements(&self.work)?;
        let older = older.0;
        if self.dest.heads.floor != Some(*newer) {
            return Ok(Gate::Deferred(
                "the tip does not match the newest retained acknowledgment".into(),
            ));
        }
        if let Err(error) = self.fence().await {
            return Ok(Gate::Deferred(format!("pack deletion fence: {error:#}")));
        }
        let older_gen = i64::try_from(older)?;
        let credit = self.work.credit()?;
        let barrier = credit.min(older_gen);
        let (_, eligible) = self.work.counts(barrier)?;
        if total > self.work.preserved(barrier)? && eligible == 0 {
            return Ok(Gate::Kept(
                "a retained acknowledgment is below the pack retirement generation".into(),
            ));
        }
        if self.catalog.has_pending_publication(id)? {
            return Ok(Gate::Deferred(
                "a publication is pending at this destination".into(),
            ));
        }
        if total != 0 || pending != 0 {
            let (missing, seals) = self.work.seals(id)?;
            let (uncovered, coverage) = self.work.coverage(id)?;
            if uncovered > 0 {
                return Ok(Gate::Kept(
                    "kept versions have live chunks without a counted survivor".into(),
                ));
            }
            if missing > 0 {
                return Ok(Gate::Kept(
                    "a kept version lacks a holding or valid seal".into(),
                ));
            }
            // Both retained catalogs have to seal every kept version and
            // map a counted copy of every live chunk: the older one decides.
            let needed = seals.max(coverage);
            if needed > older_gen {
                return Ok(Gate::Publish(u64::try_from(needed)?));
            }
        }
        if !self.catalog.prune_barrier_met(id)? {
            return Ok(Gate::Deferred("the publication barrier is pending".into()));
        }
        if total != 0 || pending != 0 {
            self.work.plan(id, barrier, older_gen)?;
            if let Some(gate) = self.prove_survivors().await? {
                return Ok(gate);
            }
        }
        // A lost closure object has already asked for a fresh publication.
        if let Err(error) = head.recheck_presence(self.publisher, self.outlet).await {
            return Ok(Gate::Deferred(format!(
                "retained closure presence: {error:#}"
            )));
        }
        Ok(Gate::Ready(barrier))
    }

    async fn prove_survivors(&self) -> Result<Option<Gate>> {
        let mut after = 0;
        loop {
            let page = self.work.sources(after)?;
            if page.is_empty() {
                return Ok(None);
            }
            for pack in page {
                after = pack.id;
                let entries = self.work.entries(pack.id)?;
                let found =
                    prove_survivor(self.outlet.store, &pack, self.publisher.scratch, &entries)
                        .await
                        .unwrap_or_else(BlobCopy::Unread);
                match found {
                    BlobCopy::Blob(()) => {
                        #[cfg(test)]
                        super::fault::check(super::fault::Point::SurvivorRead(self.dest.id))?;
                    }
                    BlobCopy::Gone | BlobCopy::Damaged => {
                        let (hash, id) = (pack.hash, self.dest.id);
                        self.publisher
                            .recorder
                            .call(move |db| db.record_pack_lost(hash, id))
                            .await?;
                        return Ok(Some(Gate::Kept(format!(
                            "counted survivor pack {hash} was lost"
                        ))));
                    }
                    BlobCopy::Unread(error) => {
                        return Ok(Some(Gate::Deferred(format!(
                            "counted survivor pack {} is unreadable: {error:#}",
                            pack.hash
                        ))));
                    }
                }
            }
        }
    }

    async fn fence(&self) -> Result<()> {
        let fenced = delete::fence(
            self.catalog,
            &self.dest,
            self.outlet.store,
            self.publisher.key,
        )
        .await;
        self.publisher.heed(self.dest.id, fenced).map(drop)
    }

    fn recheck_pending(&self, barrier: i64, refusal: Option<&str>) -> Result<u64> {
        let mut after = (String::new(), 0);
        let mut given_up = 0;
        loop {
            let page = self.catalog.delete_intents_name_page(
                self.outlet.ident,
                Some(("pack", &after.0, after.1)),
                1000,
            )?;
            let mut page = page
                .into_iter()
                .take_while(|intent| matches!(intent.key, ObjectKey::Pack(..)));
            let Some(first) = page.next() else { break };
            let mut refused = Vec::<DeleteIntent>::new();
            for intent in std::iter::once(first).chain(page) {
                after = (intent.name.clone(), intent.id);
                if refusal.is_some() || !self.work.accept(&intent, barrier)? {
                    refused.push(intent);
                }
            }
            if !refused.is_empty() {
                given_up += self.catalog.deactivate_pack_deletes(
                    &refused,
                    refusal.unwrap_or(
                        "the stopped delete no longer matches a proved retiring copy and barrier",
                    ),
                )?;
            }
        }
        Ok(given_up)
    }

    async fn dispatch(
        &self,
        barrier: i64,
        report: &mut PackDeleteReport,
        history: Option<&super::preflight::history::Gate>,
    ) -> Result<()> {
        let (total, eligible) = self.work.counts(barrier)?;
        report.kept = total - eligible;
        report.preserved = self.work.preserved(barrier)?;
        if report.kept > report.preserved {
            report.kept_reason =
                Some("a retained acknowledgment is below the pack retirement generation".into());
        }
        if let Some(site) =
            delete::Qualified::new(self.catalog, self.publisher, self.outlet, history)?
        {
            let site = site.for_packs(&self.work);
            let result = self.qualified(&site, barrier, report).await;
            (report.deleted, report.deleted_bytes) = self.work.deleted(self.dest.id)?;
            report.deferred = eligible.saturating_sub(report.deleted);
            report.deleted = report.deleted.saturating_sub(report.settled);
            report.deleted_bytes = report.deleted_bytes.saturating_sub(report.absent_bytes);
            report.failed = result.is_err() || site.troubled();
            result?;
            return self
                .catalog
                .clear_pack_barrier(self.dest.id, self.outlet.ident);
        }
        if let Err(error) = self.journal(barrier, report).await {
            report.failed = true;
            report.deferred = eligible;
            report.deferred_reason = Some(format!("pack delete journaling stopped: {error:#}"));
            return Ok(());
        }
        let sent = delete::resume_packs(
            self.catalog,
            &self.dest,
            self.outlet.store,
            self.publisher.key,
            &self.work,
            self.listing.as_ref(),
        )
        .await;
        let sent = self.publisher.heed(self.dest.id, sent);
        let pending = self.catalog.pending_pack_deletes(self.outlet.ident)?;
        (report.deleted, report.deleted_bytes) = self.work.deleted(self.dest.id)?;
        report.deferred = pending;
        report.failed = sent.is_err();
        report.deferred_reason = sent
            .err()
            .map(|error| format!("pack deletion stopped: {error:#}"));
        #[cfg(test)]
        if !report.failed {
            super::fault::check(super::fault::Point::BeforeBarrierClear)?;
        }
        self.catalog
            .clear_pack_barrier(self.dest.id, self.outlet.ident)?;
        Ok(())
    }

    async fn qualified(
        &self,
        site: &delete::Qualified<'_>,
        barrier: i64,
        report: &mut PackDeleteReport,
    ) -> Result<()> {
        let resumed = site
            .resume("pack", |row| {
                Ok(if self.work.accept(row, barrier)? {
                    delete::Reproof::Ready
                } else if self.work.pinned_intent(row)? {
                    delete::Reproof::Pinned
                } else {
                    self.work.omit_candidate(row)?;
                    delete::Reproof::Refused("retirement or barrier no longer proved")
                })
            })
            .await?;
        report.settled += resumed.absent;
        report.absent_bytes += resumed.absent_bytes;
        let mut after = Vec::new();
        loop {
            let page = self.work.candidates(&after, barrier)?;
            let Some(ObjectKey::Pack(hash, _)) = page.last() else {
                break;
            };
            after = hash.as_bytes().to_vec();
            for key in &page {
                if site.candidate(key, barrier, &mut report.unbound).await?
                    == delete::Candidate::Absent
                {
                    report.absent_bytes +=
                        self.work
                            .settle_absent(self.catalog, &self.dest, key, barrier)?;
                    report.settled += 1;
                }
            }
        }
        Ok(())
    }

    async fn journal(&self, barrier: i64, report: &mut PackDeleteReport) -> Result<()> {
        report.intents_given_up = self.recheck_pending(barrier, None)?;
        let mut after = Vec::new();
        for batch in 0_u64.. {
            let page = self.work.candidates(&after, barrier)?;
            let Some(ObjectKey::Pack(hash, _)) = page.last() else {
                break;
            };
            after = hash.as_bytes().to_vec();
            // Use the same fence window as dispatch. The backup lock holds
            // throughout, and recording intents does not change coverage.
            if batch % 10 == 0 {
                self.fence().await?;
            }
            self.catalog.record_archival_deletes(
                self.dest.id,
                self.outlet.ident,
                &page,
                barrier,
            )?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
