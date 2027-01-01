//! Settle and prune under the command's writer lock.

use super::{
    Retention, Selection, content,
    guard::Window,
    heads, listed, packs,
    preflight::{self, qualified},
    repack, sweep,
};
use crate::{
    db::sqlite::{
        OrphanSummary, PackChecks, PackListing, PackRead, PlannedPrune, RepackLimits, SqliteCatalog,
    },
    engine::{
        lock::CatalogLock,
        prune::{Context as PruneContext, Outlet, Published, Troubles, TurnedAway},
        write::Recorder,
    },
    storage::{BlobStore, ObjectKey, spool::Scratch},
};
use anyhow::{Context, Result, ensure};
use jiff::Timestamp;
use std::{collections::BTreeSet, path::Path, sync::Arc};
use zeroize::Zeroizing;

#[cfg(test)]
tokio::task_local! {
    pub(super) static CLOCK: crate::storage::retention::Clock;
}

pub(crate) struct Request<'a> {
    pub config: &'a Path,
    pub name: &'a str,
    pub admin: Option<&'a Path>,
    pub policy: &'a Retention,
    pub limits: RepackLimits,
    pub deep: bool,
    pub allow_large: Option<u64>,
}

#[derive(Clone, Copy)]
pub(crate) enum Event<'a> {
    Phase(&'a str),
    BeforePackChecks,
    ContentWarning(&'a str),
    PackReads(&'a [PackRead]),
    Plan {
        selection: &'a crate::db::sqlite::SelectionSummary,
        confirm: bool,
    },
    Summary(&'a Summary),
}

#[derive(Clone, Debug, Default, serde::Serialize)]
pub(crate) struct Summary {
    pub versions: u64,
    #[serde(skip)]
    pub selection: Option<crate::db::sqlite::SelectionSummary>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub content: Option<content::Report>,
    pub retention_warning: Option<String>,
    pub orphans: OrphanSummary,
    pub destinations: Vec<DestinationSummary>,
    pub retention_pending: Option<String>,
    pub selection_deferred: bool,
}

#[derive(Clone, Debug, Default, serde::Serialize)]
pub(crate) struct DestinationSummary {
    pub id: i64,
    pub label: String,
    pub heads: u64,
    pub witnesses: u64,
    pub foreign_heads: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sweep_warning: Option<String>,
    pub locked_heads: u64,
    pub catalog: u64,
    pub pinned: u64,
    pub young: u64,
    pub packs: u64,
    pub settled: u64,
    pub given_up: u64,
    pub cancelled: u64,
    pub bytes: u64,
    pub kept_packs: u64,
    pub preserved_packs: u64,
    pub deferred_packs: u64,
    pub locked: Option<String>,
    pub locked_count: usize,
    pub timed: u64,
    pub held: u64,
    pub confirmations: u64,
    pub uncertain: u64,
    pub blockers: u64,
    pub waiting_for_heads: bool,
    pub canary: Option<String>,
    pub earliest_retry: Option<i64>,
    pub delete_samples: Vec<String>,
    pub reasons: Vec<String>,
    #[serde(skip)]
    pub selection_blockers: usize,
    #[serde(skip)]
    pub isolated_targets: usize,
}

impl DestinationSummary {
    fn canary(
        at: &Outlet<'_>,
        gate: &preflight::history::Gate,
        staging: &Path,
        results: &[(i64, Result<preflight::qualified::Outcome>)],
    ) -> Result<Self> {
        use preflight::qualified::{self, Outcome};
        let mut report = Self::at(at);
        match results
            .iter()
            .find(|(id, _)| *id == at.dest_id)
            .map(|(_, result)| result)
        {
            Some(Ok(Outcome::Proved)) => {}
            Some(Ok(Outcome::Wait(until))) => {
                report.canary = Some(qualified::canary_name(staging, at.ident)?);
                report.earliest_retry = Some(Timestamp::try_from(*until)?.as_second());
            }
            Some(Err(error)) => report.reasons.push(format!("Canary failed: {error:#}")),
            None => ensure!(gate.binding(at.dest_id).is_none(), "missing canary result"),
        }
        Ok(report)
    }

    fn at(at: &Outlet<'_>) -> Self {
        Self {
            id: at.dest_id,
            label: at.name.into(),
            ..Default::default()
        }
    }

    fn record_heads(&mut self, head: &heads::HeadCleanupReport) {
        self.reasons.clear();
        self.selection_blockers = usize::from(head.reason.is_some());
        self.isolated_targets = 0;
        self.deferred_names(&head.unbound);
        self.heads += head.removed;
        self.witnesses = head.kept_witnesses;
        self.pinned = 0;
        self.locked_heads = 0;
        self.young = 0;
        self.foreign_heads = head.kept_invalid + head.kept_newer;
        self.sweep_warning = head.sweep_warning();
        self.waiting_for_heads = head.pending_version;
        if head.pending_version
            && let Some(reason) = &head.reason
        {
            self.reasons.push(format!("head cleanup: {reason}"));
        }
    }

    fn record_packs(&mut self, report: packs::PackDeleteReport) {
        self.packs += report.deleted;
        self.settled += report.settled;
        self.given_up += report.intents_given_up;
        self.bytes += report.deleted_bytes;
        self.kept_packs = report.kept;
        self.preserved_packs = report.preserved;
        self.deferred_packs = report.deferred;
        self.deferred_names(&report.unbound);
        self.selection_blockers += usize::from(report.kept_reason.is_some())
            + usize::from(report.deferred_reason.is_some());
        self.reasons.extend(report.kept_reason);
        self.reasons.extend(report.deferred_reason);
    }

    fn deferred_names(&mut self, unbound: &super::delete::Unbound) {
        self.selection_blockers += unbound.blockers;
        self.isolated_targets += unbound.names.len() - unbound.blockers;
        self.reasons.extend(unbound.names.iter().cloned());
        if unbound.names.more() != 0 {
            self.reasons
                .push(format!("{} more names deferred", unbound.names.more()));
        }
    }
}

impl Summary {
    fn report_selection(
        &mut self,
        selection: crate::db::sqlite::SelectionSummary,
        confirm: bool,
        emit: &mut impl FnMut(Event<'_>) -> Result<()>,
    ) -> Result<()> {
        emit(Event::Plan {
            selection: &selection,
            confirm,
        })?;
        self.selection = Some(selection);
        Ok(())
    }

    fn report_refused(&mut self, refused: &[preflight::Refused]) {
        self.destinations
            .extend(refused.iter().map(|at| DestinationSummary {
                id: at.id,
                label: at.label.clone(),
                reasons: vec![format!("nothing deleted there: {}", at.reason)],
                ..Default::default()
            }));
    }

    fn pending(&self) -> bool {
        self.retention_pending.is_some()
            || self.destinations.iter().any(|at| !at.reasons.is_empty())
    }

    fn defer_selection(&mut self) {
        // A confirmation can depend on a timed head, but is not itself
        // a known wait. Holds and failures still have destination reasons.
        if self.destinations.iter().any(|d| d.timed + d.held > 0) {
            self.selection_deferred = true;
        } else {
            self.retention_pending =
                Some("apply the policy in a later invocation after earlier work settles".into());
        }
    }
}

pub(super) fn scratch_directory(config: &Path) -> std::io::Result<tempfile::TempDir> {
    use std::os::unix::fs::PermissionsExt;
    tempfile::Builder::new()
        .prefix(crate::engine::scratch::SCRATCH_PREFIX)
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir_in(config)
}

/// Cancellation has no canary, publication or dispatch. In particular,
/// absence of a dispatched version needs a normal pass with family proof.
pub(crate) async fn abandon(
    request: &Request<'_>,
    lock: Arc<CatalogLock>,
    [dest, attempt]: [i64; 2],
    ask: impl FnOnce() -> Result<Zeroizing<String>>,
    mut emit: impl FnMut(Event<'_>) -> Result<()>,
) -> Result<()> {
    // Making the missing file again needs the words; the rest does not.
    super::super::wkey::restored_writer(&lock.read_catalog()?, &lock, request.name, ask)
        .map(drop)?;
    let mut admitted = Box::pin(preflight::open(
        request.config,
        request.name,
        request.admin,
        lock.clone(),
    ))
    .await?;
    let directory = scratch_directory(request.config)?;
    let clock: crate::storage::retention::Clock = Arc::new(std::time::SystemTime::now);
    let gate = admitted
        .inspect(directory.path(), &clock)
        .await?
        .context("No versioned destination")?;
    let outlets = admitted.outlets()?;
    let at = outlets
        .iter()
        .find(|at| at.dest_id == dest)
        .context("Unknown destination number")?;
    ensure!(gate.binding(dest).is_some(), "{} is not versioned", at.name);
    let catalog = SqliteCatalog::open(admitted.catalog.db_path())?;
    crate::db::sqlite::pack_reads::ingest(catalog.db_path());
    let publisher = PruneContext {
        now: gate.now()?,
        prior: None,
        turned_away: TurnedAway::default(),
        recorder: &Recorder::new(catalog.clone(), lock),
        config_dir: request.config,
        name: request.name,
        key: &admitted.key,
        scratch: &Scratch::ready(directory.path())?,
    };
    let site = super::delete::Qualified::new(&catalog, &publisher, at, Some(&gate))?
        .context("missing binding")?;
    let count = || {
        catalog
            .delete_attempt_rows(at.ident, attempt)
            .map(|v| v.len())
    };
    let before = count()?;
    let result = site
        .abandon(attempt, super::delete::Reproof::Refused("no family proof"))
        .await;
    let mut report = DestinationSummary::at(at);
    report.cancelled = u64::try_from(before - count()?)?;
    let counted = super::delete::count_uncertain(&catalog, at, true);
    report.uncertain = *counted.as_ref().unwrap_or(&0);
    if let Err(error) = &result {
        report.reasons.push(format!("Attempt {attempt}: {error:#}"));
    }
    emit(Event::Summary(&Summary {
        destinations: vec![report],
        ..Default::default()
    }))?;
    result.and(counted.map(drop))
}

pub(crate) async fn run(
    request: &Request<'_>,
    lock: Arc<CatalogLock>,
    ask: impl FnOnce() -> Result<Zeroizing<String>>,
    mut emit: impl FnMut(Event<'_>) -> Result<()>,
) -> Result<()> {
    // A wait reported at one marker must not hide a failed attempt at
    // another. Inspect the final journal while still holding the lock.
    let mut waiting = Vec::new();
    let directory = scratch_directory(request.config)?;
    let result = crate::format1::sign::with_signature_cache(Box::pin(run_locked(
        request,
        &directory,
        lock.clone(),
        ask,
        &mut emit,
        &mut waiting,
    )))
    .await;
    let staging = preflight::staging(request.config, request.name);
    if !matches!(
        preflight::qualified::only_receipts_or_waits(&staging, &waiting),
        Ok(true)
    ) {
        emit(Event::Phase(&format!(
            "Unfinished or unreadable canary attempt: keep {} and retry prune. \
             If it cannot resume, see https://backup.sh/docs/guides/keep-versions/#keep-the-prune-journal.",
            crate::utils::format::escaped_path(&staging)
        )))?;
    }
    result
}

fn authorize(
    request: &Request<'_>,
    catalog: &SqliteCatalog,
    now: Timestamp,
    summary: &mut Summary,
    emit: &mut impl FnMut(Event<'_>) -> Result<()>,
) -> Result<Window> {
    let window = Window::capture(catalog, request.policy, now)?;
    if let Some((warning, approved)) = window.warning(request.policy, now, request.allow_large) {
        emit(Event::Phase(&warning))?;
        summary.retention_warning = Some(warning.clone());
        if !approved {
            emit(Event::Summary(summary))?;
            anyhow::bail!("{warning}");
        }
    }
    Ok(window)
}

/// The request without its policy when a destination was refused: a policy
/// needs every destination. What earlier prunes and publications left can
/// still go where nothing stands in the way.
fn without_policy<'a>(
    request: &Request<'a>,
    admitted: &preflight::Admitted,
    policy: &'a Retention,
    now: Timestamp,
) -> Option<Request<'a>> {
    let waits = !admitted.refused.is_empty() && Selection::new(request.policy, now).active();
    waits.then_some(Request { policy, ..*request })
}

async fn run_locked(
    request: &Request<'_>,
    directory: &tempfile::TempDir,
    lock: Arc<CatalogLock>,
    ask: impl FnOnce() -> Result<Zeroizing<String>>,
    mut emit: impl FnMut(Event<'_>) -> Result<()>,
    waiting: &mut Vec<[u8; 16]>,
) -> Result<()> {
    let clock: crate::storage::retention::Clock = Arc::new(std::time::SystemTime::now);
    #[cfg(test)]
    let clock = CLOCK.try_with(Clone::clone).unwrap_or(clock);
    let now = Timestamp::try_from(clock())?;
    let mut summary = Summary {
        content: Some(content::Report::new(request.deep)),
        ..Default::default()
    };
    let window = authorize(request, &lock.read_catalog()?, now, &mut summary, &mut emit)?;
    let prior = super::PriorReader::with_writer(&lock, request.name, ask)?;
    emit(Event::Phase("Checking prune destinations"))?;
    let opened = preflight::open(request.config, request.name, request.admin, lock.clone());
    let mut admitted = Box::pin(opened).await?;
    let scratch = Scratch::ready(directory.path())?;
    let inspected = admitted.inspect(directory.path(), &clock).await?;
    let key = admitted.key.clone();
    let publisher = PruneContext {
        now,
        prior: Some(&prior),
        turned_away: TurnedAway::default(),
        recorder: &Recorder::new(admitted.catalog.clone(), lock.clone()),
        config_dir: request.config,
        name: request.name,
        key: &key,
        scratch: &scratch,
    };
    let mut prepared_mark = None;
    admitted.note_versioned(&lock);
    // Even an otherwise clean prune must discover a pack that has come back
    // before treating a recorded loss as accepted for this invocation.
    probe_returned(&mut admitted, &publisher).await?;
    // The full-read mark can waive a gap only after it sees the answer
    // twice. Do not wait for post-mark publication to supply that proof.
    if admitted.refused.is_empty()
        && admitted.catalog.any_prune_loss()?
        && (Selection::new(request.policy, now).active() || admitted.catalog.retiring_packs()?)
    {
        Box::pin(publish_loss_witnesses(&mut admitted, &publisher)).await?;
    }
    let postponed = Retention::default();
    let limited = without_policy(request, &admitted, &postponed, now);
    let request = limited.as_ref().unwrap_or(request);
    let clean = already_clean(
        request,
        &admitted,
        &publisher,
        now,
        window.expired,
        &mut prepared_mark,
    )
    .await?;
    describe_buckets(&admitted, inspected.as_ref(), clean.is_some(), &mut emit)?;
    if let Some(clean) = clean {
        return report_clean(&admitted, &mut summary, clean, &mut emit);
    }
    emit(Event::BeforePackChecks)?;
    let (_check_file, checks) = pack_checks(request, directory.path())?;
    let listing = PackListing::new(&admitted.catalog, directory.path())?;
    let work = ContentPreflight {
        request,
        publisher: &publisher,
        admitted: &admitted,
        directory: directory.path(),
        now,
        checks: checks.as_ref(),
        listing: &listing,
    };
    prove_content(work, &mut prepared_mark, &mut summary, &mut emit).await?;
    let Deletion::Ready(history) = check_canaries(
        &admitted,
        (inspected, &clock),
        (request, directory.path()),
        now,
        &mut summary,
        waiting,
        &mut emit,
    )
    .await?
    else {
        return preflight::refusal(&admitted.refused).map_or(Ok(()), Err);
    };
    note_create_proofs(&admitted, &lock)?;
    if limited.is_some() {
        summary.retention_pending = Some("a destination was refused; retention not applied".into());
    }
    // Read dates are advisory. Leave their journal and the catalog alone
    // until prune has passed the deletion preflight.
    admitted.recheck().await?;
    apply_checked(work, summary, prepared_mark, history.as_ref(), &mut emit).await
}

async fn apply_checked(
    work: ContentPreflight<'_>,
    mut summary: Summary,
    prepared_mark: Option<PreparedMark>,
    history: Option<&preflight::history::Gate>,
    emit: &mut impl FnMut(Event<'_>) -> Result<()>,
) -> Result<()> {
    let ContentPreflight {
        admitted,
        publisher,
        listing,
        checks,
        request,
        now,
        ..
    } = work;
    let catalog = admitted.open_for_prune()?;
    let recorder = Recorder::new(catalog.clone(), publisher.recorder.lock.clone());
    let publisher = PruneContext {
        recorder: &recorder,
        key: &admitted.key,
        turned_away: TurnedAway::at_the_start(&admitted.refused),
        ..*publisher
    };
    let outlets = admitted.outlets()?;
    Box::pin(admitted.withdraw_given_up(&catalog)).await?;
    let mut prune = Prune::new(&publisher, &outlets, &catalog, listing);
    summary.destinations = std::mem::take(&mut prune.summary.destinations);
    prune.summary = summary;
    prune.checks = checks;
    prune.refused = &admitted.refused;
    // What was removed before a later step failed is still told.
    let done = Box::pin(prune.execute(request, now, emit, prepared_mark, history)).await;
    prune.finish(history, done, emit)
}

/// The work database of the pack checks, for a deep prune, in a file that is
/// there as long as it is held.
fn pack_checks(
    request: &Request<'_>,
    directory: &Path,
) -> Result<(tempfile::NamedTempFile, Option<PackChecks>)> {
    let file = tempfile::NamedTempFile::new_in(directory)?;
    let checks = request
        .deep
        .then(|| PackChecks::open(file.path()))
        .transpose()?;
    Ok((file, checks))
}

/// A canary is created under the same condition as a probe: the publications
/// of this prune need none where it was not locked.
fn note_create_proofs(admitted: &preflight::Admitted, lock: &CatalogLock) -> Result<()> {
    for at in admitted.outlets()? {
        if !matches!(at.store, crate::storage::Store::S3(s3) if s3.canary_lock().is_some()) {
            at.store.note_create_proof(&lock.create_proofs);
        }
    }
    Ok(())
}

fn report_clean(
    admitted: &preflight::Admitted,
    summary: &mut Summary,
    clean: Summary,
    emit: &mut impl FnMut(Event<'_>) -> Result<()>,
) -> Result<()> {
    crate::db::sqlite::pack_reads::ingest(admitted.catalog.db_path());
    summary.report_selection(admitted.catalog.retained_selection()?, false, emit)?;
    summary.destinations = clean.destinations;
    report_zero_reads(admitted, summary, emit)?;
    emit(Event::Summary(summary))
}

async fn publish_loss_witnesses(
    admitted: &mut preflight::Admitted,
    publisher: &PruneContext<'_>,
) -> Result<()> {
    let catalog = SqliteCatalog::open(admitted.catalog.db_path())?;
    // A newly added destination has no retirement barrier. Its first
    // acknowledgment alone cannot witness consent, nor can an adopted head.
    for at in admitted.outlets()? {
        let pair = catalog.prune_witnesses(at.dest_id)?;
        let mut acknowledged = 0;
        for (generation, hash) in pair {
            if catalog.prune_acknowledged(at.dest_id, generation, hash)? {
                acknowledged += 1;
            }
        }
        if acknowledged < 2 {
            catalog.advance_prune_barrier(at.dest_id, 1)?;
        }
    }
    let recorder = Recorder::new(catalog, publisher.recorder.lock.clone());
    let publication = PruneContext {
        recorder: &recorder,
        turned_away: TurnedAway::default(),
        ..*publisher
    };
    let mut budget = 2;
    let outcome = publish_barriers(&publication, &admitted.outlets()?, &mut budget).await?;
    admitted.refuse(outcome.troubles)?;
    if !outcome.reached.is_empty() {
        admitted.refresh_after_publication().await?;
    }
    Ok(())
}

async fn probe_returned(
    admitted: &mut preflight::Admitted,
    publisher: &PruneContext<'_>,
) -> Result<()> {
    if admitted.catalog.any_prune_loss()? {
        let catalog = SqliteCatalog::open(admitted.catalog.db_path())?;
        let refused: Vec<i64> = admitted.refused.iter().map(|at| at.id).collect();
        let lock = publisher.recorder.lock.clone();
        if crate::engine::write::probe_losses(&catalog, lock, &refused).await? {
            // A rediscovered copy can complete a version again: seal it
            // before the publication that credits it.
            let ids = catalog
                .destinations()?
                .iter()
                .map(|d| d.id)
                .filter(|id| !refused.contains(id))
                .collect::<Vec<_>>();
            catalog.hold_complete_versions(&ids)?;
            let publication = PruneContext {
                recorder: &Recorder::new(catalog.clone(), publisher.recorder.lock.clone()),
                turned_away: TurnedAway::at_the_start(&admitted.refused),
                ..*publisher
            }
            .publish(false)
            .await?;
            // Without a confirmed publication of these copies nothing goes
            // at that destination, and no policy applies anywhere.
            admitted.refuse(publication.troubles)?;
            admitted.refresh_after_publication().await?;
        }
    }
    Ok(())
}

fn report_plan(
    request: &Request<'_>,
    catalog: &SqliteCatalog,
    directory: &Path,
    now: Timestamp,
    prepared: &mut Option<PreparedMark>,
    summary: &mut Summary,
    emit: &mut impl FnMut(Event<'_>) -> Result<()>,
) -> Result<()> {
    let plan = if Selection::new(request.policy, now).active() {
        if prepared.is_none() {
            *prepared = Some(PreparedMark::new(
                catalog,
                directory,
                request.policy,
                &request.limits,
                now,
            )?);
        }
        prepared
            .as_ref()
            .context("Missing retention plan")?
            .plan
            .selection_summary()?
    } else {
        catalog.retained_selection()?
    };
    summary.report_selection(plan, true, emit)
}

enum Deletion {
    Ready(Option<preflight::history::Gate>),
    Waiting,
}

async fn check_canaries(
    admitted: &preflight::Admitted,
    history: (
        Option<preflight::history::Gate>,
        &crate::storage::retention::Clock,
    ),
    place: (&Request<'_>, &Path),
    now: Timestamp,
    summary: &mut Summary,
    waiting: &mut Vec<[u8; 16]>,
    emit: &mut impl FnMut(Event<'_>) -> Result<()>,
) -> Result<Deletion> {
    let (request, directory) = place;
    admitted
        .prove_unversioned(request.config, request.name)
        .await?;
    let (Some(initial), clock) = history else {
        return Ok(Deletion::Ready(None));
    };
    let staging = preflight::staging(request.config, request.name);
    let (gate, results) = qualified::prove(admitted, &staging, directory, clock).await?;
    let outlets = admitted.outlets()?;
    for at in &outlets {
        ensure!(
            gate.binding(at.dest_id) == initial.binding(at.dest_id),
            "Bucket settings changed at {}",
            at.name
        );
        let report = DestinationSummary::canary(at, &gate, &staging, &results)?;
        if report.canary.is_some() {
            waiting.push(at.ident);
        }
        summary.destinations.push(report);
    }
    if summary.pending() || summary.destinations.iter().any(|d| d.canary.is_some()) {
        for (at, report) in outlets.iter().zip(&mut summary.destinations) {
            if let crate::storage::Store::S3(s3) = at.store
                && let Some(reason) = s3.canary_lock()
            {
                report.reasons.push(reason.to_owned());
            }
        }
        let counted = count_all(&admitted.catalog, &outlets, Some(&gate), summary);
        summary.report_refused(&admitted.refused);
        summary.selection_deferred = Selection::new(request.policy, now).active();
        emit(Event::Summary(summary))?;
        ensure!(!summary.pending(), "Cannot prove deletion.");
        return counted.map(|()| Deletion::Waiting);
    }
    for at in &outlets {
        gate.recheck(at, directory).await?;
    }
    Ok(Deletion::Ready(Some(gate)))
}

#[derive(Clone, Copy)]
struct ContentPreflight<'a> {
    publisher: &'a PruneContext<'a>,
    request: &'a Request<'a>,
    admitted: &'a preflight::Admitted,
    directory: &'a Path,
    now: Timestamp,
    checks: Option<&'a PackChecks>,
    listing: &'a PackListing,
}

async fn prove_content(
    work: ContentPreflight<'_>,
    prepared_mark: &mut Option<PreparedMark>,
    summary: &mut Summary,
    emit: &mut impl FnMut(Event<'_>) -> Result<()>,
) -> Result<()> {
    let ContentPreflight {
        request,
        admitted,
        publisher,
        directory,
        now,
        checks,
        listing,
    } = work;
    let resuming = admitted.catalog.retiring_packs()?;
    let content = summary
        .content
        .as_mut()
        .context("Missing prune content report")?;
    content.resumed_pack_work = resuming;
    if let Some(checks) = checks {
        if prepared_mark.is_none() && Selection::new(request.policy, now).active() {
            *prepared_mark = Some(PreparedMark::new(
                &admitted.catalog,
                directory,
                request.policy,
                &request.limits,
                now,
            )?);
        }
        let mut resumed = if resuming {
            Some(PreparedMark::new(
                &admitted.catalog,
                directory,
                &Retention::default(),
                &RepackLimits::default(),
                now,
            )?)
        } else {
            None
        };
        let proof = resumed.as_mut().or(prepared_mark.as_mut());
        if let Some(proof) = proof {
            let outlets = admitted.outlets()?;
            let result = async {
                if resuming
                    || proof
                        .needs_pack_proof(&outlets, listing, &mut summary.orphans)
                        .await?
                {
                    heads::witness_losses(&admitted.catalog, publisher, &outlets, &proof.plan)
                        .await?;
                    content::prove(&proof.plan, checks, &outlets, resuming, content, emit).await?;
                    proof.verified = true;
                }
                Ok::<_, anyhow::Error>(())
            }
            .await;
            if let Err(error) = result {
                summary.retention_pending = Some(format!("{error:#}"));
                emit(Event::Summary(summary))?;
                return Err(error);
            }
        }
    }
    if content.planned_reads.is_empty() {
        report_zero_reads(admitted, summary, emit)?;
    }
    report_plan(
        request,
        &admitted.catalog,
        directory,
        now,
        prepared_mark,
        summary,
        emit,
    )
}

fn report_zero_reads(
    admitted: &preflight::Admitted,
    summary: &mut Summary,
    emit: &mut impl FnMut(Event<'_>) -> Result<()>,
) -> Result<()> {
    let content = summary
        .content
        .as_mut()
        .context("Missing prune content report")?;
    content.planned_reads = admitted
        .outlets()?
        .iter()
        .map(|at| PackRead {
            id: at.dest_id,
            label: at.name.into(),
            packs: 0,
            bytes: 0,
        })
        .collect();
    emit(Event::PackReads(&content.planned_reads))
}

/// Count from the final journal, also when cleanup stopped before reporting.
/// The caller tells its summary and its own error before one of the count.
fn count_all(
    catalog: &SqliteCatalog,
    outlets: &[Outlet<'_>],
    history: Option<&preflight::history::Gate>,
    summary: &mut Summary,
) -> Result<()> {
    for (at, report) in outlets.iter().zip(&mut summary.destinations) {
        let versioned = history.is_some_and(|gate| gate.binding(at.dest_id).is_some());
        report.uncertain = super::delete::count_uncertain(catalog, at, versioned)?;
    }
    Ok(())
}

fn describe_buckets(
    admitted: &preflight::Admitted,
    history: Option<&preflight::history::Gate>,
    clean: bool,
    emit: &mut impl FnMut(Event<'_>) -> Result<()>,
) -> Result<()> {
    let outcome = if clean {
        " Nothing to reclaim; deletion not tested."
    } else {
        ""
    };
    for at in admitted.outlets()? {
        if let crate::storage::Store::S3(s3) = at.store {
            let bucket = if s3.prunes_r2() {
                "R2: deletes are final; bucket rules not read."
            } else if history.and_then(|g| g.binding(at.dest_id)).is_some() {
                "S3: versioning enabled; deletes by version ID only."
            } else {
                "S3: versioning never set; MFA Delete absent; Object Lock off."
            };
            emit(Event::Phase(&format!("{}: {bucket}{outcome}", at.name)))?;
        }
    }
    Ok(())
}

pub(super) struct PreparedMark {
    file: tempfile::NamedTempFile,
    plan: PlannedPrune,
    verified: bool,
}

impl PreparedMark {
    fn new(
        catalog: &SqliteCatalog,
        directory: &Path,
        policy: &Retention,
        limits: &RepackLimits,
        now: Timestamp,
    ) -> Result<Self> {
        let mut selection = Selection::new(policy, now);
        let active = selection.active();
        let file = tempfile::NamedTempFile::new_in(directory)?;
        let plan = catalog.plan_prune(file.path(), limits, |id, time, latest| {
            if active {
                selection.keep_version(id, time, latest)
            } else {
                Ok(true)
            }
        })?;
        Ok(Self {
            file,
            plan,
            verified: false,
        })
    }

    async fn needs_pack_proof(
        &self,
        outlets: &[Outlet<'_>],
        listing: &PackListing,
        orphans: &mut OrphanSummary,
    ) -> Result<bool> {
        if self.plan.changes_history()? {
            return Ok(true);
        }
        if self.plan.orphan_candidates()? == 0 {
            return Ok(false);
        }
        for at in outlets {
            repack::inventory(self.plan.inventory(self.file.path())?, at, Some(listing))
                .await
                .with_context(|| {
                    format!(
                        "Checking packs at {}",
                        crate::utils::format::escaped_text(at.name)
                    )
                })?;
            self.plan.identify_orphan_objects(at.dest_id)?;
        }
        *orphans = self.plan.orphan_summary()?;
        self.plan.retires_orphans()
    }
}

async fn already_clean(
    request: &Request<'_>,
    admitted: &preflight::Admitted,
    publisher: &PruneContext<'_>,
    now: Timestamp,
    expired: u64,
    prepared_mark: &mut Option<PreparedMark>,
) -> Result<Option<Summary>> {
    if !admitted.refused.is_empty()
        || !preflight::qualified::only_receipts(&preflight::staging(request.config, request.name))?
    {
        return Ok(None);
    }
    let outlets = admitted.outlets()?;
    for at in &outlets {
        if admitted.catalog.prune_work_pending(at.dest_id, at.ident)? {
            return Ok(None);
        }
    }
    if expired > 0 {
        return Ok(None);
    }
    let active = Selection::new(request.policy, now).active();
    let mut summary = Summary::default();
    for outlet in &outlets {
        let mut report = sweep::CatalogSweepReport::default();
        let witnesses = match sweep::already_clean(publisher, outlet, &mut report).await {
            Ok(Some(n)) => n,
            Err(error) if super::line::dispute(&error) => return Err(error),
            _ => return Ok(None),
        };
        summary.destinations.push(DestinationSummary {
            witnesses,
            pinned: report.kept,
            young: report.deferred_young,
            ..DestinationSummary::at(outlet)
        });
    }
    if active {
        #[cfg(test)]
        super::fault::check(super::fault::Point::Preview)?;
        let prepared = PreparedMark::new(
            &admitted.catalog,
            publisher.scratch.directory(),
            request.policy,
            &request.limits,
            now,
        )?;
        if prepared.plan.has_work() {
            #[cfg(test)]
            super::fault::check(super::fault::Point::AfterPlan)?;
            *prepared_mark = Some(prepared);
            return Ok(None);
        }
    }
    Ok(Some(summary))
}

pub(super) struct Prune<'a> {
    publisher: &'a PruneContext<'a>,
    outlets: &'a [Outlet<'a>],
    r2: BTreeSet<i64>,
    catalog: &'a SqliteCatalog,
    pub(super) summary: Summary,
    checks: Option<&'a PackChecks>,
    listing: &'a PackListing,
    refused: &'a [preflight::Refused],
}

impl<'a> Prune<'a> {
    pub(super) fn new(
        publisher: &'a PruneContext<'a>,
        outlets: &'a [Outlet<'a>],
        catalog: &'a SqliteCatalog,
        listing: &'a PackListing,
    ) -> Self {
        Self {
            publisher,
            outlets,
            r2: outlets
                .iter()
                .filter(|at| matches!(at.store, crate::storage::Store::S3(s3) if s3.prunes_r2()))
                .map(|at| at.dest_id)
                .collect(),
            catalog,
            checks: None,
            listing,
            refused: &[],
            summary: Summary {
                destinations: outlets.iter().map(DestinationSummary::at).collect(),
                ..Default::default()
            },
        }
    }

    fn finish(
        &mut self,
        history: Option<&preflight::history::Gate>,
        done: Result<()>,
        emit: &mut impl FnMut(Event<'_>) -> Result<()>,
    ) -> Result<()> {
        for (at, report) in self.outlets.iter().zip(&mut self.summary.destinations) {
            if let crate::storage::Store::S3(s3) = at.store {
                report.locked = s3.locked_summary();
                report.locked_count = s3.locked_count();
            }
            report.deferred_names(&super::delete::target_issues(self.catalog, at)?);
        }
        let counted = count_all(self.catalog, self.outlets, history, &mut self.summary);
        self.summary.report_refused(self.refused);
        emit(Event::Summary(&self.summary))?;
        done?;
        if let Some(error) = preflight::refusal(self.refused) {
            return Err(error);
        }
        anyhow::ensure!(!self.summary.pending(), "Prune has work pending.");
        counted
    }

    fn earlier_work(&self, history: Option<&preflight::history::Gate>) -> Result<(bool, bool)> {
        let mut old_work = false;
        let mut may_continue = true;
        let retiring = self.catalog.retiring_packs()?;
        for at in self.outlets {
            let archival = self.catalog.archival_pending(at.ident)?;
            let versioned = history.is_some_and(|gate| gate.binding(at.dest_id).is_some());
            if history.is_some() && self.catalog.prune_input_pending(at.dest_id)? {
                may_continue = false;
            }
            // A barrier alone may be a copy loss. The new mark can raise
            // it further; no old delete needs settlement in that case.
            if archival || (retiring && self.catalog.pack_cleanup_pending(at.dest_id, at.ident)?) {
                old_work = true;
                may_continue &= self.r2.contains(&at.dest_id)
                    || (versioned && self.catalog.only_dated_waits(at.dest_id, at.ident)?);
            }
        }
        Ok((old_work, may_continue))
    }

    pub(super) async fn execute(
        &mut self,
        request: &Request<'_>,
        now: Timestamp,
        emit: &mut impl FnMut(Event<'_>) -> Result<()>,
        prepared_mark: Option<PreparedMark>,
        history: Option<&preflight::history::Gate>,
    ) -> Result<()> {
        self.summary
            .content
            .get_or_insert_with(|| content::Report::new(request.deep));
        emit(Event::Phase("Settling stopped writes and publications"))?;
        let mut stopped = Troubles::new();
        let mut proved = Vec::new();
        for at in self.outlets {
            if let crate::storage::Store::S3(s3) = at.store
                && let Some(reason) = s3.canary_lock()
            {
                stopped.push((at.dest_id, reason.to_owned()));
            } else {
                proved.push(*at);
            }
        }
        let (old_work, may_continue) = self.earlier_work(history)?;
        self.publisher.turned_away.add_all(&stopped);
        stopped.extend(repack::settle(self.publisher, &proved).await?);
        let active = Selection::new(request.policy, now).active();
        if active && !stopped.is_empty() {
            self.summary.retention_pending = Some(if proved.len() == self.outlets.len() {
                "a destination with stopped work must settle before applying the policy".into()
            } else {
                "a locked R2 canary prevented proof of deletion; retention not applied".into()
            });
        }
        if old_work {
            emit(Event::Phase("Settling earlier prune work"))?;
            if let Some(checks) = self.checks
                && self.catalog.retiring_packs()?
            {
                self.recheck_resumed_content(checks, now).await?;
            }
            self.cleanup(&stopped, history).await?;
            if !active || !stopped.is_empty() {
                return Ok(());
            }
            if !self.can_select(may_continue)? {
                self.summary.defer_selection();
                return Ok(());
            }
        }
        if active && stopped.is_empty() {
            emit(Event::Phase("Checking and applying the retention policy"))?;
            #[cfg(test)]
            super::fault::check(super::fault::Point::BeforeSelection)?;
            if let Err(error) = self.recheck_selection(history).await {
                self.summary.retention_pending = Some(format!("{error:#}"));
                return Ok(());
            }
            if let Err(error) = Box::pin(self.retire(request, now, prepared_mark, emit)).await {
                self.summary.retention_pending = Some(format!("{error:#}"));
                // The others still clean up what earlier work left, unless
                // this invocation has done so already. What stops everything at
                // one destination is found there again by the cleanup.
                let stops_here = error.is::<super::line::StopsHere>();
                match error.downcast::<repack::BaselineRefused>() {
                    Ok(refused) if !old_work => stopped.extend(refused.0),
                    Err(_) if stops_here && !old_work => {}
                    _ => return Ok(()),
                }
            } else {
                #[cfg(test)]
                super::fault::check(super::fault::Point::AfterMark)?;
            }
        }
        emit(Event::Phase(
            "Publishing retention barriers and reclaiming objects",
        ))?;
        self.cleanup(&stopped, history).await?;
        Ok(())
    }

    async fn recheck_resumed_content(&mut self, checks: &PackChecks, now: Timestamp) -> Result<()> {
        let report = self
            .summary
            .content
            .as_mut()
            .context("Missing prune content report")?;
        report.kept_content_verified = false;
        let plan = PreparedMark::new(
            self.catalog,
            self.publisher.scratch.directory(),
            &Retention::default(),
            &RepackLimits::default(),
            now,
        )?;
        heads::witness_losses(self.catalog, self.publisher, self.outlets, &plan.plan).await?;
        checks.use_for_resume(&plan.plan)?;
        for at in self.outlets {
            repack::inventory(
                plan.plan.inventory(plan.file.path())?,
                at,
                Some(self.listing),
            )
            .await
            .with_context(|| {
                format!(
                    "Checking packs at {}",
                    crate::utils::format::escaped_text(at.name)
                )
            })?;
            plan.plan.retain_listed_checks(at.dest_id)?;
            content::missing(&plan.plan, Some(at), "")?;
        }
        report.kept_content_verified = true;
        Ok(())
    }

    async fn recheck_selection(&self, history: Option<&preflight::history::Gate>) -> Result<()> {
        for at in self.outlets {
            if let crate::storage::Store::S3(s3) = at.store {
                let dest = heads::fence_at(self.catalog, self.publisher, at).await?;
                if let Some(gate) = history
                    && gate.binding(at.dest_id).is_some()
                {
                    gate.recheck(at, self.publisher.scratch.directory()).await?;
                } else {
                    s3.check_prune_bucket(dest.retention).await?;
                }
            }
        }
        if let Some(gate) = history {
            let staging = preflight::staging(self.publisher.config_dir, self.publisher.name);
            preflight::qualified::recheck_receipts(&staging, self.outlets, gate)?;
        }
        Ok(())
    }

    fn can_select(&self, may_continue: bool) -> Result<bool> {
        if self.summary.retention_pending.is_some()
            || !super::delete::pending_matches_locks(self.catalog, self.outlets)?
        {
            return Ok(false);
        }
        let mut pinned = false;
        for (at, summary) in self.outlets.iter().zip(&self.summary.destinations) {
            if summary.selection_blockers != 0 || summary.blockers != 0 || summary.uncertain != 0 {
                return Ok(false);
            }
            pinned |= summary.isolated_targets > 0
                || summary.preserved_packs > 0
                || summary.waiting_for_heads
                || !super::delete::target_issues(self.catalog, at)?
                    .names
                    .is_empty();
            if !self.r2.contains(&at.dest_id)
                && self.catalog.prune_work_pending(at.dest_id, at.ident)?
            {
                // These exact remaining retirements passed this call's
                // proof and must stay, even if absent at the destination.
                // No unanswered send or pending publication is exempt.
                if self.catalog.prune_input_pending(at.dest_id)?
                    || !self.catalog.prune_barrier_met(at.dest_id)?
                    || self.catalog.retiring_count(at.dest_id)?
                        != summary.preserved_packs + summary.deferred_packs
                {
                    return Ok(false);
                }
            }
        }
        Ok(may_continue || pinned)
    }

    fn has_pack_work(&self) -> Result<bool> {
        self.outlets.iter().try_fold(false, |pending, at| {
            Ok(pending || self.catalog.pack_cleanup_pending(at.dest_id, at.ident)?)
        })
    }

    fn current_mark(
        &self,
        request: &Request<'_>,
        now: Timestamp,
        prepared_mark: Option<PreparedMark>,
    ) -> Result<PreparedMark> {
        if let Some(prepared) = prepared_mark {
            if prepared.plan.unchanged()? {
                return Ok(prepared);
            }
            #[cfg(test)]
            super::fault::check(super::fault::Point::MarkRebuilt)?;
        }
        let window = Window::capture(self.catalog, request.policy, now)?;
        if let Some((warning, false)) = window.warning(request.policy, now, request.allow_large) {
            anyhow::bail!("{warning}");
        }
        PreparedMark::new(
            self.catalog,
            self.publisher.scratch.directory(),
            request.policy,
            &request.limits,
            now,
        )
    }

    async fn retire(
        &mut self,
        request: &Request<'_>,
        now: Timestamp,
        prepared_mark: Option<PreparedMark>,
        emit: &mut impl FnMut(Event<'_>) -> Result<()>,
    ) -> Result<()> {
        let prepared = self.current_mark(request, now, prepared_mark)?;
        let mut selection = prepared.plan.selection_summary()?;
        if let Some(initial) = &self.summary.selection {
            // Show the pending bytes from before this invocation's settlement.
            for site in &mut selection.destinations {
                if let Some(before) = initial
                    .destinations
                    .iter()
                    .find(|before| before.id == site.id)
                {
                    site.pending_cleanup_bytes = before.pending_cleanup_bytes;
                }
            }
        }
        let work = prepared.plan.has_work();
        if work {
            heads::witness_losses(self.catalog, self.publisher, self.outlets, &prepared.plan)
                .await?;
        }
        if work
            && let Some(checks) = self.checks
            && !prepared.verified
        {
            if !prepared
                .needs_pack_proof(self.outlets, self.listing, &mut self.summary.orphans)
                .await?
            {
                return Ok(());
            }
            // The canaries have already run. A new counted candidate needs
            // another invocation's read-only preflight before it can count.
            self.summary
                .content
                .as_mut()
                .context("Missing prune content report")?
                .kept_content_verified = false;
            checks.use_for_selection(&prepared.plan)?;
            content::missing(&prepared.plan, None, "")?;
        }
        if self.summary.selection.as_ref() != Some(&selection) {
            self.summary.report_selection(selection, work, emit)?;
        }
        if !work {
            return Ok(());
        }
        let content = self
            .summary
            .content
            .as_mut()
            .context("Missing prune content report")?;
        content.kept_content_verified = false;
        self.summary.versions = Box::pin(repack::retire(
            || {
                self.catalog
                    .resume_retention_mark(prepared.file.path(), &prepared.plan)?
                    .context("Catalog changed before retention")
            },
            &request.limits,
            self.publisher,
            self.outlets,
            repack::Evidence {
                checks: self.checks,
                listing: Some(self.listing),
            },
            |_| Ok(()),
            &mut self.summary.orphans,
        ))
        .await?;
        for issue in &self.summary.orphans.conflicts {
            emit(Event::ContentWarning(issue))?;
            if content.issues.len() < 100 {
                content.issues.push(issue.clone());
            } else {
                content.more_issues += 1;
            }
        }
        content.more_issues += self.summary.orphans.more;
        content.kept_content_verified = self.checks.is_some();
        Ok(())
    }

    async fn cleanup(
        &mut self,
        stopped: &Troubles,
        history: Option<&preflight::history::Gate>,
    ) -> Result<()> {
        #[cfg(test)]
        super::fault::check(super::fault::Point::BeforeCleanup)?;
        // Settling a previous mark may itself publish a newer pair. A new
        // mark needs two acknowledgments of its own, never the old proof.
        let mut remaining_publications = 2;
        // Before the first publication, which contacts every other one.
        self.publisher.turned_away.add_all(stopped);
        for _ in 0..=2 {
            let published =
                publish_barriers(self.publisher, self.outlets, &mut remaining_publications).await?;
            let retry = self
                .clean_once(stopped, &published.troubles, history)
                .await?;
            if !retry || remaining_publications == 0 {
                break;
            }
        }
        Ok(())
    }

    async fn check_heads(
        &self,
        gate: &preflight::history::Gate,
        failures: &mut Troubles,
    ) -> Result<()> {
        for at in self.outlets {
            if gate.binding(at.dest_id).is_some() {
                self.catalog.reconcile_key_only_deletes(at.ident)?;
            }
            if let Err(error) = gate.recheck(at, self.publisher.scratch.directory()).await {
                if gate.binding(at.dest_id).is_some() {
                    super::delete::withhold(self.catalog, at, "head", &format!("{error:#}"))?;
                }
                failures.push((at.dest_id, format!("{error:#}")));
            }
        }
        Ok(())
    }

    /// Nothing archival goes where a kept version lacks a listed copy. Those
    /// destinations keep their objects, and no pack goes anywhere.
    async fn check_listings(
        &self,
        history: Option<&preflight::history::Gate>,
        failures: &mut Troubles,
    ) -> Result<()> {
        for at in self.outlets {
            if failures.iter().any(|(id, _)| *id == at.dest_id) {
                continue;
            }
            let proof = listed::prove(self.publisher, self.catalog, at, self.listing);
            if let Err(error) = Box::pin(proof).await {
                let reason = format!("{error:#}");
                if history.is_some_and(|gate| gate.binding(at.dest_id).is_some()) {
                    super::delete::withhold(self.catalog, at, "head", &reason)?;
                }
                failures.push((at.dest_id, reason));
            }
        }
        Ok(())
    }

    /// One pass of the cleanup. A listing serves the pass it was made in or
    /// before. What was seen in between may be newer, so the next pass lists
    /// the packs again.
    pub(super) async fn clean_once(
        &mut self,
        stopped: &Troubles,
        publications: &Troubles,
        history: Option<&preflight::history::Gate>,
    ) -> Result<bool> {
        let done = heads::in_pass(Box::pin(self.pass(stopped, publications, history))).await;
        self.listing.expire()?;
        done
    }

    async fn pass(
        &mut self,
        stopped: &Troubles,
        publications: &Troubles,
        history: Option<&preflight::history::Gate>,
    ) -> Result<bool> {
        let headless = self.catalog.never_published()?;
        // These destinations keep their own objects, and no pack goes anywhere
        // while there is one (`clean_packs`). That stays so in every later
        // pass, and no publication of this prune contacts them any more.
        self.publisher.turned_away.add_all(stopped);
        self.publisher.turned_away.add_all(publications);
        let mut failures = self.publisher.turned_away.all();
        let base = self.publisher.scratch.directory();
        if let Some(gate) = history {
            self.check_heads(gate, &mut failures).await?;
        }
        self.check_listings(history, &mut failures).await?;
        self.publisher.check_writer()?;
        let heads = self.prove_heads(&failures, history).await;
        self.publisher.check_writer()?;
        #[cfg(test)]
        super::fault::check(super::fault::Point::BeforeSweep)?;
        let mut blocked = None;
        let mut retry = false;
        for ((at, head), summary) in self
            .outlets
            .iter()
            .zip(&heads)
            .zip(&mut self.summary.destinations)
        {
            summary.record_heads(head);
            if head.unproved_wait() {
                // A waiting head pins its closure. Do not invent a failed
                // proof for every dependent delete: report the actual row.
                continue;
            }
            let withheld = if let Some(reason) = &head.reason {
                retry |= head.publication_requested;
                Some(format!("head cleanup: {reason}"))
            } else if !headless
                && let Some(gate) = history
                && let Err(error) = gate.recheck(at, base).await
            {
                Some(format!("catalog sweep withheld: {error:#}"))
            } else {
                None
            };
            let proof_failed = if let Some(reason) = withheld {
                summary.selection_blockers += 1;
                if history.is_some_and(|gate| gate.binding(at.dest_id).is_some()) {
                    for family in ["manifest", "piece"] {
                        super::delete::withhold(self.catalog, at, family, &reason)?;
                    }
                }
                summary.reasons.push(reason);
                true
            } else {
                !headless && Self::sweep_at(self.publisher, at, head, summary, history).await
            };
            self.publisher.check_writer()?;
            if proof_failed && blocked.is_none() {
                blocked = Some(format!("pack deletion waits for proof at {}", at.name));
            }
        }
        #[cfg(test)]
        super::fault::check(super::fault::Point::AfterHeads)?;
        // Credit at a different destination cannot rule out a dependency
        // on a hidden head. Recheck the whole cohort before any pack work.
        let waiting = heads.iter().any(heads::HeadCleanupReport::unproved_wait);
        if !waiting
            && blocked.is_none()
            && let Some(gate) = history
            && self.has_pack_work()?
        {
            for at in self.outlets {
                if let Err(error) = gate.recheck(at, base).await {
                    blocked = Some(format!("pack cleanup withheld: {error:#}"));
                    break;
                }
            }
        }
        let withheld = waiting && blocked.is_none();
        if !withheld {
            let blocked = blocked.or_else(|| self.set_aside());
            retry |= self.clean_packs(&heads, blocked, headless, history).await?;
        }
        if let Some(gate) = history {
            for (at, summary) in self.outlets.iter().zip(&mut self.summary.destinations) {
                super::delete::report(self.catalog, at, gate, summary)?;
            }
        }
        Ok(retry)
    }

    async fn prove_heads(
        &self,
        failures: &Troubles,
        history: Option<&preflight::history::Gate>,
    ) -> Vec<heads::HeadCleanupReport> {
        heads::remove_with_history(
            self.publisher,
            self.outlets,
            failures,
            history,
            Some(self.listing),
        )
        .await
    }

    /// Why no pack may go anywhere: a destination that was refused at the
    /// start of this prune, or set aside since. The credit on record from
    /// before says nothing of what is there now. It stays on record, unused.
    fn set_aside(&self) -> Option<String> {
        let refused = self.refused.iter().map(|at| at.label.as_str()).next();
        let aside = self.publisher.turned_away.all();
        refused
            .or_else(|| {
                self.outlets
                    .iter()
                    .find(|at| aside.iter().any(|(id, _)| *id == at.dest_id))
                    .map(|at| at.name)
            })
            .map(|name| format!("pack deletion waits for proof at {name}"))
    }

    /// Park the pack deletes on record at a versioned destination, if `reason`
    /// keeps them.
    fn withhold_packs(
        catalog: &SqliteCatalog,
        at: &Outlet<'_>,
        history: Option<&preflight::history::Gate>,
        reason: Option<&str>,
    ) -> Result<()> {
        match reason {
            Some(reason) if history.is_some_and(|gate| gate.binding(at.dest_id).is_some()) => {
                super::delete::withhold(catalog, at, "pack", reason)
            }
            _ => Ok(()),
        }
    }

    /// The only way to a pack delete: a new prune, a restart and the intents
    /// of a stopped one all pass here. `blocked` keeps every pack.
    async fn clean_packs(
        &mut self,
        heads: &[heads::HeadCleanupReport],
        mut blocked: Option<String>,
        headless: bool,
        history: Option<&preflight::history::Gate>,
    ) -> Result<bool> {
        let mut retry = false;
        let mut prepared = Vec::with_capacity(self.outlets.len());
        let initial_block = blocked.clone();
        let waits = |at: &Outlet<'_>| format!("pack deletion waits for proof at {}", at.name);
        let pack_work = self.has_pack_work()?;
        if let Err(error) = heads::check_pass() {
            blocked.get_or_insert_with(|| error.to_string());
        }
        for (at, head) in self.outlets.iter().zip(heads) {
            let mut report = packs::PackDeleteReport::default();
            let plan = match packs::prepare_at(
                self.publisher,
                self.catalog,
                at,
                packs::Preconditions {
                    head: Some(head),
                    blocked: initial_block.as_deref(),
                    headless,
                    checks: self.checks,
                    listing: Some(self.listing),
                },
                &mut report,
            )
            .await
            {
                Ok(plan) => plan,
                Err(error) => {
                    report.deferred_reason = Some(format!("pack cleanup: {error:#}"));
                    None
                }
            };
            if pack_work
                && !headless
                && blocked.is_none()
                && plan.is_none()
                && report.kept_reason.is_none()
                && report.deferred_reason.is_none()
            {
                let presence = async {
                    heads::fence_at(self.catalog, self.publisher, at).await?;
                    head.recheck_presence(self.publisher, at).await
                }
                .await;
                report.deferred_reason = match presence {
                    Ok(()) => None,
                    Err(error) => Some(format!("retained closure presence: {error:#}")),
                };
            }
            if (report.kept_reason.is_some() || report.deferred_reason.is_some())
                && blocked.is_none()
            {
                blocked = Some(waits(at));
            }
            retry |= report.publication_asked_for.is_some();
            prepared.push((plan, report));
        }
        for at in self.outlets {
            Self::withhold_packs(self.catalog, at, history, blocked.as_deref())?;
        }
        let sent = self
            .dispatch_packs(prepared, history, blocked.as_deref())
            .await?;
        if sent && !retry && self.orphans_may_go() {
            Box::pin(self.release_orphans()).await?;
        }
        Ok(retry)
    }

    async fn dispatch_packs(
        &mut self,
        prepared: Vec<(Option<packs::Prepared<'_>>, packs::PackDeleteReport)>,
        history: Option<&preflight::history::Gate>,
        blocked: Option<&str>,
    ) -> Result<bool> {
        // The credit of every destination was counted before the first send.
        // A failure at one withdraws it from those that were not sent to yet.
        let mut withdrawn: Option<String> = None;
        for ((at, (plan, mut report)), summary) in self
            .outlets
            .iter()
            .zip(prepared)
            .zip(&mut self.summary.destinations)
        {
            self.publisher.check_writer()?;
            Self::withhold_packs(self.catalog, at, history, withdrawn.as_deref())?;
            if let Some(plan) = plan {
                let result = if let Some(reason) = blocked.or(withdrawn.as_deref()) {
                    plan.defer(reason, &mut report)
                } else {
                    let sent = plan.dispatch(&mut report, history).await;
                    self.publisher.heed(at.dest_id, sent)
                };
                if let Err(error) = result {
                    report.failed = true;
                    report.deferred_reason = Some(format!("pack cleanup: {error:#}"));
                }
            }
            if report.failed {
                withdrawn
                    .get_or_insert_with(|| format!("pack deletion waits for proof at {}", at.name));
            }
            summary.record_packs(report);
        }
        Ok(blocked.is_none() && withdrawn.is_none())
    }

    /// Whether this prune finished its work, and had some that can leave a map
    /// without a copy or found one that was left before.
    fn orphans_may_go(&self) -> bool {
        let summary = &self.summary;
        !summary.pending()
            && (summary.versions > 0
                || summary.orphans.unidentified > 0
                || summary.destinations.iter().any(|d| d.packs + d.settled > 0))
    }

    async fn release_orphans(&mut self) -> Result<()> {
        if !self.listing.orphan_candidates()? {
            return Ok(());
        }
        self.release_absent().await?;
        self.summary.orphans.unidentified = self.listing.remaining_orphans()?;
        Ok(())
    }

    /// A map that stays costs only its rows, and the next prune looks again.
    /// So a listing or a lookup that fails keeps maps, and is no failure of a
    /// prune that did its work.
    async fn release_absent(&self) -> Result<()> {
        #[cfg(test)]
        if super::fault::OPEN_LISTING.try_with(|()| ()).is_ok() {
            self.listing.begin(0)?;
        }
        // A listing from before a delete can still include the old name.
        for (at, report) in self.outlets.iter().zip(&self.summary.destinations) {
            if (report.packs > 0 || !self.listing.complete(at.dest_id)?)
                && let Err(error) = repack::list(self.listing, at).await
            {
                if error.is::<repack::ListingFailure>() {
                    return Err(error);
                }
                tracing::warn!("{}: orphaned pack maps are kept: {error:#}", at.name);
                return Ok(());
            }
        }
        self.listing.unlisted_orphans()?;
        // Not every name is asked for at a destination that does not answer.
        let mut failures_left = 8;
        let mut after = 0;
        loop {
            let page = self.listing.absent(after)?;
            if page.is_empty() || failures_left == 0 {
                return Ok(());
            }
            let mut absent = Vec::new();
            'pack: for pack in page {
                after = pack.id;
                let key = ObjectKey::Pack(pack.hash, pack.len);
                for at in self.outlets {
                    match at.store.head(&key).await {
                        Ok(None) => {}
                        Ok(Some(_)) => continue 'pack,
                        Err(error) => {
                            tracing::warn!("{}: the map of {key} is kept: {error:#}", at.name);
                            failures_left -= 1;
                            if failures_left == 0 {
                                break 'pack;
                            }
                            continue 'pack;
                        }
                    }
                }
                absent.push(pack.id);
            }
            if !absent.is_empty() {
                self.catalog.reclaim_orphan_packs(&absent)?;
            }
        }
    }

    async fn sweep_at(
        publisher: &PruneContext<'_>,
        at: &Outlet<'_>,
        head: &heads::HeadCleanupReport,
        summary: &mut DestinationSummary,
        history: Option<&preflight::history::Gate>,
    ) -> bool {
        let mut report = sweep::CatalogSweepReport::default();
        let swept = sweep::sweep_at(publisher, at, head, &mut report, history).await;
        if let Err(error) = publisher.heed(at.dest_id, swept) {
            report.reason = Some(format!("{error:#}"));
        }
        summary.catalog += report.removed;
        summary.deferred_names(&report.unbound);
        summary.locked_heads = report.locked_heads;
        summary.pinned = report.kept;
        summary.young = report.deferred_young;
        summary.foreign_heads = summary.foreign_heads.max(report.deferred_heads);
        let failed = report.reason.is_some() && (head.kept_invalid == 0 || head.kept_newer != 0);
        if let Some(reason) = report.reason {
            summary.selection_blockers += 1;
            summary.reasons.push(if report.started {
                format!("catalog sweep: {reason}")
            } else {
                format!("catalog sweep withheld: {reason}")
            });
        }
        failed
    }
}

pub(super) async fn publish_barriers(
    publisher: &PruneContext<'_>,
    outlets: &[Outlet<'_>],
    budget: &mut u8,
) -> Result<Published> {
    let mut total = Published::default();
    while *budget > 0 {
        let mut selected = Vec::new();
        let aside = publisher.turned_away.all();
        for at in outlets {
            if aside.iter().any(|(id, _)| *id == at.dest_id) {
                continue;
            }
            match barrier_at(publisher, at).await {
                Ok(false) => {}
                Ok(true) => selected.push(*at),
                Err(error) => {
                    let reason = format!("{error:#}");
                    publisher.turned_away.add(at.dest_id, &reason);
                    total.troubles.push((at.dest_id, reason));
                }
            }
        }
        if selected.is_empty() {
            break;
        }
        *budget -= 1;
        let result = publisher.publish(true).await?;
        publisher.turned_away.add_all(&result.troubles);
        let okay = !result.reached.is_empty();
        #[cfg(test)]
        if okay {
            super::fault::check(super::fault::Point::BarrierAcknowledged)?;
        }
        total.reached.extend(result.reached);
        total.troubles.extend(result.troubles);
        if !okay {
            break;
        }
    }
    Ok(total)
}

pub(super) async fn barrier_at(publisher: &PruneContext<'_>, outlet: &Outlet<'_>) -> Result<bool> {
    let id = outlet.dest_id;
    publisher.recorder.call(move|db|{
        db.prepare_prune_publication(id)?;
        let pending=!db.prune_barrier_met(id)?;
        if pending {
            db.hold_complete_versions(&[id])?;
        }
        ensure!(!pending || db.latest_version()?.is_some() || db.never_published()?,"A catalog with published heads and no completed version cannot publish a retained witness");
        Ok(pending)
    }).await
}
