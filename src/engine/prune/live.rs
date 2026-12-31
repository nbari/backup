//! Settle and prune under the command's writer lock.

use super::{
    Retention, Selection, content,
    guard::Window,
    heads, packs,
    preflight::{self, qualified},
    repack, sweep,
};
use crate::{
    db::sqlite::{OrphanSummary, PackChecks, PackRead, PlannedPrune, RepackLimits, SqliteCatalog},
    engine::{
        lock::CatalogLock,
        publish::{self, Evidence, Outlet, Published, Publisher, Troubles},
        write::Recorder,
    },
    storage::spool::Scratch,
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

    fn deferred_names(&mut self, unbound: &super::delete::Unbound) {
        self.reasons.extend(unbound.iter().cloned());
        if unbound.more() != 0 {
            self.reasons
                .push(format!("{} more names deferred", unbound.more()));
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
    let mut recipient = sweep::Recipient::new(ask);
    let mut admitted = preflight::open(
        request.config,
        request.name,
        request.admin,
        lock.clone(),
        |catalog| recipient.unlock(request.name, catalog),
    )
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
    let publisher = Publisher {
        recorder: &Recorder::new(catalog.clone(), lock),
        config_dir: request.config,
        name: request.name,
        key: &admitted.key,
        public_key: admitted.public,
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
    let result = Box::pin(run_locked(
        request,
        lock.clone(),
        ask,
        &mut emit,
        &mut waiting,
    ))
    .await;
    let staging = preflight::staging(request.config, request.name);
    if !matches!(
        preflight::qualified::only_receipts_or_waits(&staging, &waiting),
        Ok(true)
    ) {
        emit(Event::Phase(&format!(
            "Unfinished or unreadable canary attempt: keep {} and retry prune. \
             If it cannot resume, see \"Prune canary journal\" in the README.",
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

async fn run_locked(
    request: &Request<'_>,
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
    let mut recipient = sweep::Recipient::new(ask);
    emit(Event::Phase("Checking prune destinations"))?;
    let mut admitted = preflight::open(
        request.config,
        request.name,
        request.admin,
        lock.clone(),
        |catalog| recipient.unlock(request.name, catalog),
    )
    .await?;
    let directory = scratch_directory(request.config)?;
    let scratch = Scratch::ready(directory.path())?;
    let inspected = admitted.inspect(directory.path(), &clock).await?;
    let key = admitted.key.clone();
    let publisher = Publisher {
        recorder: &Recorder::new(admitted.catalog.clone(), lock.clone()),
        config_dir: request.config,
        name: request.name,
        key: &key,
        public_key: admitted.public,
        scratch: &scratch,
    };
    let mut prepared_mark = None;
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
        crate::db::sqlite::pack_reads::ingest(admitted.catalog.db_path());
        summary.report_selection(admitted.catalog.retained_selection()?, false, &mut emit)?;
        summary.destinations = clean.destinations;
        report_zero_reads(&admitted, &mut summary, &mut emit)?;
        return emit(Event::Summary(&summary));
    }
    emit(Event::BeforePackChecks)?;
    let check_file = tempfile::NamedTempFile::new_in(directory.path())?;
    let checks = request
        .deep
        .then(|| PackChecks::open(check_file.path()))
        .transpose()?;
    prove_content(
        ContentPreflight {
            request,
            admitted: &admitted,
            directory: directory.path(),
            now,
            checks: checks.as_ref(),
        },
        &mut prepared_mark,
        &mut summary,
        &mut emit,
    )
    .await?;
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
        return Ok(());
    };
    // Read dates are advisory. Leave their journal and the catalog alone
    // until prune has passed the deletion preflight.
    admitted.recheck().await?;
    let catalog = admitted.open_for_prune()?;
    let recorder = Recorder::new(catalog.clone(), lock);
    let publisher = Publisher {
        recorder: &recorder,
        key: &admitted.key,
        ..publisher
    };
    let outlets = admitted.outlets()?;
    let mut prune = Prune::new(&publisher, &outlets, &catalog, recipient);
    summary.destinations = std::mem::take(&mut prune.summary.destinations);
    prune.summary = summary;
    prune.checks = checks.as_ref();
    // What was removed before a later step failed is still told.
    let done = prune
        .execute(request, now, &mut emit, prepared_mark, history.as_ref())
        .await;
    prune.finish(history.as_ref(), done, &mut emit)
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

struct ContentPreflight<'a> {
    request: &'a Request<'a>,
    admitted: &'a preflight::Admitted,
    directory: &'a Path,
    now: Timestamp,
    checks: Option<&'a PackChecks>,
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
        directory,
        now,
        checks,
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
                        .needs_pack_proof(&outlets, &mut summary.orphans)
                        .await?
                {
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
        orphans: &mut OrphanSummary,
    ) -> Result<bool> {
        if self.plan.changes_history()? {
            return Ok(true);
        }
        if self.plan.orphan_candidates()? == 0 {
            return Ok(false);
        }
        for at in outlets {
            repack::inventory(self.plan.inventory(self.file.path())?, at)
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
    publisher: &Publisher<'_>,
    now: Timestamp,
    expired: u64,
    prepared_mark: &mut Option<PreparedMark>,
) -> Result<Option<Summary>> {
    if admitted.raised_tip()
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
        let Ok(Some(witnesses)) = sweep::already_clean(publisher, outlet, &mut report).await else {
            return Ok(None);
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
    publisher: &'a Publisher<'a>,
    outlets: &'a [Outlet<'a>],
    r2: BTreeSet<i64>,
    catalog: &'a SqliteCatalog,
    pub(super) summary: Summary,
    recipient: sweep::Recipient<'a>,
    checks: Option<&'a PackChecks>,
}

impl<'a> Prune<'a> {
    pub(super) fn new(
        publisher: &'a Publisher<'a>,
        outlets: &'a [Outlet<'a>],
        catalog: &'a SqliteCatalog,
        recipient: sweep::Recipient<'a>,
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
            recipient,
            checks: None,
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
        }
        let counted = count_all(self.catalog, self.outlets, history, &mut self.summary);
        emit(Event::Summary(&self.summary))?;
        done?;
        anyhow::ensure!(!self.summary.pending(), "Prune has work pending.");
        counted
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
        let head_wait = self.catalog.take_dated_head_wait(&self.r2)?;
        let mut old_work = false;
        let mut may_continue = true;
        for at in self.outlets {
            let archival = self.catalog.archival_pending(at.ident)?;
            let versioned = history.is_some_and(|gate| gate.binding(at.dest_id).is_some());
            if history.is_some() && self.catalog.prune_input_pending(at.dest_id)? {
                may_continue = false;
            }
            if self.catalog.pack_cleanup_pending(at.dest_id, at.ident)? || archival {
                old_work = true;
                may_continue &= self.r2.contains(&at.dest_id)
                    || (head_wait && (!archival || versioned))
                    || (versioned && self.catalog.only_dated_waits(at.dest_id, at.ident)?);
            }
        }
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
            // A version-bound attempt cannot be superseded under this
            // lock. Only settlement removes it from the pending set.
            // Nothing may remain except this pass's exact R2 refusals.
            if !may_continue
                || !super::delete::pending_matches_locks(self.catalog, self.outlets)?
                || !self.work_settled()?
                || self.summary.pending()
            {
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
            if let Err(error) = self.retire(request, now, prepared_mark, emit).await {
                self.summary.retention_pending = Some(format!("{error:#}"));
                return Ok(());
            }
            #[cfg(test)]
            super::fault::check(super::fault::Point::AfterMark)?;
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
        checks.use_for_resume(&plan.plan)?;
        for at in self.outlets {
            repack::inventory(plan.plan.inventory(plan.file.path())?, at)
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

    fn work_settled(&self) -> Result<bool> {
        for at in self.outlets {
            if !self.r2.contains(&at.dest_id)
                && self.catalog.prune_work_pending(at.dest_id, at.ident)?
            {
                return Ok(false);
            }
        }
        Ok(true)
    }

    fn has_pack_work(&self) -> Result<bool> {
        self.outlets.iter().try_fold(false, |pending, at| {
            Ok(pending || self.catalog.pack_cleanup_pending(at.dest_id, at.ident)?)
        })
    }

    async fn retire(
        &mut self,
        request: &Request<'_>,
        now: Timestamp,
        prepared_mark: Option<PreparedMark>,
        emit: &mut impl FnMut(Event<'_>) -> Result<()>,
    ) -> Result<()> {
        let prepared = match prepared_mark {
            Some(prepared) if prepared.plan.unchanged()? => prepared,
            stale => {
                #[cfg(test)]
                if stale.is_some() {
                    super::fault::check(super::fault::Point::MarkRebuilt)?;
                }
                drop(stale);
                let window = Window::capture(self.catalog, request.policy, now)?;
                if let Some((warning, false)) =
                    window.warning(request.policy, now, request.allow_large)
                {
                    anyhow::bail!("{warning}");
                }
                PreparedMark::new(
                    self.catalog,
                    self.publisher.scratch.directory(),
                    request.policy,
                    &request.limits,
                    now,
                )?
            }
        };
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
        if work
            && let Some(checks) = self.checks
            && !prepared.verified
        {
            if !prepared
                .needs_pack_proof(self.outlets, &mut self.summary.orphans)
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
        self.summary.versions = repack::retire(
            || {
                self.catalog
                    .resume_retention_mark(prepared.file.path(), &prepared.plan)?
                    .context("Catalog changed before retention")
            },
            &request.limits,
            self.publisher,
            self.outlets,
            self.checks,
            |_| Ok(()),
            &mut self.summary.orphans,
        )
        .await?;
        content.kept_content_verified = self.checks.is_some();
        Ok(())
    }

    async fn cleanup(
        &mut self,
        stopped: &Troubles,
        history: Option<&preflight::history::Gate>,
    ) -> Result<()> {
        // Settling a previous mark may itself publish a newer pair. A new
        // mark needs two acknowledgments of its own, never the old proof.
        let mut remaining_publications = 2;
        for _ in 0..=2 {
            let selected: Vec<_> = self
                .outlets
                .iter()
                .copied()
                .filter(|at| !stopped.iter().any(|(id, _)| *id == at.dest_id))
                .collect();
            let published =
                publish_barriers(self.publisher, &selected, &mut remaining_publications).await?;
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

    pub(super) async fn clean_once(
        &mut self,
        stopped: &Troubles,
        publications: &Troubles,
        history: Option<&preflight::history::Gate>,
    ) -> Result<bool> {
        let headless = self.catalog.never_published()?;
        let mut failures: Vec<_> = stopped.iter().chain(publications).cloned().collect();
        let base = self.publisher.scratch.directory();
        if let Some(gate) = history {
            self.check_heads(gate, &mut failures).await?;
        }
        let heads =
            heads::remove_with_history(self.publisher, self.outlets, &failures, history).await;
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
            summary.reasons.clear();
            summary.deferred_names(&head.unbound);
            summary.heads += head.removed;
            summary.witnesses = head.kept_witnesses;
            summary.pinned = 0;
            summary.locked_heads = 0;
            summary.young = 0;
            summary.foreign_heads = head.kept_invalid + head.kept_newer;
            summary.waiting_for_heads = head.pending_version;
            if head.pending_version {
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
                if history.is_some_and(|gate| gate.binding(at.dest_id).is_some()) {
                    for family in ["manifest", "piece"] {
                        super::delete::withhold(self.catalog, at, family, &reason)?;
                    }
                }
                summary.reasons.push(reason);
                true
            } else {
                !headless
                    && Self::sweep_at(
                        self.publisher,
                        at,
                        head,
                        summary,
                        &mut self.recipient,
                        history,
                    )
                    .await
            };
            if proof_failed && blocked.is_none() {
                blocked = Some(format!("pack deletion waits for proof at {}", at.name));
            }
        }
        #[cfg(test)]
        super::fault::check(super::fault::Point::AfterHeads)?;
        // Credit at a different destination cannot rule out a dependency
        // on a hidden head. Recheck the whole cohort before any pack work.
        let waiting = heads.iter().any(|head| head.pending_version);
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
            retry |= self.clean_packs(&heads, blocked, headless, history).await?;
        }
        if let Some(gate) = history {
            for (at, summary) in self.outlets.iter().zip(&mut self.summary.destinations) {
                super::delete::report(self.catalog, at, gate, summary)?;
            }
            if withheld && !self.summary.pending() && !retry {
                self.catalog.record_dated_head_wait(&self.r2)?;
            }
        }
        Ok(retry)
    }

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
        let pack_work = self.has_pack_work()?;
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
                    Ok(None) => None,
                    Ok(Some(failure)) => Some(failure.message),
                    Err(error) => Some(format!("retained closure presence: {error:#}")),
                };
            }
            if (report.kept_reason.is_some() || report.deferred_reason.is_some())
                && blocked.is_none()
            {
                blocked = Some(format!("pack deletion waits for proof at {}", at.name));
            }
            retry |= report.publication_asked_for.is_some();
            prepared.push((plan, report));
        }
        if let (Some(reason), Some(gate)) = (&blocked, history) {
            for at in self.outlets {
                if gate.binding(at.dest_id).is_some() {
                    super::delete::withhold(self.catalog, at, "pack", reason)?;
                }
            }
        }
        for ((plan, mut report), summary) in
            prepared.into_iter().zip(&mut self.summary.destinations)
        {
            if let Some(plan) = plan {
                let result = if let Some(reason) = blocked.as_deref() {
                    plan.defer(reason, &mut report)
                } else {
                    plan.dispatch(&mut report, history).await
                };
                if let Err(error) = result {
                    report.deferred_reason = Some(format!("pack cleanup: {error:#}"));
                }
            }
            summary.packs += report.deleted;
            summary.settled += report.settled;
            summary.given_up += report.intents_given_up;
            summary.bytes += report.deleted_bytes;
            summary.kept_packs = report.kept;
            summary.deferred_packs = report.deferred;
            summary.deferred_names(&report.unbound);
            summary.reasons.extend(report.kept_reason);
            summary.reasons.extend(report.deferred_reason);
        }
        Ok(retry)
    }

    async fn sweep_at(
        publisher: &Publisher<'_>,
        at: &Outlet<'_>,
        head: &heads::HeadCleanupReport,
        summary: &mut DestinationSummary,
        recipient: &mut sweep::Recipient<'_>,
        history: Option<&preflight::history::Gate>,
    ) -> bool {
        let mut report = sweep::CatalogSweepReport::default();
        if let Err(error) =
            sweep::sweep_at(publisher, at, head, &mut report, recipient, history).await
        {
            report.reason = Some(format!("{error:#}"));
        }
        summary.catalog += report.removed;
        summary.deferred_names(&report.unbound);
        summary.locked_heads = report.locked_heads;
        summary.pinned = report.kept;
        summary.young = report.deferred_young;
        summary.foreign_heads = summary.foreign_heads.max(report.deferred_heads);
        let failed = report.reason.is_some()
            && report.deferred_heads == 0
            && !report.locked_closure_unreadable;
        if let Some(reason) = report.reason {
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
    publisher: &Publisher<'_>,
    outlets: &[Outlet<'_>],
    budget: &mut u8,
) -> Result<Published> {
    let mut total = Published::default();
    while *budget > 0 {
        let mut selected = Vec::new();
        for at in outlets {
            if total.troubles.iter().any(|(id, _)| *id == at.dest_id) {
                continue;
            }
            match barrier_at(publisher, at).await {
                Ok(false) => {}
                Ok(true) => selected.push(*at),
                Err(error) => total.troubles.push((at.dest_id, format!("{error:#}"))),
            }
        }
        if selected.is_empty() {
            break;
        }
        *budget -= 1;
        let result = publish::publish(publisher, &selected).await?;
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

async fn barrier_at(publisher: &Publisher<'_>, outlet: &Outlet<'_>) -> Result<bool> {
    let id = outlet.dest_id;
    let retained = publisher
        .recorder
        .call(move |catalog| catalog.retained_closures(id))
        .await?;
    for witness in retained.into_iter().filter(|at| at.valid) {
        match publish::credited_closure(
            (publisher.config_dir, publisher.name),
            publisher.scratch,
            witness.publication,
        )
        .await
        {
            Evidence::Valid(_) => {}
            Evidence::Lost => {
                let generation = witness.publication.generation;
                publisher
                    .recorder
                    .call(move |catalog| catalog.invalidate_retained(id, generation))
                    .await?;
            }
            Evidence::Unread(err) => return Err(err),
        }
    }
    Ok(!publisher
        .recorder
        .call(move |catalog| catalog.prune_barrier_met(id))
        .await?)
}
