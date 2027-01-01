//! Establish a whole-pack witness before retention or a resumed pack cleanup.

use super::live::Event;
use crate::{
    db::sqlite::{PackChecks, PackRead, PlannedPrune},
    engine::{prune::Outlet, run::scan_worker_count, verify::Sample},
    storage::{BlobCopy, ObjectKey, check_pack},
    utils::format::{escaped_path, escaped_text},
};
use anyhow::{Result, bail};
use futures::{StreamExt, stream};

#[derive(Clone, Debug, serde::Serialize)]
pub(crate) struct Report {
    pub mode: &'static str,
    pub kept_content_verified: bool,
    pub resumed_pack_work: bool,
    pub planned_reads: Vec<PackRead>,
    pub issues: Vec<String>,
    pub more_issues: usize,
}

impl Report {
    pub(super) fn new(deep: bool) -> Self {
        Self {
            mode: if deep { "full" } else { "sizes-only" },
            kept_content_verified: false,
            resumed_pack_work: false,
            planned_reads: Vec::new(),
            issues: Vec::new(),
            more_issues: 0,
        }
    }
}

pub(super) async fn prove(
    plan: &PlannedPrune,
    checks: &PackChecks,
    outlets: &[Outlet<'_>],
    resuming: bool,
    report: &mut Report,
    emit: &mut impl FnMut(Event<'_>) -> Result<()>,
) -> Result<()> {
    report.kept_content_verified = false;
    report.resumed_pack_work |= resuming;
    report.planned_reads = checks.begin_plan(plan)?;
    emit(Event::PackReads(&report.planned_reads))?;

    let mut issues = Sample::default();
    let read = read_packs(plan, checks, outlets, &mut issues).await;
    let issue_text = issue_lines(&issues);
    report.issues = issues.as_slice().to_vec();
    report.more_issues = issues.more();
    read?;

    PackChecks::collect(plan)?;
    PackChecks::end_plan(plan)?;
    if resuming {
        // Cleanup cannot install replacement copies. Its deletion contract
        // requires a checked survivor at every configured destination.
        for at in outlets {
            missing(plan, Some(at), &issue_text)?;
        }
    } else {
        missing(plan, None, &issue_text)?;
    }
    if !issue_text.is_empty() {
        emit(Event::ContentWarning(&format!(
            "Warning: pack checks found issues with the kept data:\n{issue_text}"
        )))?;
    }
    report.kept_content_verified = true;
    Ok(())
}

async fn read_packs(
    plan: &PlannedPrune,
    checks: &PackChecks,
    outlets: &[Outlet<'_>],
    issues: &mut Sample,
) -> Result<()> {
    for outlet in outlets {
        let mut after = i64::MIN;
        loop {
            let page = PackChecks::page(plan, outlet.dest_id, after)?;
            let Some(last) = page.last() else { break };
            after = last.id;
            let mut reads = stream::iter(page)
                .map(|pack| async move {
                    let found = check_pack(outlet.store, pack.hash, pack.len).await;
                    (pack, found)
                })
                .buffer_unordered(scan_worker_count());
            while let Some((pack, found)) = reads.next().await {
                let path = || {
                    escaped_path(
                        &outlet
                            .store
                            .report_path(&ObjectKey::Pack(pack.hash, pack.len)),
                    )
                };
                let problem = match found? {
                    BlobCopy::Blob(()) => None,
                    BlobCopy::Gone => Some("missing"),
                    BlobCopy::Damaged => Some("damaged"),
                    BlobCopy::Unread(error) => {
                        let at = escaped_text(outlet.name);
                        issues.push(format!("{} (unreadable: {error:#})", path()));
                        bail!(
                            "Pack checks stopped at the first unreadable pack at {at}, {}: {error:#}\nRestore read access and retry prune.",
                            path()
                        );
                    }
                };
                checks.record(outlet.dest_id, pack.hash, pack.len, problem.is_none())?;
                if let Some(problem) = problem {
                    issues.push(format!("{} ({problem})", path()));
                }
            }
        }
    }
    Ok(())
}

fn issue_lines(issues: &Sample) -> String {
    let mut lines: Vec<_> = issues.iter().map(|issue| format!("  {issue}")).collect();
    if issues.more() > 0 {
        lines.push(format!("  (and {} more pack issues)", issues.more()));
    }
    lines.join("\n")
}

fn affected(paths: &[(i64, std::path::PathBuf)]) -> Vec<String> {
    let mut lines: Vec<_> = paths
        .iter()
        .take(Sample::<String>::KEPT)
        .map(|(version, path)| format!("  Version {version}: {}", escaped_path(path)))
        .collect();
    if paths.len() > Sample::<String>::KEPT {
        lines.push("  (more affected paths)".into());
    }
    lines
}

/// Why nothing may be deleted at `at`: what its listing of the packs lacks.
pub(super) fn unlisted(plan: &PlannedPrune, at: &Outlet<'_>) -> Result<String> {
    let mut lines = vec![format!(
        "Kept versions lack a counted pack at its exact size at {}. Nothing is deleted there. Run verify --repair.",
        escaped_text(at.name)
    )];
    lines.extend(affected(&plan.missing_content(Some(at.dest_id))?));
    Ok(lines.join("\n"))
}

pub(super) fn missing(
    plan: &PlannedPrune,
    outlet: Option<&Outlet<'_>>,
    issues: &str,
) -> Result<()> {
    let paths = plan.missing_content(outlet.map(|at| at.dest_id))?;
    if paths.is_empty() {
        return Ok(());
    }
    let mut lines = vec![match outlet {
        Some(at) => format!(
            "Unfinished deletes from an earlier prune must be settled first. Kept versions lack checked pack coverage at {}.",
            escaped_text(at.name)
        ),
        None => "Kept versions lack checked pack coverage. Run verify --deep --repair.".into(),
    }];
    lines.extend(affected(&paths));
    if !issues.is_empty() {
        lines.push(issues.into());
    }
    if outlet.is_some() {
        lines.push(
            "1. Check the affected paths and destinations. Restore access or make a healthy copy available if you have one.\n2. Run verify --deep --repair. It can help only while a destination or the source still has the content.\n3. After coverage is restored, run prune without retention options to settle the earlier deletes. Then preview and apply the new rule.\nIf you cannot recover the content, keep the catalog and remaining objects for recovery."
                .into(),
        );
    }
    bail!("{}", lines.join("\n"))
}
