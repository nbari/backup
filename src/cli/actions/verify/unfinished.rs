//! What a check or a repair had found when an error stopped it, in words: a
//! report that looks complete must not be printed then, and what is already
//! known to be wrong must not get lost behind the error.

use super::{TROUBLES_SHOWN, head_line};
use crate::{
    engine::verify::{DestinationCheck, HeadState, ObjectIssues, Sample, VerifyReport},
    utils::format::escaped_text,
};

/// The findings so far, or nothing where there are none.
pub(super) fn found(report: &VerifyReport, repair: bool) -> Option<String> {
    let mut lines: Vec<String> = report
        .troubles
        .iter()
        .take(TROUBLES_SHOWN)
        .cloned()
        .collect();
    let more = report.troubles.len().saturating_sub(lines.len());
    if more > 0 {
        lines.push(format!("(and {more} more)"));
    }
    for head in &report.heads {
        lines.push(match &head.state {
            // It begins with the name.
            HeadState::NotThisDestination(why) => why.clone(),
            refused @ HeadState::Refused { .. } => {
                format!("{}: {}", escaped_text(&head.name), head_line(refused))
            }
            _ => continue,
        });
    }
    for site in &report.sites {
        lines.extend(
            at_site(site)
                .into_iter()
                .map(|line| format!("{}: {line}", escaped_text(&site.label))),
        );
    }
    lines.extend(
        [
            (report.unrecoverable.len(), "content(s) no copy can supply"),
            (
                report.unreadable_sources.as_ref().map_or(0, Sample::len),
                "source file(s) that could not be read",
            ),
        ]
        .into_iter()
        .filter(|(count, _)| *count > 0)
        .map(|(count, what)| format!("{count} {what}")),
    );
    if lines.is_empty() {
        return None;
    }
    Some(format!(
        "The {} stopped before its end. It had not looked at everything; found until then:\n  {}",
        if repair { "repair" } else { "check" },
        lines.join("\n  ")
    ))
}

fn at_site(site: &DestinationCheck) -> Vec<String> {
    let mut lines = Vec::new();
    if let Some(counts) = counts(&site.pack_issues) {
        lines.push(format!("recorded pack copies: {counts}"));
    }
    match (counts(&site.catalog.issues), site.catalog.reason) {
        (Some(counts), _) => lines.push(format!("objects of the published catalog: {counts}")),
        (None, Some(reason)) => lines.push(reason.to_owned()),
        (None, None) => (),
    }
    if let Some(owed) = site.owed_chunks.filter(|owed| *owed > 0) {
        lines.push(format!("{owed} chunk(s) missing"));
    }
    lines
}

fn counts(issues: &ObjectIssues) -> Option<String> {
    let counts: Vec<String> = [
        (issues.missing.len(), "gone"),
        (issues.damaged.len(), "damaged"),
        (issues.unreadable.len(), "not readable"),
    ]
    .into_iter()
    .filter(|(count, _)| *count > 0)
    .map(|(count, what)| format!("{count} {what}"))
    .collect();
    (!counts.is_empty()).then(|| counts.join(", "))
}
