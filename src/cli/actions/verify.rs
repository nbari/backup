use super::output::Output;
use crate::{
    cli::{
        actions::{Action, admit_backup_writer, lock_backup, progress::Display, run::resolve_keys},
        globals::GlobalArgs,
    },
    engine::verify::{
        Depth, Found, HeadState, MarkerRead, ProtectionReport, Reporting, Sample, VerifyReport,
        protection, verify_reporting,
    },
    storage::{retention::Retention, s3::protection::Protection},
};
use anyhow::{Result, anyhow};
use std::{fmt::Write as _, io::Write as _};

/// How many troubles are spelled out; the rest is counted.
const TROUBLES_SHOWN: usize = 20;

/// Handle the verify action.
///
/// # Errors
/// Returns an error if the backup is missing, if the catalog cannot be read or
/// written, if a stored copy could not be looked at, read or written, and if the
/// backup is not whole when the command is done: a check that found a copy
/// missing or damaged, a repair that could not recover a content.
pub async fn handle(action: Action, globals: &GlobalArgs) -> Result<()> {
    let progress = Display::start(&action, globals.quiet);
    if let Action::Verify {
        name,
        json,
        repair,
        temp_dir,
        depth,
        wait,
        protection: probe,
    } = action
    {
        if matches!(depth, Depth::Part(_)) && (probe || repair) {
            anyhow::bail!("--part cannot be used with --repair or --protection");
        }
        if probe {
            return report_protection(&name, globals).await;
        }
        // A repair writes, so it takes the backup's lock, before anything else: one
        // that finds another command at work says so and changes nothing. A check
        // only reads and needs no lock.
        let lock = if repair {
            let configuration = |err| crate::db::space::configuration(err, &globals.home);
            let lock = lock_backup(globals, &name, wait)
                .await
                .map_err(configuration)?;
            admit_backup_writer(globals, &name, wait, &lock)
                .await
                .map_err(configuration)?;
            crate::db::sqlite::pack_reads::ingest(&globals.home.join(format!("{name}.db")));
            Some(lock)
        } else {
            None
        };

        // Resealing data missing at every destination reads the source files
        // and uses the naming key to confirm they still match. Resolving the
        // key may prompt for the mnemonic. A check needs no secret.
        let keys = if let Some(lock) = &lock {
            Some(
                resolve_keys(&globals.home, &name, lock, json)
                    .map_err(|err| crate::db::space::configuration(err, &globals.home))?,
            )
        } else {
            None
        };

        // Comparing the bytes of a copy with the catalog needs no secret either:
        // the hash on record is of the stored bytes.
        let deep = depth != Depth::Size;
        let mut partial = VerifyReport::of(0);
        let result = verify_reporting(
            &globals.home,
            &name,
            lock,
            keys,
            depth,
            temp_dir.as_deref(),
            Reporting {
                outage_warning: super::outage_warning(globals.quiet),
                progress: progress.as_ref().map(|display| display.counts().as_ref()),
                report: json.then_some(&mut partial),
            },
        )
        .await;
        drop(progress);
        let (report, worked) = match result {
            Ok(report) => (report, Ok(())),
            Err(error) if json && partial.started => (partial, Err(error)),
            Err(error) => return Err(error),
        };

        let mut out = Output::stdout();
        if !globals.quiet {
            for warning in report.scratch_warnings.iter().chain(&report.probe_warnings) {
                let _ = writeln!(std::io::stderr(), "Warning: {warning}");
            }
            if report.unqueued_pack_reads > 0 {
                let _ = writeln!(
                    std::io::stderr(),
                    "Warning: {} full pack read date(s) could not be queued",
                    report.unqueued_pack_reads
                );
            }
            for head in &report.heads {
                if head.catalog_code.is_none()
                    && matches!(head.state, HeadState::Current { .. } | HeadState::Empty)
                {
                    super::warn_missing_catalog_code(&head.name);
                }
            }
            if !json {
                print_report(&mut out, &name, repair, depth, &report);
            }
        }
        // A check that found damage fails after reporting what it checked.
        let complete = worked.is_ok();
        let outcome = worked.and_then(|()| {
            failure(&name, repair, deep, &report).map_or(Ok(()), |why| Err(anyhow!(why)))
        });
        if json {
            let document = json_report(&name, depth, repair, &report, complete, outcome.is_ok());
            super::write_json(&document, &outcome)?;
        }
        return out.finish(outcome);
    }

    Ok(())
}

#[derive(serde::Serialize)]
#[allow(clippy::struct_excessive_bools, reason = "independent report fields")]
struct JsonVerify<'a> {
    schema: u8,
    name: &'a str,
    ok: bool,
    finished: bool,
    reasons: Vec<&'static str>,
    depth: &'static str,
    part: Option<serde_json::Value>,
    partial: bool,
    repair: bool,
    troubles: usize,
    unqueued_pack_reads: usize,
    unrecoverable_contents: Option<usize>,
    unreadable_sources: Option<super::JsonPaths>,
    destinations: Vec<JsonDestination<'a>>,
}

fn json_report<'a>(
    name: &'a str,
    depth: Depth,
    repair: bool,
    report: &'a VerifyReport,
    finished: bool,
    ok: bool,
) -> JsonVerify<'a> {
    use serde_json::json;
    let part = match depth {
        Depth::Part(part) => Some(json!({"part": part.number, "of": part.total})),
        _ => None,
    };
    let destinations: Vec<_> = report
        .sites
        .iter()
        .map(|site| {
            json_destination(
                site,
                &report.heads,
                repair,
                report.latest_version,
                finished && report.check_reasons.is_empty(),
            )
        })
        .collect();
    let reasons = if ok {
        Vec::new()
    } else {
        json_reasons(report, &destinations, repair, finished)
    };
    JsonVerify {
        schema: 1,
        name,
        ok,
        finished,
        reasons,
        depth: if depth == Depth::Size { "size" } else { "deep" },
        part,
        partial: matches!(depth, Depth::Part(part) if !part.is_whole()),
        repair,
        troubles: report.troubles.len(),
        unqueued_pack_reads: report.unqueued_pack_reads,
        unrecoverable_contents: report
            .unreadable_sources
            .as_ref()
            .map(|_| report.unrecoverable.len()),
        unreadable_sources: report.unreadable_sources.as_ref().map(super::json_paths),
        destinations,
    }
}

const DESTINATION_OWED_CHUNKS: &str = "Destination is owed chunks";

fn json_reasons(
    report: &VerifyReport,
    destinations: &[JsonDestination<'_>],
    repair: bool,
    finished: bool,
) -> Vec<&'static str> {
    let mut reasons = Vec::new();
    if !finished {
        reasons.push(report.stop_reason);
    }
    reasons.extend(&report.check_reasons);
    for site in destinations {
        if site.kind != "detached"
            && let Some(reason) = site.reason
            && reason != DESTINATION_OWED_CHUNKS
            && !reasons.contains(&reason)
        {
            reasons.push(reason);
        }
    }
    for (applies, reason) in [
        (
            !report.troubles.is_empty(),
            "Some checks or writes could not be completed",
        ),
        (
            !repair && report.pack_copies.missing > 0,
            "Recorded pack copies are missing or damaged",
        ),
        (report.missing > 0, "Destinations are owed chunks"),
        (
            !report.lost_catalogs.is_empty(),
            "A destination has lost its publication or lacks a seal for the latest version",
        ),
        (
            !report.unpublished_since_recovery.is_empty(),
            "Publication credit is missing since recovery",
        ),
        (
            !report.unsettled_catalogs.is_empty(),
            "A destination marker or catalog head is unknown",
        ),
        (
            !report.retention_pending.is_empty(),
            "Retention publication is pending",
        ),
    ] {
        if applies && !reasons.contains(&reason) {
            reasons.push(reason);
        }
    }
    reasons
}

#[derive(serde::Serialize)]
struct JsonDestination<'a> {
    id: i64,
    label: &'a str,
    kind: &'static str,
    state: Option<&'static str>,
    latest_sealed_version: Option<i64>,
    refused: bool,
    reason: Option<&'static str>,
    packs: Option<JsonPacks>,
    owed_chunks: Option<usize>,
    catalog_code: Option<String>,
    catalog: Option<JsonCatalog>,
}

#[derive(serde::Serialize)]
struct JsonPacks {
    checked: usize,
    size_only: JsonCopyTotals,
    read: JsonCopyTotals,
    issues: serde_json::Value,
    repaired: Option<usize>,
}

#[derive(serde::Serialize)]
struct JsonCopyTotals {
    copies: usize,
    bytes: u128,
}

#[derive(serde::Serialize)]
struct JsonCatalog {
    head: Option<&'static str>,
    generation: Option<u64>,
    checked: Option<usize>,
    issues: Option<serde_json::Value>,
    republished: Option<bool>,
    gap: Option<&'static str>,
}

fn json_destination<'a>(
    site: &'a crate::engine::verify::DestinationCheck,
    heads: &[crate::engine::verify::HeadReport],
    repair: bool,
    latest: Option<i64>,
    finished: bool,
) -> JsonDestination<'a> {
    let observed = heads.iter().find(|head| head.id == site.id);
    let state = observed.map(|head| &head.state);
    let head = match state {
        Some(HeadState::Current { ahead, .. }) => Some(if *ahead { "ahead" } else { "current" }),
        Some(HeadState::Empty) => Some("empty"),
        Some(HeadState::NotThisDestination(_)) => Some("not_this_destination"),
        Some(HeadState::Refused { .. }) => Some("unknown_head"),
        Some(HeadState::NoKeyCache(_) | HeadState::UnreadableKeyCache { .. }) => {
            Some("no_usable_key_cache")
        }
        Some(HeadState::NotAdmitted) => Some("not_admitted"),
        Some(HeadState::Unknown(_)) => Some("not_checked"),
        None => None,
    };
    let generation = match state {
        Some(HeadState::Current { generation, .. }) => Some(*generation),
        _ => None,
    };
    let detail = &site.catalog;
    let counts = |total: crate::engine::verify::CopyTotals| JsonCopyTotals {
        copies: total.copies,
        bytes: total.bytes,
    };
    let examined_catalog = head.is_some()
        || detail.marker_checked
        || detail.checked.is_some()
        || detail.republished.is_some()
        || detail.gap.is_some();
    let catalog = (!site.unavailable && examined_catalog).then(|| JsonCatalog {
        head,
        generation,
        checked: detail.checked,
        issues: (detail.marker_checked || detail.checked.is_some())
            .then(|| json_issues(&detail.issues)),
        republished: detail.republished,
        gap: detail.gap,
    });
    let head_reason = match state {
        Some(HeadState::NotThisDestination(_)) => {
            Some("Destination marker does not match the catalog")
        }
        Some(HeadState::Refused { reason, .. }) => Some(*reason),
        Some(HeadState::Unknown(_)) => Some("Destination catalog head could not be checked"),
        Some(HeadState::NoKeyCache(_) | HeadState::UnreadableKeyCache { .. }) => {
            Some("Key cache is missing or unusable")
        }
        _ => None,
    };
    let gap_reason = match detail.gap {
        Some("lost") => Some("Credited catalog publication is missing or damaged"),
        Some("unsealed") => Some("Latest version is not sealed at the destination"),
        Some("unpublished_since_recovery") => Some("Publication credit is missing since recovery"),
        Some("retention_pending") => Some("Retention publication is pending"),
        _ => None,
    };
    let reason = site
        .reason
        .or(head_reason)
        .or(detail.reason)
        .or(gap_reason)
        .or_else(|| {
            if !detail.issues.unreadable.is_empty() {
                Some("Catalog objects could not be read")
            } else if !repair && site.packs.is_some_and(|packs| packs.missing > 0) {
                Some("Recorded pack copies are missing or damaged")
            } else if site.owed_chunks.is_some_and(|owed| owed > 0) {
                Some(DESTINATION_OWED_CHUNKS)
            } else if site.kind == crate::storage::DestinationKind::Detached {
                Some("Destination is detached")
            } else {
                None
            }
        });
    let catalog_code = observed.and_then(|head| head.catalog_code);
    JsonDestination {
        id: site.id,
        label: &site.label,
        kind: site.kind.tag(),
        state: destination_state(site, observed, repair, latest, finished),
        latest_sealed_version: site.latest_sealed_version,
        refused: site.refused,
        reason,
        packs: site.packs.map(|packs| JsonPacks {
            checked: packs.checked,
            size_only: counts(packs.size_only),
            read: counts(packs.read),
            issues: json_issues(&site.pack_issues),
            repaired: site.repaired,
        }),
        owed_chunks: site.owed_chunks,
        catalog_code: catalog_code.map(|code| code.to_string()),
        catalog,
    }
}

fn destination_state(
    site: &crate::engine::verify::DestinationCheck,
    observed: Option<&crate::engine::verify::HeadReport>,
    repair: bool,
    latest: Option<i64>,
    finished: bool,
) -> Option<&'static str> {
    let catalog = &site.catalog;
    let head = observed.map(|head| &head.state);
    if site.kind == crate::storage::DestinationKind::Detached {
        Some("detached")
    } else if site.reason == Some(crate::engine::verify::DISK_ABSENT) {
        Some("absent")
    } else if site.refused
        || site.reason.is_some()
        || matches!(
            head,
            Some(
                HeadState::NotThisDestination(_)
                    | HeadState::Refused { .. }
                    | HeadState::Unknown(_)
            )
        )
        || catalog.reason.is_some()
        || catalog.gap == Some("lost")
        || (!repair && site.packs.is_some_and(|packs| packs.missing > 0))
        || (catalog.republished != Some(true) && !catalog.issues.unreadable.is_empty())
    {
        Some("failed")
    } else if site.owed_chunks.is_some_and(|owed| owed > 0)
        || matches!(
            catalog.gap,
            Some("unsealed" | "unpublished_since_recovery" | "retention_pending")
        )
        || (finished
            && site.owed_chunks.is_some()
            && matches!(head, Some(HeadState::Current { .. } | HeadState::Empty))
            && latest.is_some()
            && site.latest_sealed_version != latest)
    {
        Some("behind")
    } else if finished
        && site.owed_chunks == Some(0)
        && observed.is_some_and(|head| head.catalog_code.is_some())
        && (repair || catalog.checked.is_some())
        && latest.is_some()
        && site.latest_sealed_version == latest
    {
        Some("stored")
    } else {
        None
    }
}

fn json_issues(issues: &crate::engine::verify::ObjectIssues) -> serde_json::Value {
    serde_json::json!({
        "missing": super::json_paths(&issues.missing),
        "damaged": super::json_paths(&issues.damaged),
        "unreadable": super::json_paths(&issues.unreadable),
    })
}

/// Why the command has failed, if it has: what could not be checked or
/// repaired, and what the backup lacks now that the command is done.
fn failure(name: &str, repair: bool, deep: bool, report: &VerifyReport) -> Option<String> {
    let parts: Vec<String> = [
        trouble_summary(&report.troubles, repair),
        heads_summary(name, report),
        lack_summary(name, repair, deep, report),
    ]
    .into_iter()
    .flatten()
    .collect();

    if parts.is_empty() {
        None
    } else {
        Some(parts.join("\n"))
    }
}

/// The destinations that are not the ones on record (their markers say so),
/// those whose newest catalog head is not what this catalog knows of them,
/// and those not checked for want of the key cache of the backup `name`,
/// with what to do about each, if there are any. A repair does not put that
/// right: it is told before the repair is suggested.
fn heads_summary(name: &str, report: &VerifyReport) -> Option<String> {
    let told = |pick: fn(&HeadState) -> Option<&String>, heading: fn(usize) -> String| {
        let reasons: Vec<&String> = report
            .heads
            .iter()
            .filter_map(|head| pick(&head.state))
            .collect();
        (!reasons.is_empty()).then(|| {
            let mut summary = heading(reasons.len());
            for reason in reasons {
                summary.push_str("\n  ");
                summary.push_str(reason);
            }
            summary
        })
    };
    let parts: Vec<String> = [
        told(
            |state| match state {
                HeadState::NotThisDestination(why) => Some(why),
                _ => None,
            },
            |count| format!("{count} destination(s) are not the ones on record:"),
        )
        .map(|mut summary| {
            summary.push_str(
                "\nSettle the marker first: what is at that path is not this destination. Mount \
                 the right disk there, or move the destination with `backup edit`; until then \
                 `backup verify --repair` refuses it.",
            );
            summary
        }),
        told(
            |state| match state {
                HeadState::Refused { advice, .. } => Some(advice),
                _ => None,
            },
            |count| {
                format!(
                    "The newest catalog head at {count} destination(s) is not one this catalog \
                     knows:"
                )
            },
        ),
        key_cache_summary(name, report),
    ]
    .into_iter()
    .flatten()
    .collect();
    (!parts.is_empty()).then(|| parts.join("\n"))
}

/// What is missing when destinations were not checked for want of the key
/// cache of the backup `name`, and what brings it back, told once.
fn key_cache_summary(name: &str, report: &VerifyReport) -> Option<String> {
    let mut unchecked = report.heads.iter().filter_map(|head| match &head.state {
        HeadState::NoKeyCache(why) => Some(Ok(why)),
        HeadState::UnreadableKeyCache { why, private } => Some(Err((why, *private))),
        _ => None,
    });
    let state = unchecked.next()?;
    let count = 1 + unchecked.count();
    let cache = format!(
        "The marker and the newest head at {count} destination(s) were not checked: the key \
         cache of \"{name}\" (`{name}.wkey` in the configuration directory)"
    );
    let why = match state {
        Ok(why) => why,
        Err((why, true)) => {
            return Some(format!(
                "{cache} could not be read by this user.\n  {why}\nThe backup's owner can run the check."
            ));
        }
        Err((why, false)) => return Some(format!("{cache} could not be read.\n  {why}")),
    };
    // A cache that is there and was refused is never written over: it has
    // to go before a command can write it again.
    let why = why.as_ref().map_or_else(String::new, |why| {
        format!(
            "\n  {why}\nThe key cache that is there has to be corrected or removed before a \
             command can write it again."
        )
    });
    Some(format!(
        "{cache} is missing or unusable.{why}\nA command that asks for the recovery mnemonic \
         writes it: `backup run {name}` or `backup verify {name} --repair`, both of which \
         write to the destinations. \
         `verify` itself writes none and stays read-only; the pack copies and the credited \
         catalogs were checked without the key cache."
    ))
}

/// Whether a destination is not the one on record (its marker says so): a
/// repair refuses it until its marker is settled.
fn marker_unsettled(report: &VerifyReport) -> bool {
    report
        .heads
        .iter()
        .any(|head| matches!(head.state, HeadState::NotThisDestination(_)))
}

/// What has to be settled before a repair, which refuses a destination
/// whose marker is not the one on record or whose newest head is not one
/// this catalog knows: told after the advice to repair, as the markers and
/// heads told `place` (above, or told below).
fn settle_first(report: &VerifyReport, place: &str) -> String {
    let heads = report
        .heads
        .iter()
        .any(|head| matches!(head.state, HeadState::Refused { .. }));
    let what = match (marker_unsettled(report), heads) {
        (true, true) => "markers and heads",
        (true, false) => "markers",
        (false, true) => "heads",
        (false, false) => return String::new(),
    };
    format!(", once the {what} {place} are settled")
}

/// What a report says of the newest head at a destination.
fn head_line(state: &HeadState) -> String {
    let version = |version: &Option<u64>| {
        version.map_or_else(String::new, |version| format!(" (version {version})"))
    };
    match state {
        HeadState::Empty => {
            "EMPTY: it holds no catalog head, and none is on record there".to_string()
        }
        HeadState::Current {
            generation,
            version: latest,
            ahead: false,
        } => format!("generation {generation}{}, as on record", version(latest)),
        HeadState::Current {
            generation,
            version: latest,
            ahead: true,
        } => format!(
            "generation {generation}{}, of this catalog, newer than the head on record",
            version(latest)
        ),
        HeadState::NotAdmitted => "not admitted (see below)".to_string(),
        HeadState::NotThisDestination(_) => {
            "NOT THIS DESTINATION: its marker is not the one on record, and its newest head was \
             not compared (see below)"
                .to_string()
        }
        HeadState::NoKeyCache(None) => "NOT CHECKED: no key cache".to_string(),
        HeadState::NoKeyCache(Some(_)) => "NOT CHECKED: invalid key cache (see below)".to_string(),
        HeadState::UnreadableKeyCache { .. } => "NOT CHECKED: unreadable key cache".to_string(),
        HeadState::Refused { summary, .. } => summary.clone(),
        HeadState::Unknown(_) => "NOT CHECKED (see below)".to_string(),
    }
}

/// The catalog generation of each destination, as the command found it:
/// the number to keep for `backup recover --at-least`.
fn print_heads(out: &mut Output, report: &VerifyReport) {
    if report.heads.is_empty() {
        return;
    }
    out.line(format_args!("Catalog heads:"));
    for head in &report.heads {
        out.line(format_args!(
            "  {}: {}",
            crate::utils::format::escaped_text(&head.name),
            head_line(&head.state)
        ));
    }
    super::print_catalog_codes(
        out,
        report
            .heads
            .iter()
            .filter_map(|head| head.catalog_code.map(|code| (head.name.as_str(), code))),
    );
}

/// What the backup lacks when the command is done, if anything.
///
/// A check changes nothing, so every copy it found missing still is, and a
/// record of a copy that is gone still stands (the next run would go by it). A
/// repair has dealt with both, except for the content it could not recover.
fn lack_summary(name: &str, repair: bool, deep: bool, report: &VerifyReport) -> Option<String> {
    let mut lacks = Vec::new();
    if !repair && report.pack_copies.missing > 0 {
        lacks.push(format!(
            "{} recorded pack copy(ies) are gone or damaged.{}",
            report.pack_copies.missing,
            damaged_note(report)
        ));
    }
    if report.missing > 0 {
        lacks.push(format!("Missing chunk copies: {}.", report.missing));
    }
    if !report.lost_catalogs.is_empty() {
        lacks.push(format!(
            "What was backed up last cannot be recovered from {} destination(s) alone.",
            report.lost_catalogs.len()
        ));
    }
    if !report.unpublished_since_recovery.is_empty() {
        lacks.push(format!(
            "This catalog was recovered and has no publication credit at {} destination(s) yet.",
            report.unpublished_since_recovery.len()
        ));
    }
    if !report.unsettled_catalogs.is_empty() {
        lacks.push(format!(
            "At {} destination(s) the newest catalog head or the marker is not what this catalog \
             knows (told above).",
            report.unsettled_catalogs.len()
        ));
    }
    if !report.retention_pending.is_empty() {
        lacks.push(format!(
            "Retention publication is pending at {} destination(s).",
            report.retention_pending.len()
        ));
    }
    if !repair
        && (report.pack_copies.missing > 0
            || report.missing > 0
            || !report.lost_catalogs.is_empty()
            || !report.unpublished_since_recovery.is_empty()
            || !report.retention_pending.is_empty())
    {
        lacks.push(format!(
            "Run `{}` to repair the destination(s){}.",
            repair_command(name, deep),
            settle_first(report, "above")
        ));
    }
    (!lacks.is_empty()).then(|| lacks.join("\n"))
}

/// The repair that puts right what a check found. What a deep check found is
/// found again only by a repair that reads the copies too: one that goes by
/// their size would accept a copy with different bytes of the same length.
fn repair_command(name: &str, deep: bool) -> String {
    format!(
        "backup verify {name} --repair{}",
        if deep { " --deep" } else { "" }
    )
}

/// A sentence counting copies that are in place but differ from the bytes on
/// record, when there are any.
fn damaged_note(report: &VerifyReport) -> String {
    if report.damaged == 0 {
        return String::new();
    }

    format!(
        " {} of them are in place and damaged (not the bytes that were stored).",
        report.damaged
    )
}

/// The troubles of a check or a repair as one message, if there are any.
fn trouble_summary(troubles: &Sample, repair: bool) -> Option<String> {
    if troubles.is_empty() {
        return None;
    }
    let mut summary = format!(
        "{} thing(s) at the destinations could not be {}:",
        troubles.len(),
        if repair {
            "checked, repaired or published"
        } else {
            "checked"
        }
    );
    let mut disk_advice = false;
    let check_disk = crate::storage::CHECK_DISK_PATH;
    for trouble in troubles.iter().take(TROUBLES_SHOWN) {
        summary.push_str("\n  ");
        if !repair && trouble.contains(check_disk) {
            disk_advice = true;
            summary.push_str(&trouble.replace(check_disk, ""));
        } else {
            summary.push_str(trouble);
        }
    }
    let more = troubles.len().saturating_sub(TROUBLES_SHOWN);
    if more > 0 {
        summary.push_str("\n  (and ");
        summary.push_str(&more.to_string());
        summary.push_str(" more)");
    }
    if disk_advice {
        summary.push_str(
            "\nCheck each missing destination's path; if it is on a disk, mount the original disk.",
        );
    }
    // A check only reads; a repair has recorded what it found gone.
    summary.push_str(if repair {
        "\nA copy that was found gone or damaged is recorded as such; the copies that could not \
         be looked at or read are on record as they were. Run the command again once the destinations \
         can be read and written."
    } else {
        "\nNothing was recorded: a check only reads. Run it again once the destinations can be \
         read."
    });

    Some(summary)
}

/// The destinations where the published catalog that seals the versions is
/// gone, damaged or out of date, and what a repair did about it.
fn print_lost_catalogs(
    out: &mut Output,
    name: &str,
    repair: bool,
    deep: bool,
    report: &VerifyReport,
) {
    for request in &report.republish_requested {
        out.line(format_args!("  {request}"));
    }
    if !report.republished.is_empty() {
        out.line(format_args!(
            "The published catalog was gone or damaged at {} destination(s); it was published \
             there again:",
            report.republished.len()
        ));
        for republished in &report.republished {
            out.line(format_args!("  {republished}"));
        }
    }
    for pending in &report.retention_pending {
        out.line(format_args!("  {pending}."));
    }
    for line in catalog_gaps(name, repair, deep, report) {
        out.line(format_args!("{line}"));
    }
}

/// The lines that tell where what was backed up last cannot be recovered
/// from a destination alone, each case under a first line of its own. What
/// the newest head there is comes first: one that is not what this catalog
/// knows of the destination (settle it first: a repair refuses it), and one
/// that could not be looked at or was not checked (what is published there
/// is not known). Then a published catalog that is gone, damaged or older,
/// and last this catalog, recovered, with no publication credit there yet
/// while the newest head there is one it knows (a local fact: the catalog
/// that head names there was not checked).
fn catalog_gaps(name: &str, repair: bool, deep: bool, report: &VerifyReport) -> Vec<String> {
    let mut lines = Vec::new();
    let mut told = |first: String, entries: &[String]| {
        if !entries.is_empty() {
            lines.push(first);
            lines.extend(entries.iter().map(|entry| format!("  {entry}")));
        }
    };
    told(
        format!(
            "At {} destination(s) no publication of this catalog is known to have the latest \
             version, and the newest catalog head there, or the marker, is not what this \
             catalog knows (see the catalog heads): settle that first, as told with them; \
             `backup verify {name} --repair` refuses such a destination until then:",
            report.unsettled_catalogs.len()
        ),
        &report.unsettled_catalogs,
    );
    told(
        format!(
            "At {} destination(s) the newest catalog head could not be looked at (not mounted, \
             or not reachable) or was not checked, so whether what was backed up last can be \
             recovered from there alone is not known; check again once what is told about \
             them is settled:",
            report.unreached_catalogs.len()
        ),
        &report.unreached_catalogs,
    );
    let lost = if repair {
        format!(
            "The published catalog is gone or damaged at {} destination(s), and could not be \
             published there again:",
            report.lost_catalogs.len()
        )
    } else {
        format!(
            "What was backed up last cannot be recovered from {} destination(s) alone: the \
             catalog published there is gone, damaged or older. Run `{}` to publish it{}:",
            report.lost_catalogs.len(),
            repair_command(name, deep),
            settle_first(report, "told below")
        )
    };
    told(lost, &report.lost_catalogs);
    told(
        format!(
            "This catalog was recovered and has no publication credit at {} destination(s) \
             yet. The newest catalog head there is one this catalog knows, but the catalog it \
             names there was not checked: this check checks only a catalog it has credit for. \
             `backup run {name}` or `backup verify {name} --repair` publishes this catalog \
             there, and a check after that checks it:",
            report.unpublished_since_recovery.len()
        ),
        &report.unpublished_since_recovery,
    );
    lines
}

fn print_packs(
    out: &mut Output,
    name: &str,
    repair: bool,
    deep: bool,
    report: &VerifyReport,
    packs: &crate::engine::verify::PackCopiesChecked,
) {
    out.line(format_args!(
        "Checked {} recorded pack copy(ies) across {} destination(s) for \"{name}\".",
        packs.checked, report.destinations
    ));
    if packs.missing > 0 {
        out.line(format_args!(
            "Gone or damaged pack copies: {}.{}",
            packs.missing,
            damaged_note(report)
        ));
        for line in lost_copy_lines(report) {
            out.line(format_args!("{line}"));
        }
    }
    if repair {
        if report.repaired_by_copy > 0 {
            out.line(format_args!(
                "Counted {} pack copy(ies) from existing packs, including {} copy(ies) from packs found without a record.",
                report.repaired_by_copy, report.from_unrecorded
            ));
        }
        if report.repaired_by_reseal > 0 {
            out.line(format_args!(
                "Counted {} pack copy(ies) resealed from source files.",
                report.repaired_by_reseal
            ));
        }
    }
    if report.missing > 0 {
        out.line(format_args!("Missing chunk copies: {}.", report.missing));
    }
    if !report.unrecoverable.is_empty() {
        out.line(format_args!(
            "Content objects with chunks still missing after repair: {}.",
            report.unrecoverable.len()
        ));
        print_unrecoverable_ids(out, report);
    }
    print_lost_catalogs(out, name, repair, deep, report);
}

/// The gone or damaged copies a report names, each with its object as the
/// store names it: the first [`TROUBLES_SHOWN`], then how many more.
fn lost_copy_lines(report: &VerifyReport) -> Vec<String> {
    let mut lines: Vec<String> = report
        .lost_copies
        .iter()
        .take(TROUBLES_SHOWN)
        .map(|copy| format!("  {copy}"))
        .collect();
    let more = report.lost_copies.len().saturating_sub(lines.len());
    if more > 0 {
        lines.push(format!("  (and {more} more)"));
    }
    lines
}

fn print_report(out: &mut Output, name: &str, repair: bool, depth: Depth, report: &VerifyReport) {
    let packs = &report.pack_copies;
    if let Depth::Part(part) = depth
        && !part.is_whole()
    {
        out.line(format_args!(
            "Deep check part {part} of \"{name}\".\n\
             Read {} of the recorded pack copies in full ({} bytes).\n\
             Checked {} of the recorded pack copies by size alone ({} bytes).\n\
             It did not read all packs of the other parts in full.",
            packs.read.copies, packs.read.bytes, packs.size_only.copies, packs.size_only.bytes,
        ));
    }
    print_packs(out, name, repair, depth != Depth::Size, report, packs);
    print_heads(out, report);
}

/// The sentences every report of protection ends with: what the probes
/// cannot show.
const PROTECTION_LIMITS: &str = "These checks show what this key was allowed to do just now, at \
     the names it was tried at. They cannot show who else can change the bucket's settings, or \
     that the provider keeps its promises. A policy that names objects one by one, or another \
     prefix, can answer these samples differently from the real objects.";

/// What every report that sent probes says of them.
const PROBES_WRITE: &str = "This command writes to the destination: it is not a read-only \
     check, and it should not be scheduled. The delete probes are sent in the archival \
     directories on purpose (a policy may allow deletes under .tmp/ only, so a probe there would \
     show nothing about the archive). The destination marker was not probed: a delete there, if \
     allowed, would hide it.";

/// `verify --protection`: what the keys of each S3 destination were
/// allowed to do there, at a few names. A report whatever it finds; it
/// fails only when a destination could not be checked (a marker not read or
/// not on record, a probe that could not be made, a store not opened).
async fn report_protection(name: &str, globals: &GlobalArgs) -> Result<()> {
    let report = protection(&globals.home, name).await?;
    let mut out = Output::stdout();
    if !globals.quiet {
        write!(out, "{}", protection_text(name, &report))?;
    }
    let failed = report
        .destinations
        .iter()
        .filter(|destination| destination.found.not_checked())
        .count();
    if failed > 0 {
        return Err(anyhow!(
            "{failed} destination(s) could not be checked: the marker could not be read or is \
             not the one on record, or a probe could not be made"
        ));
    }
    out.finish(Ok(()))
}

fn protection_text(name: &str, report: &ProtectionReport) -> String {
    let mut text = format!(
        "What the keys of \"{name}\" were allowed to do at each destination, at the names tried \
         just now:\n"
    );
    let mut probed = false;
    for destination in &report.destinations {
        let label = crate::utils::format::escaped_text(&destination.label);
        let said = match &destination.found {
            Found::S3(marker, found) => {
                probed = true;
                let _ = write!(
                    text,
                    "  {label}:\n{}",
                    protection_lines(marker, found, destination.retention)
                );
                continue;
            }
            Found::Disk => "not checked: on a disk, deletion is governed by the OS permissions \
                 of the user running backup"
                .to_string(),
            Found::Detached => "not checked: detached, at no place".to_string(),
            Found::NotEnrolled => {
                "not checked: never enrolled, so nothing is sent there".to_string()
            }
            Found::Unopened(why) => format!("could not be checked: {why}"),
            Found::Unread(why) => {
                format!("could not be checked: this key cannot read the destination ({why})")
            }
            Found::NotOnRecord(why) => format!(
                "could not be checked: its marker is not the one on record ({why}); no probe was \
                 sent"
            ),
        };
        let _ = writeln!(text, "  {label}: {said}");
    }
    if probed {
        text.push_str(PROBES_WRITE);
        text.push('\n');
    }
    text.push_str(PROTECTION_LIMITS);
    text.push('\n');
    text
}

/// The lines of one S3 destination's report: how its marker was read, the
/// bucket's default retention, what each probe was answered, the summary
/// and what the probes left there.
fn protection_lines(
    marker: &MarkerRead,
    found: &Protection,
    retention: Option<Retention>,
) -> String {
    let marker = match marker {
        MarkerRead::OnRecord => "read whole, the one on record".to_string(),
        MarkerRead::OfItsLength(None) => {
            "read whole, of a marker's length (not judged: there is no key cache)".to_string()
        }
        MarkerRead::OfItsLength(Some(why)) => {
            format!("read whole, of a marker's length (not judged: {why})")
        }
    };
    let configured = retention.map_or_else(
        || "none recorded: new objects inherit the bucket default, if any".to_string(),
        |retention| {
            format!("{retention}, as recorded in the catalog and sent with each archival create")
        },
    );
    let mut lines = format!(
        "    marker: {marker}\n    configured retention: {configured}\n    Object Lock: {}\n    \
         versioning: {}\n    deletes:\n",
        found.lock_words(),
        found.versioning_words(),
    );
    for line in found.delete_lines() {
        let _ = writeln!(lines, "      {line}");
    }
    let summary = found
        .summary()
        .unwrap_or_else(|| format!("none: could not be probed: {}", found.failures().join("; ")));
    let _ = write!(
        lines,
        "    overwrite: {}\n    summary: {summary}\n",
        found.overwrite_line()
    );
    for left in found.left_behind() {
        let _ = writeln!(lines, "    left there: {left}");
    }
    lines
}

fn print_unrecoverable_ids(out: &mut Output, report: &VerifyReport) {
    for id in &report.unrecoverable {
        out.line(format_args!("  {id}"));
    }
    if report.unrecoverable.more() > 0 {
        out.line(format_args!("  (and {} more)", report.unrecoverable.more()));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        cli::{actions::run, exit},
        engine::{
            create::{CreateBackupRequest, created as create},
            lock::CatalogLock,
            testing::TempRoot,
            wkey,
        },
    };
    use anyhow::{Context, anyhow};
    use std::fs;

    /// Troubles are listed, up to a point, and make the command fail.
    #[test]
    fn troubles_are_listed_and_counted() -> Result<()> {
        assert_eq!(trouble_summary(&Sample::default(), true), None);

        let two = Sample::from(vec![
            "cannot store b at /y".to_string(),
            "cannot read a at /x".to_string(),
        ]);
        let summary = trouble_summary(&two, true).ok_or_else(|| anyhow!("no summary"))?;
        assert!(summary.starts_with(
            "2 thing(s) at the destinations could not be checked, repaired or published:"
        ));
        assert!(summary.contains("\n  cannot read a at /x\n  cannot store b at /y\n"));
        assert!(summary.contains("found gone or damaged is recorded"));
        assert!(!summary.contains("more)"));

        // A check changes nothing, and does not say that it did.
        let summary = trouble_summary(&two, false).ok_or_else(|| anyhow!("no summary"))?;
        assert!(summary.starts_with("2 thing(s) at the destinations could not be checked:"));
        assert!(summary.contains("Nothing was recorded"));
        assert!(!summary.contains("is recorded as such"));

        let many: Sample = (0..TROUBLES_SHOWN + 3)
            .rev()
            .map(|n| format!("trouble {n:02}"))
            .collect::<Vec<_>>()
            .into();
        let summary = trouble_summary(&many, true).ok_or_else(|| anyhow!("no summary"))?;
        assert!(summary.contains("trouble 19\n  (and 3 more)"));
        assert!(!summary.contains("trouble 20"));

        Ok(())
    }

    /// After a recovery, a destination whose newest head is not one the
    /// catalog knows, one that could not be looked at, one whose published
    /// catalog is lost and one with no publication credit yet are each told
    /// under a first line of its own, in that order: what the head is comes
    /// before any advice to publish, only the lost one is told as gone,
    /// damaged or older, and the credit is told as a local fact, with the
    /// catalog there not checked and nothing promised of a publication.
    #[test]
    fn each_catalog_gap_has_its_own_first_line() {
        let first = |report: &VerifyReport| {
            catalog_gaps("t", false, false, report)
                .first()
                .cloned()
                .unwrap_or_default()
        };
        let since = VerifyReport {
            unpublished_since_recovery: vec!["/mnt/a: recovered".into()],
            ..report()
        };
        let told = first(&since);
        assert!(told.starts_with("This catalog was recovered and has no publication credit"));
        assert!(told.contains("was not checked"), "{told}");
        assert!(told.contains("`backup run t` or `backup verify t --repair`"));
        assert!(!told.contains("gone, damaged or older"), "{told}");
        assert!(!told.contains("can be recovered from there"), "{told}");

        let unsettled = VerifyReport {
            unsettled_catalogs: vec!["/mnt/d: not what this catalog knows".into()],
            heads: vec![crate::engine::verify::HeadReport {
                catalog_code: None,
                id: 0,
                name: "/mnt/d".to_string(),
                state: HeadState::Refused {
                    reason: "Destination holds a newer catalog",
                    summary: "ROLLED BACK".to_string(),
                    advice: "find out why".to_string(),
                },
            }],
            ..report()
        };
        let told = first(&unsettled);
        assert!(told.contains("settle that first"), "{told}");
        assert!(!told.contains("recovered"), "{told}");
        let lack = lack_summary("t", false, false, &unsettled).unwrap_or_default();
        assert!(lack.contains("not what this catalog knows"), "{lack}");

        let unreached = VerifyReport {
            unreached_catalogs: vec!["/mnt/b: not looked at".into()],
            ..report()
        };
        let told = first(&unreached);
        assert!(told.contains("could not be looked at (not mounted, or not reachable)"));
        assert!(!told.contains("gone, damaged or older"), "{told}");

        let lost = VerifyReport {
            lost_catalogs: vec!["/mnt/c: head 2 is gone".into()],
            ..report()
        };
        assert!(first(&lost).contains("gone, damaged or older"));

        let all = VerifyReport {
            unpublished_since_recovery: since.unpublished_since_recovery,
            unreached_catalogs: unreached.unreached_catalogs,
            lost_catalogs: lost.lost_catalogs,
            unsettled_catalogs: unsettled.unsettled_catalogs,
            heads: unsettled.heads,
            ..report()
        };
        let lines = catalog_gaps("t", false, false, &all);
        assert_eq!(lines.len(), 8, "{lines:?}");
        let at = |what: &str| lines.iter().position(|line| line.contains(what));
        let firsts = [
            "settle that first",
            "could not be looked at",
            "gone, damaged or older",
            "no publication credit",
        ];
        assert!(firsts.iter().all(|what| at(what).is_some()), "{lines:?}");
        assert!(at("settle that first") < at("could not be looked at"));
        assert!(at("could not be looked at") < at("gone, damaged or older"));
        assert!(at("gone, damaged or older") < at("no publication credit"));
        // A repair refuses a destination whose head is refused: its advice
        // says to settle the heads first.
        assert!(
            lines
                .iter()
                .any(|line| line.contains("once the heads told below are settled")),
            "{lines:?}"
        );
        let lack = lack_summary("t", false, false, &all).unwrap_or_default();
        assert!(
            lack.contains("no publication credit at 1 destination(s) yet"),
            "{lack}"
        );
        assert!(lack.contains("once the heads above are settled"), "{lack}");
    }

    fn report() -> VerifyReport {
        VerifyReport {
            destinations: 2,
            pack_copies: crate::engine::verify::PackCopiesChecked {
                checked: 5,
                missing: 0,
                ..Default::default()
            },
            missing: 0,
            damaged: 0,
            lost_copies: Sample::default(),
            from_unrecorded: 0,
            repaired_by_copy: 0,
            repaired_by_reseal: 0,
            unrecoverable: Sample::default(),
            lost_catalogs: Vec::new(),
            unpublished_since_recovery: Vec::new(),
            unreached_catalogs: Vec::new(),
            unsettled_catalogs: Vec::new(),
            retention_pending: Vec::new(),
            republished: Vec::new(),
            republish_requested: Vec::new(),
            troubles: Sample::default(),
            unqueued_pack_reads: 0,
            scratch_warnings: Vec::new(),
            probe_warnings: Vec::new(),
            heads: Vec::new(),
            started: false,
            sites: Vec::new(),
            unreadable_sources: None,
            stop_reason: "Verification could not finish",
            check_reasons: Vec::new(),
            latest_version: None,
        }
    }

    /// The gone or damaged copies are named, the first twenty of them in
    /// order, then how many more there are.
    #[test]
    fn lost_copies_are_named_up_to_twenty() {
        let mut report = report();
        assert_eq!(lost_copy_lines(&report), [] as [String; 0]);
        report.lost_copies = (0..25)
            .map(|n| format!("s3://h/b/p: p/ns/packs/{n:02}/x (damaged)"))
            .collect::<Vec<_>>()
            .into();
        let lines = lost_copy_lines(&report);
        assert_eq!(lines.len(), TROUBLES_SHOWN + 1);
        assert_eq!(
            lines.first().map(String::as_str),
            Some("  s3://h/b/p: p/ns/packs/00/x (damaged)")
        );
        assert_eq!(lines.last().map(String::as_str), Some("  (and 5 more)"));
    }

    /// Each destination's catalog generation is told; a head this catalog
    /// does not know fails the command with what to do about it, and a
    /// repair, which would not put it right, is not suggested for it.
    #[test]
    fn heads_are_told_and_a_refused_one_fails() -> Result<()> {
        use crate::engine::verify::HeadReport;
        assert_eq!(
            head_line(&HeadState::Current {
                generation: 42,
                version: Some(17),
                ahead: false
            }),
            "generation 42 (version 17), as on record"
        );
        assert_eq!(
            head_line(&HeadState::Empty),
            "EMPTY: it holds no catalog head, and none is on record there"
        );
        let head = |state| HeadReport {
            catalog_code: None,
            id: 0,
            name: "/mnt/a".to_string(),
            state,
        };
        let current = VerifyReport {
            heads: vec![head(HeadState::Current {
                generation: 42,
                version: None,
                ahead: true,
            })],
            ..report()
        };
        assert_eq!(failure("t", false, false, &current), None);
        let refused = VerifyReport {
            heads: vec![head(HeadState::Refused {
                reason: "Destination holds a newer catalog",
                summary: "ROLLED BACK".to_string(),
                advice: "/mnt/a holds head 38: find out why".to_string(),
            })],
            ..report()
        };
        let said = failure("t", false, false, &refused).context("a check passed")?;
        assert_eq!(
            said,
            "The newest catalog head at 1 destination(s) is not one this catalog knows:\n  \
             /mnt/a holds head 38: find out why"
        );
        let swapped = VerifyReport {
            heads: vec![head(HeadState::NotThisDestination(
                "/mnt/a is not the destination on record".to_string(),
            ))],
            ..report()
        };
        assert!(
            swapped
                .heads
                .first()
                .is_some_and(|head| head_line(&head.state).starts_with("NOT THIS DESTINATION"))
        );
        let said = failure("t", false, false, &swapped).context("a check passed")?;
        assert_eq!(
            said,
            "1 destination(s) are not the ones on record:\n  /mnt/a is not the destination on \
             record\nSettle the marker first: what is at that path is not this destination. \
             Mount the right disk there, or move the destination with `backup edit`; until \
             then `backup verify --repair` refuses it."
        );
        Ok(())
    }

    /// A destination that is not the one on record: its line says its newest
    /// head was not compared, and the repair that other troubles call for is
    /// suggested only once its marker is settled.
    #[test]
    fn a_destination_not_on_record_is_settled_before_a_repair() -> Result<()> {
        use crate::engine::verify::HeadReport;
        let swapped = HeadState::NotThisDestination("/mnt/a is another one".to_string());
        assert_eq!(
            head_line(&swapped),
            "NOT THIS DESTINATION: its marker is not the one on record, and its newest head \
             was not compared (see below)"
        );
        let lost = VerifyReport {
            lost_catalogs: vec!["/mnt/a: head 1 is damaged".into()],
            ..report()
        };
        let said = failure("t", false, false, &lost).context("a check passed")?;
        assert!(
            said.ends_with("Run `backup verify t --repair` to repair the destination(s)."),
            "{said}"
        );
        let lost = VerifyReport {
            heads: vec![HeadReport {
                catalog_code: None,
                id: 0,
                name: "/mnt/a".to_string(),
                state: swapped,
            }],
            ..lost
        };
        let said = failure("t", false, false, &lost).context("a check passed")?;
        let (marker, repair) = (
            said.find("Settle the marker first")
                .context("no marker advice")?,
            said.find(
                "Run `backup verify t --repair` to repair the destination(s), once the \
                       markers above are settled.",
            )
            .context("no repair advice after the marker")?,
        );
        assert!(marker < repair, "{said}");
        Ok(())
    }

    /// Without a usable key cache each destination's line is short, and the
    /// command fails once with what is missing and what writes it again (the
    /// reason a cache there is refused told once, not per destination); it
    /// is no trouble at the destinations.
    #[test]
    fn a_missing_key_cache_is_told_once() -> Result<()> {
        use crate::engine::verify::HeadReport;
        let head = |name: &str, why: Option<&str>| HeadReport {
            catalog_code: None,
            id: 0,
            name: name.to_string(),
            state: HeadState::NoKeyCache(why.map(str::to_string)),
        };
        assert_eq!(
            head_line(&HeadState::NoKeyCache(None)),
            "NOT CHECKED: no key cache"
        );
        // A cache that is there and refused is not told as missing.
        assert_eq!(
            head_line(&HeadState::NoKeyCache(Some(
                "it is not a regular file".to_string()
            ))),
            "NOT CHECKED: invalid key cache (see below)"
        );
        let missing = VerifyReport {
            heads: vec![head("/mnt/a", None), head("/mnt/b", None)],
            ..report()
        };
        let said = failure("t", false, false, &missing).context("a check passed")?;
        assert_eq!(
            said,
            "The marker and the newest head at 2 destination(s) were not checked: the key cache \
             of \"t\" (`t.wkey` in the configuration directory) is missing or unusable.\nA \
             command that asks for the recovery mnemonic writes it: `backup run t` or `backup \
             verify t --repair`, both of which write to the destinations. `verify` itself \
             writes none and stays read-only; the pack copies and the credited catalogs were \
             checked without the key cache."
        );
        let refused_one = "has to be corrected or removed before a command can write it again";
        let open = "The key cache /c/t.wkey has group or other permissions set (mode 644)";
        let refused = VerifyReport {
            heads: vec![head("/mnt/a", Some(open)), head("/mnt/b", Some(open))],
            ..report()
        };
        let said = failure("t", false, false, &refused).context("a check passed")?;
        assert_eq!(said.matches(open).count(), 1, "{said}");
        assert_eq!(said.matches(refused_one).count(), 1, "{said}");
        assert!(said.contains("at 2 destination(s)"), "{said}");
        assert!(!said.contains("could not be checked:"), "{said}");
        Ok(())
    }

    #[test]
    fn pack_repair_fails_for_chunks_still_owed() {
        let repaired = VerifyReport {
            pack_copies: crate::engine::verify::PackCopiesChecked {
                checked: 2,
                missing: 1,
                ..Default::default()
            },
            damaged: 1,
            repaired_by_copy: 1,
            ..report()
        };
        assert!(failure("t", false, true, &repaired).is_some());
        assert_eq!(failure("t", true, true, &repaired), None);
        let incomplete = VerifyReport {
            missing: 1,
            ..repaired
        };
        assert_eq!(
            failure("t", true, true, &incomplete).as_deref(),
            Some("Missing chunk copies: 1.")
        );
    }

    #[test]
    fn a_check_suggests_repair_when_only_the_published_catalog_is_missing() -> Result<()> {
        let report = VerifyReport {
            lost_catalogs: vec!["/destination".into()],
            ..report()
        };
        let said = failure("t", false, true, &report).context("a check passed")?;
        assert!(said.contains("cannot be recovered from 1 destination(s) alone"));
        assert!(said.contains("backup verify t --repair --deep"));
        Ok(())
    }

    #[test]
    fn a_backup_that_is_not_whole_makes_the_command_fail() -> Result<()> {
        use crate::engine::verify::PackCopiesChecked;
        for repair in [false, true] {
            assert_eq!(failure("t", repair, false, &report()), None);
        }

        // A recorded pack can be missing without leaving any version short of chunks.
        let damaged = VerifyReport {
            pack_copies: PackCopiesChecked {
                checked: 5,
                missing: 2,
                ..Default::default()
            },
            damaged: 1,
            ..report()
        };
        let said = failure("t", false, true, &damaged).ok_or_else(|| anyhow!("a check passed"))?;
        assert!(said.starts_with("2 recorded pack copy(ies) are gone or damaged."));
        assert!(said.contains("1 of them are in place and damaged"));
        assert!(
            said.ends_with("Run `backup verify t --repair --deep` to repair the destination(s).")
        );
        assert_eq!(failure("t", true, false, &damaged), None);

        let both = VerifyReport {
            missing: 1,
            troubles: vec!["cannot read a at /x".to_string()].into(),
            ..report()
        };
        let said = failure("t", false, false, &both).ok_or_else(|| anyhow!("a check passed"))?;
        assert!(said.starts_with("1 thing(s) at the destinations could not be checked:"));
        assert!(said.contains("\nMissing chunk copies: 1."));
        assert!(said.ends_with("Run `backup verify t --repair` to repair the destination(s)."));
        Ok(())
    }

    /// A check of a backup that lost a pack fails, also when it prints nothing;
    /// the repair that gets it back succeeds, and so does the check after it.
    #[tokio::test]
    async fn a_check_fails_until_the_backup_is_whole_again() -> Result<()> {
        // A source is a canonical path, which the temporary directory may not be.
        let tmp = TempRoot::new()?;
        let (cfg, src) = (tmp.path().join("cfg"), tmp.path().join("src"));
        let dests = [tmp.path().join("one"), tmp.path().join("two")];
        crate::engine::create::make_config_dir(&cfg)?;
        fs::create_dir_all(&src)?;
        fs::write(src.join("a.txt"), b"kept in two places")?;
        create(CreateBackupRequest {
            retention: Vec::new(),
            name: "t".to_string(),
            config_dir: cfg.clone(),
            directories: vec![src],
            files: Vec::new(),
            destinations: dests
                .iter()
                .map(|dest| dest.to_string_lossy().into_owned())
                .collect(),
        })?;
        let globals = GlobalArgs::new(&cfg, true);
        let run = Action::Run {
            label: None,
            strict: false,
            s3_limits: Vec::new(),
            json: false,
            name: "t".to_string(),
            gitignore: false,
            no_ignore: false,
            exclude_caches: false,
            dry_run: false,
            metadata_only: false,
            rehash: false,
            ignore_inode: false,
            ignore_ctime: false,
            accept_unmounted: Vec::new(),
            carry_unmounted: false,
            allow_absent: false,
            temp_dir: None,
            wait: false,
        };
        run::handle(run, globals.clone()).await?;
        handle(verify_action(false), &globals).await?;

        // What the backup has at the second destination is gone; the
        // destination is still there.
        let [_, second] = &dests;
        let namespace = crate::engine::testing::namespace_dir(second)?;
        fs::remove_dir_all(namespace.join("packs"))?;
        let Err(err) = handle(verify_action(false), &globals).await else {
            return Err(anyhow!("a check passed over a missing pack"));
        };
        assert_eq!(exit::status(&err), 1, "{err:#}");
        assert!(
            format!("{err:#}").contains("1 recorded pack copy(ies) are gone or damaged"),
            "{err:#}"
        );

        handle(verify_action(true), &globals).await?;
        handle(verify_action(false), &globals).await
    }

    /// Two backups at one destination keep apart: each runs, publishes its
    /// catalog in its own namespace, and checks whole; a repair of one
    /// touches nothing of the other.
    #[tokio::test]
    async fn two_backups_share_a_destination() -> Result<()> {
        let tmp = TempRoot::new()?;
        let (cfg, dest) = (tmp.path().join("cfg"), tmp.path().join("dest"));
        crate::engine::create::make_config_dir(&cfg)?;
        let globals = GlobalArgs::new(&cfg, true);
        let mut namespaces = Vec::new();
        for name in ["t", "u"] {
            let src = tmp.path().join(format!("src-{name}"));
            fs::create_dir_all(&src)?;
            fs::write(src.join("a.txt"), format!("only in {name}"))?;
            create(CreateBackupRequest {
                retention: Vec::new(),
                name: name.to_string(),
                config_dir: cfg.clone(),
                directories: vec![src],
                files: Vec::new(),
                destinations: vec![dest.to_string_lossy().into_owned()],
            })?;
            let run = Action::Run {
                label: None,
                strict: false,
                s3_limits: Vec::new(),
                json: false,
                name: name.to_string(),
                gitignore: false,
                no_ignore: false,
                exclude_caches: false,
                dry_run: false,
                metadata_only: false,
                rehash: false,
                ignore_inode: false,
                ignore_ctime: false,
                accept_unmounted: Vec::new(),
                carry_unmounted: false,
                allow_absent: false,
                temp_dir: None,
                wait: false,
            };
            run::handle(run, globals.clone()).await?;
        }
        for entry in fs::read_dir(&dest)? {
            let path = entry?.path();
            if path.is_dir() {
                namespaces.push(path);
            }
        }
        assert_eq!(namespaces.len(), 2, "{namespaces:?}");
        for namespace in &namespaces {
            assert!(namespace.join("heads").join("1").is_file());
            assert!(namespace.join("catalog-manifests").is_dir());
            assert!(namespace.join("catalog-pieces").is_dir());
        }
        let check = |name: &str, repair| Action::Verify {
            json: false,
            name: name.to_string(),
            repair,
            temp_dir: None,
            depth: Depth::Bytes,
            wait: false,
            protection: false,
        };
        for name in ["t", "u"] {
            handle(check(name, false), &globals).await?;
        }
        // A repair of one with nothing to do leaves the other as it was.
        let before = crate::engine::testing::tree(&dest)?;
        handle(check("t", true), &globals).await?;
        assert_eq!(crate::engine::testing::tree(&dest)?, before);
        handle(check("u", false), &globals).await
    }

    fn verify_action(repair: bool) -> Action {
        Action::Verify {
            json: false,
            name: "t".to_string(),
            repair,
            temp_dir: None,
            depth: Depth::Size,
            wait: false,
            protection: false,
        }
    }

    fn cache_backup(tmp: &TempRoot) -> Result<GlobalArgs> {
        let cfg = tmp.path().join("cfg");
        crate::engine::create::make_config_dir(&cfg)?;
        create(CreateBackupRequest {
            retention: Vec::new(),
            name: "t".to_string(),
            config_dir: cfg.clone(),
            directories: Vec::new(),
            files: Vec::new(),
            destinations: vec![
                tmp.path()
                    .join("disk")
                    .into_os_string()
                    .into_string()
                    .map_err(|_| anyhow!("non-UTF-8 destination"))?,
            ],
        })?;
        Ok(GlobalArgs::new(&cfg, true))
    }

    #[tokio::test]
    async fn private_key_cache_advice_depends_on_the_catalog_owner() -> Result<()> {
        use crate::engine::ownership::tests::run_as;
        use rustix::fs::{Uid, chown};
        use std::{os::unix::fs::PermissionsExt, path::Path};

        const CHILD: &str = "BACKUP_TEST_PRIVATE_CACHE";
        const READER: u32 = 65534;
        if let Some(dir) = std::env::var_os(CHILD) {
            let cfg = Path::new(&dir).join("cfg");
            let globals = GlobalArgs::new(&cfg, true);
            let denied = handle(verify_action(false), &globals)
                .await
                .err()
                .context("read root's private cache")?
                .to_string();
            assert!(!denied.contains("corrected or removed"), "{denied}");
            if rustix::fs::stat(cfg.join("t.db"))?.st_uid == READER {
                assert!(
                    denied.contains("uid 0") && denied.contains("chown"),
                    "{denied}"
                );
                assert!(!denied.contains("owner can run the check"), "{denied}");
            } else {
                assert!(
                    denied.contains("could not be read by this user"),
                    "{denied}"
                );
                assert!(denied.contains("owner can run the check"), "{denied}");
                assert!(!denied.contains("chown"), "{denied}");
            }
            return Ok(());
        }
        if !rustix::process::geteuid().is_root() {
            return Ok(());
        }
        for owner in [0, READER] {
            let tmp = TempRoot::new()?;
            let globals = cache_backup(&tmp)?;
            let cfg = &globals.home;
            fs::set_permissions(tmp.path(), fs::Permissions::from_mode(0o755))?;
            fs::set_permissions(cfg, fs::Permissions::from_mode(0o755))?;
            for path in [cfg.join("t.db"), cfg.join("t.read")] {
                fs::set_permissions(&path, fs::Permissions::from_mode(0o644))?;
                chown(&path, Some(Uid::from_raw(owner)), None)?;
            }
            chown(cfg, Some(Uid::from_raw(owner)), None)?;
            run_as(READER, CHILD, tmp.path())?;
            if owner == 0 {
                handle(verify_action(false), &globals).await?;
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn unreadable_key_cache_directs_its_owner_to_check_access() -> Result<()> {
        use std::os::unix::fs::PermissionsExt;

        if rustix::process::geteuid().is_root() {
            return Ok(());
        }
        let tmp = TempRoot::new()?;
        let globals = cache_backup(&tmp)?;
        let cache = wkey::wkey_path(&globals.home, "t");
        fs::set_permissions(&cache, fs::Permissions::from_mode(0o000))?;
        let denied = handle(verify_action(false), &globals)
            .await
            .err()
            .context("read private cache")?
            .to_string();
        assert!(denied.contains("Check access:"), "{denied}");
        assert!(
            !denied.contains("could not be read by this user"),
            "{denied}"
        );
        assert!(!denied.contains("owner can run the check"), "{denied}");
        assert!(!denied.contains("corrected or removed"), "{denied}");
        fs::set_permissions(&cache, fs::Permissions::from_mode(0o600))?;
        handle(verify_action(false), &globals).await
    }

    #[tokio::test]
    async fn only_an_invalid_key_cache_needs_correction() -> Result<()> {
        let tmp = TempRoot::new()?;
        let globals = cache_backup(&tmp)?;
        let cache = wkey::wkey_path(&globals.home, "t");
        let good = globals.home.join("good");
        fs::rename(&cache, &good)?;
        std::os::unix::fs::symlink(&good, &cache)?;
        needs_correction(&globals, "not a regular file").await?;
        fs::remove_file(&cache)?;
        fs::create_dir(&cache)?;
        needs_correction(&globals, "not a regular file").await?;
        fs::remove_dir(&cache)?;
        fs::rename(good, &cache)?;
        fs::write(&cache, b"not a cache")?;
        needs_correction(&globals, "damaged").await
    }

    async fn needs_correction(globals: &GlobalArgs, reason: &str) -> Result<()> {
        let invalid = handle(verify_action(false), globals)
            .await
            .err()
            .context("accepted invalid cache")?
            .to_string();
        assert!(invalid.contains(reason), "{invalid}");
        assert!(
            invalid.contains("has to be corrected or removed"),
            "{invalid}"
        );
        assert!(!invalid.contains("owner can run the check"), "{invalid}");
        Ok(())
    }

    /// A repair fails while another command holds the lock, with the status for
    /// "already running" and before the mnemonic is asked for; a check does not
    /// need the lock.
    #[tokio::test]
    async fn a_repair_fails_while_the_backup_is_locked() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let cfg = tmp.path().join("cfg");
        let dest = tmp.path().join("dest");
        crate::engine::create::make_config_dir(&cfg)?;
        fs::create_dir_all(&dest)?;
        create(CreateBackupRequest {
            retention: Vec::new(),
            name: "t".to_string(),
            config_dir: cfg.clone(),
            directories: Vec::new(),
            files: Vec::new(),
            destinations: vec![dest.to_string_lossy().into_owned()],
        })?;
        let globals = GlobalArgs::new(&cfg, true);
        // Without the key cache a repair has to ask for the mnemonic, which fails
        // here: the test has no terminal. A repair that is refused never gets there.
        let cache = wkey::wkey_path(&cfg, "t");
        let cached = fs::read(&cache)?;
        fs::remove_file(&cache)?;

        let _held = CatalogLock::try_acquire(&cfg, "t")?;

        let Err(err) = handle(verify_action(true), &globals).await else {
            return Err(anyhow!("a repair started although the backup is locked"));
        };
        assert_eq!(exit::status(&err), exit::BUSY, "{err:#}");

        // A check takes no lock; it judges the marker with the key cache.
        fs::write(&cache, cached)?;
        fs::set_permissions(&cache, std::os::unix::fs::PermissionsExt::from_mode(0o600))?;
        handle(verify_action(false), &globals).await?;

        Ok(())
    }

    /// A report of protection is no failure whatever it finds: a backup on
    /// a disk alone is not checked and exits 0, and its report still ends
    /// with what the checks cannot show; an S3 probe that gets no answer
    /// telling refused or allowed exits 1.
    #[tokio::test]
    async fn protection_fails_only_when_a_probe_cannot_be_made() -> Result<()> {
        use crate::storage::s3::mock;
        let tmp = TempRoot::new()?;
        let (cfg, src, disk) = (
            tmp.path().join("cfg"),
            tmp.path().join("src"),
            tmp.path().join("disk"),
        );
        crate::engine::create::make_config_dir(&cfg)?;
        for dir in [&src, &disk] {
            fs::create_dir_all(dir)?;
        }
        let prefix = format!("v{:016x}", rand::random::<u64>());
        for (name, destination) in [
            ("d", disk.to_string_lossy().into_owned()),
            ("s", format!("s3://mock/bucket/{prefix}")),
        ] {
            create(CreateBackupRequest {
                retention: Vec::new(),
                name: name.to_string(),
                config_dir: cfg.clone(),
                directories: vec![src.clone()],
                files: Vec::new(),
                destinations: vec![destination],
            })?;
        }
        let globals = GlobalArgs::new(&cfg, true);
        let probe = |name: &str| Action::Verify {
            json: false,
            name: name.to_string(),
            repair: false,
            temp_dir: None,
            depth: Depth::Size,
            wait: false,
            protection: true,
        };
        handle(probe("d"), &globals).await?;
        let report = protection(&cfg, "d").await?;
        assert!(protection_text("d", &report).ends_with(&format!("{PROTECTION_LIMITS}\n")));

        let ours = format!("{prefix}/");
        mock::shared().0.add_hook(move |request, _| {
            (request.key.starts_with(&ours)
                && request.method == "PUT"
                && !request.headers.contains_key("if-none-match"))
            .then(|| mock::Reply::error(400, "InvalidRequest").into())
        });
        assert!(handle(probe("s"), &globals).await.is_err());
        Ok(())
    }

    /// A backup `name` in `cfg` whose one destination is a fresh prefix of
    /// the shared mock bucket, where every request is answered as `answer`
    /// says (`None`: as the bucket answers).
    fn on_the_mock(
        cfg: &std::path::Path,
        src: &std::path::Path,
        name: &str,
        answer: impl Fn(&crate::storage::s3::mock::Request) -> Option<crate::storage::s3::mock::Answer>
        + Send
        + 'static,
    ) -> Result<()> {
        let prefix = format!("v{:016x}", rand::random::<u64>());
        create(CreateBackupRequest {
            retention: Vec::new(),
            name: name.to_string(),
            config_dir: cfg.to_path_buf(),
            directories: vec![src.to_path_buf()],
            files: Vec::new(),
            destinations: vec![format!("s3://mock/bucket/{prefix}")],
        })?;
        let ours = format!("{prefix}/");
        crate::storage::s3::mock::shared()
            .0
            .add_hook(move |request, _| request.key.starts_with(&ours).then(|| answer(request))?);
        Ok(())
    }

    /// A key with rights on the marker and on one real head only, refused
    /// everywhere else: every probe is refused, and the report says what
    /// was observed at the names tried, never that the key is append-only
    /// (the head it may replace and delete was not tried). Exit 0.
    #[tokio::test]
    async fn a_key_granted_one_real_head_is_not_called_append_only() -> Result<()> {
        use crate::storage::s3::mock;
        let tmp = TempRoot::new()?;
        let (cfg, src) = (tmp.path().join("cfg"), tmp.path().join("src"));
        crate::engine::create::make_config_dir(&cfg)?;
        fs::create_dir_all(&src)?;
        on_the_mock(&cfg, &src, "h", |request| {
            let granted = (request.method == "GET" && request.key.ends_with("/destination"))
                || request.key.ends_with("/heads/1");
            (!granted).then(|| mock::Reply::error(403, "AccessDenied").into())
        })?;
        let globals = GlobalArgs::new(&cfg, true);
        handle(
            Action::Verify {
                json: false,
                name: "h".to_string(),
                repair: false,
                temp_dir: None,
                depth: Depth::Size,
                wait: false,
                protection: true,
            },
            &globals,
        )
        .await?;
        let text = protection_text("h", &protection(&cfg, "h").await?);
        assert!(
            text.contains(
                "    summary: the four deletes at new names and the PUT without the create-only \
                 condition at a new name under .tmp/ were refused. The objects that are there, \
                 and the marker, were not tried.\n"
            ),
            "{text}"
        );
        assert!(
            text.contains("      a delete at one new name under heads/ was refused\n"),
            "{text}"
        );
        for overclaim in ["append-only", "not protected", "write over a name"] {
            assert!(!text.to_lowercase().contains(overclaim), "{text}");
        }
        assert!(text.ends_with(&format!("{PROTECTION_LIMITS}\n")));
        Ok(())
    }

    /// The retention recorded for an S3 destination is told on a line of its
    /// own, apart from the default of its bucket, which the probes read; a
    /// destination with none recorded says it inherits that default.
    #[tokio::test]
    async fn the_configured_retention_is_told_apart_from_the_bucket_default() -> Result<()> {
        use crate::storage::s3::protection::RetentionMode;
        let tmp = TempRoot::new()?;
        let (cfg, src) = (tmp.path().join("cfg"), tmp.path().join("src"));
        crate::engine::create::make_config_dir(&cfg)?;
        fs::create_dir_all(&src)?;
        let (set, unset) = (
            format!("s3://retained/bucket/p{:016x}", rand::random::<u64>()),
            format!("s3://retained/bucket/p{:016x}", rand::random::<u64>()),
        );
        create(CreateBackupRequest {
            retention: vec![(set.clone(), Retention::new(RetentionMode::Compliance, 30)?)],
            name: "r".to_string(),
            config_dir: cfg.clone(),
            directories: vec![src],
            files: Vec::new(),
            destinations: vec![set, unset],
        })?;
        let text = protection_text("r", &protection(&cfg, "r").await?);
        let blocks: Vec<&str> = text.split("\n  s3://").collect();
        let [_, first, second] = blocks.as_slice() else {
            return Err(anyhow!("{text}"));
        };
        assert!(
            first.contains(
                "    configured retention: compliance, 30 days, as recorded in the catalog and \
                 sent with each archival create\n    Object Lock: on, default retention COMPLIANCE"
            ),
            "{text}"
        );
        assert!(
            second.contains(
                "    configured retention: none recorded: new objects inherit the bucket default, \
                 if any\n    Object Lock: on, default retention COMPLIANCE"
            ),
            "{text}"
        );
        Ok(())
    }

    /// A wrong secret: the marker cannot be read, nothing is probed, and the
    /// destination could not be checked. Exit 1.
    #[tokio::test]
    async fn a_wrong_secret_could_not_be_checked() -> Result<()> {
        use crate::storage::s3::mock;
        let tmp = TempRoot::new()?;
        let (cfg, src) = (tmp.path().join("cfg"), tmp.path().join("src"));
        crate::engine::create::make_config_dir(&cfg)?;
        fs::create_dir_all(&src)?;
        // Enrolled first, with keys that were taken; then every answer is
        // the provider's to a secret that does not sign.
        let wrong = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let now_wrong = wrong.clone();
        on_the_mock(&cfg, &src, "w", move |_| {
            now_wrong
                .load(std::sync::atomic::Ordering::SeqCst)
                .then(|| mock::Reply::error(403, "SignatureDoesNotMatch").into())
        })?;
        wrong.store(true, std::sync::atomic::Ordering::SeqCst);
        let globals = GlobalArgs::new(&cfg, true);
        let failed = handle(
            Action::Verify {
                json: false,
                name: "w".to_string(),
                repair: false,
                temp_dir: None,
                depth: Depth::Size,
                wait: false,
                protection: true,
            },
            &globals,
        )
        .await;
        assert!(failed.is_err());
        let text = protection_text("w", &protection(&cfg, "w").await?);
        assert!(
            text.contains(": could not be checked: this key cannot read the destination ("),
            "{text}"
        );
        assert!(!text.contains("summary:"), "{text}");
        assert!(!text.contains(PROBES_WRITE), "{text}");
        Ok(())
    }
}
