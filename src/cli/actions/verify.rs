use crate::{
    cli::{
        actions::{Action, lock_backup, migrate_backup, run::resolve_keys},
        globals::GlobalArgs,
    },
    engine::verify::{Depth, HeadState, Sample, VerifyReport, verify_to},
};
use anyhow::{Result, anyhow};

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
    if let Action::Verify {
        name,
        repair,
        temp_dir,
        deep,
        wait,
    } = action
    {
        // A repair writes, so it takes the backup's lock, before anything else: one
        // that finds another command at work says so and changes nothing. A check
        // only reads and needs no lock.
        let lock = if repair {
            let lock = lock_backup(globals, &name, wait).await?;
            migrate_backup(globals, &name, wait, &lock).await?;
            Some(lock)
        } else {
            None
        };

        // Resealing data missing at every destination reads the source files
        // and uses the naming key to confirm they still match. Resolving the
        // key may prompt for the mnemonic. A check needs no secret.
        let keys = if repair {
            Some(resolve_keys(&globals.home, &name)?)
        } else {
            None
        };

        // Comparing the bytes of a copy with the catalog needs no secret either:
        // the hash on record is of the stored bytes.
        let depth = if deep { Depth::Bytes } else { Depth::Size };
        let report =
            verify_to(&globals.home, &name, lock, keys, depth, temp_dir.as_deref()).await?;

        if !globals.quiet {
            for warning in &report.scratch_warnings {
                eprintln!("Warning: {warning}");
            }
            print_report(&name, repair, deep, &report);
        }
        // What could not be checked or repaired makes the command fail, after
        // the report of what was; and so does a backup that is not whole, which
        // is what a check is run to find out, also when nothing is printed.
        if let Some(failure) = failure(&name, repair, deep, &report) {
            return Err(anyhow!(failure));
        }
    }

    Ok(())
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
        HeadState::NoKeyCache(why) => Some(why),
        _ => None,
    });
    let why = unchecked.next()?;
    let count = 1 + unchecked.count();
    // A cache that is there and was refused is never written over: it has
    // to go before a command can write it again.
    let why = why.as_ref().map_or_else(String::new, |why| {
        format!(
            "\n  {why}\nThe key cache that is there has to be corrected or removed before a \
             command can write it again."
        )
    });
    Some(format!(
        "The marker and the newest head at {count} destination(s) were not checked: the key \
         cache of \"{name}\" (`{name}.wkey` in the configuration directory) is missing or \
         unusable.{why}\nA command that asks for the recovery mnemonic writes it: `backup run \
         {name}` or `backup verify {name} --repair`, both of which write to the destinations. \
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

/// What a report says of the newest head at a destination.
fn head_line(state: &HeadState) -> String {
    let version = |version: &Option<u64>| {
        version.map_or_else(String::new, |version| format!(" (version {version})"))
    };
    match state {
        HeadState::Empty => "no catalog published there yet".to_string(),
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
        HeadState::NoKeyCache(_) => "NOT CHECKED: no key cache".to_string(),
        HeadState::Refused { summary, .. } => summary.clone(),
        HeadState::Unknown(_) => "NOT CHECKED (see below)".to_string(),
    }
}

/// The catalog generation of each destination, as the command found it:
/// the number to keep for `backup recover --at-least`.
fn print_heads(report: &VerifyReport) {
    if report.heads.is_empty() {
        return;
    }
    println!("Catalog heads:");
    for head in &report.heads {
        println!("  {}: {}", head.name, head_line(&head.state));
    }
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
            || !report.retention_pending.is_empty())
    {
        lacks.push(format!(
            "Run `{}` to repair the destination(s){}.",
            repair_command(name, deep),
            if marker_unsettled(report) {
                ", once the markers above are settled"
            } else {
                ""
            }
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
    for trouble in troubles.iter().take(TROUBLES_SHOWN) {
        summary.push_str("\n  ");
        summary.push_str(trouble);
    }
    let more = troubles.len().saturating_sub(TROUBLES_SHOWN);
    if more > 0 {
        summary.push_str("\n  (and ");
        summary.push_str(&more.to_string());
        summary.push_str(" more)");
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
fn print_lost_catalogs(name: &str, repair: bool, deep: bool, report: &VerifyReport) {
    for request in &report.republish_requested {
        println!("  {request}");
    }
    if !report.republished.is_empty() {
        println!(
            "The published catalog was gone or damaged at {} destination(s); it was published \
             there again:",
            report.republished.len()
        );
        for republished in &report.republished {
            println!("  {republished}");
        }
    }
    for pending in &report.retention_pending {
        println!("  {pending}.");
    }
    if report.lost_catalogs.is_empty() {
        return;
    }
    if repair {
        println!(
            "The published catalog is gone or damaged at {} destination(s), and could not be \
             published there again:",
            report.lost_catalogs.len()
        );
    } else {
        println!(
            "What was backed up last cannot be recovered from {} destination(s) alone: the \
             catalog published there is gone, damaged or older. Run `{}` to publish it{}:",
            report.lost_catalogs.len(),
            repair_command(name, deep),
            if marker_unsettled(report) {
                ", once the markers told below are settled"
            } else {
                ""
            }
        );
    }
    for lost in &report.lost_catalogs {
        println!("  {lost}");
    }
}

fn print_packs(
    name: &str,
    repair: bool,
    deep: bool,
    report: &VerifyReport,
    packs: &crate::engine::verify::PackCopiesChecked,
) {
    println!(
        "Checked {} recorded pack copy(ies) across {} destination(s) for \"{name}\".",
        packs.checked, report.destinations
    );
    if packs.missing > 0 {
        println!(
            "Gone or damaged pack copies: {}.{}",
            packs.missing,
            damaged_note(report)
        );
    }
    if repair {
        if report.repaired_by_copy > 0 {
            println!(
                "Counted {} pack copy(ies) from existing packs, including {} copy(ies) from packs found without a record.",
                report.repaired_by_copy, report.from_unrecorded
            );
        }
        if report.repaired_by_reseal > 0 {
            println!(
                "Counted {} pack copy(ies) resealed from source files.",
                report.repaired_by_reseal
            );
        }
    }
    if report.missing > 0 {
        println!("Missing chunk copies: {}.", report.missing);
    }
    if !report.unrecoverable.is_empty() {
        println!(
            "Content objects with chunks still missing after repair: {}.",
            report.unrecoverable.len()
        );
        print_unrecoverable_ids(report);
    }
    print_lost_catalogs(name, repair, deep, report);
}

fn print_report(name: &str, repair: bool, deep: bool, report: &VerifyReport) {
    print_packs(name, repair, deep, report, &report.pack_copies);
    print_heads(report);
}

fn print_unrecoverable_ids(report: &VerifyReport) {
    for id in &report.unrecoverable {
        println!("  {id}");
    }
    if report.unrecoverable.more() > 0 {
        println!("  (and {} more)", report.unrecoverable.more());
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

    fn report() -> VerifyReport {
        VerifyReport {
            destinations: 2,
            pack_copies: crate::engine::verify::PackCopiesChecked {
                checked: 5,
                missing: 0,
            },
            missing: 0,
            damaged: 0,
            from_unrecorded: 0,
            repaired_by_copy: 0,
            repaired_by_reseal: 0,
            unrecoverable: Sample::default(),
            lost_catalogs: Vec::new(),
            retention_pending: Vec::new(),
            republished: Vec::new(),
            republish_requested: Vec::new(),
            troubles: Sample::default(),
            scratch_warnings: Vec::new(),
            heads: Vec::new(),
        }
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
            "no catalog published there yet"
        );
        let head = |state| HeadReport {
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
            name: name.to_string(),
            state: HeadState::NoKeyCache(why.map(str::to_string)),
        };
        assert_eq!(
            head_line(&HeadState::NoKeyCache(None)),
            "NOT CHECKED: no key cache"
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
        let open = "The key cache /c/t.wkey can be read or written by others than its owner";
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
        fs::create_dir_all(&cfg)?;
        fs::create_dir_all(&src)?;
        fs::write(src.join("a.txt"), b"kept in two places")?;
        create(CreateBackupRequest {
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
            name: "t".to_string(),
            gitignore: false,
            no_ignore: false,
            dry_run: false,
            rehash: false,
            ignore_inode: false,
            ignore_ctime: false,
            accept_unmounted: Vec::new(),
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
        fs::create_dir_all(&cfg)?;
        let globals = GlobalArgs::new(&cfg, true);
        let mut namespaces = Vec::new();
        for name in ["t", "u"] {
            let src = tmp.path().join(format!("src-{name}"));
            fs::create_dir_all(&src)?;
            fs::write(src.join("a.txt"), format!("only in {name}"))?;
            create(CreateBackupRequest {
                name: name.to_string(),
                config_dir: cfg.clone(),
                directories: vec![src],
                files: Vec::new(),
                destinations: vec![dest.to_string_lossy().into_owned()],
            })?;
            let run = Action::Run {
                name: name.to_string(),
                gitignore: false,
                no_ignore: false,
                dry_run: false,
                rehash: false,
                ignore_inode: false,
                ignore_ctime: false,
                accept_unmounted: Vec::new(),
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
            name: name.to_string(),
            repair,
            temp_dir: None,
            deep: true,
            wait: false,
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
            name: "t".to_string(),
            repair,
            temp_dir: None,
            deep: false,
            wait: false,
        }
    }

    /// A repair fails while another command holds the lock, with the status for
    /// "already running" and before the mnemonic is asked for; a check does not
    /// need the lock.
    #[tokio::test]
    async fn a_repair_fails_while_the_backup_is_locked() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let cfg = tmp.path().join("cfg");
        let dest = tmp.path().join("dest");
        fs::create_dir_all(&cfg)?;
        fs::create_dir_all(&dest)?;
        create(CreateBackupRequest {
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
}
