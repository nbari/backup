use super::{ask_for_mnemonic, output::Output};
use crate::{
    cli::{
        actions::{
            Action, admit_backup_writer, lock_backup,
            terminal::{PromptInterrupt, require_foreground},
        },
        globals::GlobalArgs,
    },
    db::sqlite::PruneRecord,
    engine::prune::{
        self, Event, RepackLimits, Request,
        guard::{Window, date},
        open_catalog, preview_scratch, preview_with_limits,
    },
    storage::ObjectKey,
};
use anyhow::{Result, anyhow};
use jiff::Timestamp;
use std::{
    io::{self, Write},
    sync::Arc,
};

/// Preview or apply retention and settle archival deletes.
///
/// # Errors
/// Returns an error when the lock, preflight or prune fails, or work needs another pass.
pub async fn handle(action: Action, globals: &GlobalArgs) -> Result<()> {
    live_to(action, globals, &mut io::stdout()).await
}

pub(crate) async fn live_to(
    action: Action,
    globals: &GlobalArgs,
    output: &mut impl Write,
) -> Result<()> {
    let mut output = Output::new(output);
    let result = live_with_warnings(action, globals, &mut output, &mut io::stderr()).await;
    output.finish(result)
}

async fn live_with_warnings(
    action: Action,
    globals: &GlobalArgs,
    output: &mut impl Write,
    warnings: &mut impl Write,
) -> Result<()> {
    if let Action::Prune {
        name,
        yes,
        abandon,
        json,
        policy,
        min_dead_percent,
        max_repack,
        s3_admin_config,
        deep,
        allow_large,
        wait,
        dry_run: false,
    } = action
    {
        let mut document = None;
        let mut selection = None;
        let mut interrupt = PromptInterrupt::default();
        let result = async {
            let lock = lock_backup(globals, &name, wait).await?;
            admit_backup_writer(globals, &name, wait, &lock).await?;
            let request = Request {
                config: &globals.home,
                name: &name,
                admin: s3_admin_config.as_deref(),
                policy: &policy,
                deep,
                allow_large,
                limits: RepackLimits {
                    min_dead_percent,
                    max_repack,
                },
            };
            let mut failures = Vec::new();
            let ask = || ask_for_mnemonic(&name);
            let mut terminal = None;
            let emit = |event: Event<'_>| {
                if let Event::Plan {
                    selection: plan,
                    confirm,
                } = event
                {
                    // A settled earlier write can bring a second plan with the same readings.
                    let warned = selection
                        .replace(plan.clone())
                        .is_some_and(|last| last.last_whole_readings == plan.last_whole_readings);
                    if !warned && (yes || (globals.quiet && !confirm)) {
                        let _ = warn_last_whole_readings(warnings, plan);
                    }
                    if confirm && !yes {
                        let terminal = terminal
                            .as_mut()
                            .ok_or_else(|| anyhow!("Missing prune confirmation terminal"))?;
                        confirm_prune(terminal, plan, &mut interrupt)?;
                    } else if !globals.quiet && !json {
                        print_selection(output, plan)?;
                    }
                    return Ok(());
                }
                match event {
                    Event::BeforePackChecks => {
                        terminal = (!yes).then(open_confirmation_terminal).transpose()?;
                    }
                    Event::ContentWarning(warning) => {
                        let _ = writeln!(warnings, "{warning}");
                    }
                    Event::Summary(summary) if json => document = Some(summary.clone()),
                    Event::Summary(summary) if globals.quiet => {
                        quiet_summary(summary, &mut failures, warnings)?;
                    }
                    _ if !json && !globals.quiet => print_live(event, output)?,
                    _ => {}
                }
                Ok(())
            };
            let result = match abandon {
                Some(ids) => prune::abandon(&request, Arc::new(lock), ids, ask, emit).await,
                None => prune::run(&request, Arc::new(lock), ask, emit).await,
            };
            with_failures(result, &failures)
        }
        .await;
        if json {
            let report = write_live_json(output, &result, document.as_ref(), selection.as_ref());
            return result.and(report);
        }
        return result;
    }
    let mut sink = io::sink();
    let output: &mut dyn Write = if globals.quiet { &mut sink } else { output };
    handle_to(action, globals, output, warnings)
}

fn write_live_json(
    output: &mut impl Write,
    result: &Result<()>,
    summary: Option<&prune::Summary>,
    selection: Option<&crate::db::sqlite::SelectionSummary>,
) -> Result<()> {
    let error = result.as_ref().err().map(|e| format!("{e:#}"));
    let selection = selection.or_else(|| summary.and_then(|summary| summary.selection.as_ref()));
    let mut value =
        serde_json::json!({"schema": 2, "ok": result.is_ok(), "error": error, "summary": summary});
    if let Some(selection) = selection
        && let Some(object) = value.as_object_mut()
    {
        object.insert("selection".into(), serde_json::to_value(selection)?);
    }
    writeln!(output, "{value}")?;
    Ok(())
}

fn with_failures(result: Result<()>, failures: &[String]) -> Result<()> {
    if failures.is_empty() {
        result
    } else {
        result.map_err(|e| e.context(failures.join("\n")))
    }
}

fn quiet_summary(
    summary: &prune::Summary,
    failures: &mut Vec<String>,
    warnings: &mut impl Write,
) -> Result<()> {
    if let Some(reason) = &summary.retention_pending {
        failures.push(format!("Retention pending ({reason})"));
    }
    for at in &summary.destinations {
        if let Some(warning) = &at.sweep_warning {
            writeln!(
                warnings,
                "{}: {warning}",
                crate::utils::format::escaped_text(&at.label)
            )?;
        }
        for reason in at.reasons.iter().chain(&at.locked) {
            failures.push(format!(
                "{}: {reason}",
                crate::utils::format::escaped_text(&at.label)
            ));
        }
    }
    Ok(())
}

fn print_selection(
    output: &mut impl Write,
    plan: &crate::db::sqlite::SelectionSummary,
) -> Result<()> {
    let oldest = plan
        .oldest_kept_version
        .map_or_else(|| "none".into(), |id| id.to_string());
    writeln!(
        output,
        "Would remove {} version(s). Oldest kept version: {oldest}.",
        plan.removed_versions
    )?;
    for site in &plan.destinations {
        let label = crate::utils::format::escaped_text(&site.label);
        let freed = indicatif::BinaryBytes(site.estimated_pack_bytes_freed);
        writeln!(
            output,
            "  Destination {} ({label}): estimated pack space freed by this selection: {freed}.",
            site.id
        )?;
        if site.pending_cleanup_bytes > 0 {
            let pending = indicatif::BinaryBytes(site.pending_cleanup_bytes);
            writeln!(
                output,
                "    Earlier cleanup pending: {pending} of recorded objects."
            )?;
        }
    }
    Ok(())
}

fn open_confirmation_terminal() -> Result<std::fs::File> {
    let terminal = std::fs::OpenOptions::new().read(true).write(true).open("/dev/tty")
        .map_err(|err| anyhow!("Cannot ask for prune confirmation ({err}). Use a terminal or pass --yes after reviewing --dry-run"))?;
    require_foreground(&terminal)?;
    Ok(terminal)
}

fn warn_last_whole_readings(
    output: &mut impl Write,
    plan: &crate::db::sqlite::SelectionSummary,
) -> Result<()> {
    let readings = &plan.last_whole_readings;
    if readings.count > 0 {
        writeln!(
            output,
            "Warning: this selection would remove the last whole reading of {} file(s) with torn readings in kept versions.",
            readings.count
        )?;
        for example in &readings.examples {
            writeln!(
                output,
                "  {}: keep version {} with --keep-version {}.",
                example.path, example.version, example.version
            )?;
        }
    }
    Ok(())
}

fn confirm_prune(
    terminal: &mut std::fs::File,
    plan: &crate::db::sqlite::SelectionSummary,
    interrupt: &mut PromptInterrupt,
) -> Result<()> {
    print_selection(terminal, plan)?;
    warn_last_whole_readings(terminal, plan)?;
    let answer = interrupt.ask(
        terminal,
        b"Apply this prune and finish any pending cleanup? Type yes to continue: ",
        64,
    )?;
    anyhow::ensure!(
        answer
            .strip_suffix('\n')
            .is_some_and(|line| line.trim() == "yes"),
        "Prune was not confirmed"
    );
    Ok(())
}

fn print_live(event: Event<'_>, output: &mut impl Write) -> Result<()> {
    match event {
        Event::BeforePackChecks => {}
        Event::Phase(phase) | Event::ContentWarning(phase) => writeln!(output, "{phase}")?,
        Event::Plan { selection, .. } => print_selection(output, selection)?,
        Event::PackReads(reads) => print_reads(reads, true, output)?,
        Event::Summary(summary) => {
            writeln!(output, "Removed {} version(s).", summary.versions)?;
            if let Some(content) = &summary.content {
                if content.mode == "sizes-only" {
                    writeln!(output, "{SIZES_ONLY}")?;
                } else if content.kept_content_verified {
                    writeln!(
                        output,
                        "Checked the full contents of the packs needed to keep the selected versions."
                    )?;
                }
                if content.resumed_pack_work {
                    writeln!(
                        output,
                        "Earlier pack deletions required fresh survivor proof in this run."
                    )?;
                }
            }
            if summary.selection_deferred {
                writeln!(
                    output,
                    "Retention policy not applied. Repeat it after earlier work settles."
                )?;
            }
            if let Some(reason) = &summary.retention_pending {
                writeln!(output, "Retention pending ({reason})")?;
            }
            if summary.orphans.without_survivors > 0 {
                writeln!(
                    output,
                    "Kept {} orphaned pack(s) because live chunks lack counted survivors. Run verify --repair.",
                    summary.orphans.without_survivors
                )?;
            }
            if summary.orphans.unidentified > 0 {
                writeln!(
                    output,
                    "Kept {} orphaned pack map(s). Repeat prune with a retention rule and all destinations available. The map can go when every live chunk has a counted copy and the pack is confirmed absent everywhere. An object of another length at that name has to be removed by hand.",
                    summary.orphans.unidentified
                )?;
            }
            for at in &summary.destinations {
                print_destination(at, output)?;
            }
        }
    }
    Ok(())
}

fn print_destination(at: &prune::DestinationSummary, output: &mut impl Write) -> Result<()> {
    let label = crate::utils::format::escaped_text(&at.label);
    if at.cancelled != 0 {
        writeln!(
            output,
            "  Cancelled {} parked delete(s) at {label}. No delete sent; run prune again for fresh proof.",
            at.cancelled
        )?;
    }
    if at.given_up != 0 || at.settled != 0 {
        writeln!(
            output,
            "  {label}: settled {} absent pack(s) without deleting bytes; gave up {} pack delete(s).",
            at.settled, at.given_up
        )?;
    }
    if let Some(name) = &at.canary {
        writeln!(output, "  Destination {}: waiting for canary {name}", at.id)?;
    }
    if let Some(until) = at.earliest_retry {
        writeln!(
            output,
            "  Earliest recheck at {label}: {}",
            Timestamp::from_second(until)?
        )?;
    }
    if at.waiting_for_heads {
        writeln!(
            output,
            "  Pending heads at {label} keep their catalog objects and packs until removal is confirmed."
        )?;
    }
    if !at.delete_samples.is_empty() {
        writeln!(
            output,
            "  Destination {} ({label}): {} retained, {} on legal hold, {} awaiting confirmation, {} blocked, {} to recheck.",
            at.id, at.timed, at.held, at.confirmations, at.blockers, at.uncertain
        )?;
        for sample in &at.delete_samples {
            writeln!(output, "    {}", crate::utils::format::escaped_text(sample))?;
        }
    }
    writeln!(
        output,
        "{label} removed {} pack(s) ({} bytes), {} head(s), and {} catalog object(s).",
        at.packs, at.bytes, at.heads, at.catalog
    )?;
    writeln!(
        output,
        "  Retained {} witness head(s), {} other head(s), and {} pinned catalog object(s).",
        at.witnesses, at.foreign_heads, at.pinned
    )?;
    if let Some(warning) = &at.sweep_warning {
        writeln!(output, "  {warning}")?;
    }
    if at.locked_heads > 0 {
        writeln!(
            output,
            "  Pinned the catalogs of {} locked head(s).",
            at.locked_heads
        )?;
    }
    if at.young > 0 {
        writeln!(
            output,
            "  Deferred {} young catalog object(s) until the staging window passes.",
            at.young
        )?;
    }
    if at.preserved_packs > 0 {
        writeln!(
            output,
            "  Packs protected by retained catalogs or accepted losses: {}",
            at.preserved_packs
        )?;
    }
    if at.kept_packs + at.deferred_packs > 0 {
        writeln!(
            output,
            "  Kept {} retiring pack(s) and deferred {}.",
            at.kept_packs, at.deferred_packs
        )?;
    }
    if let Some(reason) = &at.locked {
        writeln!(output, "  Deferred ({reason})")?;
    }
    for reason in &at.reasons {
        writeln!(
            output,
            "  Pending ({})",
            crate::utils::format::escaped_text(reason)
        )?;
    }
    Ok(())
}

const SIZES_ONLY: &str = "Kept pack content was not read for full verification (--sizes-only). Repacking, deletion proof and suspect sizes can still require reads.";

fn print_reads(
    reads: &[crate::db::sqlite::PackRead],
    deep: bool,
    output: &mut impl Write,
) -> Result<()> {
    for at in reads {
        let label = crate::utils::format::escaped_text(&at.label);
        let (packs, bytes) = if deep { (at.packs, at.bytes) } else { (0, 0) };
        writeln!(
            output,
            "{label}: {packs} pack(s), {bytes} bytes planned for full content checks."
        )?;
    }
    if reads.iter().any(|at| at.label.starts_with("s3://")) {
        writeln!(
            output,
            "S3 may bill reads. Repacking, deletion proof and retries can add reads."
        )?;
    }
    Ok(())
}

fn handle_to(
    action: Action,
    globals: &GlobalArgs,
    mut output: impl Write,
    warnings: &mut impl Write,
) -> Result<()> {
    let Action::Prune {
        name,
        policy,
        min_dead_percent,
        max_repack,
        deep,
        allow_large,
        dry_run: true,
        ..
    } = action
    else {
        return Err(anyhow!("Expected a prune action"));
    };
    let limits = RepackLimits {
        min_dead_percent,
        max_repack,
    };
    let catalog = open_catalog(&globals.home, &name)?;
    let directory = preview_scratch(catalog.db_path())?;
    let mut window = Window::default();
    let now = Timestamp::now();
    writeln!(output, "Prune dry run for \"{name}\"")?;
    writeln!(
        output,
        "Policy candidates after settlement, based on the catalog (reconciled writes may change these estimates)."
    )?;
    let mut reads = Vec::new();
    preview_with_limits(
        &catalog,
        directory.path(),
        &policy,
        &limits,
        now,
        |record| {
            match record {
                PruneRecord::Version { completed_at, .. } => window.expire(completed_at),
                PruneRecord::RetentionWindow { total, newest } => {
                    window.total = u64::try_from(total)?;
                    window.newest = newest;
                }
                PruneRecord::PackRead(read) => {
                    reads.push(read);
                    return Ok(());
                }
                PruneRecord::Selection(plan) => {
                    print_selection(&mut output, &plan)?;
                    if globals.quiet {
                        let _ = warn_last_whole_readings(warnings, &plan);
                    } else {
                        warn_last_whole_readings(&mut output, &plan)?;
                    }
                    return Ok(());
                }
                _ => {}
            }
            preview_record(record, &mut output)
        },
    )?;
    if window.expired == 0 {
        writeln!(output, "No versions would be removed.")?;
    }
    if let Some((warning, _)) = window.warning(&policy, now, allow_large) {
        writeln!(output, "{warning}")?;
    }
    print_reads(&reads, deep, &mut output)?;
    if !deep {
        writeln!(output, "{SIZES_ONLY}")?;
    }
    Ok(())
}

fn preview_record(record: PruneRecord, output: &mut impl Write) -> Result<()> {
    match record {
        PruneRecord::Selection(_)
        | PruneRecord::RetentionWindow { .. }
        | PruneRecord::PackRead(_) => {}
        PruneRecord::Version {
            id, completed_at, ..
        } => {
            let time = date(completed_at);
            writeln!(output, "Would remove version {id} (completed {time})")?;
        }
        PruneRecord::PinnedVersion(id) => {
            writeln!(output, "Would keep version {id} because it is pinned")?;
        }
        PruneRecord::Destination {
            label,
            write_intents,
            pending_heads,
            acknowledged,
            barrier,
        } => {
            let label = crate::utils::format::escaped_text(&label);
            writeln!(
                output,
                "{label} has {write_intents} pending pack writes and {pending_heads} pending publication heads"
            )?;
            if let Some(generation) = acknowledged {
                writeln!(
                    output,
                    "  Recorded catalog credit for generation {generation}"
                )?;
            }
            if barrier > 0 {
                writeln!(
                    output,
                    "  Retention requires publication through generation {barrier}"
                )?;
            }
        }
        PruneRecord::OrphanCandidates(count) => {
            writeln!(output, "Would look for {count} orphaned pack(s).")?;
        }
        PruneRecord::Unreferenced => writeln!(
            output,
            "The policy would clear unreferenced catalog entries or contents."
        )?,
        PruneRecord::Pack {
            label,
            hash,
            len,
            dead,
            action,
        } => {
            let label = crate::utils::format::escaped_text(&label);
            let key = ObjectKey::Pack(hash, len);
            if dead == 0 {
                writeln!(output, "{label} {action} {key} ({len} bytes)")?;
            } else {
                writeln!(
                    output,
                    "{label} {action} {key} ({len} input bytes, {dead} dead bytes)"
                )?;
            }
        }
        PruneRecord::Intent {
            label,
            name,
            reason,
        } => {
            let label = crate::utils::format::escaped_text(&label);
            writeln!(
                output,
                "{label} has a pending delete of {name}{}",
                reason.map_or_else(String::new, |reason| format!(" ({reason})"))
            )?;
        }
        PruneRecord::Closure {
            label,
            generation,
            key,
            evidence,
        } => {
            let label = crate::utils::format::escaped_text(&label);
            writeln!(
                output,
                "{label} records a {evidence} closure at generation {generation}"
            )?;
            writeln!(output, "  Closure pins {key}")?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        cli::{actions::run, commands, dispatch},
        engine::{
            create::{CreateBackupRequest, created},
            lock::CatalogLock,
            restore::{RestoreOptions, restore, select},
            testing::{TempRoot, Unwritable, tree},
        },
    };
    use anyhow::Context;
    use std::{fs, path::Path};

    #[test]
    fn pending_heads_do_not_claim_a_global_stop() -> Result<()> {
        let mut output = Vec::new();
        print_destination(
            &prune::DestinationSummary {
                label: "remote".into(),
                waiting_for_heads: true,
                locked_heads: 1,
                packs: 2,
                ..Default::default()
            },
            &mut output,
        )?;
        let text = String::from_utf8(output)?;
        assert!(
            text.contains("Pending heads at remote") && !text.contains("pack deletion everywhere"),
            "{text}"
        );
        Ok(())
    }

    #[tokio::test]
    async fn give_up_sweep_warning_is_bounded_even_when_quiet() -> Result<()> {
        let tmp = TempRoot::new()?;
        let cfg = tmp.path().join("cfg");
        let dest = tmp.path().join("dest");
        let src = tmp.path().join("src");
        crate::engine::create::make_config_dir(&cfg)?;
        fs::create_dir(&src)?;
        fs::write(src.join("file"), b"first")?;
        created(CreateBackupRequest {
            retention: Vec::new(),
            name: "t".into(),
            config_dir: cfg.clone(),
            directories: vec![src],
            files: Vec::new(),
            destinations: vec![dest.to_str().context("disk")?.into()],
        })?;
        for _ in 0..3 {
            run_backup(&GlobalArgs::new(&cfg, true)).await?;
        }
        let heads = crate::engine::testing::namespace_dir(&dest)?.join("heads");
        for i in 1..=5 {
            fs::write(heads.join(format!("stray-{i}")), b"short")?;
        }
        for quiet in [false, true] {
            let args = commands::new(cfg.clone())
                .try_get_matches_from(["backup", "prune", "t", "--yes"])?;
            let mut output = Vec::new();
            let mut warnings = Vec::new();
            Box::pin(live_with_warnings(
                dispatch::handler(&args)?,
                &GlobalArgs::new(&cfg, quiet),
                &mut output,
                &mut warnings,
            ))
            .await?;
            let text = String::from_utf8(if quiet { warnings } else { output })?;
            assert_eq!(text.matches("heads/stray-").count(), 3, "{text}");
            assert!(
                text.contains("2 more") && text.contains("by hand"),
                "{text}"
            );
        }
        Ok(())
    }

    #[test]
    fn destination_counts_rechecks_apart_from_confirmations_and_blockers() -> Result<()> {
        let at = prune::DestinationSummary {
            id: 2,
            label: "remote".into(),
            confirmations: 1,
            uncertain: 2,
            blockers: 3,
            delete_samples: vec!["piece (attempt 7, uncertain): incomplete listing".into()],
            ..Default::default()
        };
        let mut output = Vec::new();
        print_destination(&at, &mut output)?;
        assert_eq!(
            String::from_utf8(output)?.lines().next(),
            Some(
                "  Destination 2 (remote): 0 retained, 0 on legal hold, 1 awaiting confirmation, 3 blocked, 2 to recheck."
            )
        );
        Ok(())
    }

    fn action(config: &Path, dry_run: bool) -> Result<Action> {
        let mut args = vec!["backup", "prune", "t", "--keep-last", "1"];
        if dry_run {
            args.push("--dry-run");
        }
        dispatch::handler(&commands::new(config.to_path_buf()).try_get_matches_from(args)?)
    }

    pub(super) async fn run_backup(globals: &GlobalArgs) -> Result<()> {
        run::handle(
            Action::Run {
                label: None,
                strict: false,
                s3_limits: Vec::new(),
                json: false,
                name: "t".into(),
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
            },
            globals.clone(),
        )
        .await
    }

    #[test]
    fn prune_writable_dry_run_reads_existing_wal_without_changing_backup_files() -> Result<()> {
        let cfg = crate::engine::testing::temp_config()?;
        let db = cfg.path().join("t.db");
        let _catalog = crate::db::sqlite::SqliteCatalog::initialize(&db)?;
        let writer = rusqlite::Connection::open(&db)?;
        writer.execute_batch(
            "PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0;
             INSERT INTO Versions (version_id, started_at, scanned_at, completed_at, created_gen, needs_gen, system)
             VALUES (1, 100, 100, 100, 1, 1, 'linux'), (2, 200, 200, 200, 1, 1, 'linux');",
        )?;
        fs::write(cfg.path().join("t.writer"), "key cache bytes")?;
        let _lock = CatalogLock::try_acquire(cfg.path(), "t")?;
        drop(crate::engine::lock::reader_lock(&db, false)?);
        let names = ["t.db", "t.db-wal", "t.writer", "t.lock", "t.read"];
        let read = || {
            names
                .iter()
                .map(|name| fs::read(cfg.path().join(name)))
                .collect::<io::Result<Vec<_>>>()
        };
        let before = read()?;
        assert!(fs::metadata(cfg.path().join("t.db-wal"))?.len() > 0);

        let globals = GlobalArgs::new(cfg.path(), true);
        let mut output = Vec::new();
        handle_to(
            action(cfg.path(), true)?,
            &globals,
            &mut output,
            &mut io::sink(),
        )?;
        assert!(String::from_utf8(output)?.contains("Would remove version 1"));
        assert_eq!(before, read()?);
        for entry in fs::read_dir(cfg.path())? {
            // SQLite coordinates readers and writers through its shared memory file.
            let name = entry?.file_name();
            assert!(name == "t.db-shm" || names.iter().any(|expected| name == *expected));
        }
        Ok(())
    }

    #[test]
    fn prune_dry_run_opens_catalog_before_printing_the_header() -> Result<()> {
        let cfg = tempfile::tempdir()?;
        let globals = GlobalArgs::new(cfg.path(), true);
        let mut output = Vec::new();
        let err = handle_to(
            action(cfg.path(), true)?,
            &globals,
            &mut output,
            &mut io::sink(),
        )
        .err()
        .context("preview opened a missing catalog")?;
        assert_eq!(
            err.to_string(),
            "No backup named \"t\" found. Create a new backup first."
        );
        assert_eq!(output, Vec::<u8>::new());
        fs::write(cfg.path().join("t.db"), "invalid catalog")?;
        assert!(
            handle_to(
                action(cfg.path(), true)?,
                &globals,
                &mut output,
                &mut io::sink()
            )
            .is_err()
        );
        assert_eq!(output, Vec::<u8>::new());
        Ok(())
    }

    #[tokio::test]
    async fn prune_waits_for_the_writer_lock_before_preflight() -> Result<()> {
        let tmp = TempRoot::new()?;
        let cfg = tmp.path().join("cfg");
        let src = tmp.path().join("src");
        crate::engine::create::make_config_dir(&cfg)?;
        fs::create_dir(&src)?;
        created(CreateBackupRequest {
            retention: Vec::new(),
            name: "t".into(),
            config_dir: cfg.clone(),
            directories: vec![src],
            files: Vec::new(),
            destinations: Vec::new(),
        })?;

        let held = CatalogLock::try_acquire(&cfg, "t")?;
        let globals = GlobalArgs::new(&cfg, true);
        let args = commands::new(cfg.clone())
            .try_get_matches_from(["backup", "prune", "t", "--yes", "--wait"])?;
        let pending = handle(dispatch::handler(&args)?, &globals);
        tokio::pin!(pending);
        assert!(futures::poll!(&mut pending).is_pending());
        drop(held);
        let err = tokio::time::timeout(std::time::Duration::from_secs(5), pending)
            .await?
            .err()
            .context("prune preflight passed without a destination")?;
        assert!(
            format!("{err:#}").contains("Prune requires a configured destination"),
            "{err:#}"
        );
        Ok(())
    }

    #[tokio::test]
    async fn prune_canary_names_root_owned_packs_for_the_catalog_owner() -> Result<()> {
        use crate::{
            engine::{ownership::tests::run_as, testing::namespace_dir},
            utils::{format::escaped_path, stat::account},
        };
        use rustix::fs::{Uid, chown};
        use std::os::unix::fs::PermissionsExt;

        const CHILD: &str = "BACKUP_TEST_PRUNE_OWNER";
        const OWNER: u32 = 65534;
        if let Some(dir) = std::env::var_os(CHILD) {
            let base = Path::new(&dir);
            let cfg = base.join("cfg");
            let packs = namespace_dir(&base.join("disk"))?.join("packs");
            let err = Box::pin(handle(action(&cfg, false)?, &GlobalArgs::new(&cfg, true)))
                .await
                .err()
                .context("pruned through inaccessible packs")?;
            let message = format!("{err:#}");
            assert!(message.contains("Cannot prove deletion"), "{message}");
            assert!(
                message.contains(&format!("belongs to another user, {}", account(0)))
                    && message.contains(&format!("give it back to {} with chown", account(OWNER))),
                "{message}"
            );
            assert!(
                message.lines().any(|line| line == escaped_path(&packs)),
                "{message}"
            );
            return Ok(());
        }
        if !rustix::process::geteuid().is_root() {
            return Ok(());
        }
        let tmp = TempRoot::new()?;
        let cfg = tmp.path().join("cfg");
        let disk = tmp.path().join("disk");
        let file = tmp.path().join("file");
        crate::engine::create::make_config_dir(&cfg)?;
        fs::write(&file, b"first")?;
        created(CreateBackupRequest {
            retention: Vec::new(),
            name: "t".into(),
            config_dir: cfg.clone(),
            directories: Vec::new(),
            files: vec![file.clone()],
            destinations: vec![disk.to_str().context("non-utf8 destination")?.into()],
        })?;
        let globals = GlobalArgs::new(&cfg, true);
        run_backup(&globals).await?;
        fs::write(file, b"second")?;
        run_backup(&globals).await?;

        // Hand over the backup except for packs, before opening the outer directory.
        let packs = namespace_dir(&disk)?.join("packs");
        fs::set_permissions(&packs, fs::Permissions::from_mode(0o700))?;
        let mut pending = vec![cfg, disk];
        while let Some(path) = pending.pop() {
            if path == packs {
                continue;
            }
            if path.is_dir() {
                for entry in fs::read_dir(&path)? {
                    pending.push(entry?.path());
                }
            }
            chown(&path, Some(Uid::from_raw(OWNER)), None)?;
        }
        fs::set_permissions(tmp.path(), fs::Permissions::from_mode(0o755))?;
        run_as(OWNER, CHILD, tmp.path())
    }

    #[tokio::test]
    async fn prune_dry_run_lists_what_would_be_removed_and_deletes_nothing() -> Result<()> {
        let tmp = TempRoot::new()?;
        let (cfg, src, dest) = (
            tmp.path().join("cfg"),
            tmp.path().join("src"),
            tmp.path().join("dest"),
        );
        crate::engine::create::make_config_dir(&cfg)?;
        fs::create_dir(&src)?;
        let file = src.join("file");
        fs::write(&file, b"first")?;
        let backup = created(CreateBackupRequest {
            retention: Vec::new(),
            name: "t".into(),
            config_dir: cfg.clone(),
            directories: vec![src],
            files: Vec::new(),
            destinations: vec![dest.to_str().context("non-utf8 destination")?.into()],
        })?;
        let globals = GlobalArgs::new(&cfg, true);
        run_backup(&globals).await?;
        run_backup(&globals).await?;
        fs::write(&file, b"changed")?;
        run_backup(&globals).await?;

        let held = CatalogLock::try_acquire(&cfg, "t")?;
        let unwritable = Unwritable::new(&cfg)?;
        let catalog_before = fs::read(&backup.db_path)?;
        let dest_before = tree(&dest)?;
        let mut output = Vec::new();
        handle_to(action(&cfg, true)?, &globals, &mut output, &mut io::sink())?;
        let output = String::from_utf8(output)?;
        assert!(
            output.contains("Would remove version 2 (completed "),
            "{output}"
        );
        assert!(
            output.contains("Would remove version 1 (completed "),
            "{output}"
        );
        assert!(!output.contains("Would remove version 3"), "{output}");
        assert!(
            output.contains("Recorded catalog credit for generation"),
            "{output}"
        );
        assert!(output.contains("would retire pack"), "{output}");
        assert!(output.contains("Closure pins"), "{output}");
        assert_eq!(fs::read(&backup.db_path)?, catalog_before);
        assert_eq!(tree(&dest)?, dest_before);

        let absent = tmp.path().join("offline");
        fs::rename(&dest, &absent)?;
        let mut offline = Vec::new();
        handle_to(action(&cfg, true)?, &globals, &mut offline, &mut io::sink())?;
        assert_eq!(offline, output.as_bytes());
        let err = Box::pin(handle(action(&cfg, false)?, &globals))
            .await
            .err()
            .context("Live prune succeeded under a held lock")?;
        assert!(err.is::<crate::engine::lock::CatalogBusy>());
        fs::rename(&absent, &dest)?;
        assert_eq!(fs::read(&backup.db_path)?, catalog_before);
        assert_eq!(tree(&dest)?, dest_before);
        drop(unwritable);
        drop(held);

        let mnemonic = backup.recovery_phrase;
        for (version, expected) in [(1, b"first".as_slice()), (2, b"first"), (3, b"changed")] {
            let into = tmp.path().join(format!("restore-{version}"));
            fs::create_dir(&into)?;
            let selection = select(&cfg, "t", None, Some(version))?.context("Version was lost")?;
            let report = Box::pin(restore(
                selection,
                crate::engine::recipients::parse_phrase(&mnemonic)?,
                &RestoreOptions {
                    temp_dir: None,
                    into: into.clone(),
                    overwrite: false,
                    wider_modes: false,
                },
            ))
            .await?;
            assert_eq!((report.version, report.restored), (version, 1));
            assert_eq!(fs::read(into.join(file.strip_prefix("/")?))?, expected);
        }

        prune_with_pin(&cfg, &globals).await
    }

    async fn prune_with_pin(cfg: &Path, globals: &GlobalArgs) -> Result<()> {
        let args = [
            "backup",
            "prune",
            "t",
            "--yes",
            "--keep-last",
            "1",
            "--keep-version",
            "1",
            "--json",
        ];
        let action =
            dispatch::handler(&commands::new(cfg.to_path_buf()).try_get_matches_from(args)?)?;
        let mut out = Vec::new();
        live_to(action, globals, &mut out).await?;
        let json: serde_json::Value = serde_json::from_slice(&out)?;
        assert_eq!(
            json.pointer("/selection/removed_versions"),
            Some(&serde_json::json!(1))
        );
        assert_eq!(
            json.pointer("/selection/oldest_kept_version"),
            Some(&serde_json::json!(1))
        );
        assert!(select(cfg, "t", None, Some(1)).is_ok_and(|result| result.is_some()));
        assert!(select(cfg, "t", None, Some(2)).is_err());
        assert!(select(cfg, "t", None, Some(3)).is_ok_and(|result| result.is_some()));
        Ok(())
    }
}

#[cfg(test)]
#[path = "prune/safety_tests.rs"]
mod safety_tests;
