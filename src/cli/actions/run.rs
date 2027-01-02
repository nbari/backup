use super::output::{self, Output};
use crate::{
    cli::{
        actions::{Action, admit_backup_writer, lock_backup, progress::Display},
        globals::GlobalArgs,
    },
    db::sqlite::LatestVersion,
    engine::{
        recipients::ENTER_COMPLETE_PHRASE,
        run::{
            CarryUnmounted, DestinationModeError, DestinationOutcome, DestinationReport,
            DestinationWork, IgnoreRules, RunBackupRequest, RunBackupResult, check_before_keys,
            check_destination_mode, run_reported, unread_hint,
        },
        seal::SealKeys,
        wkey,
    },
    utils::{
        format::{escaped_path, escaped_text, format_duration, utc},
        stat::Unchecked,
    },
};
use anyhow::{Result, anyhow};
use std::{fmt::Write as _, io::Write as _, path::Path, time::Duration};
use tracing::instrument;
use zeroize::Zeroizing;

/// What `--ignore-inode` and `--ignore-ctime` leave out of the comparison
/// with the stat cache.
const fn unchecked(ignore_inode: bool, ignore_ctime: bool) -> Unchecked {
    let ino = if ignore_inode {
        Unchecked::INO
    } else {
        Unchecked::NONE
    };
    if ignore_ctime {
        ino.with(Unchecked::CTIME)
    } else {
        ino
    }
}

/// Restore a missing writer only under the backup lock, never during preview.
pub(crate) fn resolve_keys(
    config_dir: &Path,
    name: &str,
    lock: &crate::engine::lock::CatalogLock,
    json: bool,
) -> Result<()> {
    lock.ensure_covers(config_dir, name)?;
    wkey::restore_missing_writer(
        &lock.read_catalog()?,
        lock,
        name,
        phrase_prompt(config_dir, name, json),
    )?;
    let catalog = crate::db::sqlite::SqliteCatalog::open(&config_dir.join(format!("{name}.db")))?;
    catalog.format1_writer(lock)?.credential()?;
    Ok(())
}

/// Ask for the recovery phrase of the backup `name` at the terminal.
pub(crate) fn ask_phrase(
    config_dir: &Path,
    name: &str,
) -> impl FnOnce() -> Result<Zeroizing<String>> + 'static {
    phrase_prompt(config_dir, name, false)
}

fn phrase_prompt(
    config_dir: &Path,
    name: &str,
    stderr: bool,
) -> impl FnOnce() -> Result<Zeroizing<String>> + 'static {
    let (cache, name) = (wkey::writer_path(config_dir, name), name.to_string());
    move || {
        let prompt = format!("Enter the 24 recovery words for \"{name}\" to unlock: ");
        let phrase = if stderr {
            rpassword::prompt_password_with_config(
                prompt,
                rpassword::ConfigBuilder::new()
                    .output_writer(&mut std::io::stderr())
                    .build(),
            )
        } else {
            rpassword::prompt_password(prompt)
        };
        phrase
            .map(Zeroizing::new)
            .map_err(|err| key_prompt_error(&cache, &err))
    }
}

fn key_prompt_error(cache: &Path, err: &std::io::Error) -> anyhow::Error {
    anyhow!(
        "The writer file is missing and the recovery phrase could not be read. Rerun the \
         command in a terminal and {ENTER_COMPLETE_PHRASE}.\nWriter file: {}. Prompt error: {err}",
        escaped_path(cache)
    )
}

/// One line per configured destination: what the run stored there, whether
/// the version can be restored from it, and the catalog generation there
/// (what `backup recover --at-least` takes), for a log to keep. A disk that
/// is absent is told with the newest version sealed there and its age at
/// `now` (Unix seconds), so that one that died does not pass for rotation.
fn destination_lines(version: i64, destinations: &[DestinationReport], now: i64) -> Vec<String> {
    destinations
        .iter()
        .map(|destination| {
            let DestinationReport {
                target,
                stored,
                held,
                sealed,
                generation,
                outcome,
                ..
            } = destination;
            let target = escaped_text(target);
            let state = match outcome {
                DestinationOutcome::Supplied if *sealed => {
                    format!("{stored} pack(s) stored, version {version} can be recovered from here alone")
                }
                DestinationOutcome::Supplied if *held => format!(
                    "{stored} pack(s) stored, holds version {version} in full, not yet recoverable from \
                     here alone"
                ),
                DestinationOutcome::Supplied => {
                    format!("{stored} pack(s) stored, version {version} is not complete here")
                }
                DestinationOutcome::Detached => {
                    "detached, at no path: nothing stored (`backup edit` points it at one)"
                        .to_string()
                }
                DestinationOutcome::Failed(_) => format!("FAILED after {stored} pack(s) stored"),
                DestinationOutcome::Absent { last_sealed, .. } => absent_state(*last_sealed, now),
            };
            match (outcome, generation) {
                (DestinationOutcome::Supplied, Some(generation)) => {
                    format!("  {target}: {state}, catalog generation {generation}")
                }
                _ => format!("  {target}: {state}"),
            }
        })
        .collect()
}

/// What the line of an absent disk says: nothing stored, and the newest
/// version sealed there with when it was completed and how long ago that is.
fn absent_state(last_sealed: Option<LatestVersion>, now: i64) -> String {
    match last_sealed {
        Some(sealed) => {
            let age = u64::try_from(now.saturating_sub(sealed.completed_at)).unwrap_or(0);
            format!(
                "absent, nothing stored; the newest version sealed \
                 here is {}, completed {} ({} ago)",
                sealed.version,
                utc(sealed.completed_at),
                format_duration(Duration::from_secs(age))
            )
        }
        None => "absent, nothing stored; no version is sealed here".to_string(),
    }
}

/// The error of a run that recorded its version but could not store it in full
/// at every destination it can write to; `None` when no destination failed.
/// With `needs_seal` (a run with `--allow-absent` that is not a dry run), the
/// run fails too when no destination holds and seals the version, whatever
/// the reason (every disk absent or failed, none configured, all detached),
/// naming each destination and why it does not seal it; a disk that is
/// absent is then no failure as long as one destination seals the version.
fn destination_failures(
    name: &str,
    version: i64,
    destinations: &[DestinationReport],
    needs_seal: bool,
) -> Option<String> {
    let reason = |destination: &DestinationReport| match &destination.outcome {
        DestinationOutcome::Failed(reason) | DestinationOutcome::Absent { reason, .. } => {
            Some(format!("  {}: {reason}", escaped_text(&destination.target)))
        }
        DestinationOutcome::Supplied | DestinationOutcome::Detached => None,
    };
    // Why one does not seal the version, whatever its outcome.
    let unsealed = |destination: &DestinationReport| {
        let target = escaped_text(&destination.target);
        match &destination.outcome {
            DestinationOutcome::Supplied => {
                format!("  {target}: supplied, but version {version} is not sealed there")
            }
            DestinationOutcome::Detached => format!("  {target}: detached, at no path"),
            DestinationOutcome::Failed(reason) | DestinationOutcome::Absent { reason, .. } => {
                format!("  {target}: {reason}")
            }
        }
    };
    let absent = |destination: &DestinationReport| {
        matches!(destination.outcome, DestinationOutcome::Absent { .. })
    };
    let closing = format!(
        "Once a destination can be used again (the reason says what that takes), the next run \
         stores there what its version needs and seals there the earlier versions whose chunks \
         it already holds; `backup verify {name} --repair` supplies the others where their \
         content can still be read (from a destination attached then, or from the source)."
    );
    // A disk is absent only with `--allow-absent` in a run that is not a
    // dry run: `needs_seal` then.
    if needs_seal && !destinations.iter().any(|d| d.sealed) {
        let away = destinations.iter().all(|destination| {
            !matches!(
                destination.outcome,
                DestinationOutcome::Supplied | DestinationOutcome::Detached
            )
        });
        let which = if away {
            "every destination was absent or failed"
        } else {
            "none was supplied in full and sealed"
        };
        let (failed, other): (Vec<_>, Vec<_>) = destinations.iter().partition(|destination| {
            matches!(
                destination.outcome,
                DestinationOutcome::Failed(_) | DestinationOutcome::Absent { .. }
            )
        });
        let reasons: Vec<String> = failed.into_iter().chain(other).map(unsealed).collect();
        return Some(format!(
            "{}\nVersion {version} was recorded, but no destination holds and seals it: \
             {which}.\n{closing}",
            reasons.join("\n").trim_start()
        ));
    }
    let failed: Vec<String> = destinations
        .iter()
        .filter(|destination| !absent(destination))
        .filter_map(reason)
        .collect();
    if failed.is_empty() {
        return None;
    }

    Some(format!(
        "{}\nVersion {version} was recorded, but {} destination(s) could not be supplied.\n\
         {closing}",
        failed.join("\n").trim_start(),
        failed.len()
    ))
}

struct PreparedRun {
    lock: crate::engine::lock::CatalogLock,
    preview: Option<std::sync::Arc<SealKeys>>,
    s3_limits: std::collections::BTreeMap<i64, u64>,
    limit_warnings: Vec<String>,
}

async fn prepare_run(
    globals: &GlobalArgs,
    name: &str,
    (dry_run, json, metadata_only): (bool, bool, bool),
    wait: bool,
    accept_unmounted: &[std::path::PathBuf],
    carry_unmounted: bool,
    s3_limits: &[(i64, u64)],
) -> Result<PreparedRun> {
    if dry_run {
        crate::engine::ownership::writer(&globals.home, name)?;
        // Refuse a catalog of another format before changing the writer lock.
        crate::db::sqlite::SqliteCatalog::open_to_read(&globals.home.join(format!("{name}.db")))?;
    }
    let lock = lock_backup(globals, name, wait).await?;
    if !dry_run {
        admit_backup_writer(globals, name, wait, &lock).await?;
    }
    if !dry_run || metadata_only {
        check_destination_mode(&lock.read_catalog()?, name, dry_run, metadata_only)?;
    }
    let (limits, limit_warnings) = if s3_limits.is_empty() {
        (std::collections::BTreeMap::new(), Vec::new())
    } else {
        crate::engine::capacity::limits(
            s3_limits,
            lock.read_catalog()?
                .destinations()?
                .into_iter()
                .map(|site| (site.id, site.kind)),
        )
    };
    for warning in &limit_warnings {
        let _ = writeln!(
            std::io::stderr(),
            "Warning: {warning}; ignoring --s3-limit for it"
        );
    }

    let preview = if dry_run {
        let catalog = lock.read_catalog()?;
        match catalog.format1_key_path().symlink_metadata() {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                let phrase = phrase_prompt(&globals.home, name, json)()?;
                let words = crate::engine::recipients::parse_phrase(&phrase)?;
                let unlocked = crate::engine::recipients::unlock(&catalog, words, name)?;
                Some(SealKeys::new(unlocked.backup_keys())?)
            }
            Err(error) => return Err(error.into()),
            Ok(_) => None,
        }
    } else {
        check_before_keys(&lock, accept_unmounted, carry_unmounted)?;
        resolve_keys(&globals.home, name, &lock, json)?;
        crate::db::sqlite::pack_reads::ingest(&globals.home.join(format!("{name}.db")));
        None
    };
    if !globals.quiet
        && let Some(exposed) = crate::engine::create::exposed_catalog(&globals.home, name)
    {
        let _ = writeln!(std::io::stderr(), "{exposed}");
    }
    Ok(PreparedRun {
        lock,
        preview,
        s3_limits: limits,
        limit_warnings,
    })
}

async fn run_reporting(
    out: &mut Output,
    request: RunBackupRequest,
    quiet: bool,
    progress: Option<Display>,
    preview: Option<std::sync::Arc<SealKeys>>,
    (json, metadata_only): (bool, bool),
    s3_limits: &std::collections::BTreeMap<i64, u64>,
) -> (Result<()>, Option<RunBackupResult>) {
    let (name, dry_run, exclude_caches) = (
        request.name.clone(),
        request.dry_run,
        request.ignore_rules.exclude_caches,
    );
    let mut probes = Vec::new();
    let mut report = None;
    let work = run_reported(
        request,
        &mut probes,
        super::outage_warning(quiet),
        progress.as_ref().map(Display::counts),
        (json, metadata_only),
        preview,
        &mut report,
    )
    .await;
    drop(progress);
    if !quiet {
        for warning in probes {
            let _ = writeln!(std::io::stderr(), "Warning: {warning}");
        }
    }
    if let Some(result) = &mut report {
        warn_capacity(&name, &mut result.destinations, s3_limits);
        for warning in &result.size_limit_warnings {
            let _ = writeln!(std::io::stderr(), "Warning: {warning}");
        }
        report_scan(
            out,
            &name,
            result,
            (json, exclude_caches),
            (dry_run, work.is_ok()),
            quiet,
        );
    }
    (work, report)
}

fn print_scan(out: &mut Output, result: &RunBackupResult, exclude_caches: bool, dry_run: bool) {
    out.line(format_args!(
        "Scanned {} files ({} read, the others unchanged).",
        result.scanned_files, result.read_files
    ));
    if exclude_caches {
        out.line(format_args!(
            "Cache directories excluded: {}.",
            result.excluded_caches
        ));
        if dry_run {
            for path in &result.excluded_cache_paths {
                out.line(format_args!("  {}", escaped_path(path)));
            }
            let more = result.excluded_cache_paths.more();
            if more > 0 {
                out.line(format_args!("  and {more} more"));
            }
        }
    }
    if result.excluded_destination_dirs > 0 {
        out.line(format_args!(
            "Backup destination directories excluded: {}.",
            result.excluded_destination_dirs
        ));
    }
    if result.skipped_entries > 0 {
        out.line(format_args!("Skipped {} entries.", result.skipped_entries));
    }
    if !dry_run && result.skipped_entries > 0 {
        out.line(format_args!(
            "See log: {}",
            escaped_path(&result.skipped_files_log)
        ));
    }
}

fn warn_torn(result: &RunBackupResult, dry_run: bool, stderr: &mut impl std::io::Write) {
    if result.torn_paths.is_empty() {
        return;
    }
    let paths: Vec<_> = result
        .torn_paths
        .iter()
        .take(3)
        .map(|path| escaped_path(path))
        .collect();
    let _ = write!(
        stderr,
        "Warning: {} file(s) changed while being read, including {}. Their bytes may mix different states.",
        result.torn_files,
        paths.join(", ")
    );
    if !dry_run {
        let _ = write!(
            stderr,
            " See this run's skipped-files log at {}.",
            escaped_path(&result.skipped_files_log)
        );
    }
    let _ = writeln!(stderr);
}

fn warn_unread(
    name: &str,
    result: &RunBackupResult,
    dry_run: bool,
    quiet: bool,
    stderr: &mut impl std::io::Write,
) {
    if result.unread.is_empty() {
        return;
    }
    let mut warning = format!("Warning: Could not read {} path(s)", result.unread.len());
    if dry_run {
        warning.push(':');
        for path in &result.unread {
            let _ = write!(warning, "\n  {}", escaped_path(path));
        }
        if result.unread.more() != 0 {
            let _ = write!(warning, "\n  and {} more", result.unread.more());
        }
        warning.push_str(
            "\nA live run would keep what was backed up before and miss new files there.",
        );
    } else {
        let paths: Vec<_> = result
            .unread
            .iter()
            .take(3)
            .map(|path| escaped_path(path))
            .collect();
        let detail = if result.completed_at.is_some() {
            "What was backed up before is kept and new files there are missing."
        } else {
            "No version was recorded."
        };
        let _ = write!(
            warning,
            ", including {}. {detail} See the full list in {}.",
            paths.join(", "),
            escaped_path(&result.skipped_files_log)
        );
    }
    let _ = write!(warning, " {}", unread_hint(name));
    if !quiet {
        for mount in &result.mount_warnings {
            let _ = write!(warning, "\n  {mount}");
        }
    }
    let _ = writeln!(stderr, "{warning}");
}

fn report_result(
    mut out: Output,
    result: &RunBackupResult,
    (dry_run, metadata_only): (bool, bool),
    outcome: Result<()>,
    elapsed: Duration,
) -> Result<()> {
    if !dry_run {
        if metadata_only {
            out.line(format_args!("Recorded metadata only (no data stored)."));
        } else {
            out.line(format_args!("Stored {} pack(s).", result.stored_packs));
            let now = jiff::Timestamp::now().as_second();
            for line in destination_lines(result.version, &result.destinations, now) {
                out.line(format_args!("{line}"));
            }
            super::print_catalog_codes(
                &mut out,
                result.destinations.iter().filter_map(|destination| {
                    destination
                        .catalog_code
                        .as_deref()
                        .map(|code| (destination.target.as_str(), code))
                }),
            );
        }
    }
    out.line(format_args!(
        "Backup{} version: {}\n",
        if dry_run { " (dry-run)" } else { "" },
        result.version
    ));
    if outcome.is_ok() {
        out.line(format_args!(
            "Backup{} completed successfully in: {}.",
            if dry_run { " (dry-run)" } else { "" },
            format_duration(elapsed)
        ));
    }
    let stored = if dry_run {
        String::new()
    } else {
        format!(" Version {} is stored in the catalog.", result.version)
    };
    output::finish(out.written(), outcome, &stored)
}

/// Handle the run action.
///
/// # Errors
/// Returns an error if the configured backup cannot be scanned or metadata cannot
/// be updated, or if a destination could not be supplied: the version is recorded
/// then, and is complete at the destinations that did not fail.
#[instrument(skip(action, globals))]
pub async fn handle(action: Action, globals: GlobalArgs) -> Result<()> {
    let timer = globals.timer.start();
    let started = jiff::Timestamp::now().as_second();
    let progress = Display::start(&action, globals.quiet);

    if let Action::Run {
        name,
        json,
        gitignore,
        no_ignore,
        exclude_caches,
        dry_run,
        metadata_only,
        rehash,
        label,
        ignore_inode,
        ignore_ctime,
        accept_unmounted,
        carry_unmounted,
        allow_absent,
        strict,
        s3_limits,
        temp_dir,
        wait,
    } = action
    {
        // Before anything else, the mnemonic prompt included: a run that finds
        // another one at work says so and changes nothing.
        let PreparedRun {
            lock,
            preview,
            s3_limits,
            limit_warnings,
        } = match prepare_run(
            &globals,
            &name,
            (dry_run, json, metadata_only),
            wait,
            &accept_unmounted,
            carry_unmounted,
            &s3_limits,
        )
        .await
        {
            Ok(prepared) => prepared,
            Err(err) => return preparation_failed(&globals.home, &name, started, json, err),
        };

        let request = RunBackupRequest {
            name: name.clone(),
            config_dir: globals.home,
            ignore_rules: IgnoreRules {
                backupignore: !no_ignore,
                gitignore: gitignore && !no_ignore,
                exclude_caches,
            },
            dry_run,
            rehash,
            label,
            unchecked: unchecked(ignore_inode, ignore_ctime),
            accept_unmounted,
            carry_unmounted: carry_unmounted.then_some(CarryUnmounted),
            allow_absent,
            temp_dir,
            progress: None,
            lock,
        };
        let mut out = Output::stdout();
        let (work, report) = run_reporting(
            &mut out,
            request,
            globals.quiet,
            progress,
            preview,
            (json, metadata_only),
            &s3_limits,
        )
        .await;
        let Some(result) = report else {
            return work;
        };
        let finished = work.is_ok();
        let needs_seal = allow_absent && !dry_run && !metadata_only;
        let failures = verdict(&name, &result, work, needs_seal, strict);
        if json {
            write_run_json(
                &name,
                &result,
                started,
                (finished, needs_seal, strict),
                &failures,
                limit_warnings,
            )?;
        } else if !globals.quiet && (finished || result.completed_at.is_some()) {
            let flags = (dry_run, metadata_only);
            return report_result(out, &result, flags, failures, timer.elapsed());
        }
        return failures;
    }

    Ok(())
}

fn write_run_json(
    name: &str,
    result: &RunBackupResult,
    started: i64,
    flags: (bool, bool, bool),
    outcome: &Result<()>,
    warnings: Vec<String>,
) -> Result<()> {
    let document = json_report(
        name,
        result,
        started,
        jiff::Timestamp::now().as_second(),
        flags,
        outcome,
        warnings,
    )?;
    super::write_json(&document, outcome)
}

fn warn_capacity(
    name: &str,
    destinations: &mut [DestinationReport],
    s3_limits: &std::collections::BTreeMap<i64, u64>,
) {
    for site in destinations {
        if let Some(capacity) = &mut site.capacity {
            if site.kind == crate::storage::DestinationKind::S3 {
                let limit = s3_limits.get(&site.id).copied();
                *capacity = crate::engine::capacity::Capacity::s3(
                    capacity.used_bytes,
                    capacity.growth_bytes,
                    limit,
                );
            }
            if let Some(warning) = capacity.warning(name, &site.target, site.kind) {
                let _ = writeln!(std::io::stderr(), "{warning}");
            }
        }
    }
}

fn verdict(
    name: &str,
    result: &RunBackupResult,
    work: Result<()>,
    needs_seal: bool,
    strict: bool,
) -> Result<()> {
    let supplied = work.and_then(|()| {
        destination_failures(name, result.version, &result.destinations, needs_seal)
            .map_or(Ok(()), |why| Err(anyhow!(why)))
    });
    if let Some(refusal) = &result.publication_refusal {
        return match supplied {
            Err(other) => Err(anyhow!("{other:#}\n{refusal}")),
            Ok(()) => Err(anyhow!("{refusal}")),
        };
    }
    supplied?;
    if strict && (!result.unread.is_empty() || result.torn_files > 0) {
        return Err(crate::cli::exit::IncompleteScan.into());
    }
    Ok(())
}

fn preparation_failed(
    config: &Path,
    name: &str,
    started: i64,
    json: bool,
    err: anyhow::Error,
) -> Result<()> {
    let err = crate::db::space::unrecorded(crate::db::space::configuration(err, config));
    let reason = err
        .downcast_ref::<DestinationModeError>()
        .map(DestinationModeError::reason);
    let failure = Err(err);
    if json && let Some(reason) = reason {
        let mut report = RunBackupResult::default();
        report.stop_reason = reason;
        write_run_json(
            name,
            &report,
            started,
            (false, false, false),
            &failure,
            Vec::new(),
        )?;
    }
    failure
}

fn report_scan(
    out: &mut Output,
    name: &str,
    result: &RunBackupResult,
    (json, exclude_caches): (bool, bool),
    (dry_run, finished): (bool, bool),
    quiet: bool,
) {
    warn_unread(name, result, dry_run, quiet, &mut std::io::stderr());
    warn_torn(result, dry_run, &mut std::io::stderr());
    if quiet || !(json || finished) {
        return;
    }
    if !json {
        print_scan(out, result, exclude_caches, dry_run);
    }
    for warning in result.scratch_warnings.iter().chain(&result.warnings) {
        let _ = writeln!(std::io::stderr(), "Warning: {warning}");
    }
    if result.warnings.more() != 0 {
        let _ = writeln!(
            std::io::stderr(),
            "{} more warnings",
            result.warnings.more()
        );
    }
    if finished && !dry_run {
        for site in &result.destinations {
            if site.catalog_code.is_none() && matches!(site.outcome, DestinationOutcome::Supplied) {
                super::warn_missing_catalog_code(&site.target);
            }
        }
    }
}

#[derive(serde::Serialize)]
struct JsonRun<'a> {
    schema: u8,
    name: &'a str,
    ok: bool,
    finished: bool,
    reasons: Vec<&'static str>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    warnings: Vec<String>,
    #[serde(skip_serializing_if = "<[String]>::is_empty")]
    size_limit_warnings: &'a [String],
    version: Option<i64>,
    changed: Option<bool>,
    started_at: String,
    finished_at: String,
    completed_at: Option<String>,
    history: Option<&'a crate::db::sqlite::VersionDetails>,
    files: Option<serde_json::Value>,
    bytes: Option<JsonBytes>,
    unreadable_paths: Option<super::JsonPaths>,
    torn_paths: Option<super::JsonPaths>,
    excluded_cache_paths: Option<super::JsonPaths>,
    packs_stored: Option<usize>,
    destinations: Vec<serde_json::Value>,
}

#[derive(serde::Serialize)]
struct JsonBytes {
    seen: u128,
    read: u128,
}

fn json_report<'a>(
    name: &'a str,
    report: &'a RunBackupResult,
    started: i64,
    ended: i64,
    (finished, needs_seal, strict): (bool, bool, bool),
    outcome: &Result<()>,
    warnings: Vec<String>,
) -> Result<JsonRun<'a>> {
    use serde_json::json;
    let ok = outcome.is_ok();
    let time = |seconds| Ok::<_, jiff::Error>(jiff::Timestamp::from_second(seconds)?.to_string());
    let recorded = report.completed_at.is_some();
    let destinations = report
        .destinations
        .iter()
        .map(|dest| {
            let (state, reason) = match dest.outcome {
                DestinationOutcome::Supplied if dest.work != DestinationWork::CoverageKnown => (None, None),
                DestinationOutcome::Supplied if dest.sealed => (Some("stored"), None),
                DestinationOutcome::Supplied => (
                    Some("behind"),
                    Some("Latest version is not sealed at the destination"),
                ),
                DestinationOutcome::Absent { .. } => (Some("absent"), dest.reason),
                DestinationOutcome::Detached => (Some("detached"), Some("Destination is detached")),
                DestinationOutcome::Failed(_) => (Some("failed"), dest.reason),
            };
            let coverage = dest.work == DestinationWork::CoverageKnown;
            json!({
                "id": dest.id,
                "label": dest.target,
                "kind": dest.kind.tag(),
                "state": state,
                "packs_stored": (report.supplied && dest.work != DestinationWork::Unadmitted).then_some(dest.stored),
                "holds_latest": coverage.then_some(dest.held),
                "sealed_latest": coverage.then_some(dest.sealed),
                "floor_generation": dest.generation,
                "catalog_code": dest.catalog_code,
                "latest_sealed_version": dest.latest_sealed,
                "reason": reason,
                "capacity": dest.capacity,
            })
        })
        .collect();
    Ok(JsonRun {
        schema: 1,
        name,
        ok,
        finished,
        reasons: json_reasons(report, finished, needs_seal, strict, outcome),
        warnings,
        size_limit_warnings: &report.size_limit_warnings,
        version: report.completed_at.map(|_| report.version),
        changed: report.completed_at.map(|_| report.changes.any),
        started_at: time(started)?,
        finished_at: time(ended)?,
        completed_at: report.completed_at.map(time).transpose()?,
        history: report.history.as_ref(),
        files: report.scanned.then(|| {
            json!({
                "seen": report.scanned_files,
                "read": report.read_files,
                "new": recorded.then_some(report.changes.new),
                "changed": recorded.then_some(report.changes.changed),
                "deleted": recorded.then_some(report.changes.deleted),
                "skipped": report.skipped_entries,
                "excluded_caches": report.excluded_caches,
                "excluded_destination_dirs": report.excluded_destination_dirs,
                "unreadable": report.unread.len(),
                "carried": recorded.then_some(report.changes.carried),
                "torn": report.torn_files,
            })
        }),
        bytes: report.scanned.then_some(JsonBytes {
            seen: report.scanned_bytes,
            read: report.read_bytes,
        }),
        unreadable_paths: report.scanned.then(|| super::json_paths(&report.unread)),
        torn_paths: report
            .scanned
            .then(|| super::json_paths(&report.torn_paths)),
        excluded_cache_paths: report
            .scanned
            .then(|| super::json_paths(&report.excluded_cache_paths)),
        packs_stored: report.supplied.then_some(report.stored_packs),
        destinations,
    })
}

fn json_reasons(
    report: &RunBackupResult,
    finished: bool,
    needs_seal: bool,
    strict: bool,
    outcome: &Result<()>,
) -> Vec<&'static str> {
    let mut reasons = Vec::new();
    if !finished {
        reasons.push(report.stop_reason);
    }
    if strict {
        if !report.unread.is_empty() {
            reasons.push("Strict run found unreadable paths");
        }
        if report.torn_files > 0 {
            reasons.push("Strict run found torn files");
        }
    }
    if outcome.is_err() {
        for dest in &report.destinations {
            if matches!(dest.outcome, DestinationOutcome::Failed(_))
                && let Some(reason) = dest.reason
                && !reasons.contains(&reason)
            {
                reasons.push(reason);
            }
        }
        if finished && needs_seal && !report.destinations.iter().any(|dest| dest.sealed) {
            reasons.push("No destination seals the recorded version");
        }
        if reasons.is_empty() && report.publication_refusal.is_some() {
            reasons.push("Catalog publication was refused");
        }
    }
    reasons
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::path::PathBuf;

    #[test]
    fn torn_run_warns_on_stderr_and_includes_escaped_paths_in_json() -> Result<()> {
        use std::os::unix::ffi::OsStrExt as _;
        let path = PathBuf::from(std::ffi::OsStr::from_bytes(b"/file\n"));
        let mut report = RunBackupResult::default();
        report.scanned = true;
        report.torn_files = 1;
        report.torn_paths.push(path);
        report.skipped_files_log = PathBuf::from("/logs/t-skipped_files.log");
        let mut stderr = Vec::new();
        warn_torn(&report, false, &mut stderr);
        let text = String::from_utf8(stderr)?;
        assert!(text.contains("1 file(s) changed while being read"));
        assert!(text.contains("/file\\x0A"));
        assert!(text.contains("/logs/t-skipped_files.log"));
        let json = serde_json::to_value(json_report(
            "t",
            &report,
            0,
            1,
            (true, false, false),
            &Ok(()),
            Vec::new(),
        )?)?;
        assert_eq!(
            json.get("torn_paths"),
            Some(&json!({
                "count": 1,
                "paths": [{"path": "/file\\x0A", "bytes": "2f66696c650a"}],
                "truncated": false
            }))
        );
        Ok(())
    }

    #[test]
    fn run_json_counts_excluded_destination_directories_separately() -> Result<()> {
        let mut report = RunBackupResult::default();
        report.scanned = true;
        report.excluded_destination_dirs = 2;
        let document = json_report(
            "t",
            &report,
            0,
            1,
            (true, false, false),
            &Ok(()),
            Vec::new(),
        )?;
        let files = document
            .files
            .ok_or_else(|| anyhow!("missing scan counts"))?;
        assert_eq!(files.get("excluded_destination_dirs"), Some(&json!(2)));
        assert_eq!(files.get("unreadable"), Some(&json!(0)));
        assert_eq!(files.get("skipped"), Some(&json!(0)));
        Ok(())
    }

    #[test]
    fn an_unreadable_path_sample_counts_more_than_it_shows() -> Result<()> {
        let mut report = RunBackupResult::default();
        report.scanned = true;
        let mut warning = Vec::new();
        warn_unread("t", &report, false, true, &mut warning);
        assert_eq!(warning, [] as [u8; 0]);
        report.unread.extend(
            (0..101)
                .rev()
                .map(|n| std::path::PathBuf::from(format!("/f{n:03}"))),
        );
        warn_unread("t", &report, true, true, &mut warning);
        let preview = String::from_utf8(std::mem::take(&mut warning))?;
        assert_eq!(
            preview
                .lines()
                .filter(|line| line.starts_with("  /f"))
                .count(),
            100
        );
        assert!(preview.contains("  /f099\n  and 1 more\n"));
        assert!(!preview.contains("/f100"));
        warn_unread("t", &report, false, true, &mut warning);
        let stopped = String::from_utf8(warning)?;
        assert!(stopped.contains("No version was recorded."));
        assert!(!stopped.contains("is kept"));
        let document = json_report(
            "t",
            &report,
            0,
            1,
            (true, false, false),
            &Ok(()),
            Vec::new(),
        )?;
        let paths = document
            .unreadable_paths
            .ok_or_else(|| anyhow!("Expected path sample"))?;
        assert_eq!(paths.count, 101);
        assert!(paths.truncated);
        assert_eq!(paths.paths.len(), 100);
        let first = paths
            .paths
            .first()
            .ok_or_else(|| anyhow!("Expected a path"))?;
        assert_eq!(first.path, "/f000");
        assert!(first.bytes.is_none());
        Ok(())
    }

    use crate::{
        cli::exit,
        db::sqlite::SqliteCatalog,
        engine::{
            create::{CreateBackupRequest, created as create},
            lock::CatalogLock,
            testing::TempRoot,
        },
    };
    use std::fs;

    #[test]
    fn a_missing_cache_says_to_retry_at_a_terminal_before_the_prompt_error() {
        let err = std::io::Error::from_raw_os_error(libc::ENXIO);
        let shown = key_prompt_error(Path::new("/test/line\nbreak.writer"), &err).to_string();
        assert!(
            shown.lines().next().is_some_and(|line| {
                line.contains("The writer file is missing")
                    && line.contains("Rerun the command in a terminal and enter the complete phrase, all its words in order")
            }),
            "{shown}"
        );
        assert!(shown.contains(r"/test/line\x0Abreak.writer"), "{shown}");
        assert!(shown.contains(&format!("Prompt error: {err}")), "{shown}");
    }

    /// The cache is used when it is the backup's; without it the phrase is
    /// asked for, taken only if it is the backup's, and the cache written
    /// again; a cache of another backup is refused, not replaced.
    #[test]
    fn the_keys_come_from_the_cache_or_the_backups_own_phrase() -> Result<()> {
        let tmp = TempRoot::new()?;
        let cfg = tmp.path().join("cfg");
        crate::engine::create::make_config_dir(&cfg)?;
        let new = |name: &str| {
            create(CreateBackupRequest {
                retention: Vec::new(),
                name: name.to_string(),
                config_dir: cfg.clone(),
                directories: Vec::new(),
                files: Vec::new(),
                destinations: Vec::new(),
            })
        };
        let ours = new("t")?.recovery_phrase;
        let theirs = new("other")?.recovery_phrase;
        let given = |phrase: &str| {
            let phrase = phrase.to_string();
            move || Ok(Zeroizing::new(phrase))
        };
        let not_asked = || Err(anyhow!("asked for the phrase"));

        let lock = crate::engine::lock::CatalogLock::try_acquire(&cfg, "t")?;
        let catalog = SqliteCatalog::open(&cfg.join("t.db"))?;
        let cache = wkey::writer_path(&cfg, "t");
        let cached_bytes = fs::read(&cache)?;
        wkey::ensure_writer(&catalog, &lock, "t", not_asked)?.credential()?;
        fs::remove_file(&cache)?;
        for (phrase, refusal) in [
            (theirs.as_str(), "Use an active recipient's phrase"),
            (
                "not a phrase",
                "enter the complete phrase, all its words in order",
            ),
        ] {
            let Err(err) = wkey::ensure_writer(&catalog, &lock, "t", given(phrase)) else {
                return Err(anyhow!("took the wrong words"));
            };
            assert!(err.to_string().contains(refusal), "{err:#}");
            assert!(!cache.exists());
        }
        wkey::ensure_writer(&catalog, &lock, "t", given(&ours))?.credential()?;
        assert_eq!(fs::read(&cache)?, cached_bytes);
        fs::copy(wkey::writer_path(&cfg, "other"), &cache)?;
        assert!(wkey::ensure_writer(&catalog, &lock, "t", not_asked).is_err());
        assert_eq!(
            fs::read(&cache)?,
            fs::read(wkey::writer_path(&cfg, "other"))?
        );
        Ok(())
    }

    fn run_action(wait: bool) -> Action {
        run_action_with(wait, false)
    }

    /// A run of `t`, with `--allow-absent` when `allow_absent`.
    fn run_action_with(wait: bool, allow_absent: bool) -> Action {
        Action::Run {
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
            label: None,
            ignore_inode: false,
            ignore_ctime: false,
            accept_unmounted: Vec::new(),
            carry_unmounted: false,
            allow_absent,
            temp_dir: None,
            wait,
        }
    }

    #[test]
    fn strict_verdict_uses_only_unreadable_or_torn_and_keeps_ordinary_failure() -> Result<()> {
        let mut report = RunBackupResult::default();
        report.completed_at = Some(1);
        report.version = 7;
        report.scanned = true;
        report.skipped_entries = 2;
        verdict("t", &report, Ok(()), false, true)?;
        report.unread.push("/unreadable-directory".into());
        report.unread.push("/unreadable-file".into());
        for (unread, torn, expected) in [
            (true, false, "Strict run found unreadable paths"),
            (false, true, "Strict run found torn files"),
        ] {
            if !unread {
                report.unread = crate::engine::verify::Sample::default();
            }
            report.torn_files = usize::from(torn);
            verdict("t", &report, Ok(()), false, false)?;
            let outcome = verdict("t", &report, Ok(()), false, true);
            assert_eq!(outcome.as_ref().err().map(exit::status), Some(3));
            let json = json_report(
                "t",
                &report,
                0,
                1,
                (true, false, true),
                &outcome,
                Vec::new(),
            )?;
            assert_eq!(
                (json.ok, json.finished, json.version),
                (false, true, Some(7))
            );
            assert_eq!(json.reasons, [expected]);
            let failed = verdict("t", &report, Err(anyhow!("write failed")), false, true);
            assert_eq!(failed.as_ref().err().map(exit::status), Some(1));
        }
        Ok(())
    }

    #[tokio::test]
    async fn strict_run_records_and_seals_unreadable_sources() -> Result<()> {
        use std::os::unix::fs::PermissionsExt;

        // Root can read mode-000 sources.
        if rustix::process::geteuid().is_root() {
            return Ok(());
        }
        // Unix socket paths have a small fixed limit, including on macOS.
        let tmp = TempRoot::new_in(Path::new("/tmp"))?;
        let cfg = tmp.path().join("cfg");
        let src = tmp.path().join("src");
        let dest = tmp.path().join("dest");
        crate::engine::create::make_config_dir(&cfg)?;
        let denied = src.join("denied");
        fs::create_dir_all(&denied)?;
        fs::write(denied.join("inside"), b"carried directory content")?;
        let file = src.join("file");
        fs::write(&file, b"carried file content")?;
        // The socket is always skipped. It is the only omission on run 1.
        let _socket = std::os::unix::net::UnixListener::bind(src.join("socket"))?;
        create(CreateBackupRequest {
            retention: Vec::new(),
            name: "t".into(),
            config_dir: cfg.clone(),
            directories: vec![src],
            files: Vec::new(),
            destinations: vec![
                dest.to_str()
                    .ok_or_else(|| anyhow!("invalid disk path"))?
                    .into(),
            ],
        })?;
        let globals = GlobalArgs::new(&cfg, true);
        let strict = || {
            let mut action = run_action(false);
            if let Action::Run { strict, .. } = &mut action {
                *strict = true;
            }
            action
        };
        handle(strict(), globals.clone()).await?;
        fs::set_permissions(&file, fs::Permissions::from_mode(0o000))?;
        fs::set_permissions(&denied, fs::Permissions::from_mode(0o000))?;
        let ordinary = handle(run_action(false), globals.clone()).await;
        let outcome = handle(strict(), globals).await;
        fs::set_permissions(&file, fs::Permissions::from_mode(0o600))?;
        fs::set_permissions(&denied, fs::Permissions::from_mode(0o700))?;
        ordinary?;
        assert_eq!(
            outcome.as_ref().err().map(exit::status),
            Some(3),
            "{outcome:?}"
        );
        let catalog = SqliteCatalog::open_to_read(&cfg.join("t.db"))?;
        assert_eq!(catalog.latest_version()?, Some(3));
        assert!(catalog.version_seals(3)?.iter().all(|seal| seal.sealed));
        assert_eq!(
            catalog.restore_entries(3)?.len(),
            catalog.restore_entries(1)?.len()
        );
        Ok(())
    }

    /// With `--allow-absent` a disk that is not mounted does not fail the
    /// run while the other one holds and seals the version (status 0); with
    /// both away the version is still recorded and the run fails with the
    /// ordinary status, saying every destination was absent or failed.
    #[tokio::test]
    async fn an_absent_disk_fails_the_run_only_with_nothing_sealed() -> Result<()> {
        let fx = forked([true, true]).await?;
        let [one, two] = &fx.dests;
        let globals = GlobalArgs::new(&fx.cfg, true);
        fs::rename(two, fx.tmp.path().join("away-two"))?;
        let mut strict_action = run_action_with(false, true);
        if let Action::Run { strict, .. } = &mut strict_action {
            *strict = true;
        }
        handle(strict_action, globals.clone()).await?;
        assert_eq!(versions(&fx.cfg)?, 3);

        fs::rename(one, fx.tmp.path().join("away-one"))?;
        let Err(err) = handle(run_action_with(false, true), globals).await else {
            return Err(anyhow!("a run that sealed its version nowhere succeeded"));
        };
        assert_eq!(exit::status(&err), exit::FAILURE, "{err:#}");
        let told = format!("{err:#}");
        assert!(
            told.contains(
                "Version 4 was recorded, but no destination holds and seals it: every \
                 destination was absent or failed"
            ),
            "{told}"
        );
        assert_eq!(told.matches("mount the original disk").count(), 2, "{told}");
        assert_eq!(versions(&fx.cfg)?, 4);
        Ok(())
    }

    /// `--allow-absent` leaves the stop before the scan as it is: a stale
    /// catalog with one disk not mounted and the other ahead of it records
    /// nothing.
    #[tokio::test]
    async fn allow_absent_keeps_the_stop_before_the_scan() -> Result<()> {
        let fx = forked([true, true]).await?;
        let [one, _] = &fx.dests;
        fs::rename(one, fx.tmp.path().join("away"))?;
        let action = run_action_with(false, true);
        let Err(err) = handle(action, GlobalArgs::new(&fx.stale, true)).await else {
            return Err(anyhow!("a stale catalog ran"));
        };
        assert_eq!(exit::status(&err), exit::FAILURE, "{err:#}");
        assert!(
            format!("{err:#}").contains("No destination could be written"),
            "{err:#}"
        );
        assert_eq!(versions(&fx.stale)?, 1);
        Ok(())
    }

    /// A second `run` fails while another command holds the lock: with the status
    /// for "already running", before the mnemonic is asked for, and without
    /// changing anything.
    #[tokio::test]
    async fn a_second_run_fails_while_the_first_holds_the_lock() -> Result<()> {
        let tmp = TempRoot::new()?;
        let cfg = tmp.path().join("cfg");
        let src = tmp.path().join("src");
        let dest = tmp.path().join("dest");
        crate::engine::create::make_config_dir(&cfg)?;
        fs::create_dir_all(&src)?;
        fs::write(src.join("a.txt"), b"hello")?;
        create(CreateBackupRequest {
            retention: Vec::new(),
            name: "t".to_string(),
            config_dir: cfg.clone(),
            directories: vec![src],
            files: Vec::new(),
            destinations: vec![dest.to_string_lossy().into_owned()],
        })?;
        let globals = GlobalArgs::new(&cfg, true);

        // Without the key cache a run has to ask for the mnemonic, which fails
        // here: the test has no terminal. A run that is refused never gets there.
        let cache = wkey::writer_path(&cfg, "t");
        let cached_key = fs::read(&cache)?;
        fs::remove_file(&cache)?;

        let held = CatalogLock::try_acquire(&cfg, "t")?;
        let Err(err) = handle(run_action(false), globals.clone()).await else {
            return Err(anyhow!("a run started although the backup is locked"));
        };
        assert_eq!(exit::status(&err), exit::BUSY, "{err:#}");
        assert!(
            err.to_string().starts_with(
                "Backup \"t\" is in use by another backup command. Wait for it to finish, then \
                rerun your command."
            ),
            "{err:#}"
        );
        assert!(!cache.exists());
        // Nothing but what enrollment made: the marker and the directory its
        // temporary file was in.
        let stored = || -> Result<bool> {
            let namespace = crate::engine::testing::namespace_dir(&dest)?;
            for entry in fs::read_dir(namespace)? {
                if !["destination", ".tmp"].contains(&entry?.file_name().to_string_lossy().as_ref())
                {
                    return Ok(true);
                }
            }
            Ok(false)
        };
        assert!(!stored()?);
        let catalog = SqliteCatalog::open(&cfg.join("t.db"))?;
        assert_eq!(catalog.latest_version()?, None);

        // Once the lock is free the run goes through, as version 1: the refused
        // run did not start a version.
        drop(held);
        fs::write(&cache, cached_key)?;
        fs::set_permissions(&cache, std::os::unix::fs::PermissionsExt::from_mode(0o600))?;
        handle(run_action(false), globals).await?;
        assert_eq!(catalog.latest_version()?, Some(1));
        assert!(stored()?);

        Ok(())
    }

    /// A run that could not supply a destination fails, with the ordinary failure
    /// status and the destination's error, after it recorded the version; the
    /// next run completes it there and succeeds.
    #[tokio::test]
    async fn a_run_fails_when_a_destination_could_not_be_supplied() -> Result<()> {
        let tmp = TempRoot::new()?;
        let cfg = tmp.path().join("cfg");
        let src = tmp.path().join("src");
        let dest = tmp.path().join("dest");
        let broken = tmp.path().join("broken");
        crate::engine::create::make_config_dir(&cfg)?;
        fs::create_dir_all(&src)?;
        fs::write(src.join("a.txt"), b"hello")?;
        create(CreateBackupRequest {
            retention: Vec::new(),
            name: "t".to_string(),
            config_dir: cfg.clone(),
            directories: vec![src],
            files: Vec::new(),
            destinations: vec![
                dest.to_string_lossy().into_owned(),
                broken.to_string_lossy().into_owned(),
            ],
        })?;
        let globals = GlobalArgs::new(&cfg, true);
        // The disk is taken away, and a file is where its directory was made.
        let away = tmp.path().join("away");
        fs::rename(&broken, &away)?;
        fs::write(&broken, "in the way")?;

        let Err(err) = handle(run_action(false), globals.clone()).await else {
            return Err(anyhow!(
                "the run succeeded with a destination it cannot write to"
            ));
        };
        assert_eq!(exit::status(&err), exit::FAILURE, "{err:#}");
        let message = err.to_string();
        assert!(message.contains("Version 1 was recorded"), "{message}");
        assert!(message.contains(&*broken.to_string_lossy()), "{message}");
        assert!(!message.contains(&*dest.to_string_lossy()), "{message}");

        let catalog = SqliteCatalog::open(&cfg.join("t.db"))?;
        let held = |version| -> Result<Vec<bool>> {
            Ok(catalog
                .version_seals(version)?
                .into_iter()
                .map(|seal| seal.held_at.is_some())
                .collect())
        };
        assert_eq!(catalog.latest_version()?, Some(1));
        assert_eq!(held(1)?, vec![true, false]);

        // The disk is back.
        fs::remove_file(&broken)?;
        fs::rename(&away, &broken)?;
        handle(run_action(false), globals).await?;
        assert_eq!(held(1)?, vec![true, true]);
        assert_eq!(held(2)?, vec![true, true]);

        Ok(())
    }

    /// A backup `t` at two destinations, run once, with a copy of its
    /// configuration directory made then (`stale`): the catalog of a host
    /// that stopped there while the backup went on from `cfg`, which ran
    /// again and published past it at each destination `ahead` names (the
    /// others were away for that run).
    struct Forked {
        tmp: TempRoot,
        cfg: std::path::PathBuf,
        stale: std::path::PathBuf,
        dests: [std::path::PathBuf; 2],
    }

    async fn forked(ahead: [bool; 2]) -> Result<Forked> {
        let tmp = TempRoot::new()?;
        let (cfg, src) = (tmp.path().join("cfg"), tmp.path().join("src"));
        let dests = [tmp.path().join("one"), tmp.path().join("two")];
        crate::engine::create::make_config_dir(&cfg)?;
        fs::create_dir_all(&src)?;
        fs::write(src.join("a.txt"), b"first")?;
        create(CreateBackupRequest {
            retention: Vec::new(),
            name: "t".to_string(),
            config_dir: cfg.clone(),
            directories: vec![src.clone()],
            files: Vec::new(),
            destinations: dests
                .iter()
                .map(|dest| dest.to_string_lossy().into_owned())
                .collect(),
        })?;
        handle(run_action(false), GlobalArgs::new(&cfg, true)).await?;
        let stale = tmp.path().join("stale");
        let copied = std::process::Command::new("cp")
            .arg("-a")
            .arg(&cfg)
            .arg(&stale)
            .status()?;
        assert!(copied.success());
        fs::write(src.join("a.txt"), b"second")?;
        let behind: Vec<(&Path, std::path::PathBuf)> = dests
            .iter()
            .zip(ahead)
            .zip(["away-one", "away-two"])
            .filter(|((_, ahead), _)| !ahead)
            .map(|((dest, _), away)| (dest.as_path(), tmp.path().join(away)))
            .collect();
        for (dest, away) in &behind {
            fs::rename(dest, away)?;
        }
        let second = handle(run_action(false), GlobalArgs::new(&cfg, true)).await;
        for (dest, away) in &behind {
            fs::rename(away, dest)?;
        }
        assert_eq!(second.is_ok(), behind.is_empty(), "{second:?}");
        Ok(Forked {
            tmp,
            cfg,
            stale,
            dests,
        })
    }

    fn head_path(cfg: &Path, destination: &Path, generation: u64) -> Result<std::path::PathBuf> {
        let catalog = SqliteCatalog::open_to_read(&cfg.join("t.db"))?;
        let (certificate, _) = catalog.certificate()?;
        let head = crate::format1::object_name::HeadName::new(
            certificate.term(),
            certificate.salt(),
            crate::format1::tree::Generation::new(generation)?,
        );
        Ok(crate::engine::testing::namespace_dir(destination)?.join(head.to_string()))
    }

    /// How many versions the catalog in `cfg` has, completed or not.
    fn versions(cfg: &Path) -> Result<i64> {
        Ok(rusqlite::Connection::open(cfg.join("t.db"))?.query_row(
            "SELECT count(*) FROM Versions",
            [],
            |row| row.get(0),
        )?)
    }

    /// The names in `cfg` of the private scratch directories a command makes.
    fn scratch_in(cfg: &Path) -> Result<Vec<std::ffi::OsString>> {
        let mut found = Vec::new();
        for entry in fs::read_dir(cfg)? {
            let name = entry?.file_name();
            if name.as_encoded_bytes().starts_with(b".backup-scratch-") {
                found.push(name);
            }
        }
        Ok(found)
    }

    /// Run the backup `t` of `cfg` with an entry in its scan scratch that
    /// stays (so a scan scratch that was made is left to be seen).
    async fn run_keeping_scan_scratch(cfg: &Path) -> Result<()> {
        crate::engine::run::HIDDEN_SCAN_ENTRY
            .scope(
                crate::engine::run::HiddenScanEntry::Persistent,
                handle(run_action(false), GlobalArgs::new(cfg, true)),
            )
            .await
    }

    /// The run of a catalog that another copy of it published past at every
    /// destination stops before its scan, with the ordinary failure status:
    /// no destination could be written, and it says why, with the advice for
    /// a head this catalog did not publish. It records no version, writes
    /// nothing at the destinations, keeps the log of the last run, and makes
    /// no scan scratch.
    #[tokio::test]
    async fn a_stale_catalog_stops_before_its_scan() -> Result<()> {
        let fx = forked([true, true]).await?;
        let trees = fx
            .dests
            .iter()
            .map(|dest| crate::engine::testing::tree(dest))
            .collect::<Result<Vec<_>>>()?;
        assert_eq!(versions(&fx.stale)?, 1);
        let log = fx.stale.join("t-skipped_files.log");
        fs::write(&log, b"the log of the last run\n")?;

        let Err(err) = run_keeping_scan_scratch(&fx.stale).await else {
            return Err(anyhow!("a stale catalog ran"));
        };
        assert_eq!(exit::status(&err), exit::FAILURE, "{err:#}");
        let told = format!("{err:#}");
        assert!(told.contains("No destination could be written"), "{told}");
        assert!(told.contains("no version was recorded"), "{told}");
        assert_eq!(
            told.matches("Never run two hosts on one backup").count(),
            2,
            "{told}"
        );
        assert_eq!(versions(&fx.stale)?, 1);
        for (dest, before) in fx.dests.iter().zip(&trees) {
            assert_eq!(&crate::engine::testing::tree(dest)?, before);
        }
        assert_eq!(fs::read(&log)?, b"the log of the last run\n");
        assert_eq!(scratch_in(&fx.stale)?, Vec::<std::ffi::OsString>::new());
        Ok(())
    }

    /// A stale catalog stops before its scan also when the first destination
    /// is not mounted and only the other one is ahead of it: neither could be
    /// written.
    #[tokio::test]
    async fn a_stale_catalog_stops_with_one_destination_not_mounted() -> Result<()> {
        let fx = forked([true, true]).await?;
        let [one, two] = &fx.dests;
        fs::rename(one, fx.tmp.path().join("away"))?;
        let before = crate::engine::testing::tree(two)?;

        let Err(err) = handle(run_action(false), GlobalArgs::new(&fx.stale, true)).await else {
            return Err(anyhow!("a stale catalog ran"));
        };
        assert_eq!(exit::status(&err), exit::FAILURE, "{err:#}");
        let told = format!("{err:#}");
        assert!(told.contains("No destination could be written"), "{told}");
        assert!(told.contains("Never run two hosts on one backup"), "{told}");
        assert_eq!(versions(&fx.stale)?, 1);
        assert_eq!(crate::engine::testing::tree(two)?, before);
        assert!(!one.exists());
        Ok(())
    }

    /// A catalog that another one published past at one destination only
    /// still runs, as any run with a refused destination: the version is
    /// recorded, the other destination is supplied, and the refused one is
    /// reported as failed, with the advice, and left as it was.
    #[tokio::test]
    async fn a_stale_catalog_still_supplies_a_destination_it_can_write() -> Result<()> {
        let fx = forked([true, false]).await?;
        let [one, two] = &fx.dests;
        let before = crate::engine::testing::tree(one)?;

        let Err(err) = handle(run_action(false), GlobalArgs::new(&fx.stale, true)).await else {
            return Err(anyhow!("a refused destination did not fail the run"));
        };
        assert_eq!(exit::status(&err), exit::FAILURE, "{err:#}");
        let told = format!("{err:#}");
        assert!(
            told.contains("Version 2 was recorded, but 1 destination(s) could not be supplied"),
            "{told}"
        );
        assert!(told.contains("Never run two hosts on one backup"), "{told}");
        assert!(!told.contains("No destination could be written"), "{told}");
        assert_eq!(versions(&fx.stale)?, 2);
        assert_eq!(crate::engine::testing::tree(one)?, before);
        let generation =
            SqliteCatalog::open_to_read(&fx.stale.join("t.db"))?.catalog_generation()?;
        assert!(generation > 2 && head_path(&fx.stale, two, generation)?.is_file());
        Ok(())
    }

    /// What is in the place of a newer head and is not one (it does not
    /// authenticate) refuses that destination alone: the run goes on and
    /// supplies the other one; with the other one not mounted, it is not a
    /// reason to stop either, and the version is still recorded.
    #[tokio::test]
    async fn a_head_that_is_not_one_does_not_stop_the_run() -> Result<()> {
        let fx = forked([true, true]).await?;
        let [one, two] = &fx.dests;
        let bad = head_path(&fx.cfg, one, 5)?;
        fs::write(&bad, [7; crate::format1::head::HEAD_LEN])?;
        // An unauthenticated name claims no generation. Losing the actual
        // floor does refuse this destination, but is not a newer writer.
        fs::remove_file(head_path(&fx.cfg, one, 2)?)?;

        let Err(err) = handle(run_action(false), GlobalArgs::new(&fx.cfg, true)).await else {
            return Err(anyhow!("a refused destination did not fail the run"));
        };
        let told = format!("{err:#}");
        assert!(
            told.contains("Version 3 was recorded, but 1 destination(s) could not be supplied"),
            "{told}"
        );
        assert!(told.contains("behind its recorded floor"), "{told}");
        assert_eq!(versions(&fx.cfg)?, 3);
        assert!(head_path(&fx.cfg, two, 3)?.is_file());

        fs::rename(two, fx.tmp.path().join("away"))?;
        let Err(err) = handle(run_action(false), GlobalArgs::new(&fx.cfg, true)).await else {
            return Err(anyhow!("a run with no destination did not fail"));
        };
        let told = format!("{err:#}");
        assert!(
            told.contains("Version 4 was recorded, but 2 destination(s) could not be supplied"),
            "{told}"
        );
        assert_eq!(versions(&fx.cfg)?, 4);
        Ok(())
    }

    /// A destination that is merely not mounted does not stop a run: the
    /// version is recorded and the other destination is supplied.
    #[tokio::test]
    async fn a_destination_not_mounted_still_records_the_version() -> Result<()> {
        let fx = forked([true, true]).await?;
        let [one, _] = &fx.dests;
        fs::rename(one, fx.tmp.path().join("away"))?;
        let Err(err) = handle(run_action(false), GlobalArgs::new(&fx.cfg, true)).await else {
            return Err(anyhow!("a run without its disk succeeded"));
        };
        assert!(
            format!("{err:#}").contains("Version 3 was recorded"),
            "{err:#}"
        );
        assert_eq!(versions(&fx.cfg)?, 3);
        Ok(())
    }

    #[test]
    fn each_destination_gets_a_line() {
        let report = |target: &str, stored, (held, sealed), outcome| DestinationReport {
            capacity: None,
            catalog_code: None,
            id: 1,
            kind: crate::storage::DestinationKind::Filesystem,
            work: DestinationWork::CoverageKnown,
            target: target.to_string(),
            stored,
            held,
            sealed,
            generation: (target != "/mnt/d").then_some(9),
            outcome,
            reason: None,
            latest_sealed: None,
        };
        let destinations = [
            report("/mnt/a", 2, (true, true), DestinationOutcome::Supplied),
            report(
                "/mnt/b",
                1,
                (false, false),
                DestinationOutcome::Failed("cannot store abc: disk full".to_string()),
            ),
            report("/mnt/c", 0, (false, false), DestinationOutcome::Detached),
            report("/mnt/d", 0, (false, false), DestinationOutcome::Supplied),
            report("/mnt/e", 0, (true, false), DestinationOutcome::Supplied),
        ];

        assert_eq!(
            destination_lines(7, &destinations, 0),
            vec![
                "  /mnt/a: 2 pack(s) stored, version 7 can be recovered from here alone, \
                 catalog generation 9",
                "  /mnt/b: FAILED after 1 pack(s) stored",
                "  /mnt/c: detached, at no path: nothing stored (`backup edit` points it at one)",
                "  /mnt/d: 0 pack(s) stored, version 7 is not complete here",
                "  /mnt/e: 0 pack(s) stored, holds version 7 in full, not yet recoverable from here \
                 alone, catalog generation 9",
            ]
        );
        for needs_seal in [false, true] {
            assert_eq!(
                destination_failures("t", 7, &destinations, needs_seal).as_deref(),
                Some(
                    "/mnt/b: cannot store abc: disk full\n\
                     Version 7 was recorded, but 1 destination(s) could not be supplied.\n\
                     Once a destination can be used again (the reason says what that takes), \
                     the next run stores there what its version needs and seals there the \
                     earlier versions whose chunks it already holds; `backup verify t --repair` \
                     supplies the others where their content can still be read (from a \
                     destination attached then, or from the source)."
                )
            );
            assert_eq!(
                destination_failures("t", 7, &destinations[..1], needs_seal),
                None
            );
        }
        // Without `--allow-absent`, a version sealed nowhere fails nothing.
        assert_eq!(
            destination_failures("t", 7, &destinations[2..], false),
            None
        );
        assert_eq!(destination_failures("t", 7, &[], false), None);
    }

    /// With `--allow-absent` a run fails whenever no destination seals its
    /// version, also when none was absent: detached ones and ones supplied
    /// but unsealed are named with why.
    #[test]
    fn allow_absent_needs_a_seal_whatever_the_destinations_are() {
        let report = |target: &str, held, outcome| DestinationReport {
            capacity: None,
            catalog_code: None,
            id: 1,
            kind: crate::storage::DestinationKind::Filesystem,
            work: DestinationWork::CoverageKnown,
            target: target.to_string(),
            stored: 0,
            held,
            sealed: false,
            generation: None,
            outcome,
            reason: None,
            latest_sealed: None,
        };
        let detached = report("/mnt/c", false, DestinationOutcome::Detached);
        let supplied = report("/mnt/d", true, DestinationOutcome::Supplied);
        let failed = report(
            "/mnt/e",
            false,
            DestinationOutcome::Failed("disk full".into()),
        );
        let told = destination_failures("t", 7, &[detached, failed, supplied], true);
        assert!(
            told.as_deref().is_some_and(|told| told.starts_with(
                "/mnt/e: disk full\n  /mnt/c: detached, at no path\n  /mnt/d: supplied, but version 7 is not \
                 sealed there\nVersion 7 was recorded, but no destination holds and seals it: \
                 none was supplied in full and sealed.\n"
            )),
            "{told:?}"
        );
    }

    /// A disk that is absent is told with the newest version sealed there
    /// and its age, and is no failure while another destination seals the
    /// version; when none does, the run fails and names each destination
    /// that was absent or failed. A failed destination still fails the run
    /// beside an absent one.
    #[test]
    fn an_absent_disk_fails_the_run_only_when_nothing_seals_the_version() {
        let report = |target: &str, sealed, outcome| DestinationReport {
            capacity: None,
            catalog_code: None,
            id: 1,
            kind: crate::storage::DestinationKind::Filesystem,
            work: DestinationWork::CoverageKnown,
            target: target.to_string(),
            stored: 0,
            held: sealed,
            sealed,
            generation: None,
            outcome,
            reason: None,
            latest_sealed: None,
        };
        let completed = 1_700_000_000;
        let away = |last_sealed| DestinationOutcome::Absent {
            reason: "the destination /mnt/b is not there. Check its path; if it is on a disk, \
                     mount the original disk. Then rerun the command"
                .to_string(),
            last_sealed,
        };
        let sealed_here = Some(LatestVersion {
            version: 5,
            completed_at: completed,
        });
        let attached = report("/mnt/a", true, DestinationOutcome::Supplied);
        let absent = report("/mnt/b", false, away(sealed_here));
        assert_eq!(
            destination_lines(7, std::slice::from_ref(&absent), completed + 90_061),
            ["  /mnt/b: absent, nothing stored; the newest version \
              sealed here is 5, completed 2023-11-14 22:13:20 UTC (1d 1h 1m 1s ago)"]
        );
        assert_eq!(
            destination_lines(7, &[report("/mnt/c", false, away(None))], completed),
            ["  /mnt/c: absent, nothing stored; no version is sealed here"]
        );
        assert_eq!(
            destination_failures("t", 7, &[attached.clone(), absent.clone()], true),
            None
        );

        let unsealed = report(
            "/mnt/a",
            false,
            DestinationOutcome::Failed("disk full".into()),
        );
        assert_eq!(
            destination_failures("t", 7, &[unsealed, absent.clone()], true).as_deref(),
            Some(
                "/mnt/a: disk full\n  /mnt/b: the destination /mnt/b is not there. Check its path; \
                 if it is on a disk, mount the original disk. Then rerun the command\n\
                 Version 7 was recorded, but no destination holds and seals it: every \
                 destination was absent or failed.\n\
                 Once a destination can be used again (the reason says what that takes), the \
                 next run stores there what its version needs and seals there the earlier \
                 versions whose chunks it already holds; `backup verify t --repair` supplies \
                 the others where their content can still be read (from a destination attached \
                 then, or from the source)."
            )
        );
        let failed = report(
            "/mnt/c",
            false,
            DestinationOutcome::Failed("disk full".into()),
        );
        let told = destination_failures("t", 7, &[attached, absent, failed], true);
        assert!(
            told.as_deref().is_some_and(|told| told.starts_with(
                "/mnt/c: disk full\n\
                 Version 7 was recorded, but 1 destination(s) could not be supplied.\n"
            )),
            "{told:?}"
        );
    }

    #[tokio::test]
    async fn a_run_told_to_wait_starts_when_the_lock_is_free() -> Result<()> {
        let tmp = TempRoot::new()?;
        let cfg = tmp.path().join("cfg");
        let src = tmp.path().join("src");
        crate::engine::create::make_config_dir(&cfg)?;
        fs::create_dir_all(&src)?;
        create(CreateBackupRequest {
            retention: Vec::new(),
            name: "t".to_string(),
            config_dir: cfg.clone(),
            directories: vec![src],
            files: Vec::new(),
            destinations: Vec::new(),
        })?;

        let held = CatalogLock::try_acquire(&cfg, "t")?;
        let mut action = run_action(true);
        if let Action::Run { metadata_only, .. } = &mut action {
            *metadata_only = true;
        }
        let waiting = tokio::spawn(handle(action, GlobalArgs::new(&cfg, true)));
        tokio::time::sleep(Duration::from_millis(600)).await;
        assert!(!waiting.is_finished());
        let catalog = SqliteCatalog::open(&cfg.join("t.db"))?;
        assert_eq!(catalog.latest_version()?, None);

        drop(held);
        tokio::time::timeout(Duration::from_secs(30), waiting).await???;
        assert_eq!(catalog.latest_version()?, Some(1));

        Ok(())
    }
}
