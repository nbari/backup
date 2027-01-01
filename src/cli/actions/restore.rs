use super::output::{self, Output};
use crate::{
    cli::{
        actions::{Action, progress::Display, recover::read_from, view::seal_lines},
        globals::GlobalArgs,
    },
    engine::{
        recipients::parse_phrase,
        restore::{
            AttributeFailure, RestoreOptions, RestoreReport, Selection, restore_from_publication,
            restore_reporting, restore_to_writer, select_as, select_in,
        },
        view::Reading,
    },
    format1::words::Words,
    utils::format::escaped_path,
};
use anyhow::{Context as _, Result, anyhow};
use std::{
    io::{self, IsTerminal, Write},
    path::Path,
};
use zeroize::Zeroizing;

/// The files that were not restored which are printed one by one; the rest are
/// counted.
const FAILURES_SHOWN: usize = 50;

/// Handle the restore action: find the version and the files, ask for the
/// recovery words, and write the files below the directory given.
///
/// # Errors
/// Returns an error if the backup, the version or the target does not exist,
/// if the words are not those of an active recipient, or if a selected file
/// was not restored: the command succeeds only when every one of them is in
/// place. A complete restore from a catalog admitted by its tag alone fails
/// with its own status.
pub async fn handle(action: Action, globals: &GlobalArgs) -> Result<()> {
    let progress = Display::start(&action, globals.quiet);
    let Action::Restore {
        name,
        target,
        literal,
        version,
        into,
        overwrite,
        wider_modes,
        temp_dir,
        from,
    } = action
    else {
        return Ok(());
    };
    anyhow::ensure!(
        into.is_some() || !std::io::stdout().is_terminal(),
        "--stdout requires redirected or piped output. Standard output is a terminal."
    );
    let mut out = Output::stdout();
    let counts = progress.as_ref().map(|display| display.counts().as_ref());
    let reading = Reading::from_literal(literal);
    if let Some(from) = from {
        let backup = read_from(&from, globals, &name, temp_dir.as_deref(), counts).await?;
        let result = async {
            let selection = select_in(
                backup.catalog.clone(),
                &globals.home,
                &name,
                target.as_deref(),
                version,
                reading,
            )?
            .ok_or_else(|| {
                anyhow!("The published catalog has no completed version for \"{name}\".")
            })?;
            if let Some(warning) = backup.version_notice(selection.version())? {
                let _ = writeln!(io::stderr(), "{warning}");
            }
            warn_torn(&selection);
            if let Some(into) = into {
                announce(&mut out, &selection, &name, &into, globals.quiet, false)?;
                let options = RestoreOptions {
                    temp_dir: None,
                    into,
                    overwrite,
                    wider_modes,
                };
                let report = restore_from_publication(&backup, selection, &options, counts).await?;
                Ok(Some(report))
            } else {
                restore_to_writer(&selection, None, Some(&backup), io::stdout()).await?;
                Ok(None)
            }
        }
        .await;
        drop(progress);
        let result = published_outcome(
            result,
            globals.quiet,
            &mut out,
            backup.signature_warning.is_some(),
        );
        return output::finish(out.written(), backup.finish(result), RESTORED);
    }

    // Before the mnemonic is asked for: a restore that cannot begin asks for nothing.
    let Some(selection) = select_as(&globals.home, &name, target.as_deref(), version, reading)?
    else {
        return Err(anyhow!(
            "No completed version for \"{name}\" yet. Run `backup run {name}` first."
        ));
    };
    warn_torn(&selection);
    let Some(into) = into else {
        selection.regular_file()?;
        let words = ask_for_words(&name, rpassword::prompt_password)?;
        return restore_to_writer(&selection, Some(words), None, io::stdout())
            .await
            .map(drop);
    };
    announce(&mut out, &selection, &name, &into, globals.quiet, true)?;

    let words = ask_for_words(&name, rpassword::prompt_password)?;
    let options = RestoreOptions {
        temp_dir,
        into,
        overwrite,
        wider_modes,
    };
    if let Some(told) = selection.scratch_left_behind(options.temp_dir.as_deref(), |warning| {
        let _ = writeln!(io::stderr(), "{warning}");
    }) {
        let _ = writeln!(io::stderr(), "{told}");
    }
    let result = restore_reporting(selection, words, &options, counts).await;
    drop(progress);
    let result = write_result(&result?, globals.quiet, &mut out, &mut io::stderr());
    output::finish(out.written(), result, RESTORED)
}

fn published_outcome(
    result: Result<Option<RestoreReport>>,
    quiet: bool,
    out: &mut Output,
    signature_warning: bool,
) -> Result<()> {
    if let Some(report) = result? {
        write_result(&report, quiet, out, &mut io::stderr())?;
    }
    if signature_warning {
        return Err(crate::cli::exit::AdmittedByTag.into());
    }
    Ok(())
}

/// Said after a report that could not be written.
const RESTORED: &str = " The restore is complete.";

fn warn_torn(selection: &Selection) {
    let _ = super::warn_torn_selection(
        selection.version(),
        &selection.torn_paths(),
        &mut io::stderr(),
    );
}

fn announce(
    out: &mut Output,
    selection: &Selection,
    name: &str,
    into: &Path,
    quiet: bool,
    show_seals: bool,
) -> Result<()> {
    if !quiet {
        writeln!(
            out,
            "Restoring {} entries of version {} of \"{name}\" into {}.",
            selection.entry_count(),
            selection.version(),
            escaped_path(into)
        )?;
        let carried = selection.carried_files();
        if carried != 0 {
            writeln!(
                out,
                "{carried} selected file(s) were carried from earlier versions."
            )?;
        }
        if show_seals {
            for line in seal_lines(&selection.seals()?) {
                writeln!(out, "{line}")?;
            }
        }
        out.flush()?;
    }
    Ok(())
}

/// Write the report without a panic when its reader is gone: a restore from
/// a published catalog still has to remove its scratch. A failed restore is
/// told before a failed write.
fn write_result(
    report: &RestoreReport,
    quiet: bool,
    out: &mut impl Write,
    err: &mut impl Write,
) -> Result<()> {
    for line in problem_lines(report) {
        let _ = writeln!(err, "{line}");
    }
    let written = if quiet {
        Ok(())
    } else {
        summary_lines(report)
            .iter()
            .try_for_each(|line| writeln!(out, "{line}"))
            .and_then(|()| out.flush())
    };
    conclude(report)?;
    written.context("the restore is complete, but its report could not be written")
}

/// The end of a restore: it succeeded when every selected file is in place.
fn conclude(report: &RestoreReport) -> Result<()> {
    if report.is_complete() {
        Ok(())
    } else {
        let others = report
            .others_selected
            .saturating_sub(report.others_made + report.left_out.len());
        let files = format!(
            "{} of {} file(s)",
            report.selected - report.restored,
            report.selected
        );
        let left = match report.left_behind.len() {
            0 => None,
            1 => Some("a temporary entry of the restore may be left behind".to_string()),
            n => Some(format!(
                "{n} temporary entries of the restore may be left behind"
            )),
        };
        let unrestored = report.selected - report.restored;
        let entries = match (others, unrestored, left) {
            (0, 0, None) if report.has_unread_attributes() => String::new(),
            (0, 0, Some(left)) if report.existing.is_empty() => {
                let every = if report.left_out.is_empty() {
                    "Every entry"
                } else {
                    "Every entry that is restored"
                };
                format!("{every} is in place, but {left}.")
            }
            (0, _, left) => format!(
                "{files} were not restored.{}",
                left.map_or_else(String::new, |left| format!(" Also, {left}."))
            ),
            (_, _, left) => format!(
                "{files} and {others} of {} other entries were not restored.{}",
                report.others_selected,
                left.map_or_else(String::new, |left| format!(" Also, {left}."))
            ),
        };
        let unread = report.unread_attribute_count();
        if report.has_unread_attributes() || report.files_with_accepted_loss > 0 {
            let mut messages = Vec::new();
            if !entries.is_empty() {
                messages.push(entries);
            }
            let sets = report.unread_attribute_sets.len();
            if sets > 0 {
                messages.push(format!(
                    "{sets} stored attribute set(s) could not be restored."
                ));
            }
            if unread > 0 {
                messages.push(format!(
                    "{unread} stored attribute value(s) could not be restored."
                ));
            }
            let message = messages.join(" ");
            if report.failed.len() > report.files_with_accepted_loss
                || !report.existing.is_empty()
                || !report.left_behind.is_empty()
            {
                return Err(anyhow!(message));
            }
            Err(crate::cli::exit::IncompleteRestore(message).into())
        } else {
            Err(anyhow!(entries))
        }
    }
}

/// Ask for the 24 recovery words of a recipient of backup `name`.
fn ask_for_words(
    name: &str,
    prompt: impl FnOnce(String) -> std::io::Result<String>,
) -> Result<Words> {
    let phrase = prompt(format!(
        "Enter the 24 recovery words for \"{name}\" to restore: "
    ))
    .map_err(|err| {
        super::unanswered(&err, || {
            anyhow!("Cannot ask for the recovery words, which needs a terminal: {err}")
        })
    })?;
    let phrase = Zeroizing::new(phrase);
    parse_phrase(&phrase)
}

/// What was not restored and why, one line for each file: these are printed
/// also when the command is quiet. The files that failed come before the ones
/// that exist, so that a long list of the second does not hide the first.
fn problem_lines(report: &RestoreReport) -> Vec<String> {
    // A destination that was not read from is told even when every file
    // came from another: it may be the one that is needed next time.
    let mut lines: Vec<String> = report
        .unread
        .iter()
        .map(|why| format!("Not read from: {why}"))
        .collect();
    // Not entries of the version: nothing tells whether the restore that
    // made one still runs, so only the user can remove it.
    for path in report.stale.iter().take(FAILURES_SHOWN) {
        lines.push(format!(
            "Left by another restore: {}: a restore that was stopped left it, or one still \
             runs into this directory; once none does, remove it and run this restore again \
             to give its directory its time",
            escaped_path(path)
        ));
    }
    if let Some(more) = report
        .stale
        .len()
        .checked_sub(FAILURES_SHOWN)
        .filter(|more| *more > 0)
    {
        lines.push(format!("(and {more} more left by another restore)"));
    }

    for (path, why) in &report.left_behind {
        lines.push(format!("Not cleaned up in {}: {why}", escaped_path(path)));
    }
    for (path, why) in report.left_out.iter().take(FAILURES_SHOWN) {
        lines.push(format!("Left out: {}: {why}", escaped_path(path)));
    }
    // Told also with `--quiet`: what is in place is not all that is on
    // record.
    for (path, how) in report.wider.iter().take(FAILURES_SHOWN) {
        lines.push(format!(
            "More access than on record: {}: {how}",
            escaped_path(path)
        ));
    }
    if let Some(more) = report
        .wider
        .len()
        .checked_sub(FAILURES_SHOWN)
        .filter(|more| *more > 0)
    {
        lines.push(format!("(and {more} more with more access than on record)"));
    }
    for (path, how) in report.not_owned.iter().take(FAILURES_SHOWN) {
        lines.push(format!("Not as on record: {}: {how}", escaped_path(path)));
    }
    if let Some(more) = report
        .not_owned
        .len()
        .checked_sub(FAILURES_SHOWN)
        .filter(|more| *more > 0)
    {
        lines.push(format!("(and {more} more not as on record)"));
    }

    lines.extend(report.metadata_warnings.iter().cloned());
    for path in &report.unread_attribute_sets {
        lines.push(format!(
            "Attribute set not restored: {}",
            escaped_path(path)
        ));
    }
    for (path, kind, name, failure) in &report.unread_attribute_values {
        use std::os::unix::ffi::OsStrExt as _;
        let name = escaped_path(Path::new(std::ffi::OsStr::from_bytes(name)));
        let reason = match failure {
            AttributeFailure::Missing => "",
            AttributeFailure::AcceptedLoss => " (accepted loss)",
            AttributeFailure::AcceptedLossAndMissing => " (accepted loss and newly missing data)",
            AttributeFailure::Unapplied | AttributeFailure::InlineUnapplied => {
                " (could not apply or verify the stored value)"
            }
        };
        lines.push(format!(
            "Attribute not restored: {}: type {kind}, {name:?}{reason}",
            escaped_path(path)
        ));
    }
    unrestored_paths(report, &mut lines);
    lines
}

fn unrestored_paths(report: &RestoreReport, lines: &mut Vec<String>) {
    let existing = report
        .existing
        .iter()
        .map(|path| (path, "exists and was left alone (see --overwrite)"));
    let failed = report
        .failed
        .iter()
        .map(|(path, reason)| (path, reason.as_str()));
    let limit = if report.files_with_accepted_loss > 0 {
        report.failed.len().max(FAILURES_SHOWN)
    } else {
        FAILURES_SHOWN
    };
    let more = (failed.len() + existing.len()).saturating_sub(limit);
    for (path, reason) in failed.chain(existing).take(limit) {
        lines.push(format!("Not restored: {}: {reason}", escaped_path(path)));
    }
    if more > 0 {
        lines.push(format!("(and {more} more that were not restored)"));
    }
}

/// `count` entries, in words.
fn entries(count: usize) -> String {
    if count == 1 {
        "1 entry".to_string()
    } else {
        format!("{count} entries")
    }
}

/// What the restore did, in a few lines.
fn summary_lines(report: &RestoreReport) -> Vec<String> {
    let mut lines = vec![format!(
        "Restored {} of {} file(s) of version {} ({} bytes).",
        report.restored - report.already,
        report.selected,
        report.version,
        report.bytes
    )];
    if report.already > 0 {
        lines.push(format!(
            "{} file(s) were in place already, as a restore leaves them: compared with the backup \
             ({} bytes read), and left as they are.",
            report.already, report.checked
        ));
    }
    if report.linked > 0 {
        lines.push(format!(
            "{} of them are other names of a file restored (hard links).",
            report.linked
        ));
    }
    if report.apart > 0 {
        lines.push(format!(
            "{} name(s) of a file of several names (hard links) were in place as a file of their \
             own with its content, not as one file. --overwrite makes them one.",
            report.apart
        ));
    }
    if report.others_selected > 0 {
        let already = if report.others_already > 0 {
            format!(" ({} of them were there already)", report.others_already)
        } else {
            String::new()
        };
        lines.push(format!(
            "{} of {} directories, links and other entries are in place{already}.",
            report.others_made, report.others_selected
        ));
    }
    if report.others_given > 0 {
        lines.push(format!(
            "{} of the directories that were there were given their mode and time on record \
             again.",
            report.others_given
        ));
    }
    if !report.left_out.is_empty() {
        lines.push(format!(
            "{} socket(s), device(s) or pipe(s) were left out: they are recorded, not restored.",
            report.left_out.len()
        ));
    }
    if !report.existing.is_empty() {
        lines.push(format!(
            "{} left alone. Use --overwrite to replace them.",
            match report.existing.len() {
                1 => "1 entry exists and was".to_string(),
                n => format!("{n} entries exist and were"),
            }
        ));
    }
    if !report.failed.is_empty() {
        lines.push(format!(
            "{} could not be restored.",
            entries(report.failed.len())
        ));
    }
    if report.unrecorded > 0 {
        // A repair compares a copy with the catalog before it uses it: it works
        // from the copies that were good here when no recorded one is.
        lines.push(format!(
            "{} content object(s) came from a destination that is not recorded to hold them, \
             because no recorded copy could be used. `backup verify --repair --deep` on this \
             backup checks the recorded copies and tries to restore them from those.",
            report.unrecorded
        ));
    }

    lines
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::restore::restore;
    use std::path::PathBuf;

    #[test]
    fn unreadable_attribute_sets_are_reported_with_exit_four() -> Result<()> {
        let report = RestoreReport {
            others_selected: 1,
            others_made: 1,
            unread_attribute_sets: vec![PathBuf::from("/directory")],
            ..RestoreReport::default()
        };
        let mut errors = Vec::new();
        let Err(status) = write_result(&report, true, &mut io::sink(), &mut errors) else {
            anyhow::bail!("Incomplete restore succeeded");
        };
        assert_eq!(crate::cli::exit::status(&status), 4);
        assert_eq!(
            status.to_string(),
            "1 stored attribute set(s) could not be restored."
        );
        assert_eq!(
            String::from_utf8(errors)?,
            "Attribute set not restored: /directory
"
        );
        Ok(())
    }

    #[test]
    fn unreadable_attributes_report_every_item_and_have_their_own_status() -> Result<()> {
        let report = RestoreReport {
            selected: 5,
            restored: 5,
            unread_attribute_values: (0..5)
                .map(|i| {
                    (
                        PathBuf::from(format!("/path-{i}")),
                        1,
                        format!("user.item-{i}").into_bytes(),
                        match i {
                            0 => AttributeFailure::AcceptedLoss,
                            1 => AttributeFailure::AcceptedLossAndMissing,
                            2 => AttributeFailure::Unapplied,
                            _ => AttributeFailure::Missing,
                        },
                    )
                })
                .collect(),
            ..RestoreReport::default()
        };
        let mut errors = Vec::new();
        let Err(status) = write_result(&report, true, &mut io::sink(), &mut errors) else {
            anyhow::bail!("Incomplete restore succeeded");
        };
        assert_eq!(crate::cli::exit::status(&status), 4);
        assert_eq!(
            status.to_string(),
            "5 stored attribute value(s) could not be restored."
        );
        let errors = String::from_utf8(errors)?;
        let suffixes = [
            " (accepted loss)",
            " (accepted loss and newly missing data)",
            " (could not apply or verify the stored value)",
            "",
            "",
        ];
        for (i, suffix) in suffixes.into_iter().enumerate() {
            assert!(errors.contains(&format!(
                "Attribute not restored: /path-{i}: type 1, \"user.item-{i}\"{suffix}\n"
            )));
        }
        Ok(())
    }

    #[test]
    fn inline_attribute_refusal_reports_each_name_with_success_status() -> Result<()> {
        let report = RestoreReport {
            selected: 5,
            restored: 5,
            unread_attribute_values: (0..5)
                .map(|i| {
                    (
                        PathBuf::from(format!("/path-{i}")),
                        1,
                        format!("user.item-{i}").into_bytes(),
                        AttributeFailure::InlineUnapplied,
                    )
                })
                .collect(),
            ..RestoreReport::default()
        };
        let mut errors = Vec::new();
        write_result(&report, true, &mut io::sink(), &mut errors)?;
        let errors = String::from_utf8(errors)?;
        assert_eq!(errors.lines().count(), 5);
        for i in 0..5 {
            assert!(errors.contains(&format!(
                "Attribute not restored: /path-{i}: type 1, \"user.item-{i}\""
            )));
        }
        Ok(())
    }

    /// A pipe whose reader is gone, as after `| head -1`.
    struct Closed;

    impl Write for Closed {
        fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            Err(io::ErrorKind::BrokenPipe.into())
        }

        fn flush(&mut self) -> io::Result<()> {
            Err(io::ErrorKind::BrokenPipe.into())
        }
    }

    /// A closed output is an error, never a panic, which would leave the
    /// scratch of the command behind. The files that are missing come first.
    #[test]
    fn a_report_nobody_reads_is_an_error_and_no_panic() {
        let complete = RestoreReport::default();
        let shown = write_result(&complete, false, &mut Closed, &mut Closed)
            .map_err(|err| format!("{err:#}"));
        assert!(
            shown
                .as_ref()
                .is_err_and(|err| err.contains("the restore is complete")),
            "{shown:?}"
        );
        assert!(write_result(&complete, true, &mut Closed, &mut Closed).is_ok());

        let failed = RestoreReport {
            selected: 2,
            restored: 1,
            failed: vec![(PathBuf::from("/src/c"), "cannot write".to_string())],
            ..RestoreReport::default()
        };
        let shown = write_result(&failed, false, &mut Closed, &mut Closed)
            .map_err(|err| format!("{err:#}"));
        assert!(
            shown
                .as_ref()
                .is_err_and(|err| err.contains("1 of 2 file(s)")),
            "{shown:?}"
        );
    }

    #[test]
    fn a_malformed_restore_phrase_says_how_to_retry() -> Result<()> {
        let Err(err) = ask_for_words("t", |_| Ok("not a phrase".into())) else {
            anyhow::bail!("a malformed phrase was accepted");
        };
        let Err(expected) = parse_phrase("not a phrase") else {
            anyhow::bail!("a malformed phrase was parsed");
        };
        assert_eq!(err.to_string(), expected.to_string());
        Ok(())
    }

    #[test]
    fn an_interrupted_question_is_not_a_missing_terminal() -> Result<()> {
        use std::io::ErrorKind;

        for (kind, wanted) in [
            (ErrorKind::Interrupted, "Interrupted"),
            (ErrorKind::NotFound, "needs a terminal"),
        ] {
            let Err(err) = ask_for_words("t", |_| Err(kind.into())) else {
                anyhow::bail!("an unanswered question was accepted");
            };
            let shown = err.to_string();
            assert!(shown.contains(wanted), "{shown}");
            assert_eq!(shown.contains("terminal"), kind != ErrorKind::Interrupted);
        }
        Ok(())
    }

    /// A file removed after a restore comes back when the restore is run
    /// again: the summary tells what was restored apart from what was in
    /// place and checked, nothing is told as left alone, the directory of
    /// the file has its time again, and the command succeeds.
    #[tokio::test]
    async fn a_restore_run_again_brings_back_what_is_missing_and_succeeds() -> Result<()> {
        use crate::{
            cli::actions::run,
            engine::{
                create::{CreateBackupRequest, created},
                restore::select,
                testing::TempRoot,
            },
        };
        use anyhow::Context;
        use std::{fs, os::unix::fs::MetadataExt};

        let tmp = TempRoot::new()?;
        let (cfg, src, dest) = (
            tmp.path().join("cfg"),
            tmp.path().join("src"),
            tmp.path().join("dest"),
        );
        crate::engine::create::make_config_dir(&cfg)?;
        fs::create_dir_all(src.join("sub"))?;
        fs::write(src.join("sub/gone"), b"removed after the restore")?;
        fs::write(src.join("kept"), b"in place")?;
        let at = std::time::UNIX_EPOCH + std::time::Duration::new(1_600_000_000, 7);
        fs::File::open(src.join("sub"))?.set_modified(at)?;
        let backup = created(CreateBackupRequest {
            retention: Vec::new(),
            name: "t".into(),
            config_dir: cfg.clone(),
            directories: vec![src.clone()],
            files: Vec::new(),
            destinations: vec![dest.to_str().context("non-utf8 destination")?.into()],
        })?;
        let globals = GlobalArgs::new(&cfg, true);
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
        .await?;
        let words = || parse_phrase(&backup.recovery_phrase);
        let out = tmp.path().join("out");
        let options = RestoreOptions {
            temp_dir: None,
            into: out.clone(),
            overwrite: false,
            wider_modes: false,
        };
        let selection = || select(&cfg, "t", None, None)?.context("no completed version");
        conclude(&restore(selection()?, words()?, &options).await?)?;
        let restored = out.join(src.strip_prefix("/")?);
        fs::remove_file(restored.join("sub/gone"))?;

        let report = restore(selection()?, words()?, &options).await?;
        assert!(conclude(&report).is_ok(), "{report:?}");
        assert_eq!(problem_lines(&report), Vec::<String>::new());
        assert_eq!(
            summary_lines(&report),
            vec![
                format!(
                    "Restored 1 of 2 file(s) of version {} (25 bytes).",
                    report.version
                ),
                "1 file(s) were in place already, as a restore leaves them: compared with the \
                 backup (8 bytes read), and left as they are."
                    .to_string(),
                "2 of 2 directories, links and other entries are in place (2 of them were there \
                 already)."
                    .to_string(),
                "1 of the directories that were there were given their mode and time on record \
                 again."
                    .to_string(),
            ]
        );
        let time = |path: &Path| -> Result<(i64, i64)> {
            let metadata = fs::metadata(path)?;
            Ok((metadata.mtime(), metadata.mtime_nsec()))
        };
        assert_eq!(time(&restored.join("sub"))?, (1_600_000_000, 7));
        assert_eq!(time(&restored)?, time(&src)?);
        Ok(())
    }

    /// What was in place is told apart from what was restored, a name of a
    /// set that is a file of its own is told, and so is a temporary
    /// directory of another restore, also with `-q`; none of them makes the
    /// command fail.
    #[test]
    fn what_was_in_place_and_what_another_restore_left_are_told() {
        let report = RestoreReport {
            version: 2,
            selected: 4,
            restored: 4,
            already: 3,
            checked: 300,
            linked: 1,
            apart: 1,
            bytes: 10,
            others_selected: 2,
            others_made: 2,
            others_already: 2,
            others_given: 1,
            stale: vec![PathBuf::from("/out/src/.backup-restore.x.0.tmp")],
            ..RestoreReport::default()
        };
        assert!(conclude(&report).is_ok());
        assert_eq!(
            summary_lines(&report),
            vec![
                "Restored 1 of 4 file(s) of version 2 (10 bytes).",
                "3 file(s) were in place already, as a restore leaves them: compared with the \
                 backup (300 bytes read), and left as they are.",
                "1 of them are other names of a file restored (hard links).",
                "1 name(s) of a file of several names (hard links) were in place as a file of \
                 their own with its content, not as one file. --overwrite makes them one.",
                "2 of 2 directories, links and other entries are in place (2 of them were there \
                 already).",
                "1 of the directories that were there were given their mode and time on record \
                 again.",
            ]
        );
        assert_eq!(
            problem_lines(&report),
            vec![
                "Left by another restore: /out/src/.backup-restore.x.0.tmp: a restore that was \
                 stopped left it, or one still runs into this directory; once none does, remove \
                 it and run this restore again to give its directory its time"
            ]
        );
    }

    #[test]
    fn new_failure_beside_accepted_loss_exits_one() -> Result<()> {
        let status = |report: &RestoreReport| -> Result<_> {
            Ok(crate::cli::exit::status(
                &conclude(report).err().context("unexpected success")?,
            ))
        };
        let mut mixed = report();
        mixed.existing.clear();
        mixed.selected = 4;
        mixed.files_with_accepted_loss = 1;
        assert_eq!(status(&mixed)?, 1);
        mixed.files_with_accepted_loss = 2;
        assert_eq!(status(&mixed)?, 4);
        mixed.existing.push("/src/existing".into());
        mixed.selected += 1;
        assert_eq!(status(&mixed)?, 1);
        let mut unread = RestoreReport::default();
        unread.unread_attribute_sets.push("/src/file".into());
        assert_eq!(status(&unread)?, 4);
        unread.left_behind.push(("/src/temp".into(), "busy".into()));
        assert_eq!(status(&unread)?, 1);
        Ok(())
    }

    fn report() -> RestoreReport {
        RestoreReport {
            version: 3,
            selected: 5,
            restored: 2,
            bytes: 1234,
            existing: vec![PathBuf::from("/src/kept.txt")],
            failed: vec![
                (
                    PathBuf::from("/src/a\nb"),
                    "no destination gave it".to_string(),
                ),
                (PathBuf::from("/src/c"), "cannot write".to_string()),
            ],
            unrecorded: 1,
            unread: vec!["S3 destination #2: it was never enrolled".to_string()],
            ..RestoreReport::default()
        }
    }

    #[test]
    fn every_file_that_was_not_restored_has_a_line() {
        assert_eq!(
            problem_lines(&report()),
            vec![
                "Not read from: S3 destination #2: it was never enrolled",
                "Not restored: /src/a\\x0Ab: no destination gave it",
                "Not restored: /src/c: cannot write",
                "Not restored: /src/kept.txt: exists and was left alone (see --overwrite)",
            ]
        );
        assert_eq!(
            problem_lines(&RestoreReport::default()),
            Vec::<String>::new()
        );
    }

    /// The command fails when a file is not in place, whatever the reason: one
    /// that exists and was left alone is not known to be the file of the backup.
    #[test]
    fn a_restore_succeeds_only_when_every_file_is_in_place() {
        let complete = RestoreReport {
            selected: 2,
            restored: 2,
            ..RestoreReport::default()
        };
        assert!(conclude(&complete).is_ok());
        assert!(conclude(&RestoreReport::default()).is_ok());

        let existing = RestoreReport {
            selected: 2,
            restored: 1,
            existing: vec![PathBuf::from("/src/kept.txt")],
            ..RestoreReport::default()
        };
        let failed = RestoreReport {
            selected: 2,
            restored: 1,
            failed: vec![(PathBuf::from("/src/c"), "cannot write".to_string())],
            ..RestoreReport::default()
        };
        for report in [existing, failed, report()] {
            let said = conclude(&report).map_err(|err| err.to_string());
            let left = report.selected - report.restored;
            assert_eq!(
                said,
                Err(format!(
                    "{left} of {} file(s) were not restored.",
                    report.selected
                ))
            );
        }
    }

    #[test]
    fn many_failures_are_counted() {
        let report = RestoreReport {
            failed: (0..FAILURES_SHOWN + 7)
                .map(|index| (PathBuf::from(format!("/src/{index}")), "gone".to_string()))
                .collect(),
            ..RestoreReport::default()
        };

        let lines = problem_lines(&report);
        assert_eq!(lines.len(), FAILURES_SHOWN + 1);
        assert_eq!(
            lines.last().map(String::as_str),
            Some("(and 7 more that were not restored)")
        );
    }

    /// The files that failed are shown before the ones that exist, however
    /// many of those there are.
    #[test]
    fn the_files_that_exist_do_not_hide_the_ones_that_failed() {
        let report = RestoreReport {
            existing: (0..FAILURES_SHOWN * 2)
                .map(|index| PathBuf::from(format!("/src/existing-{index}")))
                .collect(),
            failed: vec![(PathBuf::from("/src/zz-broken"), "tampered".to_string())],
            ..RestoreReport::default()
        };

        let lines = problem_lines(&report);
        assert_eq!(
            lines.first().map(String::as_str),
            Some("Not restored: /src/zz-broken: tampered")
        );
        assert_eq!(lines.len(), FAILURES_SHOWN + 1);
    }

    #[test]
    fn the_summary_says_what_was_done_and_what_was_not() {
        assert_eq!(
            summary_lines(&report()),
            vec![
                "Restored 2 of 5 file(s) of version 3 (1234 bytes).",
                "1 entry exists and was left alone. Use --overwrite to replace them.",
                "2 entries could not be restored.",
                "1 content object(s) came from a destination that is not recorded to hold them, \
                 because no recorded copy could be used. `backup verify --repair --deep` on this \
                 backup checks the recorded copies and tries to restore them from those.",
            ]
        );
        let complete = RestoreReport {
            version: 1,
            selected: 4,
            restored: 4,
            bytes: 10,
            ..RestoreReport::default()
        };
        assert_eq!(
            summary_lines(&complete),
            vec!["Restored 4 of 4 file(s) of version 1 (10 bytes)."]
        );
    }
}
