use crate::{
    cli::{
        actions::{Action, view::seal_lines},
        globals::GlobalArgs,
    },
    engine::{
        restore::{RestoreOptions, RestoreReport, restore, select_as},
        view::Reading,
    },
    utils::format::escaped_path,
};
use anyhow::{Result, anyhow};
use bip39::{Language, Mnemonic};
use std::path::Path;
use zeroize::Zeroizing;

/// The files that were not restored which are printed one by one; the rest are
/// counted.
const FAILURES_SHOWN: usize = 50;

/// Handle the restore action: find the version and the files, ask for the
/// mnemonic, and write the files below the directory given.
///
/// # Errors
/// Returns an error if the backup, the version or the target does not exist,
/// if the mnemonic is not the one of the backup, or if a selected file was not
/// restored: the command succeeds only when every one of them is in place.
pub async fn handle(action: Action, globals: &GlobalArgs) -> Result<()> {
    let Action::Restore {
        name,
        target,
        literal,
        version,
        into,
        overwrite,
        wider_modes,
        temp_dir,
    } = action
    else {
        return Ok(());
    };

    // Before the mnemonic is asked for: a restore that cannot begin asks for
    // nothing.
    let reading = Reading::from_literal(literal);
    let Some(selection) = select_as(&globals.home, &name, target.as_deref(), version, reading)?
    else {
        return Err(anyhow!(
            "No completed version for \"{name}\" yet. Run `backup run {name}` first."
        ));
    };
    if !globals.quiet {
        println!(
            "Restoring {} entries of version {} of \"{name}\" into {}.",
            selection.entry_count(),
            selection.version(),
            escaped_path(&into)
        );
        for line in seal_lines(&selection.seals()?) {
            println!("{line}");
        }
    }

    let mnemonic = ask_for_mnemonic(&name)?;
    let options = RestoreOptions {
        temp_dir,
        into,
        overwrite,
        wider_modes,
    };
    for path in selection.existing_scratch(options.temp_dir.as_deref(), |warning| {
        eprintln!("{warning}");
    }) {
        eprintln!(
            "Existing restore scratch left in place: {}",
            escaped_path(&path)
        );
    }
    let report = restore(selection, &mnemonic, &options).await?;
    drop(mnemonic);

    for line in problem_lines(&report) {
        eprintln!("{line}");
    }
    if !globals.quiet {
        for line in summary_lines(&report) {
            println!("{line}");
        }
    }
    conclude(&report)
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
        Err(match (others, unrestored, left) {
            (0, 0, Some(left)) if report.existing.is_empty() => {
                let every = if report.left_out.is_empty() {
                    "Every entry"
                } else {
                    "Every entry that is restored"
                };
                anyhow!("{every} is in place, but {left}.")
            }
            (0, _, left) => anyhow!(
                "{files} were not restored.{}",
                left.map_or_else(String::new, |left| format!(" Also, {left}."))
            ),
            (_, _, left) => anyhow!(
                "{files} and {others} of {} other entries were not restored.{}",
                report.others_selected,
                left.map_or_else(String::new, |left| format!(" Also, {left}."))
            ),
        })
    }
}

/// Ask for the recovery mnemonic of backup `name`.
fn ask_for_mnemonic(name: &str) -> Result<Mnemonic> {
    let phrase = rpassword::prompt_password(format!(
        "Enter the recovery mnemonic for \"{name}\" to restore: "
    ))
    .map_err(|err| {
        anyhow!("Cannot ask for the recovery mnemonic, which needs a terminal: {err}")
    })?;
    let phrase = Zeroizing::new(phrase);

    Mnemonic::parse_in_normalized(Language::English, phrase.trim())
        .map_err(|_| anyhow!("Invalid recovery mnemonic"))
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

    let existing = report.existing.iter().map(|path| (path.as_path(), None));
    let failed = report
        .failed
        .iter()
        .map(|(path, reason)| (path.as_path(), Some(reason.as_str())));
    let problems: Vec<(&Path, Option<&str>)> = failed.chain(existing).collect();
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

    for (path, reason) in problems.iter().take(FAILURES_SHOWN) {
        let reason = reason.unwrap_or("exists and was left alone (see --overwrite)");
        lines.push(format!("Not restored: {}: {reason}", escaped_path(path)));
    }
    let more = problems.len().saturating_sub(FAILURES_SHOWN);
    if more > 0 {
        lines.push(format!("(and {more} more that were not restored)"));
    }

    lines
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
        report.restored, report.selected, report.version, report.bytes
    )];
    if report.linked > 0 {
        lines.push(format!(
            "{} of them are other names of a file restored (hard links).",
            report.linked
        ));
    }
    if report.others_selected > 0 {
        lines.push(format!(
            "{} of {} directories, links and other entries are in place.",
            report.others_made, report.others_selected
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
    use std::path::PathBuf;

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
