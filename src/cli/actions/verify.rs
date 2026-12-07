use crate::{
    cli::{
        actions::{Action, lock_backup, run::resolve_naming_key},
        globals::GlobalArgs,
    },
    engine::verify::{VerifyReport, verify},
};
use anyhow::{Result, anyhow};

/// How many troubles are spelled out; the rest is counted.
const TROUBLES_SHOWN: usize = 20;

/// Handle the verify action.
///
/// # Errors
/// Returns an error if the backup is missing, if the catalog cannot be read or
/// written, if a blob copy could not be looked at, read or written, and if the
/// backup is not whole when the command is done: a check that found a copy
/// missing, a repair that could not recover a content.
pub async fn handle(action: Action, globals: &GlobalArgs) -> Result<()> {
    if let Action::Verify { name, repair, wait } = action {
        // A repair writes, so it takes the backup's lock, before anything else: one
        // that finds another command at work says so and changes nothing. A check
        // only reads and needs no lock.
        let lock = if repair {
            Some(lock_backup(globals, &name, wait).await?)
        } else {
            None
        };

        // Re-sealing missing-everywhere blobs reads the source files and needs the
        // naming key to confirm they still match; resolving it may prompt for the
        // mnemonic. An existence-only check needs no secret.
        let naming_key = if repair {
            Some(resolve_naming_key(&globals.home, &name)?)
        } else {
            None
        };

        let report = verify(&globals.home, &name, lock, naming_key).await?;

        if !globals.quiet {
            print_report(&name, repair, &report);
        }
        // What could not be checked or repaired makes the command fail, after
        // the report of what was; and so does a backup that is not whole, which
        // is what a check is run to find out, also when nothing is printed.
        if let Some(failure) = failure(&name, repair, &report) {
            return Err(anyhow!(failure));
        }
    }

    Ok(())
}

/// Why the command has failed, if it has: what could not be checked or
/// repaired, and what the backup lacks now that the command is done.
fn failure(name: &str, repair: bool, report: &VerifyReport) -> Option<String> {
    let parts: Vec<String> = [
        trouble_summary(&report.troubles, repair),
        lack_summary(name, repair, report),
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

/// What the backup lacks when the command is done, if anything.
///
/// A check changes nothing, so every copy it found missing still is, and a
/// record of a copy that is gone still stands (the next run would go by it). A
/// repair has dealt with both, except for the content it could not recover.
fn lack_summary(name: &str, repair: bool, report: &VerifyReport) -> Option<String> {
    if repair {
        if report.unrecoverable.is_empty() {
            return None;
        }
        return Some(format!(
            "{} content object(s) could not be recovered: they are gone from every destination \
             and the source files are missing or changed.",
            report.unrecoverable.len()
        ));
    }

    let mut lacks = Vec::new();
    if report.missing > 0 {
        lacks.push(format!("{} blob copy(ies) are missing", report.missing));
    }
    if report.unused_missing > 0 {
        lacks.push(format!(
            "{} copy(ies) on record of content that no version uses are gone",
            report.unused_missing
        ));
    }
    if lacks.is_empty() {
        return None;
    }
    Some(format!(
        "{}. Run `backup verify {name} --repair`.",
        lacks.join(", and ")
    ))
}

/// The troubles of a check or a repair as one message, if there are any.
fn trouble_summary(troubles: &[String], repair: bool) -> Option<String> {
    if troubles.is_empty() {
        return None;
    }
    let mut summary = format!(
        "{} blob copy(ies) could not be {}:",
        troubles.len(),
        if repair {
            "checked or repaired"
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
        "\nA copy that was found gone is recorded as such; the copies that could not be looked \
         at or read are on record as they were. Run the command again once the destinations \
         can be read and written."
    } else {
        "\nNothing was recorded: a check only reads. Run it again once the destinations can be \
         read."
    });

    Some(summary)
}

fn print_report(name: &str, repair: bool, report: &VerifyReport) {
    println!(
        "Verified {} content object(s) across {} destination(s) for \"{name}\".",
        report.content_ids, report.destinations
    );

    if report.unused_missing > 0 {
        // Not missing from any version: only the record of it was wrong.
        if repair {
            println!(
                "Dropped the record of {} missing copy(ies) of content that no version uses.",
                report.unused_missing
            );
        } else {
            println!(
                "Missing copies of content that no version uses: {}. Run `backup verify {name} \
                 --repair` to drop their records.",
                report.unused_missing
            );
        }
    }
    if report.missing == 0 {
        if report.troubles.is_empty() && report.unused_missing == 0 {
            println!("All blobs present. Nothing to repair.");
        }
        return;
    }

    println!("Missing blob copies: {}.", report.missing);

    if !repair {
        println!("Run `backup verify {name} --repair` to restore them.");
        return;
    }

    if report.repaired_by_copy > 0 {
        println!(
            "Repaired {} copy(ies) from a healthy destination.",
            report.repaired_by_copy
        );
    }
    if report.repaired_by_reseal > 0 {
        println!(
            "Re-sealed {} object(s) from source files.",
            report.repaired_by_reseal
        );
    }
    if report.unrecoverable.is_empty() {
        if report.troubles.is_empty() {
            println!("All missing blobs repaired.");
        }
    } else {
        println!(
            "{} object(s) could NOT be recovered (gone from every destination and the \
             source files are missing or changed):",
            report.unrecoverable.len()
        );
        for id in &report.unrecoverable {
            println!("  {id}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        cli::{actions::run, exit},
        engine::{
            create::{CreateBackupRequest, create},
            lock::CatalogLock,
            testing::TempRoot,
            wkey,
        },
    };
    use anyhow::anyhow;
    use std::fs;

    /// Troubles are listed, up to a point, and make the command fail.
    #[test]
    fn troubles_are_listed_and_counted() -> Result<()> {
        assert_eq!(trouble_summary(&[], true), None);

        let two = [
            "cannot read a at /x".to_string(),
            "cannot store b at /y".to_string(),
        ];
        let summary = trouble_summary(&two, true).ok_or_else(|| anyhow!("no summary"))?;
        assert!(summary.starts_with("2 blob copy(ies) could not be checked or repaired:"));
        assert!(summary.contains("\n  cannot read a at /x\n  cannot store b at /y\n"));
        assert!(summary.contains("found gone is recorded"));
        assert!(!summary.contains("more)"));

        // A check changes nothing, and does not say that it did.
        let summary = trouble_summary(&two, false).ok_or_else(|| anyhow!("no summary"))?;
        assert!(summary.starts_with("2 blob copy(ies) could not be checked:"));
        assert!(summary.contains("Nothing was recorded"));
        assert!(!summary.contains("is recorded as such"));

        let many: Vec<String> = (0..TROUBLES_SHOWN + 3)
            .map(|n| format!("trouble {n}"))
            .collect();
        let summary = trouble_summary(&many, true).ok_or_else(|| anyhow!("no summary"))?;
        assert!(summary.contains("trouble 19\n  (and 3 more)"));
        assert!(!summary.contains("trouble 20"));

        Ok(())
    }

    fn report() -> VerifyReport {
        VerifyReport {
            destinations: 2,
            content_ids: 5,
            missing: 0,
            unused_missing: 0,
            repaired_by_copy: 0,
            repaired_by_reseal: 0,
            unrecoverable: Vec::new(),
            troubles: Vec::new(),
        }
    }

    /// A check fails when it found something missing, since it has left it so;
    /// a repair fails only for what it could not put right.
    #[test]
    fn a_backup_that_is_not_whole_makes_the_command_fail() -> Result<()> {
        for repair in [false, true] {
            assert_eq!(failure("t", repair, &report()), None);
        }

        let lacking = VerifyReport {
            missing: 3,
            ..report()
        };
        let said = failure("t", false, &lacking).ok_or_else(|| anyhow!("a check passed"))?;
        assert_eq!(
            said,
            "3 blob copy(ies) are missing. Run `backup verify t --repair`."
        );
        // A repair that got them all back has nothing left to say.
        let repaired = VerifyReport {
            repaired_by_copy: 2,
            repaired_by_reseal: 1,
            ..lacking
        };
        assert_eq!(failure("t", true, &repaired), None);

        let stale = VerifyReport {
            unused_missing: 1,
            ..report()
        };
        let said = failure("t", false, &stale).ok_or_else(|| anyhow!("a check passed"))?;
        assert!(said.starts_with("1 copy(ies) on record of content that no version uses"));
        // A repair has dropped the record.
        assert_eq!(failure("t", true, &stale), None);

        let lost = VerifyReport {
            missing: 2,
            unrecoverable: vec!["aa".to_string(), "bb".to_string()],
            ..report()
        };
        let said = failure("t", true, &lost).ok_or_else(|| anyhow!("a repair passed"))?;
        assert!(said.starts_with("2 content object(s) could not be recovered"));

        // What could not be checked comes first, and what is missing is still said.
        let both = VerifyReport {
            missing: 1,
            troubles: vec!["cannot read a at /x".to_string()],
            ..report()
        };
        let said = failure("t", false, &both).ok_or_else(|| anyhow!("a check passed"))?;
        assert!(said.starts_with("1 blob copy(ies) could not be checked:"));
        assert!(said.ends_with("\n1 blob copy(ies) are missing. Run `backup verify t --repair`."));
        Ok(())
    }

    /// A check of a backup that lost a blob fails, also when it prints nothing;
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
            wait: false,
        };
        run::handle(run, globals.clone()).await?;
        handle(verify_action(false), &globals).await?;

        let [_, second] = &dests;
        fs::remove_dir_all(second)?;
        let Err(err) = handle(verify_action(false), &globals).await else {
            return Err(anyhow!("a check passed over a missing blob"));
        };
        assert_eq!(exit::status(&err), 1, "{err:#}");
        assert!(
            format!("{err:#}").contains("1 blob copy(ies) are missing"),
            "{err:#}"
        );

        handle(verify_action(true), &globals).await?;
        handle(verify_action(false), &globals).await
    }

    fn verify_action(repair: bool) -> Action {
        Action::Verify {
            name: "t".to_string(),
            repair,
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
        fs::remove_file(wkey::wkey_path(&cfg, "t"))?;

        let _held = CatalogLock::try_acquire(&cfg, "t")?;

        let Err(err) = handle(verify_action(true), &globals).await else {
            return Err(anyhow!("a repair started although the backup is locked"));
        };
        assert_eq!(exit::status(&err), exit::BUSY, "{err:#}");

        handle(verify_action(false), &globals).await?;

        Ok(())
    }
}
