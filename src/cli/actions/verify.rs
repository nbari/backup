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
/// written, or if a blob copy could not be looked at, read or written.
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
        // the report of what was.
        if let Some(troubles) = trouble_summary(&report.troubles, repair) {
            return Err(anyhow!(troubles));
        }
    }

    Ok(())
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
        cli::exit,
        engine::{
            create::{CreateBackupRequest, create},
            lock::CatalogLock,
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
