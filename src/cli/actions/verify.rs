use crate::{
    cli::{
        actions::{Action, lock_backup, run::resolve_naming_key},
        globals::GlobalArgs,
    },
    engine::verify::{VerifyReport, verify},
};
use anyhow::Result;

/// Handle the verify action.
///
/// # Errors
/// Returns an error if the backup is missing or a destination/catalog op fails.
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
    }

    Ok(())
}

fn print_report(name: &str, repair: bool, report: &VerifyReport) {
    println!(
        "Verified {} content object(s) across {} destination(s) for \"{name}\".",
        report.content_ids, report.destinations
    );

    if report.missing == 0 {
        println!("All blobs present. Nothing to repair.");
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
        println!("All missing blobs repaired.");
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
