use crate::{
    cli::{
        actions::{Action, lock_backup, run::ask_phrase},
        globals::GlobalArgs,
    },
    db::sqlite::PruneRecord,
    engine::prune::{Retention, open_catalog, preflight, preview},
};
use anyhow::{Result, anyhow, bail};
use jiff::Timestamp;
use std::{
    io::{self, Write},
    sync::Arc,
};

/// Preview retention or prove that live prune can use each destination.
///
/// # Errors
/// Returns an error for live prune or if the catalog or output cannot be accessed.
pub async fn handle(action: Action, globals: &GlobalArgs) -> Result<()> {
    if let Action::Prune {
        name,
        s3_admin_config,
        wait,
        dry_run: false,
        ..
    } = action
    {
        let lock = lock_backup(globals, &name, wait).await?;
        preflight::check(
            &globals.home,
            &name,
            s3_admin_config.as_deref(),
            Arc::new(lock),
            ask_phrase(&globals.home, &name),
        )
        .await?;
        bail!("Prune preflight passed. Live prune is unavailable.");
    }
    if globals.quiet {
        handle_to(action, globals, io::sink())
    } else {
        handle_to(action, globals, io::stdout().lock())
    }
}

fn handle_to(action: Action, globals: &GlobalArgs, mut output: impl Write) -> Result<()> {
    let Action::Prune {
        name,
        policy,
        dry_run: true,
        ..
    } = action
    else {
        return Err(anyhow!("Expected a prune action"));
    };
    print_preview(&name, &policy, globals, &mut output)
}

fn print_preview(
    name: &str,
    policy: &Retention,
    globals: &GlobalArgs,
    output: &mut impl Write,
) -> Result<()> {
    let catalog = open_catalog(&globals.home, name)?;
    let mut any_expired = false;
    writeln!(output, "Prune dry run for \"{name}\"")?;
    preview(&catalog, policy, Timestamp::now(), |record| {
        match record {
            PruneRecord::Version {
                id, completed_at, ..
            } => {
                let time = Timestamp::from_second(completed_at).map_or_else(
                    |_| format!("{completed_at} Unix seconds"),
                    |time| time.to_string(),
                );
                writeln!(output, "Would remove version {id} (completed {time})")?;
                any_expired = true;
            }
            PruneRecord::Destination {
                label,
                write_intents,
                pending_heads,
                acknowledged,
            } => {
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
            }
        }
        Ok(())
    })?;
    if !any_expired {
        writeln!(output, "No versions would be removed.")?;
    }
    writeln!(output, "Pack reclamation estimates are unavailable.")?;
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

    fn action(config: &Path, dry_run: bool) -> Result<Action> {
        let mut args = vec!["backup", "prune", "t", "--keep-last", "1"];
        if dry_run {
            args.push("--dry-run");
        }
        dispatch::handler(&commands::new(config.to_path_buf()).try_get_matches_from(args)?)
    }

    async fn run_backup(globals: &GlobalArgs) -> Result<()> {
        run::handle(
            Action::Run {
                name: "t".into(),
                gitignore: false,
                no_ignore: false,
                dry_run: false,
                rehash: false,
                ignore_inode: false,
                ignore_ctime: false,
                accept_unmounted: Vec::new(),
                temp_dir: None,
                wait: false,
            },
            globals.clone(),
        )
        .await
    }

    #[test]
    fn prune_writable_dry_run_reads_existing_wal_without_changing_backup_files() -> Result<()> {
        let cfg = tempfile::tempdir()?;
        let db = cfg.path().join("t.db");
        let _catalog = crate::db::sqlite::SqliteCatalog::initialize(&db)?;
        let writer = rusqlite::Connection::open(&db)?;
        writer.execute_batch(
            "PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0;
             INSERT INTO Versions (version_id, timestamp, completed_at, needs_gen)
             VALUES (1, 100, 100, 1), (2, 200, 200, 1);",
        )?;
        fs::write(cfg.path().join("t.wkey"), "key cache bytes")?;
        let _lock = CatalogLock::try_acquire(cfg.path(), "t")?;
        let names = ["t.db", "t.db-wal", "t.wkey", "t.lock"];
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
        handle_to(action(cfg.path(), true)?, &globals, &mut output)?;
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
        let err = handle_to(action(cfg.path(), true)?, &globals, &mut output)
            .err()
            .context("preview opened a missing catalog")?;
        assert_eq!(
            err.to_string(),
            "No backup named \"t\" found. Create a new backup first."
        );
        assert_eq!(output, Vec::<u8>::new());
        fs::write(cfg.path().join("t.db"), "invalid catalog")?;
        assert!(handle_to(action(cfg.path(), true)?, &globals, &mut output).is_err());
        assert_eq!(output, Vec::<u8>::new());
        Ok(())
    }

    #[tokio::test]
    async fn prune_waits_for_the_writer_lock_before_preflight() -> Result<()> {
        let tmp = TempRoot::new()?;
        let cfg = tmp.path().join("cfg");
        let src = tmp.path().join("src");
        fs::create_dir(&cfg)?;
        fs::create_dir(&src)?;
        created(CreateBackupRequest {
            name: "t".into(),
            config_dir: cfg.clone(),
            directories: vec![src],
            files: Vec::new(),
            destinations: Vec::new(),
        })?;

        let held = CatalogLock::try_acquire(&cfg, "t")?;
        let globals = GlobalArgs::new(&cfg, true);
        let args =
            commands::new(cfg.clone()).try_get_matches_from(["backup", "prune", "t", "--wait"])?;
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
    async fn prune_dry_run_lists_what_would_be_removed_and_deletes_nothing() -> Result<()> {
        let tmp = TempRoot::new()?;
        let (cfg, src, dest) = (
            tmp.path().join("cfg"),
            tmp.path().join("src"),
            tmp.path().join("dest"),
        );
        fs::create_dir(&cfg)?;
        fs::create_dir(&src)?;
        let file = src.join("file");
        fs::write(&file, b"first")?;
        let backup = created(CreateBackupRequest {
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
        handle_to(action(&cfg, true)?, &globals, &mut output)?;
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
        assert_eq!(fs::read(&backup.db_path)?, catalog_before);
        assert_eq!(tree(&dest)?, dest_before);

        let absent = tmp.path().join("offline");
        fs::rename(&dest, &absent)?;
        let mut offline = Vec::new();
        handle_to(action(&cfg, true)?, &globals, &mut offline)?;
        assert_eq!(offline, output.as_bytes());
        let err = handle(action(&cfg, false)?, &globals)
            .await
            .err()
            .context("Live prune succeeded under a held lock")?;
        assert!(err.is::<crate::engine::lock::CatalogBusy>());
        fs::rename(&absent, &dest)?;
        assert_eq!(fs::read(&backup.db_path)?, catalog_before);
        assert_eq!(tree(&dest)?, dest_before);
        drop(unwritable);
        drop(held);

        let mnemonic = bip39::Mnemonic::parse(backup.recovery_phrase)?;
        for (version, expected) in [(1, b"first".as_slice()), (2, b"first"), (3, b"changed")] {
            let into = tmp.path().join(format!("restore-{version}"));
            fs::create_dir(&into)?;
            let selection = select(&cfg, "t", None, Some(version))?.context("Version was lost")?;
            let report = restore(
                selection,
                &mnemonic,
                &RestoreOptions {
                    temp_dir: None,
                    into: into.clone(),
                    overwrite: false,
                    wider_modes: false,
                },
            )
            .await?;
            assert_eq!((report.version, report.restored), (version, 1));
            assert_eq!(fs::read(into.join(file.strip_prefix("/")?))?, expected);
        }
        Ok(())
    }
}
