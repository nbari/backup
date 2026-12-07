use crate::{
    cli::{
        actions::{Action, lock_backup},
        globals::GlobalArgs,
    },
    db::sqlite::SqliteCatalog,
    engine::{
        run::{
            DestinationOutcome, DestinationReport, IgnoreRules, NamingKey, ProgressCallback,
            RunBackupRequest, RunProgress, run, scan_worker_count,
        },
        wkey,
    },
    utils::{
        crypto::unseal_naming_key,
        format::{escaped_path, format_duration},
    },
};
use anyhow::{Result, anyhow};
use bip39::{Language, Mnemonic};
use indicatif::{MultiProgress, ProgressBar, ProgressStyle};
use std::{path::Path, sync::Arc, time::Duration};
use tracing::instrument;
use zeroize::Zeroizing;

struct RunProgressRenderer {
    multi: MultiProgress,
    spinner: ProgressBar,
    workers: Arc<Vec<ProgressBar>>,
}

impl RunProgressRenderer {
    fn new() -> Result<Self> {
        let multi = MultiProgress::new();
        let spinner = multi.add(ProgressBar::new(0));
        let worker_style = ProgressStyle::with_template("{spinner:.green} worker {prefix}: {msg}")?;

        spinner.set_style(ProgressStyle::with_template(
            "{spinner:.green} {pos}/{len} {msg}",
        )?);
        spinner.enable_steady_tick(Duration::from_millis(100));
        spinner.set_message("Discovering files");

        let workers = (1..=scan_worker_count())
            .map(|worker_id| {
                let worker = multi.add(ProgressBar::new_spinner());
                worker.set_style(worker_style.clone());
                worker.set_prefix(format!("{worker_id:02}"));
                worker.set_message("idle");
                worker.enable_steady_tick(Duration::from_millis(100));
                worker
            })
            .collect::<Vec<_>>();

        Ok(Self {
            multi,
            spinner,
            workers: Arc::new(workers),
        })
    }

    fn callback(&self) -> ProgressCallback {
        let spinner = self.spinner.clone();
        let workers = self.workers.clone();

        Arc::new(move |progress| match progress {
            RunProgress::FilesDiscovered(total_files) => match u64::try_from(total_files) {
                Ok(total_files) => {
                    spinner.set_length(total_files);
                    spinner.set_position(0);
                    if total_files == 0 {
                        spinner.set_message("No files to scan");
                    } else {
                        spinner.set_message("Scanning files");
                    }
                }
                Err(err) => {
                    spinner.set_message(format!("Unable to display progress total: {err}"));
                }
            },
            RunProgress::FileFinished => {
                spinner.inc(1);
            }
            RunProgress::MetadataFilesWritten(written_files) => {
                match u64::try_from(written_files) {
                    Ok(written_files) => {
                        spinner.set_position(written_files);
                    }
                    Err(err) => {
                        spinner.set_message(format!("Unable to display metadata progress: {err}"));
                    }
                }
            }
            RunProgress::StorePhaseStarted(total_blobs) => match u64::try_from(total_blobs) {
                Ok(total_blobs) => {
                    spinner.set_length(total_blobs);
                    spinner.set_position(0);
                    if total_blobs == 0 {
                        spinner.set_message("No new data to store");
                    } else {
                        spinner.set_message("Compressing & encrypting");
                    }
                }
                Err(err) => {
                    spinner.set_message(format!("Unable to display store total: {err}"));
                }
            },
            RunProgress::MetadataWriteStarted(total_files) => match u64::try_from(total_files) {
                Ok(total_files) => {
                    spinner.set_length(total_files);
                    spinner.set_position(0);
                    spinner.set_message("Writing metadata to SQLite");
                    for worker in &*workers {
                        worker.finish_and_clear();
                    }
                }
                Err(err) => {
                    spinner.set_message(format!("Unable to display metadata total: {err}"));
                }
            },
            RunProgress::ProcessingFile { worker_id, path } => {
                if let Some(index) = worker_id.checked_sub(1)
                    && let Some(worker) = workers.get(index)
                {
                    worker.set_message(escaped_path(&path));
                }
            }
            RunProgress::WorkerFinished(worker_id) => {
                if let Some(index) = worker_id.checked_sub(1)
                    && let Some(worker) = workers.get(index)
                {
                    worker.set_message("idle");
                }
            }
        })
    }

    fn finish(&self, scanned_files: usize, skipped_entries: usize, skipped_files_log: &Path) {
        self.spinner.finish_and_clear();
        for worker in &*self.workers {
            worker.finish_and_clear();
        }

        if let Err(err) = self.multi.clear() {
            tracing::debug!("Failed to clear progress output: {err}");
        }

        println!("Scanned {scanned_files} files.");
        if skipped_entries > 0 {
            println!(
                "Skipped {skipped_entries} entries. See log: {}",
                skipped_files_log.display()
            );
        }
    }
}

fn progress_renderer(quiet: bool) -> Result<Option<RunProgressRenderer>> {
    if quiet {
        return Ok(None);
    }

    Ok(Some(RunProgressRenderer::new()?))
}

/// Resolve the per-backup naming key, prompting for the mnemonic if the cache is
/// absent.
///
/// On the fast path the `{name}.wkey` cache is read directly, so `cron` runs
/// never prompt. If the cache is missing, the user is asked for the recovery
/// mnemonic, the naming key is unsealed from the catalog, and the cache is
/// rewritten. Deleting `{name}.wkey` therefore both forces this prompt and acts
/// as a self-test that the mnemonic can unlock the backup.
pub(crate) fn resolve_naming_key(config_dir: &Path, name: &str) -> Result<NamingKey> {
    if let Some(naming_key) = wkey::load_naming_key(config_dir, name)? {
        return Ok(Arc::new(naming_key));
    }

    let db_file = config_dir.join(format!("{name}.db"));
    if !db_file.exists() {
        return Err(anyhow!(
            "No backup named \"{name}\" found. Create a new backup first."
        ));
    }

    let sealed = SqliteCatalog::open_to_read(&db_file)?.sealed_naming_key()?;

    let phrase = Zeroizing::new(rpassword::prompt_password(format!(
        "Enter the recovery mnemonic for \"{name}\" to unlock: "
    ))?);
    let mnemonic = Mnemonic::parse_in_normalized(Language::English, phrase.trim())
        .map_err(|_| anyhow!("Invalid recovery mnemonic"))?;

    let naming_key = unseal_naming_key(&sealed, &mnemonic)
        .map_err(|_| anyhow!("Incorrect mnemonic: could not unlock backup \"{name}\""))?;

    wkey::write_naming_key(config_dir, name, &naming_key)?;

    Ok(Arc::new(naming_key))
}

/// One line per configured destination: what the run stored there, and whether
/// the version can be restored from it.
fn destination_lines(version: i64, destinations: &[DestinationReport]) -> Vec<String> {
    destinations
        .iter()
        .map(|destination| {
            let DestinationReport {
                target,
                stored,
                sealed,
                outcome,
            } = destination;
            let state = match outcome {
                DestinationOutcome::Supplied if *sealed => {
                    format!("{stored} stored, holds version {version} in full")
                }
                DestinationOutcome::Supplied => {
                    format!("{stored} stored, version {version} is not complete here")
                }
                DestinationOutcome::Unsupported => "not supported yet, nothing stored".to_string(),
                DestinationOutcome::Failed(_) => {
                    format!("FAILED after {stored} stored, version {version} is not complete here")
                }
            };
            format!("  {target}: {state}")
        })
        .collect()
}

/// The error of a run that recorded its version but could not store it in full
/// at every destination it can write to; `None` when no destination failed.
fn destination_failures(version: i64, destinations: &[DestinationReport]) -> Option<String> {
    let failed: Vec<String> = destinations
        .iter()
        .filter_map(|destination| match &destination.outcome {
            DestinationOutcome::Failed(reason) => {
                Some(format!("  {}: {reason}", destination.target))
            }
            DestinationOutcome::Supplied | DestinationOutcome::Unsupported => None,
        })
        .collect();
    if failed.is_empty() {
        return None;
    }

    Some(format!(
        "Version {version} was recorded, but {} destination(s) could not be supplied:\n{}\n\
         The next run stores there what is missing.",
        failed.len(),
        failed.join("\n")
    ))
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

    if let Action::Run {
        name,
        gitignore,
        no_ignore,
        dry_run,
        temp_dir,
        wait,
    } = action
    {
        let ignore_rules = if no_ignore {
            IgnoreRules::none()
        } else {
            IgnoreRules {
                backupignore: true,
                gitignore,
            }
        };

        // Before anything else, the mnemonic prompt included: a run that finds
        // another one at work says so and changes nothing.
        let lock = lock_backup(&globals, &name, wait).await?;

        // Resolve the naming key before rendering progress, since unlocking may
        // prompt for the mnemonic interactively.
        let naming_key = resolve_naming_key(&globals.home, &name)?;
        let backup_name = name.clone();

        let progress = progress_renderer(globals.quiet)?;
        let progress_callback = progress.as_ref().map(RunProgressRenderer::callback);

        let result = run(RunBackupRequest {
            name,
            config_dir: globals.home,
            ignore_rules,
            dry_run,
            temp_dir,
            progress: progress_callback,
            naming_key,
            lock,
        })
        .await?;

        if let Some(progress) = progress {
            progress.finish(
                result.scanned_files,
                result.skipped_entries,
                &result.skipped_files_log,
            );
        } else if !globals.quiet && result.skipped_entries > 0 {
            println!(
                "Skipped {} entries. See log: {}",
                result.skipped_entries,
                result.skipped_files_log.display()
            );
        }

        let failures = destination_failures(result.version, &result.destinations);

        if !globals.quiet {
            if !dry_run {
                if result.destinations.is_empty() {
                    println!(
                        "No destinations configured — recorded metadata only (no data stored). Add one with `backup edit {backup_name} --to <path>`."
                    );
                } else {
                    println!("Stored {} object(s).", result.stored_blobs);
                    for line in destination_lines(result.version, &result.destinations) {
                        println!("{line}");
                    }
                }
            }

            println!(
                "Backup{} version: {}\n",
                if dry_run { " (dry-run)" } else { "" },
                result.version
            );

            if failures.is_none() {
                println!(
                    "Backup{} completed successfully in: {}.",
                    if dry_run { " (dry-run)" } else { "" },
                    format_duration(timer.elapsed())
                );
            }
        }

        if let Some(failures) = failures {
            return Err(anyhow!(failures));
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        cli::exit,
        engine::{
            create::{CreateBackupRequest, create},
            lock::CatalogLock,
            testing::TempRoot,
        },
    };
    use std::fs;

    fn run_action(wait: bool) -> Action {
        Action::Run {
            name: "t".to_string(),
            gitignore: false,
            no_ignore: false,
            dry_run: false,
            temp_dir: None,
            wait,
        }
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
        fs::create_dir_all(&cfg)?;
        fs::create_dir_all(&src)?;
        fs::write(src.join("a.txt"), b"hello")?;
        create(CreateBackupRequest {
            name: "t".to_string(),
            config_dir: cfg.clone(),
            directories: vec![src],
            files: Vec::new(),
            destinations: vec![dest.to_string_lossy().into_owned()],
        })?;
        let globals = GlobalArgs::new(&cfg, true);

        // Without the key cache a run has to ask for the mnemonic, which fails
        // here: the test has no terminal. A run that is refused never gets there.
        let cache = wkey::wkey_path(&cfg, "t");
        let cached_key = fs::read(&cache)?;
        fs::remove_file(&cache)?;

        let held = CatalogLock::try_acquire(&cfg, "t")?;
        let Err(err) = handle(run_action(false), globals.clone()).await else {
            return Err(anyhow!("a run started although the backup is locked"));
        };
        assert_eq!(exit::status(&err), exit::BUSY, "{err:#}");
        assert!(!cache.exists());
        assert!(!dest.exists());
        let catalog = SqliteCatalog::open(&cfg.join("t.db"))?;
        assert_eq!(catalog.latest_version()?, None);

        // Once the lock is free the run goes through, as version 1: the refused
        // run did not start a version.
        drop(held);
        fs::write(&cache, cached_key)?;
        handle(run_action(false), globals).await?;
        assert_eq!(catalog.latest_version()?, Some(1));
        assert!(dest.exists());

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
        fs::create_dir_all(&cfg)?;
        fs::create_dir_all(&src)?;
        fs::write(src.join("a.txt"), b"hello")?;
        fs::write(&broken, "in the way")?;
        create(CreateBackupRequest {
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
        let sealed = |version| -> Result<Vec<bool>> {
            Ok(catalog
                .version_seals(version)?
                .into_iter()
                .map(|seal| seal.sealed_at.is_some())
                .collect())
        };
        assert_eq!(catalog.latest_version()?, Some(1));
        assert_eq!(sealed(1)?, vec![true, false]);

        fs::remove_file(&broken)?;
        handle(run_action(false), globals).await?;
        assert_eq!(sealed(1)?, vec![true, true]);
        assert_eq!(sealed(2)?, vec![true, true]);

        Ok(())
    }

    #[test]
    fn each_destination_gets_a_line() {
        let report = |target: &str, stored, sealed, outcome| DestinationReport {
            target: target.to_string(),
            stored,
            sealed,
            outcome,
        };
        let destinations = [
            report("/mnt/a", 2, true, DestinationOutcome::Supplied),
            report(
                "/mnt/b",
                1,
                false,
                DestinationOutcome::Failed("cannot store abc: disk full".to_string()),
            ),
            report("s3://bucket/c", 0, false, DestinationOutcome::Unsupported),
            report("/mnt/d", 0, false, DestinationOutcome::Supplied),
        ];

        assert_eq!(
            destination_lines(7, &destinations),
            vec![
                "  /mnt/a: 2 stored, holds version 7 in full",
                "  /mnt/b: FAILED after 1 stored, version 7 is not complete here",
                "  s3://bucket/c: not supported yet, nothing stored",
                "  /mnt/d: 0 stored, version 7 is not complete here",
            ]
        );
        assert_eq!(
            destination_failures(7, &destinations).as_deref(),
            Some(
                "Version 7 was recorded, but 1 destination(s) could not be supplied:\n  \
                 /mnt/b: cannot store abc: disk full\n\
                 The next run stores there what is missing."
            )
        );
        assert_eq!(destination_failures(7, &destinations[..1]), None);
        assert_eq!(destination_failures(7, &destinations[2..]), None);
    }

    #[tokio::test]
    async fn a_run_told_to_wait_starts_when_the_lock_is_free() -> Result<()> {
        let tmp = TempRoot::new()?;
        let cfg = tmp.path().join("cfg");
        let src = tmp.path().join("src");
        fs::create_dir_all(&cfg)?;
        fs::create_dir_all(&src)?;
        create(CreateBackupRequest {
            name: "t".to_string(),
            config_dir: cfg.clone(),
            directories: vec![src],
            files: Vec::new(),
            destinations: Vec::new(),
        })?;

        let held = CatalogLock::try_acquire(&cfg, "t")?;
        let waiting = tokio::spawn(handle(run_action(true), GlobalArgs::new(&cfg, true)));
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
