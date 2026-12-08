use crate::{
    cli::{
        actions::{Action, lock_backup},
        globals::GlobalArgs,
    },
    db::sqlite::SqliteCatalog,
    engine::{
        run::{
            DestinationOutcome, DestinationReport, IgnoreRules, ProgressCallback, RunBackupRequest,
            RunProgress, run, scan_worker_count,
        },
        wkey::{self, Keys},
    },
    utils::{
        crypto::backup_keys,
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

/// Resolve the keys of a backup, prompting for the mnemonic if the cache is
/// absent.
///
/// On the fast path the `{name}.wkey` cache is read, and checked against the
/// catalog's public key, so `cron` runs never prompt. If the cache is missing,
/// the user is asked for the recovery mnemonic; it is taken only if the public
/// key it gives is the catalog's, and then the keys it gives are cached.
/// Deleting `{name}.wkey` therefore both forces this prompt and acts as a
/// self-test that the mnemonic is the one of the backup. Called under the
/// backup's lock.
pub(crate) fn resolve_keys(config_dir: &Path, name: &str) -> Result<Keys> {
    resolve_keys_with(config_dir, name, || {
        rpassword::prompt_password(format!(
            "Enter the recovery mnemonic for \"{name}\" to unlock: "
        ))
        .map(Zeroizing::new)
        .map_err(|err| {
            anyhow!(
                "The key cache {} is missing and the recovery mnemonic could not be asked \
                 for ({err}): run the command once from a terminal to write the cache again.",
                escaped_path(&wkey::wkey_path(config_dir, name))
            )
        })
    })
}

/// [`resolve_keys`], with the mnemonic asked of `ask`.
fn resolve_keys_with(
    config_dir: &Path,
    name: &str,
    ask: impl FnOnce() -> Result<Zeroizing<String>>,
) -> Result<Keys> {
    let db_file = config_dir.join(format!("{name}.db"));
    if !db_file.exists() {
        return Err(anyhow!(
            "No backup named \"{name}\" found. Create a new backup first."
        ));
    }
    // The catalog is opened first: one of another format is told as such,
    // whatever the cache holds.
    let public_key = SqliteCatalog::open_to_read(&db_file)?.public_key()?;

    wkey::remove_leftover(config_dir, name)?;
    if let Some(keys) = wkey::load_keys(config_dir, name, &public_key)? {
        return Ok(Keys::from(keys));
    }

    let phrase = ask()?;
    let mnemonic = Mnemonic::parse_in_normalized(Language::English, phrase.trim())
        .map_err(|_| anyhow!("Invalid recovery mnemonic"))?;
    let keys = backup_keys(&mnemonic)?;
    // The bytes are compared: two encodings of one point compare equal as
    // keys, and a key is wrapped to the bytes on record.
    if keys.public_key.as_bytes() != public_key.as_bytes() {
        return Err(anyhow!(
            "Incorrect mnemonic: could not unlock backup \"{name}\""
        ));
    }

    wkey::write_keys(
        config_dir,
        name,
        &public_key,
        &keys.naming_key,
        &keys.catalog_key,
    )?;

    Ok(Keys {
        naming_key: Arc::new(keys.naming_key),
        catalog_key: Arc::new(keys.catalog_key),
    })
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
                held,
                sealed,
                outcome,
            } = destination;
            let state = match outcome {
                DestinationOutcome::Supplied if *sealed => {
                    format!("{stored} stored, version {version} can be recovered from here alone")
                }
                DestinationOutcome::Supplied if *held => {
                    format!(
                        "{stored} stored, holds version {version} in full, not yet a catalog \
                         that has it"
                    )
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

        // Resolve the keys before rendering progress, since unlocking may
        // prompt for the mnemonic interactively.
        let keys = resolve_keys(&globals.home, &name)?;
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
            naming_key: keys.naming_key,
            catalog_key: keys.catalog_key,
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

    /// The cache is used when it is the backup's; without it the phrase is
    /// asked for, taken only if it is the backup's, and the cache written
    /// again; a cache of another backup is refused, not replaced.
    #[test]
    fn the_keys_come_from_the_cache_or_the_backups_own_phrase() -> Result<()> {
        let tmp = TempRoot::new()?;
        let cfg = tmp.path().join("cfg");
        fs::create_dir_all(&cfg)?;
        let new = |name: &str| {
            create(CreateBackupRequest {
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

        // What a write of the cache that was stopped left is removed.
        let leftover = cfg.join(".t.tmp.wkey");
        fs::write(&leftover, b"keys")?;
        let cached = resolve_keys_with(&cfg, "t", not_asked)?.naming_key;
        assert!(!leftover.exists());
        let cache = wkey::wkey_path(&cfg, "t");
        let cached_bytes = fs::read(&cache)?;

        fs::remove_file(&cache)?;
        for (phrase, refusal) in [
            (theirs.as_str(), "Incorrect mnemonic"),
            ("not a phrase", "Invalid recovery mnemonic"),
        ] {
            let Err(err) = resolve_keys_with(&cfg, "t", given(phrase)) else {
                return Err(anyhow!("took {phrase}"));
            };
            assert!(err.to_string().contains(refusal), "{err:#}");
            assert!(!cache.exists());
        }
        let unlocked = resolve_keys_with(&cfg, "t", given(&ours))?.naming_key;
        assert_eq!(**unlocked, **cached);
        // Written again with the same keys, and used from then on.
        assert_eq!(fs::read(&cache)?, cached_bytes);
        assert_eq!(
            **resolve_keys_with(&cfg, "t", not_asked)?.naming_key,
            **cached
        );

        // The cache of another backup in its place is refused, and left there.
        fs::copy(wkey::wkey_path(&cfg, "other"), &cache)?;
        let Err(err) = resolve_keys_with(&cfg, "t", given(&ours)) else {
            return Err(anyhow!("took the cache of another backup"));
        };
        assert!(err.to_string().contains("Remove it"), "{err:#}");
        assert_eq!(fs::read(&cache)?, fs::read(wkey::wkey_path(&cfg, "other"))?);

        // A catalog whose public key is another encoding of the phrase's (the
        // top bit set, which the point ignores) is not the phrase's: a key
        // wrapped to it would not unwrap.
        fs::remove_file(&cache)?;
        let db = cfg.join("t.db");
        let mut other_encoding = *SqliteCatalog::open_to_read(&db)?.public_key()?.as_bytes();
        if let Some(top) = other_encoding.last_mut() {
            *top ^= 0x80;
        }
        rusqlite::Connection::open(&db)?.execute(
            "UPDATE Config SET value = ?1 WHERE name = 'public_key'",
            [base64::Engine::encode(
                &base64::engine::general_purpose::STANDARD,
                other_encoding,
            )],
        )?;
        let Err(err) = resolve_keys_with(&cfg, "t", given(&ours)) else {
            return Err(anyhow!("took a public key of other bytes"));
        };
        assert!(err.to_string().contains("Incorrect mnemonic"), "{err:#}");
        assert!(!cache.exists());
        Ok(())
    }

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
        let stored = || -> Result<bool> {
            let namespace = crate::engine::testing::namespace_dir(&dest)?;
            Ok(fs::read_dir(namespace)?.next().is_some())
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
        fs::create_dir_all(&cfg)?;
        fs::create_dir_all(&src)?;
        fs::write(src.join("a.txt"), b"hello")?;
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
        // A file is where the destination's directory was made.
        fs::remove_dir_all(&broken)?;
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

        fs::remove_file(&broken)?;
        fs::create_dir(&broken)?;
        crate::engine::testing::make_namespace(&broken, &catalog)?;
        handle(run_action(false), globals).await?;
        assert_eq!(held(1)?, vec![true, true]);
        assert_eq!(held(2)?, vec![true, true]);

        Ok(())
    }

    #[test]
    fn each_destination_gets_a_line() {
        let report = |target: &str, stored, (held, sealed), outcome| DestinationReport {
            target: target.to_string(),
            stored,
            held,
            sealed,
            outcome,
        };
        let destinations = [
            report("/mnt/a", 2, (true, true), DestinationOutcome::Supplied),
            report(
                "/mnt/b",
                1,
                (false, false),
                DestinationOutcome::Failed("cannot store abc: disk full".to_string()),
            ),
            report(
                "s3://bucket/c",
                0,
                (false, false),
                DestinationOutcome::Unsupported,
            ),
            report("/mnt/d", 0, (false, false), DestinationOutcome::Supplied),
            report("/mnt/e", 0, (true, false), DestinationOutcome::Supplied),
        ];

        assert_eq!(
            destination_lines(7, &destinations),
            vec![
                "  /mnt/a: 2 stored, version 7 can be recovered from here alone",
                "  /mnt/b: FAILED after 1 stored, version 7 is not complete here",
                "  s3://bucket/c: not supported yet, nothing stored",
                "  /mnt/d: 0 stored, version 7 is not complete here",
                "  /mnt/e: 0 stored, holds version 7 in full, not yet a catalog that has it",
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
