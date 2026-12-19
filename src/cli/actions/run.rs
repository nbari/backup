use crate::{
    cli::{
        actions::{Action, lock_backup, migrate_backup},
        globals::GlobalArgs,
    },
    engine::{
        run::{
            DestinationOutcome, DestinationReport, IgnoreRules, ProgressCallback, RunBackupRequest,
            RunBackupResult, RunProgress, run, scan_worker_count,
        },
        wkey::{self, Keys},
    },
    utils::{
        format::{escaped_path, format_duration},
        stat::Unchecked,
    },
};
use anyhow::{Result, anyhow};
use indicatif::{MultiProgress, ProgressBar, ProgressStyle};
use std::{path::Path, sync::Arc, time::Duration};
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
            // Told as the walk goes, then once it is over: the files scanned
            // meanwhile stay counted.
            RunProgress::FilesDiscovered(total_files) => match u64::try_from(total_files) {
                Ok(total_files) => {
                    spinner.set_length(total_files);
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
            RunProgress::ContentGroupsExamined(groups) => {
                spinner.inc(u64::try_from(groups).unwrap_or(u64::MAX));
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
            RunProgress::StorePhaseStarted(total_contents) => match u64::try_from(total_contents) {
                Ok(total_contents) => {
                    spinner.set_length(total_contents);
                    spinner.set_position(0);
                    if total_contents == 0 {
                        spinner.set_message("No new data to store");
                    } else {
                        spinner.set_message("Checking and storing data");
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

    fn finish(&self, result: &RunBackupResult) {
        self.spinner.finish_and_clear();
        for worker in &*self.workers {
            worker.finish_and_clear();
        }

        if let Err(err) = self.multi.clear() {
            tracing::debug!("Failed to clear progress output: {err}");
        }

        println!(
            "Scanned {} files ({} read, the others unchanged).",
            result.scanned_files, result.read_files
        );
        if result.torn_files > 0 {
            println!(
                "{} files changed while they were read: each is recorded as it was read, and \
                 the next run reads it again. See log: {}",
                result.torn_files,
                escaped_path(&result.skipped_files_log)
            );
        }
        if result.skipped_entries > 0 {
            println!(
                "Skipped {} entries. See log: {}",
                result.skipped_entries,
                escaped_path(&result.skipped_files_log)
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
    wkey::unlock(config_dir, name, ask_phrase(config_dir, name))
}

/// Ask for the recovery phrase of the backup `name` at the terminal.
pub(crate) fn ask_phrase(
    config_dir: &Path,
    name: &str,
) -> impl FnOnce() -> Result<Zeroizing<String>> + 'static {
    let (cache, name) = (wkey::wkey_path(config_dir, name), name.to_string());
    move || {
        rpassword::prompt_password(format!(
            "Enter the recovery mnemonic for \"{name}\" to unlock: "
        ))
        .map(Zeroizing::new)
        .map_err(|err| {
            anyhow!(
                "The key cache {} is missing and the recovery mnemonic could not be asked \
                 for ({err}): run the command once from a terminal to write the cache again.",
                escaped_path(&cache)
            )
        })
    }
}

/// One line per configured destination: what the run stored there, whether
/// the version can be restored from it, and the catalog generation there
/// (what `backup recover --at-least` takes), for a log to keep.
fn destination_lines(version: i64, destinations: &[DestinationReport]) -> Vec<String> {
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
            } = destination;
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

/// The error of a run that recorded its version but could not store it in full
/// at every destination it can write to; `None` when no destination failed.
fn destination_failures(version: i64, destinations: &[DestinationReport]) -> Option<String> {
    let failed: Vec<String> = destinations
        .iter()
        .filter_map(|destination| match &destination.outcome {
            DestinationOutcome::Failed(reason) => {
                Some(format!("  {}: {reason}", destination.target))
            }
            DestinationOutcome::Supplied | DestinationOutcome::Detached => None,
        })
        .collect();
    if failed.is_empty() {
        return None;
    }

    Some(format!(
        "Version {version} was recorded, but {} destination(s) could not be supplied:\n{}\n\
         Once a destination can be used again (the reason says what that takes), the next run \
         stores there what is missing.",
        failed.len(),
        failed.join("\n")
    ))
}

async fn prepare_run(
    globals: &GlobalArgs,
    name: &str,
    dry_run: bool,
    wait: bool,
) -> Result<(crate::engine::lock::CatalogLock, Keys)> {
    if dry_run {
        // Refuse a catalog of another format before changing the writer lock.
        crate::db::sqlite::SqliteCatalog::open_to_read(&globals.home.join(format!("{name}.db")))?;
    }
    let lock = lock_backup(globals, name, wait).await?;
    let keys = if dry_run {
        wkey::preview_keys(&globals.home, name, ask_phrase(&globals.home, name))?
    } else {
        migrate_backup(globals, name, wait, &lock).await?;
        resolve_keys(&globals.home, name)?
    };
    Ok((lock, keys))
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
        rehash,
        ignore_inode,
        ignore_ctime,
        accept_unmounted,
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
        let (lock, keys) = prepare_run(&globals, &name, dry_run, wait).await?;
        let backup_name = name.clone();

        let progress = progress_renderer(globals.quiet)?;
        let progress_callback = progress.as_ref().map(RunProgressRenderer::callback);

        let result = run(RunBackupRequest {
            name,
            config_dir: globals.home,
            ignore_rules,
            dry_run,
            rehash,
            unchecked: unchecked(ignore_inode, ignore_ctime),
            accept_unmounted,
            temp_dir,
            progress: progress_callback,
            naming_key: keys.naming_key,
            catalog_key: keys.catalog_key,
            lock,
        })
        .await?;

        if let Some(progress) = progress {
            progress.finish(&result);
        } else if !globals.quiet && result.skipped_entries > 0 {
            println!(
                "Skipped {} entries. See log: {}",
                result.skipped_entries,
                escaped_path(&result.skipped_files_log)
            );
        }

        if !globals.quiet {
            for warning in result.scratch_warnings.iter().chain(&result.warnings) {
                eprintln!("Warning: {warning}");
            }
            if result.warnings.more() != 0 {
                eprintln!("{} more warnings", result.warnings.more());
            }
        }

        let failures = destination_failures(result.version, &result.destinations);

        if !globals.quiet {
            if !dry_run {
                if result.destinations.is_empty() {
                    println!(
                        "No destinations configured — recorded metadata only (no data stored). Add one with `backup edit {backup_name} --to <path>`."
                    );
                } else {
                    println!("Stored {} pack(s).", result.stored_packs);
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
        db::sqlite::SqliteCatalog,
        engine::{
            create::{CreateBackupRequest, created as create},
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
        let cached = wkey::unlock(&cfg, "t", not_asked)?.naming_key;
        assert!(!leftover.exists());
        let cache = wkey::wkey_path(&cfg, "t");
        let cached_bytes = fs::read(&cache)?;

        fs::remove_file(&cache)?;
        for (phrase, refusal) in [
            (theirs.as_str(), "Incorrect mnemonic"),
            ("not a phrase", "Invalid recovery mnemonic"),
        ] {
            let Err(err) = wkey::unlock(&cfg, "t", given(phrase)) else {
                return Err(anyhow!("took {phrase}"));
            };
            assert!(err.to_string().contains(refusal), "{err:#}");
            assert!(!cache.exists());
        }
        let unlocked = wkey::unlock(&cfg, "t", given(&ours))?.naming_key;
        assert_eq!(**unlocked, **cached);
        // Written again with the same keys, and used from then on.
        assert_eq!(fs::read(&cache)?, cached_bytes);
        assert_eq!(**wkey::unlock(&cfg, "t", not_asked)?.naming_key, **cached);

        // The cache of another backup in its place is refused, and left there.
        fs::copy(wkey::wkey_path(&cfg, "other"), &cache)?;
        let Err(err) = wkey::unlock(&cfg, "t", given(&ours)) else {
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
        let Err(err) = wkey::unlock(&cfg, "t", given(&ours)) else {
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
            rehash: false,
            ignore_inode: false,
            ignore_ctime: false,
            accept_unmounted: Vec::new(),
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
        fs::create_dir_all(&cfg)?;
        fs::create_dir_all(&src)?;
        fs::write(src.join("a.txt"), b"first")?;
        create(CreateBackupRequest {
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
            told.matches("Either this catalog is stale").count(),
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
        assert!(told.contains("Either this catalog is stale"), "{told}");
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
        assert!(told.contains("Either this catalog is stale"), "{told}");
        assert!(!told.contains("No destination could be written"), "{told}");
        assert_eq!(versions(&fx.stale)?, 2);
        assert_eq!(crate::engine::testing::tree(one)?, before);
        let heads = crate::engine::testing::namespace_dir(two)?.join("heads");
        assert!(heads.join("2").is_file());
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
        let heads = crate::engine::testing::namespace_dir(one)?.join("heads");
        fs::write(
            heads.join("5"),
            [7; crate::engine::catalog_pages::head::HEAD_LEN],
        )?;

        let Err(err) = handle(run_action(false), GlobalArgs::new(&fx.cfg, true)).await else {
            return Err(anyhow!("a refused destination did not fail the run"));
        };
        let told = format!("{err:#}");
        assert!(
            told.contains("Version 3 was recorded, but 1 destination(s) could not be supplied"),
            "{told}"
        );
        assert!(told.contains("head 5"), "{told}");
        assert_eq!(versions(&fx.cfg)?, 3);
        let heads = crate::engine::testing::namespace_dir(two)?.join("heads");
        assert!(heads.join("3").is_file());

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
            target: target.to_string(),
            stored,
            held,
            sealed,
            generation: (target != "/mnt/d").then_some(9),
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
            report("/mnt/c", 0, (false, false), DestinationOutcome::Detached),
            report("/mnt/d", 0, (false, false), DestinationOutcome::Supplied),
            report("/mnt/e", 0, (true, false), DestinationOutcome::Supplied),
        ];

        assert_eq!(
            destination_lines(7, &destinations),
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
        assert_eq!(
            destination_failures(7, &destinations).as_deref(),
            Some(
                "Version 7 was recorded, but 1 destination(s) could not be supplied:\n  \
                 /mnt/b: cannot store abc: disk full\n\
                 Once a destination can be used again (the reason says what that takes), the \
                 next run stores there what is missing."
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
