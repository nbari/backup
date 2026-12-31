use anyhow::{Context as _, Result};
use backup::{
    db::sqlite::{SqliteCatalog, get_backup_id},
    engine::{
        create::{CreateBackupRequest, create},
        lock::CatalogLock,
        recover::{Recovery, Selection},
        restore::{RestoreOptions, restore, select},
        run::{CarryUnmounted, IgnoreRules, RunBackupRequest, RunProgress, run},
    },
    format1::{text::SecretText, words::Words},
    utils::{format::escaped_path, stat::Unchecked},
};
use std::{
    ffi::OsString,
    fs,
    os::unix::{
        ffi::OsStringExt,
        fs::{MetadataExt, PermissionsExt, symlink},
    },
    path::{Path, PathBuf},
    process::{Command, Output},
    sync::Arc,
};
use tempfile::TempDir;

mod common;
use common::without_disk_space_warning;

const NAME: &str = "mounts";

struct Backup {
    _tmp: TempDir,
    source: PathBuf,
    extra: PathBuf,
    cfg: PathBuf,
    dest: PathBuf,
    phrase: String,
}

impl Backup {
    async fn recovered() -> Result<Self> {
        let tmp = tempfile::tempdir()?;
        let base = tmp.path().canonicalize()?;
        let source = base.join("volume/source");
        let extra = base.join("extra/file");
        let original = base.join("original");
        let cfg = base.join("recovered");
        let dest = base.join("destination");
        for dir in [&original, &cfg] {
            fs::create_dir(dir)?;
            fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
        }
        fs::create_dir_all(source.join("sub"))?;
        fs::create_dir_all(base.join("extra"))?;
        fs::write(source.join("file"), b"original")?;
        fs::write(source.join("sub/file"), b"original sub")?;
        fs::write(&extra, b"original extra")?;

        let address = dest.to_str().context("destination must be text")?;
        let created = create(CreateBackupRequest {
            name: NAME.into(),
            config_dir: original.clone(),
            directories: vec![source.clone()],
            files: vec![extra.clone()],
            destinations: vec![address.into()],
            retention: Vec::new(),
        })?
        .finish()?;
        success(command(&original).args(["run", NAME]).output()?)?;
        let phrase = created.recovery_phrase;
        Recovery::begin(&cfg, NAME)?
            .recover(
                address,
                Selection::default(),
                || Ok(phrase.clone().into()),
                |_| Ok(true),
            )
            .await?;
        Ok(Self {
            _tmp: tmp,
            source,
            extra,
            cfg,
            dest,
            phrase,
        })
    }

    fn catalog(&self) -> Result<SqliteCatalog> {
        SqliteCatalog::open_to_read(&self.cfg.join(format!("{NAME}.db")))
    }

    fn record_mount(&self, path: &Path, identity: (i64, i64)) -> Result<()> {
        self.record_mount_in(1, path, identity)
    }

    fn record_mount_in(&self, version: i64, path: &Path, identity: (i64, i64)) -> Result<()> {
        let db = rusqlite::Connection::open(self.cfg.join(format!("{NAME}.db")))?;
        db.execute(
            "INSERT INTO MountPoints (version_id, path, dev, ino) VALUES (?1, ?2, ?3, ?4)",
            rusqlite::params![
                version,
                path.as_os_str().as_encoded_bytes(),
                identity.0,
                identity.1
            ],
        )?;
        Ok(())
    }

    fn request(&self, name: &str) -> Result<RunBackupRequest> {
        Ok(RunBackupRequest {
            label: None,
            name: name.into(),
            config_dir: self.cfg.clone(),
            ignore_rules: IgnoreRules::none(),
            dry_run: false,
            rehash: false,
            unchecked: Unchecked::NONE,
            accept_unmounted: Vec::new(),
            carry_unmounted: None,
            allow_absent: false,
            temp_dir: None,
            progress: None,
            lock: CatalogLock::try_acquire(&self.cfg, name)?,
        })
    }

    fn cli(&self, args: &[&str]) -> Result<Output> {
        Ok(command(&self.cfg).args(args).output()?)
    }

    fn store_dir(&self) -> Result<PathBuf> {
        Ok(self
            .dest
            .join(get_backup_id(&self.cfg.join(format!("{NAME}.db")))?.namespace()))
    }

    async fn restored(&self, version: i64, file: &Path) -> Result<Vec<u8>> {
        let selection = select(&self.cfg, NAME, Some(file.as_os_str()), Some(version))?
            .context("missing version")?;
        assert!(selection.seals()?.iter().any(|seal| seal.sealed));
        let into = tempfile::tempdir()?;
        let report = restore(
            selection,
            Words::parse(SecretText::new(self.phrase.clone()))?,
            &RestoreOptions {
                temp_dir: None,
                into: into.path().to_path_buf(),
                overwrite: false,
                wider_modes: false,
            },
        )
        .await?;
        assert!(report.is_complete(), "{report:?}");
        Ok(fs::read(into.path().join(file.strip_prefix("/")?))?)
    }
}

fn count_heads(directory: &Path) -> Result<usize> {
    let mut count = 0;
    for term in fs::read_dir(directory)? {
        for head in fs::read_dir(term?.path())? {
            assert!(head?.file_type()?.is_file());
            count += 1;
        }
    }
    Ok(count)
}

fn identity(path: &Path) -> Result<(i64, i64)> {
    let meta = fs::metadata(path)?;
    let signed = |value: u64| i64::from_ne_bytes(value.to_ne_bytes());
    Ok((signed(meta.dev()), signed(meta.ino())))
}

fn warning_for(path: &Path) -> String {
    format!("  Carrying entries on record for {}:", escaped_path(path))
}

fn command(cfg: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_backup"));
    command.arg("-c").arg(cfg);
    command
}

fn success(output: Output) -> Result<String> {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(String::from_utf8(output.stdout)?)
}

fn refused(output: Output) -> Result<String> {
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    Ok(String::from_utf8(output.stderr)?)
}

#[tokio::test]
async fn recovery_refuses_whole_sources_above_and_at_but_not_partial_sources_below() -> Result<()> {
    for relation in ["above", "at", "below"] {
        let backup = Backup::recovered().await?;
        let (mount, changed) = match relation {
            "above" => (
                backup.source.parent().context("no parent")?.to_path_buf(),
                backup.source.join("file"),
            ),
            "at" => (backup.source.clone(), backup.source.join("file")),
            _ => (backup.source.join("sub"), backup.source.join("sub/file")),
        };
        backup.record_mount(&mount, (7, 2))?;
        fs::write(&changed, b"replacement")?;
        if relation == "below" {
            backup.record_mount(&mount.join("nested"), (7, 3))?;
            backup.record_mount(&backup.source, identity(&backup.source)?)?;
            fs::write(
                backup.source.join("file"),
                b"read outside the missing mount",
            )?;
        }
        let log = backup.cfg.join(format!("{NAME}-skipped_files.log"));
        fs::write(&log, "keep this log")?;
        let left = backup.store_dir()?.join(".tmp/.1.123.0.tmp");
        fs::File::create(&left)?.set_modified(std::time::UNIX_EPOCH)?;
        let key_left = backup.cfg.join(format!(".{NAME}.tmp.writer"));
        fs::write(&key_left, "keep this writer staging file")?;
        let error_or_warning = backup.cli(&["run", NAME])?;
        if relation == "below" {
            assert!(error_or_warning.status.success(), "{error_or_warning:?}");
            let warning = String::from_utf8(error_or_warning.stderr)?;
            assert!(warning.contains(&format!("--accept-unmounted {}", escaped_path(&mount))));
            assert_eq!(
                warning.matches(&warning_for(&mount.join("nested"))).count(),
                1
            );
            assert!(!warning.contains(&warning_for(&backup.source)));
            assert_eq!(
                backup.restored(2, &backup.source.join("file")).await?,
                b"read outside the missing mount"
            );
        } else {
            let err = refused(error_or_warning)?;
            assert!(err.contains("No version was recorded") && err.contains("--carry-unmounted"));
            assert!(
                err.contains(&escaped_path(&backup.source)) && err.contains(&escaped_path(&mount))
            );
            assert_eq!(fs::read_to_string(&log)?, "keep this log");
            assert!(left.is_file(), "admission swept the destination");
            assert!(key_left.is_file(), "run removed the staged writer");
            assert_eq!(backup.catalog()?.latest_version()?, Some(1));
            let dry = backup.cli(&["run", NAME, "--dry-run"])?;
            assert!(dry.status.success(), "{dry:?}");
            assert!(String::from_utf8(dry.stderr)?.contains("A live run would refuse"));
            assert_eq!(backup.catalog()?.latest_version()?, Some(1));
            success(backup.cli(&["run", NAME, "--carry-unmounted"])?)?;
        }
        let status = backup.cli(&["status", NAME])?;
        assert_eq!(status.status.code(), Some(1));
        let status = String::from_utf8(status.stdout)?;
        let unread = if relation == "below" {
            &mount
        } else {
            &backup.source
        };
        assert!(status.contains("missing mount") && status.contains(&escaped_path(unread)));
        let original: &[u8] = if relation == "below" {
            b"original sub"
        } else {
            b"original"
        };
        assert_eq!(backup.restored(2, &changed).await?, original);
        let second = backup.cli(&["-q", "run", NAME])?;
        let warning = std::str::from_utf8(&second.stderr)?;
        assert_eq!(warning.matches("Warning: Could not read").count(), 1);
        assert!(warning.contains(&escaped_path(unread)) && second.stdout.is_empty());
        success(second)?;
        assert_eq!(backup.restored(3, &changed).await?, original);
    }
    Ok(())
}

#[tokio::test]
async fn file_and_directory_are_reported_and_both_overrides_can_be_used() -> Result<()> {
    let backup = Backup::recovered().await?;
    let shared = backup
        .source
        .ancestors()
        .nth(2)
        .context("no common parent")?;
    backup.record_mount(shared, (7, 2))?;
    let refusal = refused(backup.cli(&["run", NAME])?)?;
    assert!(refusal.contains(&escaped_path(&backup.source)));
    assert!(refusal.contains(&escaped_path(&backup.extra)));
    let preview = backup.cli(&["run", NAME, "--dry-run"])?;
    assert!(preview.status.success(), "{preview:?}");
    let warning = warning_for(shared);
    assert_eq!(
        String::from_utf8(preview.stderr)?.matches(&warning).count(),
        1
    );

    let db = rusqlite::Connection::open(backup.cfg.join(format!("{NAME}.db")))?;
    db.execute(
        "DELETE FROM MountPoints WHERE path = ?1",
        [shared.as_os_str().as_encoded_bytes()],
    )?;
    backup.record_mount(&backup.source, (7, 2))?;
    backup.record_mount(backup.extra.parent().context("no file parent")?, (7, 2))?;
    let changed = backup.source.join("file");
    fs::write(&changed, b"replacement")?;
    let accept = || {
        command(&backup.cfg)
            .args(["run", NAME, "--accept-unmounted"])
            .arg(&backup.source)
            .output()
    };
    let only_file = refused(accept()?)?;
    assert!(only_file.contains(&escaped_path(&backup.extra)));
    assert!(!only_file.contains(&escaped_path(&backup.source)));
    let accepted = command(&backup.cfg)
        .args(["run", NAME, "--carry-unmounted", "--accept-unmounted"])
        .arg(&backup.source)
        .output()?;
    let warnings = std::str::from_utf8(&accepted.stderr)?;
    assert!(!warnings.contains(&warning_for(&backup.source)));
    assert!(warnings.contains(&warning_for(
        backup.extra.parent().context("no file parent")?
    )));
    success(accepted)?;
    assert_eq!(backup.restored(2, &changed).await?, b"replacement");
    assert_eq!(backup.restored(2, &backup.extra).await?, b"original extra");
    Ok(())
}

#[tokio::test]
async fn loss_during_scan_refuses_before_version_and_publication() -> Result<()> {
    let backup = Backup::recovered().await?;
    let head_count = || count_heads(&backup.store_dir()?.join("heads"));
    let heads = head_count()?;
    fs::write(&backup.extra, b"new before the scan")?;
    backup.record_mount(&backup.source, identity(&backup.source)?)?;
    let catalog = backup.catalog()?;
    let generation = catalog
        .status()?
        .destinations
        .first()
        .context("missing destination")?
        .publication
        .floor_gen;
    drop(catalog);
    let source = backup.source.clone();
    let moved = source.with_extension("moved");
    let mut request = backup.request(NAME)?;
    request.progress = Some(Arc::new(move |progress| {
        if matches!(progress, RunProgress::FilesDiscovered(_)) {
            assert!(fs::rename(&source, &moved).is_ok());
        }
    }));
    let error = run(request)
        .await
        .err()
        .context("recorded a version after the mount disappeared")?;
    assert!(error.to_string().contains(&escaped_path(&backup.source)));
    assert!(error.to_string().contains("No version was recorded"));
    let catalog = backup.catalog()?;
    assert_eq!(catalog.latest_version()?, Some(1));
    let status = catalog.status()?;
    let publication = status
        .destinations
        .first()
        .context("missing destination")?
        .publication;
    assert_eq!(publication.floor_gen, generation);
    assert_eq!(publication.credited_gen, None);
    assert_eq!(head_count()?, heads);
    Ok(())
}

#[tokio::test]
async fn library_refuses_before_admission_unless_carry_is_requested() -> Result<()> {
    let backup = Backup::recovered().await?;
    backup.record_mount(&backup.source, (7, 2))?;
    let log = backup.cfg.join(format!("{NAME}-skipped_files.log"));
    fs::write(&log, "before admission")?;
    let left = backup.store_dir()?.join(".tmp/.1.123.0.tmp");
    fs::File::create(&left)?.set_modified(std::time::UNIX_EPOCH)?;
    let error = run(backup.request(NAME)?)
        .await
        .err()
        .context("library run did not refuse")?;
    assert!(error.to_string().contains("No version was recorded"));
    assert_eq!(fs::read_to_string(&log)?, "before admission");
    assert!(left.is_file(), "library run reached admission");
    assert_eq!(backup.catalog()?.latest_version()?, Some(1));

    let mut request = backup.request(NAME)?;
    request.carry_unmounted = Some(CarryUnmounted);
    assert_eq!(run(request).await?.version, 2);
    assert_eq!(
        backup.restored(2, &backup.source.join("file")).await?,
        b"original"
    );
    Ok(())
}

#[tokio::test]
async fn library_reports_a_missing_backup_by_name() -> Result<()> {
    let backup = Backup::recovered().await?;
    let error = run(backup.request("missing")?)
        .await
        .err()
        .context("opened a missing backup")?;
    assert!(error.to_string().contains("No backup named \"missing\""));
    Ok(())
}

#[tokio::test]
async fn missing_nested_mounts_are_named_once_and_a_walk_without_files_refuses() -> Result<()> {
    let backup = Backup::recovered().await?;
    let outer = backup.source.join("sub");
    let nested = outer.join("nested");
    let present = outer.join("present");
    fs::create_dir(&present)?;
    backup.record_mount(&outer, (7, 2))?;
    backup.record_mount(&nested, (7, 3))?;
    backup.record_mount(&present, identity(&present)?)?;
    fs::remove_file(backup.source.join("file"))?;
    let live = refused(backup.cli(&["run", NAME])?)?;
    let dry = backup.cli(&["run", NAME, "--dry-run"])?;
    assert!(dry.status.success(), "{dry:?}");
    let dry = String::from_utf8(dry.stderr)?;
    assert!(live.contains("No version was recorded") && live.contains("no file found to scan"));
    assert!(dry.contains("A live run would refuse") && dry.contains("no file found to scan"));
    for text in [&live, &dry] {
        assert_eq!(text.matches(&warning_for(&outer)).count(), 1);
        assert_eq!(text.matches(&warning_for(&nested)).count(), 1);
        assert!(!text.contains(&warning_for(&present)));
    }
    assert_eq!(backup.catalog()?.latest_version()?, Some(1));
    Ok(())
}

async fn assert_guard_after_publication(args: &[&str], add_second: bool) -> Result<()> {
    let backup = Backup::recovered().await?;
    backup.record_mount(&backup.source, (7, 2))?;
    if args.first() == Some(&"prune") {
        // The adopted head is a known one, so a prune without work publishes
        // nothing. A barrier that is still open is work.
        rusqlite::Connection::open(backup.cfg.join(format!("{NAME}.db")))?
            .execute("UPDATE DestinationAttempts SET prune_barrier_gen = 1", [])?;
    }
    success(backup.cli(args)?)?;
    let error = refused(backup.cli(&["run", NAME])?)?;
    assert!(error.contains("No version was recorded") && error.contains("--carry-unmounted"));
    assert_eq!(backup.catalog()?.latest_version()?, Some(1));
    assert!(
        backup
            .catalog()?
            .status()?
            .destinations
            .iter()
            .any(|d| d.publication.credited_gen.is_some())
    );
    if add_second {
        let second = backup.dest.with_extension("second");
        success(backup.cli(&[
            "edit",
            NAME,
            "-t",
            second.to_str().context("destination not text")?,
        ])?)?;
        let status = backup.catalog()?.status()?;
        assert_eq!(status.destinations.len(), 2);
        assert_eq!(
            status
                .destinations
                .iter()
                .filter(|d| d.publication.credited_gen.is_some())
                .count(),
            2
        );
        let error = refused(backup.cli(&["run", NAME])?)?;
        assert!(error.contains("No version was recorded") && error.contains("--carry-unmounted"));
        assert_eq!(backup.catalog()?.latest_version()?, Some(1));
    }
    Ok(())
}

#[tokio::test]
async fn repair_publishes_without_ending_the_guard() -> Result<()> {
    assert_guard_after_publication(&["verify", NAME, "--repair"], true).await
}

#[tokio::test]
async fn prune_publishes_without_ending_the_guard() -> Result<()> {
    assert_guard_after_publication(&["prune", NAME, "--yes"], false).await
}

#[tokio::test]
async fn another_recovery_checks_again_against_its_own_completed_version() -> Result<()> {
    let mut backup = Backup::recovered().await?;
    success(backup.cli(&["run", NAME])?)?;
    let cfg = backup.cfg.with_extension("again");
    fs::create_dir(&cfg)?;
    fs::set_permissions(&cfg, fs::Permissions::from_mode(0o700))?;
    Recovery::begin(&cfg, NAME)?
        .recover(
            backup.dest.to_str().context("destination not text")?,
            Selection::default(),
            || Ok(backup.phrase.clone().into()),
            |_| Ok(true),
        )
        .await?;
    backup.cfg = cfg;
    backup.record_mount_in(2, &backup.source, (7, 2))?;
    let error = refused(backup.cli(&["run", NAME])?)?;
    assert!(error.contains("No version was recorded") && error.contains("--carry-unmounted"));
    assert_eq!(backup.catalog()?.latest_version()?, Some(2));
    Ok(())
}

#[tokio::test]
async fn replacing_the_recovered_destination_does_not_end_the_guard() -> Result<()> {
    let backup = Backup::recovered().await?;
    backup.record_mount(&backup.source, (7, 2))?;
    let second = backup.dest.with_extension("second");
    success(backup.cli(&[
        "edit",
        NAME,
        "-t",
        second.to_str().context("destination not text")?,
        "--rm-to",
        backup.dest.to_str().context("destination not text")?,
    ])?)?;
    assert_eq!(
        backup.catalog()?.configured_destinations()?,
        [second.to_str().context("destination not text")?]
    );
    let error = refused(backup.cli(&["run", NAME])?)?;
    assert!(error.contains("No version was recorded") && error.contains("--carry-unmounted"));
    assert_eq!(backup.catalog()?.latest_version()?, Some(1));
    Ok(())
}

#[tokio::test]
async fn a_completed_unpublished_version_resumes_before_a_scan_that_fails() -> Result<()> {
    let backup = Backup::recovered().await?;
    let heads = backup.store_dir()?.join("heads");
    let manifests = backup.store_dir()?.join("catalog-manifests");
    let parked = manifests.with_extension("parked");
    let (hide, hidden) = (manifests.clone(), parked.clone());
    let changed = backup.source.join("file");
    fs::write(&changed, b"version two")?;
    let mut request = backup.request(NAME)?;
    request.progress = Some(Arc::new(move |progress| {
        if matches!(progress, RunProgress::MetadataWriteStarted(_)) {
            assert!(fs::rename(&hide, &hidden).is_ok());
            assert!(symlink(&hidden, &hide).is_ok());
        }
    }));
    assert_eq!(run(request).await?.version, 2);
    fs::remove_file(&manifests)?;
    fs::rename(&parked, &manifests)?;
    let status = backup.catalog()?.status()?;
    let dest = status.destinations.first().context("missing destination")?;
    let pending = dest
        .publication
        .pending_gen
        .context("head write left no pending attempt")?;
    assert!(!dest.sealed_latest);
    assert_eq!(count_heads(&heads)?, 1);

    let moved = backup.source.with_extension("parked");
    fs::rename(&backup.source, &moved)?;
    let identity = identity(&moved)?;
    backup.record_mount_in(2, &backup.source, identity)?;
    let preview = backup.cli(&["run", NAME, "--dry-run"])?;
    let warnings = std::str::from_utf8(&preview.stderr)?;
    assert!(warnings.contains(&warning_for(&backup.source)));
    assert!(!warnings.contains("A live run would refuse"));
    success(preview)?;
    rusqlite::Connection::open(backup.cfg.join(format!("{NAME}.db")))?.execute(
        "DELETE FROM MountPoints WHERE version_id = 2 AND path = ?1",
        [backup.source.as_os_str().as_encoded_bytes()],
    )?;
    let error = refused(backup.cli(&["run", NAME])?)?;
    assert!(error.contains("Directory does not exist:"));
    let catalog = backup.catalog()?;
    assert_eq!(catalog.latest_version()?, Some(2));
    let status = catalog.status()?;
    let dest = status.destinations.first().context("missing destination")?;
    assert_eq!(dest.publication.credited_gen, Some(pending));
    assert_eq!(dest.publication.pending_gen, None);
    assert_eq!(count_heads(&heads)?, 2);
    drop(catalog);
    assert_eq!(backup.restored(2, &changed).await?, b"version two");

    // A recorded mount that is gone now, rather than an unrecorded missing source.
    backup.record_mount_in(2, &backup.source, identity)?;
    let ordinary = backup.cli(&["run", NAME])?;
    assert!(std::str::from_utf8(&ordinary.stderr)?.contains(&warning_for(&backup.source)));
    success(ordinary)?;
    assert_eq!(backup.restored(3, &changed).await?, b"version two");
    Ok(())
}

#[tokio::test]
async fn named_show_lists_farther_mounts_in_the_order_the_source_reaches_them() -> Result<()> {
    let backup = Backup::recovered().await?;
    let above = backup.source.parent().context("no source parent")?;
    backup.record_mount(above, (7, 2))?;
    backup.record_mount(&backup.source, identity(&backup.source)?)?;
    let uncheckable = backup.source.join("x".repeat(512));
    backup.record_mount(&uncheckable, (7, 3))?;
    let shown = success(backup.cli(&["show", NAME])?)?;
    let nearest = shown
        .find(&format!("{} (mounted)", escaped_path(&backup.source)))
        .context("present mount missing from show")?;
    let farther = shown
        .find(&format!("{} (not mounted)", escaped_path(above)))
        .context("farther mount missing from show")?;
    assert!(nearest < farther);
    assert!(shown.contains(&format!("{} (cannot tell)", escaped_path(&uncheckable))));
    let live = refused(backup.cli(&["run", NAME])?)?;
    assert!(live.contains(&format!(
        "recorded mount {} is not mounted",
        escaped_path(above)
    )));
    assert!(!live.contains(&format!(
        "recorded mount {} is not mounted",
        escaped_path(&backup.source)
    )));
    Ok(())
}

#[tokio::test]
async fn the_walk_carries_a_mount_whose_way_is_now_a_link() -> Result<()> {
    let backup = Backup::recovered().await?;
    let via_link = backup.source.join("way");
    symlink(&backup.source, &via_link)?;
    let linked_mount = via_link.join("sub");
    backup.record_mount(&linked_mount, identity(&backup.source.join("sub"))?)?;
    let live = backup.cli(&["run", NAME])?;
    assert!(std::str::from_utf8(&live.stderr)?.contains(&warning_for(&linked_mount)));
    success(live)?;
    Ok(())
}

#[tokio::test]
async fn only_named_show_reports_live_mounts_and_escapes_bytes() -> Result<()> {
    let backup = Backup::recovered().await?;
    let byte_mount = backup.source.join(OsString::from_vec(b"a\xff".to_vec()));
    backup.record_mount(&byte_mount, (7, 2))?;
    let listed = success(backup.cli(&["show"])?)?;
    let shown = success(backup.cli(&["show", NAME])?)?;
    let byte_path = escaped_path(&byte_mount);
    assert!(!listed.contains("Recorded mount below") && !listed.contains(&byte_path));
    assert!(shown.contains(&format!("{byte_path} (not mounted)")));
    assert!(shown.contains("Nearest recorded mount:"));
    assert!(refused(backup.cli(&["show", "missing"])?)?.contains("No backup named"));
    Ok(())
}

#[tokio::test]
async fn status_reports_only_a_sample_of_the_latest_recorded_mount_losses() -> Result<()> {
    let backup = Backup::recovered().await?;
    let names = [
        OsString::from_vec(b"a\xff".to_vec()),
        "b".into(),
        "c".into(),
        "d".into(),
    ];
    for name in &names {
        backup.record_mount(&backup.source.join(name), (7, 2))?;
    }
    let byte_path = escaped_path(
        &backup
            .source
            .join(names.first().context("missing byte name")?),
    );
    success(backup.cli(&["run", NAME])?)?;
    let parked = backup.dest.with_extension("away");
    fs::rename(&backup.dest, &parked)?;
    let status = backup.cli(&["status", NAME, "--json", "--allow-behind", "1d"])?;
    fs::rename(parked, &backup.dest)?;
    assert_eq!(status.status.code(), Some(1));
    let json: serde_json::Value = serde_json::from_slice(&status.stdout)?;
    assert_eq!(
        json.get("schema").and_then(serde_json::Value::as_u64),
        Some(3)
    );
    let reasons = json
        .get("reasons")
        .and_then(serde_json::Value::as_array)
        .context("missing reasons")?;
    let [reason] = reasons.as_slice() else {
        anyhow::bail!("expected only the mount reason: {reasons:?}");
    };
    let reason = reason.as_str().context("missing mount reason")?;
    assert!(reason.contains(&byte_path) && reason.contains("(1 more)"));
    assert!(!reason.contains(&escaped_path(&backup.source.join("d"))));

    // The latest scan, not the preceding version's unread roots, decides.
    success(
        command(&backup.cfg)
            .args(["run", NAME, "--accept-unmounted"])
            .arg(&backup.source)
            .output()?,
    )?;
    success(backup.cli(&["status", NAME])?)?;
    Ok(())
}

#[tokio::test]
async fn a_mount_once_recorded_at_the_path_of_a_configured_file_does_not_hold_it() -> Result<()> {
    let backup = Backup::recovered().await?;
    // Without the real mounts on record, such as `/`.
    rusqlite::Connection::open(backup.cfg.join(format!("{NAME}.db")))?
        .execute("DELETE FROM MountPoints", [])?;
    backup.record_mount(&backup.extra, (7, 2))?;
    let shown = success(backup.cli(&["show", NAME])?)?;
    assert!(!shown.contains(&format!("{} (", escaped_path(&backup.extra))));
    assert!(shown.contains("No mount point on record at or above the directory of this file."));
    for (version, content) in [(2, b"read again"), (3, b"and later!")] {
        fs::write(&backup.extra, content)?;
        let output = backup.cli(&["run", NAME])?;
        assert!(
            without_disk_space_warning(&output.stderr, std::slice::from_ref(&backup.dest))?
                .is_empty(),
            "{output:?}"
        );
        success(output)?;
        assert_eq!(backup.restored(version, &backup.extra).await?, content);
        // Recorded again, for the ordinary rule of the later run.
        backup.record_mount_in(version, &backup.extra, (7, 2))?;
    }
    Ok(())
}

#[tokio::test]
async fn a_whole_source_names_its_missing_mounts_below_too() -> Result<()> {
    let backup = Backup::recovered().await?;
    let below = backup.source.join("sub");
    // Nothing can be told of a name longer than the system takes.
    let uncheckable = backup.source.join("x".repeat(512));
    for (path, number) in [(&backup.source, 2), (&below, 3), (&uncheckable, 4)] {
        backup.record_mount(path, (7, number))?;
    }
    let refusal = refused(backup.cli(&["run", NAME])?)?;
    for mount in [&backup.source, &below, &uncheckable] {
        assert!(refusal.contains(&format!("recorded mount {} is not", escaped_path(mount))));
    }
    let carried = backup.cli(&["run", NAME, "--carry-unmounted"])?;
    let warnings = std::str::from_utf8(&carried.stderr)?;
    for mount in [&backup.source, &below, &uncheckable] {
        assert_eq!(warnings.matches(&warning_for(mount)).count(), 1);
    }
    success(carried)?;
    Ok(())
}

#[tokio::test]
async fn files_found_in_other_sources_do_not_excuse_one_without_any() -> Result<()> {
    let backup = Backup::recovered().await?;
    let below = backup.source.join("sub");
    backup.record_mount(&below, (7, 2))?;
    fs::remove_file(backup.source.join("file"))?;
    let base = backup.extra.ancestors().nth(2).context("no base")?;
    // One is walked before the source without files and one after it.
    for name in ["aaa", "zzz"] {
        let other = base.join(name);
        fs::create_dir(&other)?;
        fs::write(other.join("file"), name)?;
        let other = other.to_str().context("source not text")?;
        success(backup.cli(&["edit", NAME, "-d", other])?)?;
    }
    let refusal = refused(backup.cli(&["run", NAME])?)?;
    let named = format!(
        "  {}: recorded mount {} is not",
        escaped_path(&backup.source),
        escaped_path(&below)
    );
    assert!(refusal.contains(&named), "{refusal}");
    for name in ["aaa", "zzz"] {
        assert!(!refusal.contains(&escaped_path(&base.join(name))));
    }
    assert_eq!(backup.catalog()?.latest_version()?, Some(1));
    Ok(())
}

#[tokio::test]
async fn a_version_that_was_never_completed_does_not_end_the_guard() -> Result<()> {
    let backup = Backup::recovered().await?;
    backup.record_mount(&backup.source, (7, 2))?;
    rusqlite::Connection::open(backup.cfg.join(format!("{NAME}.db")))?.execute(
        "INSERT INTO Versions (version_id, completed_at, created_gen, needs_gen, system) VALUES (2, NULL, 1, 1, 'linux')",
        [],
    )?;
    let error = refused(backup.cli(&["run", NAME])?)?;
    assert!(error.contains("No version was recorded") && error.contains("--carry-unmounted"));
    Ok(())
}

#[tokio::test]
async fn a_mount_let_go_on_a_missing_way_is_not_warned_about() -> Result<()> {
    let backup = Backup::recovered().await?;
    // Nothing is left of the directory both were mounted in.
    let way = backup.source.join("way");
    let (gone, kept) = (way.join("gone"), way.join("kept"));
    backup.record_mount(&gone, (7, 2))?;
    backup.record_mount(&kept, (7, 3))?;
    let output = command(&backup.cfg)
        .args(["run", NAME, "--accept-unmounted"])
        .arg(&gone)
        .output()?;
    let warnings = std::str::from_utf8(&output.stderr)?;
    assert_eq!(warnings.matches(&warning_for(&kept)).count(), 1);
    assert!(!warnings.contains(&warning_for(&gone)), "{warnings}");
    success(output)?;
    Ok(())
}
