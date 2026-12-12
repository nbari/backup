use super::super::{Began, published_last, usable_stores, verify_to};
use super::*;
use crate::{
    db::sqlite::Layout,
    engine::{
        create::{CreateBackupRequest, new_with_layout},
        lock::CatalogLock,
        restore::{RestoreOptions, restore, select},
        run::{
            DestinationOutcome, IgnoreRules, RunBackupRequest, RunBackupResult, RunProgress, run,
        },
        testing::{TempRoot, namespace_dir, set_destinations},
        wkey,
    },
    storage::{Numbered, PackHash, local::LocalStore, s3::mock::Answer, spool::Spooled},
    utils::{format::escaped_path, stat::Unchecked},
};
use anyhow::Context;
use bip39::{Language, Mnemonic};
use rusqlite::Connection;
use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

struct Backup {
    root: TempRoot,
    source: PathBuf,
    dests: Vec<PathBuf>,
    mnemonic: Mnemonic,
}

impl Backup {
    fn new() -> Result<Self> {
        let root = TempRoot::new()?;
        let source = root.path().join("src");
        fs::create_dir(&source)?;
        fs::write(source.join("a"), b"old bytes")?;
        let dests = (0..2)
            .map(|i| root.path().join(format!("dest{i}")))
            .collect::<Vec<_>>();
        let created = new_with_layout(
            CreateBackupRequest {
                name: "t".into(),
                config_dir: root.path().to_path_buf(),
                directories: vec![source.clone()],
                files: Vec::new(),
                destinations: dests.iter().map(|path| escaped_path(path)).collect(),
            },
            Layout::Packs,
        )?;
        let mnemonic = Mnemonic::parse_in_normalized(Language::English, &created.recovery_phrase)?;
        Ok(Self {
            root,
            source,
            dests,
            mnemonic,
        })
    }

    fn root(&self) -> &Path {
        self.root.path()
    }

    fn request(&self) -> Result<RunBackupRequest> {
        let keys = wkey::cached_keys(self.root(), "t")?;
        Ok(RunBackupRequest {
            name: "t".into(),
            config_dir: self.root().to_path_buf(),
            ignore_rules: IgnoreRules::backupignore_only(),
            dry_run: false,
            rehash: false,
            unchecked: Unchecked::NONE,
            accept_unmounted: Vec::new(),
            temp_dir: None,
            progress: None,
            naming_key: keys.naming_key,
            catalog_key: keys.catalog_key,
            lock: CatalogLock::try_acquire(self.root(), "t")?,
        })
    }

    async fn run(&self) -> Result<RunBackupResult> {
        run(self.request()?).await
    }

    async fn verify(&self, depth: Depth) -> Result<VerifyReport> {
        verify_to(self.root(), "t", None, None, depth, None).await
    }

    fn catalog(&self) -> Result<SqliteCatalog> {
        SqliteCatalog::open(&self.root().join("t.db"))
    }

    fn raw(&self) -> Result<Connection> {
        Ok(Connection::open(self.root().join("t.db"))?)
    }

    fn dest(&self) -> Result<&Path> {
        Ok(self.dests.first().context("missing destination")?)
    }

    async fn pack(&self) -> Result<(PackHash, PathBuf)> {
        let root = namespace_dir(self.dest()?)?;
        let store = LocalStore::new(root.clone());
        let (hash, _) = store
            .list_packs()
            .await?
            .into_iter()
            .next()
            .context("no pack")?;
        let name = hash.to_hex();
        Ok((
            hash,
            root.join("packs")
                .join(name.get(..2).context("no shard")?)
                .join(name),
        ))
    }
}

fn counts(report: &VerifyReport) -> Result<(usize, usize, usize, usize)> {
    let packs = report.pack_copies.as_ref().context("no pack counts")?;
    Ok((packs.checked, packs.missing, report.damaged, report.missing))
}

#[tokio::test]
async fn a_pack_cut_short_is_found_by_its_size() -> Result<()> {
    let backup = Backup::new()?;
    let first = backup.run().await?;
    let (_, pack) = backup.pack().await?;
    fs::OpenOptions::new().write(true).open(&pack)?.set_len(1)?;

    let report = backup.verify(Depth::Size).await?;
    assert_eq!(counts(&report)?, (2, 1, 1, 0));
    assert!(report.troubles.is_empty());
    fs::remove_file(&pack)?;
    assert_eq!(counts(&backup.verify(Depth::Size).await?)?, (2, 1, 0, 0));
    let catalog = backup.catalog()?;
    assert_eq!(catalog.losses()?, 0);
    assert!(
        catalog
            .version_seals(first.version)?
            .iter()
            .all(|seal| seal.sealed)
    );
    Ok(())
}

#[tokio::test]
async fn a_pack_with_other_bytes_is_found_by_reading_it() -> Result<()> {
    let backup = Backup::new()?;
    backup.run().await?;
    let (_, pack) = backup.pack().await?;
    let mut bytes = fs::read(&pack)?;
    *bytes.last_mut().context("empty pack")? ^= 1;
    fs::write(&pack, bytes)?;

    assert_eq!(counts(&backup.verify(Depth::Size).await?)?, (2, 0, 0, 0));
    assert_eq!(counts(&backup.verify(Depth::Bytes).await?)?, (2, 1, 1, 0));
    assert_eq!(backup.catalog()?.losses()?, 0);
    Ok(())
}

#[tokio::test]
async fn a_named_read_checks_a_pack_when_head_gives_another_size() -> Result<()> {
    let (mock, store) = crate::storage::s3::mocked().await?;
    let spooled = Spooled::of(vec![42; 3000]);
    let digest = spooled.digest();
    let hash = PackHash::from_bytes(digest.hash);
    store
        .create_spooled(&ObjectKey::Pack(hash, digest.len), &spooled)
        .await?;
    mock.hook(|request, state| {
        (request.method == "HEAD").then(|| {
            let mut reply = state.answer(request);
            for (name, value) in &mut reply.headers {
                if name.eq_ignore_ascii_case("content-length") {
                    *value = "2".to_string();
                }
            }
            Answer::from(reply)
        })
    });
    let pack = PackToCheck {
        id: 1,
        hash,
        len: digest.len,
    };
    assert!(matches!(
        look(&store, &pack, Depth::Size).await?,
        BlobCopy::Blob(())
    ));
    Ok(())
}

#[tokio::test]
async fn a_destination_that_is_not_mounted_is_unread() -> Result<()> {
    let backup = Backup::new()?;
    backup.run().await?;
    let dest = backup.dest()?;
    fs::rename(dest, dest.with_file_name("away"))?;
    fs::create_dir(dest)?;
    let report = backup.verify(Depth::Size).await?;
    assert_eq!(counts(&report)?, (1, 0, 0, 0));
    assert!(
        report
            .troubles
            .iter()
            .any(|why| why.contains("is its disk mounted?"))
    );
    assert_eq!(backup.catalog()?.losses()?, 0);
    Ok(())
}

#[tokio::test]
async fn an_unreadable_destination_is_not_reported_as_missing_its_chunks() -> Result<()> {
    if rustix::process::geteuid().is_root() {
        return Ok(());
    }
    let backup = Backup::new()?;
    backup.run().await?;
    // Keep a counted pack at this destination and make it owe a different chunk.
    fs::write(backup.source.join("a"), b"new bytes")?;
    backup.run().await?;
    let catalog = backup.catalog()?;
    let dest = catalog
        .destinations()?
        .first()
        .context("no destination")?
        .id;
    let page = catalog.packs_page(dest, i64::MIN, 2)?;
    catalog.record_pack_lost(page.last().context("no pack")?.hash, dest)?;
    assert_eq!(counts(&backup.verify(Depth::Bytes).await?)?, (3, 0, 0, 1));

    let namespace = namespace_dir(backup.dest()?)?;
    let packs = namespace.join("packs");
    fs::set_permissions(&packs, fs::Permissions::from_mode(0o000))?;
    let report = backup.verify(Depth::Bytes).await;
    fs::set_permissions(&packs, fs::Permissions::from_mode(0o700))?;
    let report = report?;
    assert_eq!(counts(&report)?, (2, 0, 0, 0));
    assert!(
        report
            .troubles
            .iter()
            .any(|why| why.contains("cannot check pack"))
    );
    assert_eq!(catalog.losses()?, 1);
    Ok(())
}

#[tokio::test]
async fn uncopied_chunks_of_old_and_new_versions_are_owed_once_each() -> Result<()> {
    let backup = Backup::new()?;
    fs::write(backup.source.join("b"), b"old bytes")?;
    let first = backup.run().await?;
    let unchanged = backup.run().await?;
    assert_eq!(unchanged.stored_packs, 0);
    for name in ["a", "b"] {
        fs::write(backup.source.join(name), b"new bytes")?;
    }
    fs::write(backup.source.join("c"), b"third distinct chunk")?;
    let changed = backup.run().await?;
    let added = backup.root().join("added");
    let mut dests: Vec<&Path> = backup.dests.iter().map(PathBuf::as_path).collect();
    dests.push(&added);
    set_destinations(backup.root(), "t", &dests)?;
    let report = backup.verify(Depth::Bytes).await?;
    let copies = (first.stored_packs + changed.stored_packs) * backup.dests.len();
    assert_eq!(counts(&report)?, (copies, 0, 0, 3));

    let output = TempRoot::new()?;
    for (version, expected) in [
        (first.version, b"old bytes"),
        (unchanged.version, b"old bytes"),
        (changed.version, b"new bytes"),
    ] {
        let selection = select(
            backup.root(),
            "t",
            Some(backup.source.join("a").as_os_str()),
            Some(version),
        )?
        .context("no selection")?;
        let into = output.path().join(format!("restore-{version}"));
        fs::create_dir(&into)?;
        let report = restore(
            selection,
            &backup.mnemonic,
            &RestoreOptions {
                into: into.clone(),
                overwrite: false,
                wider_modes: false,
            },
        )
        .await?;
        assert!(report.is_complete());
        assert_eq!(
            fs::read(into.join(backup.source.join("a").strip_prefix("/")?))?,
            expected
        );
    }
    Ok(())
}

#[tokio::test]
async fn invalid_catalogs_fail_verify_and_publication_at_every_destination() -> Result<()> {
    for (sql, reason) in [
        (
            "UPDATE ContentChunks SET seq = 1",
            "has sequence 1, expected 0",
        ),
        (
            "UPDATE ContentChunks SET offset = 1",
            "has extent at 1, expected 0",
        ),
        ("UPDATE Files SET size = size + 1", "extents end at"),
        (
            "UPDATE Files SET chunks = chunks + 1",
            "wrong number of extents",
        ),
        (
            "UPDATE PackEntries SET offset = 17",
            "has extent at 17, expected 16",
        ),
        ("UPDATE Packs SET len = len + 1", "extents end at"),
        ("DELETE FROM KeyWraps", "has no wrap"),
    ] {
        let backup = Backup::new()?;
        backup.run().await?;
        let store = LocalStore::new(namespace_dir(backup.dest()?)?);
        let original = store.highest(Numbered::Heads).await?;
        assert!(original.is_some());

        backup.raw()?.execute_batch(sql)?;
        assert!(
            matches!(
                backup.verify(Depth::Size).await,
                Err(err) if format!("{err:#}").contains(reason)
                    && format!("{err:#}").contains("Catalog check failed")
            ),
            "{sql}"
        );
        let result = backup.run().await?;
        assert_eq!(result.destinations.len(), 2);
        for dest in result.destinations {
            assert!(
                matches!(&dest.outcome, DestinationOutcome::Failed(why)
                if why.contains("cannot publish the catalog") && why.contains(reason)),
                "{sql}: {:?}",
                dest.outcome
            );
            assert!(!dest.sealed);
        }
        assert_eq!(store.highest(Numbered::Heads).await?, original);
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_pack_check_runs_without_the_lock_and_notices_a_concurrent_loss() -> Result<()> {
    let backup = Backup::new()?;
    backup.run().await?;
    let (hash, _) = backup.pack().await?;
    let catalog = backup.catalog()?;
    let (stores, _) = usable_stores(&catalog, &catalog.destinations()?, None)?;
    let dest = stores.first().context("no destination")?.id;

    let mut request = backup.request()?;
    let (paused, reached) = tokio::sync::oneshot::channel();
    let paused = std::sync::Mutex::new(Some(paused));
    let (resume, wait) = std::sync::mpsc::channel::<()>();
    let wait = std::sync::Mutex::new(wait);
    request.progress = Some(Arc::new(move |progress| {
        if matches!(progress, RunProgress::StorePhaseStarted(_))
            && let Ok(mut paused) = paused.lock()
            && let Some(paused) = paused.take()
        {
            let _ = paused.send(());
            if let Ok(wait) = wait.lock() {
                let _ = wait.recv_timeout(Duration::from_secs(10));
            }
        }
    }));
    let running = tokio::spawn(run(request));
    reached.await?;
    let checked = async {
        assert!(CatalogLock::try_acquire(backup.root(), "t").is_err());
        assert_eq!(counts(&backup.verify(Depth::Size).await?)?, (2, 0, 0, 0));

        let began = Began::of(&catalog, &catalog.destinations()?)?;
        catalog.record_pack_lost(hash, dest)?;
        let mut report = VerifyReport::of(2, 0);
        published_last(
            &catalog,
            (&stores, stores.iter()),
            Depth::Size,
            &began,
            &mut report,
        )
        .await?;
        assert!(
            report
                .troubles
                .iter()
                .any(|why| why.contains("was recorded lost while the check went on"))
        );
        anyhow::Ok(())
    }
    .await;
    drop(resume);
    running.await??;
    checked
}
