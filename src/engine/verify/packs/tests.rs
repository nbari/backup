mod repair;

use super::super::{Began, published::published_last, tell_changes, usable_stores, verify_to};
use super::*;
use crate::{
    engine::{
        create::{CreateBackupRequest, created},
        lock::CatalogLock,
        restore::{RestoreOptions, restore, select},
        run::{
            DestinationOutcome, IgnoreRules, RunBackupRequest, RunBackupResult,
            pack_testing::{HOOKS, Hooks},
            run, run_reported,
        },
        seal::{SealKeys, Sealing},
        testing::{TempRoot, namespace_dir, set_destinations},
    },
    format1::text::KeyFile,
    storage::{PackHash, local::LocalStore, s3::mock::Answer, spool::Spooled},
    utils::{format::escaped_path, stat::Unchecked},
};
use anyhow::Context;
use rand::{Rng, SeedableRng, rngs::StdRng};
use rusqlite::{Connection, params};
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
    /// The 24 words `new` showed.
    words: String,
}

impl Backup {
    fn new() -> Result<Self> {
        Self::with_remote(None)
    }

    fn with_remote(remote: Option<&str>) -> Result<Self> {
        Self::with_destinations(2, remote)
    }

    fn with_destinations(disks: usize, remote: Option<&str>) -> Result<Self> {
        let root = TempRoot::new()?;
        let source = root.path().join("src");
        fs::create_dir(&source)?;
        fs::write(source.join("a"), b"old bytes")?;
        let dests = (0..disks)
            .map(|i| root.path().join(format!("dest{i}")))
            .collect::<Vec<_>>();
        let created = created(CreateBackupRequest {
            retention: Vec::new(),
            name: "t".into(),
            config_dir: root.path().to_path_buf(),
            directories: vec![source.clone()],
            files: Vec::new(),
            destinations: dests
                .iter()
                .map(|path| escaped_path(path))
                .chain(remote.map(str::to_owned))
                .collect(),
        })?;
        let words = created.recovery_phrase.clone();
        Ok(Self {
            root,
            source,
            dests,
            words,
        })
    }

    fn root(&self) -> &Path {
        self.root.path()
    }

    /// The keys that name chunks and contents, from the writer file.
    fn keys(&self) -> Result<Arc<SealKeys>> {
        SealKeys::new(
            KeyFile::load(&self.root().join("t.writer"))?
                .current()
                .backup_keys(),
        )
    }

    fn request(&self) -> Result<RunBackupRequest> {
        Ok(RunBackupRequest {
            label: None,
            name: "t".into(),
            config_dir: self.root().to_path_buf(),
            ignore_rules: IgnoreRules::backupignore_only(),
            dry_run: false,
            rehash: false,
            unchecked: Unchecked::NONE,
            accept_unmounted: Vec::new(),
            carry_unmounted: None,
            allow_absent: false,
            temp_dir: None,
            progress: None,
            lock: CatalogLock::try_acquire(self.root(), "t")?,
        })
    }

    async fn run(&self) -> Result<RunBackupResult> {
        run(self.request()?).await
    }

    async fn verify(&self, depth: Depth) -> Result<VerifyReport> {
        verify_to(self.root(), "t", None, depth, None).await
    }

    fn catalog(&self) -> Result<SqliteCatalog> {
        SqliteCatalog::open(&self.root().join("t.db"))
    }

    fn raw(&self) -> Result<Connection> {
        Ok(Connection::open(self.root().join("t.db"))?)
    }

    /// Where the body of the pack `hash` ends: its last chunk encoding ends
    /// there and its padding begins. Damage meant for an encoding goes
    /// before it; damage after it changes only the stored object.
    fn body_end(&self, hash: PackHash) -> Result<usize> {
        let body: i64 = self.raw()?.query_row(
            "SELECT body_len FROM Packs WHERE hash = ?1",
            [hash.as_bytes().as_slice()],
            |row| row.get(0),
        )?;
        Ok(usize::try_from(body)?)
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

/// Change the last byte of the last chunk encoding of the pack in `bytes`,
/// whose body ends at `end`: that encoding no longer opens.
fn damage_last_encoding(bytes: &mut [u8], end: usize) -> Result<()> {
    let last = end.checked_sub(1).context("an empty pack body")?;
    *bytes
        .get_mut(last)
        .context("a pack shorter than its body")? ^= 1;
    Ok(())
}

/// The heads at the disk `dest`, by their paths, in order.
fn head_files(dest: &Path) -> Result<Vec<PathBuf>> {
    let mut found = Vec::new();
    for directory in fs::read_dir(namespace_dir(dest)?.join("heads"))? {
        for head in fs::read_dir(directory?.path())? {
            found.push(head?.path());
        }
    }
    found.sort();
    Ok(found)
}

fn counts(report: &VerifyReport) -> (usize, usize, usize, usize) {
    let packs = &report.pack_copies;
    (packs.checked, packs.missing, report.damaged, report.missing)
}

#[tokio::test]
async fn a_pack_cut_short_is_found_by_its_size() -> Result<()> {
    let backup = Backup::new()?;
    let first = backup.run().await?;
    let (_, pack) = backup.pack().await?;
    fs::OpenOptions::new().write(true).open(&pack)?.set_len(1)?;

    let report = backup.verify(Depth::Size).await?;
    assert_eq!(counts(&report), (2, 1, 1, 0));
    assert!(report.troubles.is_empty());
    fs::remove_file(&pack)?;
    assert_eq!(counts(&backup.verify(Depth::Size).await?), (2, 1, 0, 0));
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

    assert_eq!(counts(&backup.verify(Depth::Size).await?), (2, 0, 0, 0));
    assert_eq!(counts(&backup.verify(Depth::Bytes).await?), (2, 1, 1, 0));
    assert_eq!(backup.catalog()?.losses()?, 0);
    Ok(())
}

#[tokio::test]
async fn a_named_read_checks_a_pack_when_head_gives_another_size() -> Result<()> {
    let (mock, store) = crate::storage::s3::mocked().await?;
    let spooled = Spooled::of(vec![42; 3000]);
    let digest = spooled.digest();
    let hash = PackHash::from_bytes(digest.hash);
    let key = ObjectKey::Pack(hash, digest.len);
    store.create_spooled(&key, &spooled).await?;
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
        recorded_gen: None,
    };
    assert!(matches!(
        look(&store, &pack, Depth::Size).await?,
        (BlobCopy::Blob(true), Some(3000))
    ));
    mock.state()
        .objects
        .insert(store.name(&key), vec![43; 3000]);
    assert!(matches!(
        look(&store, &pack, Depth::Size).await?,
        (BlobCopy::Damaged, Some(3000))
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
    assert_eq!(counts(&report), (1, 0, 0, 0));
    assert!(
        report
            .troubles
            .iter()
            .any(|why| why.contains("mount the original disk"))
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
    assert_eq!(counts(&backup.verify(Depth::Bytes).await?), (3, 0, 0, 1));

    let namespace = namespace_dir(backup.dest()?)?;
    let packs = namespace.join("packs");
    fs::set_permissions(&packs, fs::Permissions::from_mode(0o000))?;
    let report = backup.verify(Depth::Bytes).await;
    fs::set_permissions(&packs, fs::Permissions::from_mode(0o700))?;
    let report = report?;
    assert_eq!(counts(&report), (2, 0, 0, 0));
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
    assert_eq!(counts(&report), (copies, 0, 0, 3));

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
            crate::engine::recipients::parse_phrase(&backup.words)?,
            &RestoreOptions {
                temp_dir: None,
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

const INVALID_CATALOGS: &[(bool, &str, &str)] = &[
    (
        true,
        "UPDATE ContentChunks SET seq = (SELECT max(seq) + 1 FROM ContentChunks) WHERE seq = 0",
        "has sequence 1, expected 0",
    ),
    (
        true,
        "UPDATE ContentChunks SET offset = 1 WHERE seq = 0",
        "has extent at 1, expected 0",
    ),
    (
        true,
        "UPDATE ContentChunks SET offset = offset + 1 WHERE seq = 1",
        "has extent at",
    ),
    (
        true,
        "UPDATE ContentChunks SET offset = offset - 1 WHERE seq = 1",
        "has extent at",
    ),
    (
        false,
        "UPDATE Contents SET size = size + 1",
        "extents end at",
    ),
    (
        true,
        "UPDATE Contents SET chunks = chunks + 1",
        "wrong number of extents",
    ),
    (
        false,
        "UPDATE PackEntries SET offset = 17",
        "has extent at 17, expected 16",
    ),
    (
        true,
        "UPDATE PackEntries SET offset = offset + 1
             WHERE offset = (SELECT max(offset) FROM PackEntries)",
        "has extent at",
    ),
    (
        true,
        "UPDATE PackEntries SET offset = offset - 1
             WHERE offset = (SELECT max(offset) FROM PackEntries)",
        "has extent at",
    ),
    (
        false,
        "UPDATE Packs SET body_len = body_len - 1",
        "extents end at",
    ),
    // The session of the packs loses the wrap of the founder: its keys open
    // for nobody.
    (
        false,
        "DELETE FROM SessionWraps",
        "missing an active recipient's wrap",
    ),
    // A session that claims an epoch the writer never had.
    (
        false,
        "UPDATE Sessions SET epoch = epoch + 1",
        "session term or epoch is invalid",
    ),
];

#[tokio::test]
async fn invalid_catalogs_fail_verify_and_publication_at_every_destination() -> Result<()> {
    for &(large, sql, reason) in INVALID_CATALOGS {
        let backup = Backup::new()?;
        if large {
            // Longer than a chunk can be, so the cuts always give at least
            // two chunks (the checks below need a chunk 1), in one pack.
            let mut bytes = vec![0; crate::utils::chunk::MAX_CHUNK_LEN + 1024 * 1024];
            StdRng::seed_from_u64(7).fill_bytes(&mut bytes);
            fs::write(backup.source.join("a"), bytes)?;
        }
        // Let the source age past the racy margin: a racy file is read again
        // by the second run, which then stops at a size changed on record
        // before the catalog check this test is about.
        tokio::time::sleep(crate::utils::stat::RACY_MARGIN * 2).await;
        backup.run().await?;
        if large {
            let raw = backup.raw()?;
            for sql in [
                "SELECT max(seq) FROM ContentChunks",
                "SELECT max(offset) FROM PackEntries",
            ] {
                assert!(raw.query_row(sql, [], |row| row.get::<_, i64>(0))? > 0);
            }
            assert_eq!(
                raw.query_row("SELECT count(*) FROM Packs", [], |row| row.get::<_, i64>(0))?,
                1
            );
        }
        let original = head_files(backup.dest()?)?;
        assert_ne!(original, Vec::<PathBuf>::new());

        let raw = backup.raw()?;
        raw.pragma_update(None, "foreign_keys", false)?;
        assert_eq!(raw.execute(sql, [])?, 1, "{sql}");
        drop(raw);
        let refused = backup.verify(Depth::Size).await.err().context(sql)?;
        let refused = format!("{refused:#}");
        assert!(
            refused.contains(reason) && refused.contains("Catalog check failed"),
            "{sql}: {refused}"
        );
        let mut report = None;
        run_reported(
            backup.request()?,
            &mut Vec::new(),
            None,
            None,
            (false, false),
            None,
            &mut report,
        )
        .await?;
        let result = report.context("missing run report")?;
        // The refusal that makes the command fail.
        assert!(
            result.publication_refusal.is_some(),
            "{sql}: {:?}",
            result
                .destinations
                .iter()
                .map(|dest| &dest.outcome)
                .collect::<Vec<_>>()
        );
        assert_eq!(result.destinations.len(), 2);
        for dest in result.destinations {
            assert!(
                matches!(&dest.outcome, DestinationOutcome::Failed(why)
                if why.starts_with("Catalog publication refused")),
                "{sql}: {:?}",
                dest.outcome
            );
            assert!(!dest.sealed);
        }
        assert_eq!(head_files(backup.dest()?)?, original);
    }
    Ok(())
}

/// The founder's row is not the founder's: a run stops before it writes.
#[tokio::test]
async fn a_changed_founder_row_fails_verify_and_stops_a_run() -> Result<()> {
    let backup = Backup::new()?;
    backup.run().await?;
    let original = head_files(backup.dest()?)?;
    backup.raw()?.execute(
        "UPDATE Recipients SET public_key = zeroblob(1216) WHERE recipient_id = 0",
        [],
    )?;
    let refused = backup.verify(Depth::Size).await.err().context("verify")?;
    let refused = format!("{refused:#}");
    assert!(
        refused.contains("Catalog check failed: invalid public key"),
        "{refused}"
    );
    let stopped = backup.run().await.err().context("run")?;
    let stopped = format!("{stopped:#}");
    assert!(
        stopped.contains("founder does not match the certified writer"),
        "{stopped}"
    );
    assert_eq!(head_files(backup.dest()?)?, original);
    Ok(())
}

#[tokio::test]
async fn an_empty_file_and_an_empty_source_pass_and_seal() -> Result<()> {
    for has_file in [true, false] {
        let backup = Backup::new()?;
        let file = backup.source.join("a");
        if has_file {
            fs::write(&file, [])?;
        } else {
            fs::remove_file(&file)?;
        }
        let run = backup.run().await?;
        assert_eq!(run.stored_packs, 0);
        let seals = backup.catalog()?.version_seals(run.version)?;
        assert_eq!(seals.len(), 2);
        assert!(seals.iter().all(|seal| seal.sealed));

        let report = backup.verify(Depth::Bytes).await?;
        assert_eq!(counts(&report), (0, 0, 0, 0));
        assert_eq!(report.lost_catalogs, Vec::<String>::new());
        assert!(report.troubles.is_empty());
        if has_file {
            let selection = select(
                backup.root(),
                "t",
                Some(file.as_os_str()),
                Some(run.version),
            )?
            .context("no empty file to restore")?;
            let output = TempRoot::new()?;
            let report = restore(
                selection,
                crate::engine::recipients::parse_phrase(&backup.words)?,
                &RestoreOptions {
                    temp_dir: None,
                    into: output.path().to_path_buf(),
                    overwrite: false,
                    wider_modes: false,
                },
            )
            .await?;
            assert!(report.is_complete());
            assert_eq!(
                fs::metadata(output.path().join(file.strip_prefix("/")?))?.len(),
                0
            );
        }
    }
    Ok(())
}

#[tokio::test]
async fn overlapping_entry_histories_fail_on_packs() -> Result<()> {
    let backup = Backup::new()?;
    let first = backup.run().await?;
    fs::write(backup.source.join("a"), b"new bytes")?;
    let second = backup.run().await?;
    backup.catalog()?.check()?;
    assert_eq!(
        backup.raw()?.execute(
            "UPDATE Ends SET last_version = ?1 WHERE entry_id IN (
                 SELECT entry_id FROM Entries WHERE kind = 'file' AND first_version = ?2
             )",
            params![second.version, first.version],
        )?,
        1
    );
    assert!(matches!(
        backup.verify(Depth::Size).await,
        Err(err) if format!("{err:#}").contains("overlapping version intervals")
    ));
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_pack_check_runs_after_the_first_copy_is_recorded_without_the_lock() -> Result<()> {
    let backup = Backup::new()?;
    let first = backup.run().await?;
    fs::write(backup.source.join("a"), b"new bytes")?;
    let catalog = backup.catalog()?;
    let destinations = catalog.destinations()?;
    let [copied, waiting] = destinations.as_slice() else {
        anyhow::bail!("expected two destinations");
    };
    let waiting = waiting.id;
    let (paused, reached) = tokio::sync::oneshot::channel();
    let (resume, wait) = tokio::sync::oneshot::channel::<()>();
    let pause = std::sync::Mutex::new(Some((paused, wait)));
    let hooks = Hooks {
        hold_write: Some(Arc::new(move |dest, hash| {
            let held = (dest == waiting)
                .then(|| pause.lock().ok()?.take())
                .flatten();
            Box::pin(async move {
                if let Some((paused, wait)) = held {
                    paused
                        .send(hash)
                        .map_err(|_| anyhow::anyhow!("check stopped"))?;
                    tokio::time::timeout(Duration::from_secs(120), wait).await??;
                }
                Ok(())
            })
        })),
        ..Hooks::default()
    };
    let running = tokio::spawn(HOOKS.scope(hooks, run(backup.request()?)));
    let hash = reached.await?;
    let checked = async {
        assert!(CatalogLock::try_acquire(backup.root(), "t").is_err());
        assert_eq!(catalog.latest_version()?, Some(first.version));
        // The other write goes on, and its copy counts, while this one waits.
        tokio::time::timeout(Duration::from_secs(60), async {
            while !catalog
                .packs_page(copied.id, i64::MIN, 3)?
                .iter()
                .any(|pack| pack.hash == hash)
            {
                tokio::task::yield_now().await;
            }
            anyhow::Ok(())
        })
        .await??;
        assert!(
            !catalog
                .packs_page(waiting, i64::MIN, 3)?
                .iter()
                .any(|pack| pack.hash == hash)
        );

        let report = backup.verify(Depth::Size).await?;
        assert_eq!(counts(&report), (3, 0, 0, 0));
        assert!(report.troubles.is_empty());
        assert_eq!(report.lost_catalogs, Vec::<String>::new());
        assert_eq!(catalog.losses()?, 0);
        anyhow::Ok(())
    }
    .await;
    resume
        .send(())
        .map_err(|()| anyhow::anyhow!("the run stopped waiting"))?;
    assert_eq!(running.await??.stored_packs, 1);
    checked
}

#[tokio::test]
async fn a_destination_removed_during_a_check_owes_no_chunks() -> Result<()> {
    let backup = Backup::new()?;
    backup.run().await?;
    let catalog = backup.catalog()?;
    let configured = catalog.destinations()?;
    let (stores, _) = usable_stores(&catalog, &configured, None)?;
    let began = Began::of(&catalog, &configured)?;
    let remaining = backup.dests.last().context("no destination")?;
    set_destinations(backup.root(), "t", &[remaining])?;

    let mut report = VerifyReport::of(stores.len());
    check(
        &catalog,
        Checks {
            details: false,
            depth: Depth::Size,
            progress: None,
        },
        &stores,
        &mut report,
    )
    .await?;
    assert_eq!(report.destinations, 1);
    assert_eq!(counts(&report), (1, 0, 0, 0));
    published_last(&catalog, &stores, Checks::plain(), &mut report).await?;
    tell_changes(&catalog, &began, &mut report)?;
    assert_eq!(report.troubles.len(), 1);
    assert!(
        report
            .troubles
            .iter()
            .any(|why| why.contains("the destinations were changed"))
    );
    assert_eq!(catalog.losses()?, 0);
    Ok(())
}

#[tokio::test]
async fn check_ignores_a_copy_retired_after_its_page_was_selected() -> Result<()> {
    let fx = Backup::new()?;
    fx.run().await?;
    let catalog = fx.catalog()?;
    let dest = catalog.destinations()?.first().context("destination")?.id;
    let pack = catalog.packs_page(dest, i64::MIN, 1)?.remove(0);
    assert!(catalog.copy_still_counted(&pack, dest)?);
    let db = Connection::open(fx.root().join("t.db"))?;
    db.execute(
        "UPDATE PackCopies SET state = 'retiring', retired_gen = recorded_gen
         WHERE pack_id = ?1 AND dest_id = ?2",
        params![pack.id, dest],
    )?;
    assert!(!catalog.copy_still_counted(&pack, dest)?);
    db.execute(
        "DELETE FROM PackCopies WHERE pack_id = ?1 AND dest_id = ?2",
        params![pack.id, dest],
    )?;
    assert!(!catalog.copy_still_counted(&pack, dest)?);
    Ok(())
}
