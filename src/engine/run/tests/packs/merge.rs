use super::*;
use crate::{
    engine::verify::{Depth, verify_to},
    utils::stat::RACY_MARGIN,
};
use std::{
    sync::{Condvar, Mutex, PoisonError},
    time::Duration,
};

const FILES: [(&str, &[u8]); 3] = [
    ("first", b"the first file"),
    ("second", b"the second file"),
    ("third", b"the third file"),
];

fn small_backup(destinations: usize) -> Result<PackBackup> {
    let backup = PackBackup::new(destinations)?;
    for (name, bytes) in FILES {
        fs::write(backup.source()?.join(name), bytes)?;
    }
    Ok(backup)
}

fn concurrent_scan() -> Hooks {
    scan_with_workers(FILES.len())
}

fn scan_with_workers(workers: usize) -> Hooks {
    let gate = Arc::new((Mutex::new(0), Condvar::new()));
    Hooks {
        scan_workers: Some(workers),
        before_seal_lookup: Some(Arc::new(move || {
            // Wait here with the worker checked out so each file has
            // its own builder and key.
            let (arrived, signal) = &*gate;
            let mut arrived = arrived.lock().unwrap_or_else(PoisonError::into_inner);
            *arrived += 1;
            signal.notify_all();
            let (_arrived, timeout) = signal
                .wait_timeout_while(arrived, Duration::from_secs(10), |count| *count < workers)
                .unwrap_or_else(PoisonError::into_inner);
            anyhow::ensure!(!timeout.timed_out(), "The sealing workers did not meet");
            Ok(())
        })),
        ..Hooks::default()
    }
}

fn counted_keys(raw: &Connection, hash: PackHash) -> Result<i64> {
    Ok(raw.query_one(
        "SELECT count(DISTINCT e.key_id) FROM Packs AS p
         JOIN PackEntries AS pe USING (pack_id)
         JOIN Encodings AS e USING (enc_id)
         WHERE p.hash = ?1",
        [hash.as_bytes().as_slice()],
        |row| row.get(0),
    )?)
}

async fn assert_initial_files(backup: &PackBackup, version: i64) -> Result<()> {
    let output = TempRoot::new()?;
    backup.restore_into(version, output.path()).await?;
    let source = backup.source()?.strip_prefix("/")?;
    for (name, bytes) in FILES {
        assert_eq!(fs::read(output.path().join(source).join(name))?, bytes);
    }
    Ok(())
}

#[tokio::test]
async fn small_worker_packs_merge_and_keep_their_keys_through_salvage() -> Result<()> {
    let backup = small_backup(2)?;
    tokio::time::sleep(RACY_MARGIN + Duration::from_millis(50)).await;
    let version = HOOKS.scope(concurrent_scan(), backup.run()).await?;
    let first = backup.store(0)?.list_packs().await?;
    let [(merged, _)] = first.as_slice() else {
        anyhow::bail!("expected one merged pack");
    };
    assert_eq!(backup.store(1)?.list_packs().await?, first);
    assert_eq!(version.stored_packs, 1);
    let raw = backup.raw()?;
    for (table, expected) in [
        ("Packs", 1),
        ("PackEntries", 3),
        ("Encodings", 3),
        ("Keys", 3),
        ("KeyWraps", 3),
        ("PackCopies", 2),
        ("WriteIntents", 0),
    ] {
        assert_eq!(count(&raw, table)?, expected, "{table}");
    }
    assert_eq!(counted_keys(&raw, *merged)?, 3);
    backup.catalog()?.check()?;
    assert_initial_files(&backup, version.version).await?;
    let root = backup.root.path();
    let checked = verify_to(root, "pack", None, None, Depth::Bytes, None).await?;
    assert_eq!(
        (
            checked.pack_copies.checked,
            checked.damaged,
            checked.missing
        ),
        (2, 0, 0)
    );
    assert!(checked.troubles.is_empty());

    let unchanged = backup.run().await?;
    assert_eq!((unchanged.read_files, unchanged.stored_packs), (0, 0));
    let changed_path = backup.source()?.join("second");
    fs::write(&changed_path, b"new bytes")?;
    let changed = backup.run().await?;
    assert_eq!((changed.read_files, changed.stored_packs), (1, 1));
    for (name, _) in FILES {
        fs::remove_file(backup.source()?.join(name))?;
    }
    let hex = merged.to_hex();
    for destination in &backup.destinations {
        let path = namespace_dir(destination)?
            .join("packs")
            .join(hex.get(..2).context("no shard")?)
            .join(&hex);
        let mut bytes = fs::read(&path)?;
        // Damage only the salt. Every key's encoding still has its digest.
        *bytes.first_mut().context("no salt")? ^= 1;
        fs::write(path, bytes)?;
    }

    let repaired = verify_to(
        root,
        "pack",
        Some(CatalogLock::try_acquire(root, "pack")?),
        Some(wkey::cached_keys(root, "pack")?),
        Depth::Bytes,
        None,
    )
    .await?;
    assert_eq!(
        (
            repaired.damaged,
            repaired.repaired_by_copy,
            repaired.repaired_by_reseal,
            repaired.missing
        ),
        (2, 2, 0, 0)
    );
    // An existing orphan keeps its map after an existence-only check.
    assert_eq!(counted_keys(&raw, *merged)?, 3);
    assert_eq!(count(&raw, "Keys")?, 4);
    assert_eq!(count(&raw, "Encodings")?, 4);
    backup.catalog()?.check()?;
    assert_initial_files(&backup, version.version).await?;
    assert_eq!(
        backup.restored(changed.version, &changed_path).await?,
        b"new bytes"
    );
    Ok(())
}

#[tokio::test]
async fn a_failed_merge_writes_the_original_packs() -> Result<()> {
    let backup = small_backup(1)?;
    let calls = Arc::new(AtomicUsize::new(0));
    let hook = Hooks {
        scratch: Some(Scratch::with_pack_budget(backup.root.path(), 0)),
        before_merge_copy: Some(Arc::new({
            let calls = calls.clone();
            let database = backup.root.path().join("pack.db");
            move || {
                let raw = Connection::open(&database)?;
                assert_eq!(count(&raw, "Packs")?, 0);
                assert_eq!(count(&raw, "WriteIntents")?, 0);
                anyhow::ensure!(
                    calls.fetch_add(1, Ordering::Relaxed) == 0,
                    "merge write failed"
                );
                Ok(())
            }
        })),
        ..concurrent_scan()
    };
    let result = HOOKS.scope(hook, backup.run()).await?;
    assert_eq!(calls.load(Ordering::Relaxed), 2);
    assert_eq!(result.stored_packs, 3);
    let packs = backup.store(0)?.list_packs().await?;
    let raw = backup.raw()?;
    assert_eq!(packs.len(), 3);
    assert_eq!(count(&raw, "Packs")?, 3);
    assert_eq!(count(&raw, "PackEntries")?, 3);
    assert_eq!(count(&raw, "WriteIntents")?, 0);
    assert_initial_files(&backup, result.version).await
}

#[tokio::test]
async fn losing_scratch_during_a_merge_sends_the_unsent_originals_whole() -> Result<()> {
    use rand::{Rng, SeedableRng, rngs::StdRng};
    use std::io::Write;

    const NAMES: [&str; 4] = ["first", "second", "third", "fourth"];
    const FILE_MIB: usize = 12;
    let backup = PackBackup::new(1)?;
    let source = backup.source()?;
    let mut random = StdRng::seed_from_u64(16);
    let mut chunk = vec![0; 1 << 20];
    for name in NAMES {
        let mut file = fs::File::create(source.join(name))?;
        for _ in 0..FILE_MIB {
            random.fill_bytes(&mut chunk);
            file.write_all(&chunk)?;
        }
    }
    tokio::time::sleep(RACY_MARGIN + Duration::from_millis(50)).await;

    let scratch = backup.root.path().join("pack-scratch");
    fs::create_dir(&scratch)?;
    let copies = Arc::new(AtomicUsize::new(0));
    let hooks = Hooks {
        scratch: Some(Scratch::with_pack_budget(&scratch, 0)),
        before_merge_copy: Some(Arc::new({
            let copies = copies.clone();
            move || {
                if copies.fetch_add(1, Ordering::Relaxed) == 0 {
                    // Open spools still work. The next batch cannot start
                    // its output spool, and fallback must use the originals.
                    fs::remove_dir(&scratch)?;
                }
                Ok(())
            }
        })),
        ..scan_with_workers(NAMES.len())
    };
    let first = HOOKS.scope(hooks, backup.run()).await?;
    assert_eq!((first.version, first.stored_packs), (1, 3));
    let raw = backup.raw()?;
    let encodings = count(&raw, "Encodings")?;
    assert_eq!(encodings, count(&raw, "ContentChunks")?);
    assert_eq!(count(&raw, "PackEntries")?, count(&raw, "Encodings")?);
    assert_eq!(count(&raw, "KeyWraps")?, 4);
    assert_eq!(count(&raw, "WriteIntents")?, 0);
    let packs = backup.store(0)?.list_packs().await?;
    let mut key_counts = packs
        .into_iter()
        .map(|(hash, _)| {
            let keys = counted_keys(&raw, hash)?;
            if keys == 2 {
                let merged_encodings: i64 = raw.query_one(
                    "SELECT count(*) FROM PackEntries JOIN Packs USING (pack_id) WHERE hash = ?1",
                    [hash.as_bytes().as_slice()],
                    |row| row.get(0),
                )?;
                assert_eq!(
                    copies.load(Ordering::Relaxed),
                    usize::try_from(merged_encodings)?
                );
            }
            Ok(keys)
        })
        .collect::<Result<Vec<_>>>()?;
    key_counts.sort_unstable();
    assert_eq!(key_counts, [1, 1, 2]);

    let unchanged = backup.run().await?;
    assert_eq!((unchanged.read_files, unchanged.stored_packs), (0, 0));
    let previous = backup.root.path().join("previous");
    fs::rename(source.join("second"), &previous)?;
    fs::write(source.join("second"), b"new bytes")?;
    let second = backup.run().await?;
    assert_eq!((second.read_files, second.stored_packs), (1, 1));
    for version in [first.version, second.version] {
        let output = TempRoot::new()?;
        backup.restore_into(version, output.path()).await?;
        for name in NAMES {
            let expected = if name == "second" && version == first.version {
                previous.clone()
            } else {
                source.join(name)
            };
            let restored = output.path().join(source.strip_prefix("/")?).join(name);
            assert_eq!(fs::read(restored)?, fs::read(expected)?, "{name}");
        }
    }
    backup.catalog()?.check()
}

#[tokio::test]
async fn stopping_during_the_copy_leaves_only_manifests() -> Result<()> {
    const CHILD_ROOT: &str = "BACKUP_TEST_STOP_DURING_MERGE";
    const STOPPED: i32 = 73;
    if let Some(root) = std::env::var_os(CHILD_ROOT).map(PathBuf::from) {
        let keys = wkey::cached_keys(&root, "pack")?;
        let request = RunBackupRequest {
            label: None,
            name: "pack".into(),
            config_dir: root.clone(),
            ignore_rules: IgnoreRules::backupignore_only(),
            dry_run: false,
            rehash: false,
            unchecked: Unchecked::NONE,
            accept_unmounted: Vec::new(),
            carry_unmounted: None,
            allow_absent: false,
            temp_dir: None,
            progress: None,
            naming_key: keys.naming_key,
            catalog_key: keys.catalog_key,
            lock: CatalogLock::try_acquire(&root, "pack")?,
        };
        let copies = AtomicUsize::new(0);
        let hook = Hooks {
            before_merge_copy: Some(Arc::new(move || {
                if copies.fetch_add(1, Ordering::Relaxed) == 1 {
                    std::process::exit(STOPPED);
                }
                Ok(())
            })),
            ..concurrent_scan()
        };
        HOOKS.scope(hook, run(request)).await?;
        anyhow::bail!("the child finished the merge");
    }

    let backup = small_backup(1)?;
    let test = concat!(
        module_path!(),
        "::stopping_during_the_copy_leaves_only_manifests"
    );
    let test = test.split_once("::").context("missing test module")?.1;
    let child = std::process::Command::new(std::env::current_exe()?)
        .args(["--exact", test, "--nocapture"])
        .env(CHILD_ROOT, backup.root.path())
        .output()?;
    assert_eq!(child.status.code(), Some(STOPPED), "{child:?}");
    let raw = backup.raw()?;
    assert_eq!(count(&raw, "Contents")?, 3);
    for table in [
        "Versions",
        "Packs",
        "PackCopies",
        "WriteIntents",
        "Encodings",
        "KeyWraps",
    ] {
        assert_eq!(count(&raw, table)?, 0, "{table}");
    }
    assert_eq!(backup.store(0)?.list_packs().await?, []);

    let result = HOOKS.scope(concurrent_scan(), backup.run()).await?;
    assert_eq!((result.version, result.stored_packs), (1, 1));
    assert_initial_files(&backup, result.version).await
}

#[tokio::test]
async fn the_next_run_reconciles_an_interrupted_merged_pack() -> Result<()> {
    for put in [false, true] {
        let backup = small_backup(1)?;
        let raw = backup.raw()?;
        if put {
            raw.execute_batch(
                "CREATE TRIGGER stop_after_merge BEFORE INSERT ON PackCopies
                 BEGIN SELECT RAISE(ABORT, 'stop after merge'); END",
            )?;
        }
        let hook = Hooks {
            before_write: (!put).then(|| Arc::new(|_, _| anyhow::bail!("stop after merge")) as _),
            ..concurrent_scan()
        };
        let stopped = HOOKS.scope(hook, backup.run()).await;
        assert!(matches!(stopped, Err(err) if format!("{err:#}").contains("stop after merge")));
        assert_eq!(count(&raw, "Versions")?, 0);
        assert_eq!(count(&raw, "Packs")?, 1);
        assert_eq!(count(&raw, "PackCopies")?, 0);
        let catalog = backup.catalog()?;
        let dest = catalog
            .destinations()?
            .first()
            .context("no destination")?
            .id;
        let [intent] = catalog
            .write_intents(&[dest])?
            .try_into()
            .map_err(|_| anyhow!("expected one intent"))?;
        assert_eq!(counted_keys(&raw, intent.hash)?, 3);
        let store = backup.store(0)?;
        assert_eq!(store.list_packs().await?.len(), usize::from(put));
        raw.execute_batch("DROP TRIGGER IF EXISTS stop_after_merge")?;

        let result = HOOKS.scope(concurrent_scan(), backup.run()).await?;
        assert_eq!(result.version, 1);
        assert_eq!(result.stored_packs, usize::from(!put));
        assert_eq!(catalog.write_intents(&[dest])?, []);
        let packs = store.list_packs().await?;
        assert_eq!(packs.len(), 1);
        assert_eq!(packs.first().context("missing pack")?.0 == intent.hash, put);
        assert_initial_files(&backup, result.version).await?;
    }
    Ok(())
}
