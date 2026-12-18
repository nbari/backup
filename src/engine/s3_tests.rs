//! A backup at an S3 destination, from `new` to `verify`, against the
//! bucket on loopback that the tests' s3m config names `mock`.
use crate::{
    db::sqlite::{CATALOG_FORMAT, SqliteCatalog},
    engine::{
        create::{CreateBackupRequest, created},
        edit::{EditBackupRequest, edit},
        lock::CatalogLock,
        run::{IgnoreRules, RunBackupRequest, run},
        verify::verify,
        wkey,
    },
    storage::{ObjectKey, s3::mock},
};
use anyhow::{Result, anyhow};
use std::{
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

/// A prefix no other test writes under.
fn prefix() -> String {
    format!("t{:016x}", rand::random::<u64>())
}

#[tokio::test]
async fn run_and_repair_leave_archival_delete_intents_alone() -> Result<()> {
    let tmp = crate::engine::testing::TempRoot::new()?;
    let cfg = tmp.path().join("cfg");
    let src = tmp.path().join("src");
    std::fs::create_dir(&cfg)?;
    std::fs::create_dir(&src)?;
    let prefix = prefix();
    let target = format!("s3://mock/bucket/{prefix}");
    created(CreateBackupRequest {
        name: "t".into(),
        config_dir: cfg.clone(),
        directories: vec![src],
        files: Vec::new(),
        destinations: vec![target],
    })?;
    let catalog = SqliteCatalog::open(&cfg.join("t.db"))?;
    let dest = catalog
        .destinations()?
        .into_iter()
        .next()
        .ok_or_else(|| anyhow!("destination"))?;
    let ident = dest.ident.ok_or_else(|| anyhow!("marker"))?;
    catalog.record_delete_intents(
        dest.id,
        ident,
        &[ObjectKey::Head(crate::storage::Generation::new(99)?)],
        1,
        0,
    )?;
    let sent = Arc::new(AtomicBool::new(false));
    let seen = sent.clone();
    mock::shared().0.add_hook(move |request, _| {
        if request.query.contains_key("delete")
            && request
                .body
                .windows(prefix.len())
                .any(|part| part == prefix.as_bytes())
        {
            seen.store(true, Ordering::Relaxed);
        }
        None
    });
    let keys = wkey::cached_keys(&cfg, "t")?;
    run(RunBackupRequest {
        name: "t".into(),
        config_dir: cfg.clone(),
        ignore_rules: IgnoreRules::backupignore_only(),
        dry_run: false,
        rehash: false,
        unchecked: crate::utils::stat::Unchecked::NONE,
        accept_unmounted: Vec::new(),
        temp_dir: None,
        progress: None,
        naming_key: keys.naming_key.clone(),
        catalog_key: keys.catalog_key.clone(),
        lock: CatalogLock::try_acquire(&cfg, "t")?,
    })
    .await?;
    verify(
        &cfg,
        "t",
        Some(CatalogLock::try_acquire(&cfg, "t")?),
        Some(keys),
    )
    .await?;
    assert!(!sent.load(Ordering::Relaxed));
    assert_eq!(
        catalog
            .delete_intents_page(ident, "pending", true, 0, 10)?
            .len(),
        1
    );
    Ok(())
}

/// The names in the bucket under `prefix`.
fn names_under(prefix: &str) -> Vec<String> {
    mock::shared()
        .0
        .state()
        .objects
        .keys()
        .filter(|name| name.starts_with(&format!("{prefix}/")))
        .cloned()
        .collect()
}

fn user_version(db: &std::path::Path) -> Result<i64> {
    Ok(rusqlite::Connection::open(db)?.query_row("PRAGMA user_version", [], |row| row.get(0))?)
}

fn add_empty_heads_delimiter(prefix: &str) -> Arc<AtomicBool> {
    let used = Arc::new(AtomicBool::new(false));
    let hook_used = used.clone();
    let under = format!("{prefix}/");
    mock::shared().0.add_hook(move |request, state| {
        let prefix = request.query.get("prefix")?;
        if !request.query.contains_key("list-type")
            || !prefix.starts_with(&under)
            || !prefix.ends_with("/heads/")
        {
            return None;
        }
        let mut reply = state.answer(request);
        reply.body = std::str::from_utf8(&reply.body)
            .ok()?
            .replace(
                "<ListBucketResult>",
                r#"<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">"#,
            )
            .replace(
                "</ListBucketResult>",
                "<Delimiter/><NextMarker/></ListBucketResult>",
            )
            .into_bytes();
        hook_used.store(true, Ordering::Relaxed);
        Some(reply.into())
    });
    used
}

/// `new` enrolls an S3 destination as it does a disk: the provider proves
/// that it refuses a second create, the marker is written, the catalog
/// records the identity under the target's canonical spelling, and keeps
/// its format. A run stores and publishes there, and `verify` finds it all.
#[tokio::test]
async fn a_backup_is_kept_at_an_s3_destination_with_empty_heads_delimiter() -> Result<()> {
    let tmp = crate::engine::testing::TempRoot::new()?;
    let cfg = tmp.path().join("cfg");
    let src = tmp.path().join("src");
    std::fs::create_dir_all(&cfg)?;
    std::fs::create_dir_all(&src)?;
    std::fs::write(src.join("a.txt"), b"hello world")?;
    let prefix = prefix();
    let target = format!("s3://mock/bucket/{prefix}");

    let phrase = created(CreateBackupRequest {
        name: "t".to_string(),
        config_dir: cfg.clone(),
        directories: vec![src.clone()],
        files: Vec::new(),
        // One trailing slash is not part of the target.
        destinations: vec![format!("{target}/")],
    })?
    .recovery_phrase;
    let db = cfg.join("t.db");
    assert_eq!(user_version(&db)?, CATALOG_FORMAT);
    let catalog = SqliteCatalog::open_to_read(&db)?;
    let destinations = catalog.destinations()?;
    let [destination] = destinations.as_slice() else {
        return Err(anyhow!("{destinations:?}"));
    };
    assert_eq!(destination.target, target);
    assert!(destination.ident.is_some());
    let names = names_under(&prefix);
    assert!(
        matches!(names.as_slice(), [marker] if marker.ends_with("/destination")),
        "{names:?}"
    );

    let keys = wkey::cached_keys(&cfg, "t")?;
    let empty_delimiter = add_empty_heads_delimiter(&prefix);
    let request = || -> Result<RunBackupRequest> {
        Ok(RunBackupRequest {
            name: "t".to_string(),
            config_dir: cfg.clone(),
            ignore_rules: IgnoreRules::backupignore_only(),
            dry_run: false,
            rehash: false,
            unchecked: crate::utils::stat::Unchecked::NONE,
            accept_unmounted: Vec::new(),
            temp_dir: None,
            progress: None,
            naming_key: keys.naming_key.clone(),
            catalog_key: keys.catalog_key.clone(),
            lock: CatalogLock::try_acquire(&cfg, "t")?,
        })
    };
    tokio::time::sleep(crate::utils::stat::RACY_MARGIN + std::time::Duration::from_millis(50))
        .await;
    let result = run(request()?).await?;
    assert!(empty_delimiter.load(Ordering::Relaxed));
    let [report] = result.destinations.as_slice() else {
        return Err(anyhow!("{:?}", result.destinations));
    };
    assert_eq!(report.target, target);
    assert!(report.held && report.sealed, "{report:?}");
    assert_eq!(report.stored, 1);
    assert_eq!(result.stored_packs, 1);
    assert!(
        names_under(&prefix)
            .iter()
            .any(|name| name.contains("/packs/"))
    );

    let checked = verify(&cfg, "t", None, None).await?;
    assert!(checked.troubles.is_empty(), "{:?}", checked.troubles);
    assert_eq!((checked.missing, checked.damaged), (0, 0));

    let unchanged = run(request()?).await?;
    assert_eq!(unchanged.version, result.version + 1);
    assert_eq!((unchanged.read_files, unchanged.stored_packs), (0, 0));
    std::fs::write(src.join("a.txt"), b"changed")?;
    let changed = run(request()?).await?;
    assert_eq!(changed.version, unchanged.version + 1);
    assert_eq!((changed.read_files, changed.stored_packs), (1, 1));
    std::fs::remove_dir_all(&src)?;
    for (version, expected) in [
        (result.version, b"hello world".as_slice()),
        (unchanged.version, b"hello world"),
        (changed.version, b"changed"),
    ] {
        let out = tmp.path().join(format!("version-{version}"));
        restore_version(&cfg, &phrase, &out, Some(version)).await?;
        assert_eq!(
            std::fs::read(out.join(src.strip_prefix("/")?).join("a.txt"))?,
            expected
        );
    }
    Ok(())
}

/// A destination in another of the backup, or with one in it, is refused
/// before anything is sent or recorded, whatever its spelling; a value that
/// may name S3 and is not a target is refused without being shown.
#[test]
fn an_s3_destination_in_the_way_of_another_is_refused() -> Result<()> {
    let tmp = crate::engine::testing::TempRoot::new()?;
    let prefix = prefix();
    let target = format!("s3://mock/bucket/{prefix}");
    created(CreateBackupRequest {
        name: "t".to_string(),
        config_dir: tmp.path().to_path_buf(),
        directories: vec![PathBuf::from("/data")],
        files: Vec::new(),
        destinations: vec![target.clone()],
    })?;
    let before = mock::shared().0.state().log.len();
    let add = |value: String| {
        edit(EditBackupRequest {
            name: "t".to_string(),
            config_dir: tmp.path().to_path_buf(),
            add_directories: Vec::new(),
            add_files: Vec::new(),
            add_destinations: vec![value],
            remove_directories: Vec::new(),
            remove_files: Vec::new(),
            remove_destinations: Vec::new(),
            remove_destination_ids: Vec::new(),
            ask_phrase: None,
        })
    };
    let namespace = crate::storage::Namespace::of(
        &SqliteCatalog::open_to_read(&tmp.path().join("t.db"))?.public_key()?,
    );
    let Err(error) = add(format!("s3://mirror/bucket/other/{namespace}/heads")) else {
        return Err(anyhow!(
            "a destination inside the backup's objects was added"
        ));
    };
    assert!(
        error
            .to_string()
            .contains("inside the objects of this backup"),
        "{error}"
    );
    for inside in [format!("{target}/in"), "s3://mock/bucket".to_string()] {
        let Err(error) = add(inside.clone()) else {
            return Err(anyhow!("{inside} was added"));
        };
        assert!(
            error.to_string().contains("is in the destination"),
            "{error}"
        );
    }
    for secret in ["s3://AKIA:SECRET@mock/bucket/x", "S3://mock/SECRET"] {
        let Err(error) = add(secret.to_string()) else {
            return Err(anyhow!("a value that is not a target was added"));
        };
        let shown = format!("{error:#} {error:?}");
        assert!(!shown.contains("SECRET"), "{shown}");
    }
    let catalog = SqliteCatalog::open_to_read(&tmp.path().join("t.db"))?;
    assert_eq!(catalog.destinations()?.len(), 1);
    // The requests of other tests may come meanwhile: none of these is
    // under this prefix.
    let log = mock::shared().0.state().log.clone();
    assert!(
        log.iter()
            .skip(before)
            .all(|request| !request.contains(&prefix)),
        "{log:?}"
    );
    Ok(())
}

/// With the configuration directory gone, a backup kept at an S3
/// destination is recovered from there alone, by its target in any
/// spelling that parses: its files are restored from the bucket, a run
/// publishes there again, and another target on record that is the same
/// place (its marker is the destination's) is detached.
#[tokio::test]
async fn a_backup_is_recovered_from_an_s3_destination() -> Result<()> {
    use crate::engine::recover::Recovery;
    use zeroize::Zeroizing;

    let tmp = crate::engine::testing::TempRoot::new()?;
    let cfg = tmp.path().join("cfg");
    let src = tmp.path().join("src");
    std::fs::create_dir_all(&cfg)?;
    std::fs::create_dir_all(&src)?;
    std::fs::write(src.join("a.txt"), b"kept in a bucket")?;
    let prefix = prefix();
    let target = format!("s3://mock/bucket/{prefix}");
    let phrase = created(CreateBackupRequest {
        name: "t".to_string(),
        config_dir: cfg.clone(),
        directories: vec![src.clone()],
        files: Vec::new(),
        destinations: vec![target.clone()],
    })?
    .recovery_phrase;
    // Other names of the same place, as an older release could keep them
    // (the records are made by hand: `edit` refuses them as in the first):
    // one never enrolled in another spelling, one under another host name
    // with its own identity, and one at a host that is not in the config.
    let spelled = format!("s3://mock/bucket/{prefix}/");
    let mirror = format!("s3://mirror/bucket/{prefix}");
    let nowhere = format!("s3://nowhere/bucket/{prefix}");
    record_s3_aliases(&cfg, &target, &mirror, [&spelled, &nowhere])?;
    let keys = wkey::cached_keys(&cfg, "t")?;
    let request = |cfg: &PathBuf| -> Result<RunBackupRequest> {
        Ok(RunBackupRequest {
            name: "t".to_string(),
            config_dir: cfg.clone(),
            ignore_rules: IgnoreRules::backupignore_only(),
            dry_run: false,
            rehash: false,
            unchecked: crate::utils::stat::Unchecked::NONE,
            accept_unmounted: Vec::new(),
            temp_dir: None,
            progress: None,
            naming_key: keys.naming_key.clone(),
            catalog_key: keys.catalog_key.clone(),
            lock: CatalogLock::try_acquire(cfg, "t")?,
        })
    };
    run(request(&cfg)?).await?;
    let before = mock::shared().0.state().log.len();
    std::fs::remove_dir_all(&cfg)?;

    let other = tmp.path().join("other");
    std::fs::create_dir_all(&other)?;
    let given = Zeroizing::new(phrase.clone());
    let deny_metadata = refuse_head_metadata(&prefix);
    let recovered = Recovery::begin(&other, "t")?
        .recover(&format!("{target}/"), None, move || Ok(given))
        .await;
    deny_metadata.store(false, std::sync::atomic::Ordering::Relaxed);
    let recovered = recovered?;
    assert_eq!(recovered.at, target);
    assert_eq!(recovered.generation, 1);
    check_head_read(&prefix, before, recovered.generation);
    assert_eq!(recovered.version, 1);
    assert_eq!(recovered.rebound.held, Some(1));
    assert_eq!(recovered.rebound.moved_from, None);
    let detached = &recovered.rebound.detached;
    assert!(
        matches!(detached.as_slice(), [(was, now)] if *was == mirror && now.starts_with("detached-s3:")),
        "{detached:?}"
    );
    assert_eq!(
        recovered.rebound.removed.len(),
        1,
        "{:?}",
        recovered.rebound
    );
    assert_eq!(recovered.unread, vec![nowhere.clone()]);

    let out = tmp.path().join("out");
    restore_version(&other, &phrase, &out, None).await?;
    assert_eq!(
        std::fs::read(out.join(src.strip_prefix("/")?).join("a.txt"))?,
        b"kept in a bucket"
    );

    check_page_reads(&prefix, before);
    explicit_recovery_reads_head_once(tmp.path(), &target, &phrase, &prefix).await?;
    // The recovered catalog has no credit there: a run publishes again.
    let result = run(request(&other)?).await?;
    let report = result
        .destinations
        .iter()
        .find(|report| report.target == target)
        .ok_or_else(|| anyhow!("{:?}", result.destinations))?;
    assert!(report.held && report.sealed, "{report:?}");
    Ok(())
}

async fn explicit_recovery_reads_head_once(
    root: &std::path::Path,
    target: &str,
    phrase: &str,
    prefix: &str,
) -> Result<()> {
    use crate::engine::recover::Recovery;
    use zeroize::Zeroizing;

    let explicit_dir = root.join("explicit");
    std::fs::create_dir_all(&explicit_dir)?;
    let before = mock::shared().0.state().log.len();
    Recovery::begin(&explicit_dir, "t")?
        .recover(target, Some(1), || Ok(Zeroizing::new(phrase.to_string())))
        .await?;
    let reads = mock::shared()
        .0
        .state()
        .log
        .iter()
        .skip(before)
        .filter(|request| {
            request.starts_with("GET ") && request.contains(prefix) && request.contains("/heads/1?")
        })
        .count();
    assert_eq!(reads, 2);
    Ok(())
}

fn refuse_head_metadata(prefix: &str) -> std::sync::Arc<std::sync::atomic::AtomicBool> {
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };

    let under = format!("{prefix}/");
    let enabled = Arc::new(AtomicBool::new(true));
    let deny = Arc::clone(&enabled);
    mock::shared().0.add_hook(move |request, _| {
        (deny.load(Ordering::Relaxed)
            && request.method == "HEAD"
            && request.key.starts_with(&under)
            && request.key.contains("/heads/"))
        .then(|| mock::Answer::Reply(mock::Reply::error(403, "AccessDenied")))
    });
    enabled
}

fn check_head_read(prefix: &str, before: usize, generation: u64) {
    let state = mock::shared().0.state();
    let key = format!("/heads/{generation}?");
    let reads: Vec<_> = state
        .log
        .iter()
        .skip(before)
        .filter(|request| request.contains(prefix) && request.contains("/heads/"))
        .collect();
    assert!(
        matches!(reads.as_slice(), [first, checked, final_check]
            if first.starts_with("GET ") && first.ends_with(&key)
            && checked.starts_with("GET ") && checked.ends_with(&key)
            && final_check.starts_with("GET ") && final_check.ends_with(&key)),
        "{reads:?}"
    );
}

async fn retired_head_during_recovery(explicit: bool) -> Result<()> {
    use crate::engine::recover::Recovery;
    use std::os::unix::ffi::OsStrExt;
    use zeroize::Zeroizing;

    let tmp = crate::engine::testing::TempRoot::new()?;
    let cfg = tmp.path().join("cfg");
    let src = tmp.path().join("src");
    let other = tmp.path().join("other");
    for path in [&cfg, &src, &other] {
        std::fs::create_dir_all(path)?;
    }
    std::fs::write(src.join("a"), b"head that is retired during assembly")?;
    let prefix = prefix();
    let target = format!("s3://mock/bucket/{prefix}");
    let phrase = created(CreateBackupRequest {
        name: "t".to_string(),
        config_dir: cfg.clone(),
        directories: vec![src],
        files: Vec::new(),
        destinations: vec![target.clone()],
    })?
    .recovery_phrase;
    let keys = wkey::cached_keys(&cfg, "t")?;
    run(RunBackupRequest {
        name: "t".to_string(),
        config_dir: cfg.clone(),
        ignore_rules: IgnoreRules::backupignore_only(),
        dry_run: false,
        rehash: false,
        unchecked: crate::utils::stat::Unchecked::NONE,
        accept_unmounted: Vec::new(),
        temp_dir: None,
        progress: None,
        naming_key: keys.naming_key,
        catalog_key: keys.catalog_key,
        lock: CatalogLock::try_acquire(&cfg, "t")?,
    })
    .await?;
    let head = names_under(&prefix)
        .into_iter()
        .find(|name| name.ends_with("/heads/1"))
        .ok_or_else(|| anyhow!("missing head"))?;
    let triggered = Arc::new(AtomicBool::new(false));
    let used = triggered.clone();
    mock::shared().0.add_hook(move |request, state| {
        if request.method == "GET"
            && request.key.contains("/catalog-manifests/")
            && request.key.starts_with(&format!("{prefix}/"))
            && !used.swap(true, Ordering::SeqCst)
        {
            let reply = state.answer(request);
            state.objects.remove(&head);
            return Some(reply.into());
        }
        None
    });
    let result = Recovery::begin(&other, "t")?
        .recover(&target, explicit.then_some(1), move || {
            Ok(Zeroizing::new(phrase))
        })
        .await;
    assert!(triggered.load(Ordering::SeqCst));
    assert!(result.is_err());
    assert!(!other.join("t.db").exists());
    assert!(
        !std::fs::read_dir(&other)?.any(
            |entry| entry.is_ok_and(|entry| entry.file_name().as_bytes().starts_with(b".new-"))
        )
    );
    Ok(())
}

#[tokio::test]
async fn an_explicit_head_retired_during_recovery_is_not_installed() -> Result<()> {
    retired_head_during_recovery(true).await
}

#[tokio::test]
async fn a_default_head_retired_during_recovery_is_not_installed() -> Result<()> {
    retired_head_during_recovery(false).await
}

async fn final_head_check_failure(forbidden: bool) -> Result<()> {
    use crate::engine::recover::Recovery;
    use std::os::unix::ffi::OsStrExt;
    use zeroize::Zeroizing;

    let tmp = crate::engine::testing::TempRoot::new()?;
    let cfg = tmp.path().join("cfg");
    let src = tmp.path().join("src");
    let other = tmp.path().join("other");
    for path in [&cfg, &src, &other] {
        std::fs::create_dir_all(path)?;
    }
    std::fs::write(src.join("a"), b"catalog for a final empty listing")?;
    let prefix = prefix();
    let target = format!("s3://mock/bucket/{prefix}");
    let phrase = created(CreateBackupRequest {
        name: "t".to_string(),
        config_dir: cfg.clone(),
        directories: vec![src],
        files: Vec::new(),
        destinations: vec![target.clone()],
    })?
    .recovery_phrase;
    let keys = wkey::cached_keys(&cfg, "t")?;
    run(RunBackupRequest {
        name: "t".to_string(),
        config_dir: cfg,
        ignore_rules: IgnoreRules::backupignore_only(),
        dry_run: false,
        rehash: false,
        unchecked: crate::utils::stat::Unchecked::NONE,
        accept_unmounted: Vec::new(),
        temp_dir: None,
        progress: None,
        naming_key: keys.naming_key,
        catalog_key: keys.catalog_key,
        lock: CatalogLock::try_acquire(tmp.path().join("cfg").as_path(), "t")?,
    })
    .await?;
    let head = names_under(&prefix)
        .into_iter()
        .find(|name| name.ends_with("/heads/1"))
        .ok_or_else(|| anyhow!("missing head"))?;
    let gets = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let seen = gets.clone();
    mock::shared().0.add_hook(move |request, state| {
        if request.method == "GET"
            && request.key == head
            && seen.fetch_add(1, Ordering::SeqCst) == 1
        {
            if forbidden {
                return Some(mock::Reply::error(403, "AccessDenied").into());
            }
            let reply = state.answer(request);
            state.objects.remove(&head);
            return Some(reply.into());
        }
        None
    });
    let result = Recovery::begin(&other, "t")?
        .recover(&target, None, move || Ok(Zeroizing::new(phrase)))
        .await;
    assert_eq!(gets.load(Ordering::SeqCst), 2);
    let error = result
        .err()
        .ok_or_else(|| anyhow!("recovery installed the head"))?;
    if forbidden {
        assert!(format!("{error:#}").contains("could not be confirmed"));
        assert!(format!("{error:#}").contains("access denied"), "{error:#}");
    }
    assert!(!other.join("t.db").exists());
    assert!(!std::fs::read_dir(&other)?.any(|entry| {
        entry.is_ok_and(|entry| entry.file_name().as_bytes().starts_with(b".new-"))
    }));
    Ok(())
}

#[tokio::test]
async fn a_final_empty_listing_refuses_the_selected_head() -> Result<()> {
    final_head_check_failure(false).await
}

#[tokio::test]
async fn a_final_head_read_error_keeps_its_cause() -> Result<()> {
    final_head_check_failure(true).await
}

#[tokio::test]
async fn cancelling_recovery_removes_its_staged_catalog() -> Result<()> {
    use crate::engine::recover::Recovery;
    use std::os::unix::ffi::OsStrExt;
    use zeroize::Zeroizing;

    let tmp = crate::engine::testing::TempRoot::new()?;
    let cfg = tmp.path().join("cfg");
    let src = tmp.path().join("src");
    let other = tmp.path().join("other");
    for path in [&cfg, &src, &other] {
        std::fs::create_dir_all(path)?;
    }
    std::fs::write(src.join("a"), b"catalog for a cancelled recovery")?;
    let prefix = prefix();
    let target = format!("s3://mock/bucket/{prefix}");
    let phrase = created(CreateBackupRequest {
        name: "t".to_string(),
        config_dir: cfg.clone(),
        directories: vec![src],
        files: Vec::new(),
        destinations: vec![target.clone()],
    })?
    .recovery_phrase;
    let keys = wkey::cached_keys(&cfg, "t")?;
    run(RunBackupRequest {
        name: "t".to_string(),
        config_dir: cfg.clone(),
        ignore_rules: IgnoreRules::backupignore_only(),
        dry_run: false,
        rehash: false,
        unchecked: crate::utils::stat::Unchecked::NONE,
        accept_unmounted: Vec::new(),
        temp_dir: None,
        progress: None,
        naming_key: keys.naming_key,
        catalog_key: keys.catalog_key,
        lock: CatalogLock::try_acquire(&cfg, "t")?,
    })
    .await?;
    let head = names_under(&prefix)
        .into_iter()
        .find(|name| name.ends_with("/heads/1"))
        .ok_or_else(|| anyhow!("missing head"))?;
    let (sender, receiver) = tokio::sync::oneshot::channel();
    let signal = Arc::new(std::sync::Mutex::new(Some(sender)));
    let gets = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let used = gets.clone();
    mock::shared().0.add_hook(move |request, state| {
        if request.method == "GET"
            && request.key == head
            && used.fetch_add(1, Ordering::SeqCst) == 1
        {
            if let Some(sender) = signal.lock().ok()?.take() {
                let _ = sender.send(());
            }
            return Some(state.answer(request).into());
        }
        None
    });
    {
        let recovering = Recovery::begin(&other, "t")?
            .recover(&target, None, move || Ok(Zeroizing::new(phrase)));
        tokio::pin!(recovering);
        tokio::select! {
            biased;
            signaled = receiver => { signaled?; }
            finished = &mut recovering => {
                anyhow::bail!("recovery finished before cancellation: {finished:?}");
            }
        }
    }
    assert_eq!(gets.load(Ordering::SeqCst), 2);
    assert!(!other.join("t.db").exists());
    assert!(!std::fs::read_dir(&other)?.any(|entry| {
        entry.is_ok_and(|entry| entry.file_name().as_bytes().starts_with(b".new-"))
    }));
    Ok(())
}

#[tokio::test]
async fn a_failed_final_head_list_removes_recovery_staging() -> Result<()> {
    use crate::engine::recover::Recovery;
    use std::os::unix::ffi::OsStrExt;
    use zeroize::Zeroizing;

    let tmp = crate::engine::testing::TempRoot::new()?;
    let cfg = tmp.path().join("cfg");
    let src = tmp.path().join("src");
    let other = tmp.path().join("other");
    for path in [&cfg, &src, &other] {
        std::fs::create_dir_all(path)?;
    }
    std::fs::write(src.join("a"), b"catalog for the final check")?;
    let prefix = prefix();
    let target = format!("s3://mock/bucket/{prefix}");
    let phrase = created(CreateBackupRequest {
        name: "t".to_string(),
        config_dir: cfg.clone(),
        directories: vec![src],
        files: Vec::new(),
        destinations: vec![target.clone()],
    })?
    .recovery_phrase;
    let keys = wkey::cached_keys(&cfg, "t")?;
    run(RunBackupRequest {
        name: "t".to_string(),
        config_dir: cfg.clone(),
        ignore_rules: IgnoreRules::backupignore_only(),
        dry_run: false,
        rehash: false,
        unchecked: crate::utils::stat::Unchecked::NONE,
        accept_unmounted: Vec::new(),
        temp_dir: None,
        progress: None,
        naming_key: keys.naming_key,
        catalog_key: keys.catalog_key,
        lock: CatalogLock::try_acquire(&cfg, "t")?,
    })
    .await?;
    let listings = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let seen = listings.clone();
    mock::shared().0.add_hook(move |request, _| {
        if request.query.contains_key("list-type")
            && request
                .query
                .get("prefix")
                .is_some_and(|value| value.starts_with(&prefix) && value.ends_with("/heads/"))
            && seen.fetch_add(1, Ordering::SeqCst) == 1
        {
            return Some(mock::Reply::error(403, "AccessDenied").into());
        }
        None
    });
    let result = Recovery::begin(&other, "t")?
        .recover(&target, None, move || Ok(Zeroizing::new(phrase)))
        .await;
    assert!(result.is_err());
    assert!(listings.load(Ordering::SeqCst) >= 2);
    assert!(!other.join("t.db").exists());
    assert!(
        !std::fs::read_dir(&other)?.any(
            |entry| entry.is_ok_and(|entry| entry.file_name().as_bytes().starts_with(b".new-"))
        )
    );
    Ok(())
}

#[tokio::test]
async fn a_refused_fourth_recovery_advance_removes_staging() -> Result<()> {
    use crate::engine::recover::Recovery;
    use std::os::unix::ffi::OsStrExt;
    use zeroize::Zeroizing;

    let tmp = crate::engine::testing::TempRoot::new()?;
    let cfg = tmp.path().join("cfg");
    let src = tmp.path().join("src");
    let other = tmp.path().join("other");
    for path in [&cfg, &src, &other] {
        std::fs::create_dir_all(path)?;
    }
    std::fs::write(src.join("a"), b"five authenticated heads")?;
    let prefix = prefix();
    let target = format!("s3://mock/bucket/{prefix}");
    let phrase = created(CreateBackupRequest {
        name: "t".to_string(),
        config_dir: cfg.clone(),
        directories: vec![src],
        files: Vec::new(),
        destinations: vec![target.clone()],
    })?
    .recovery_phrase;
    for _ in 0..5 {
        let keys = wkey::cached_keys(&cfg, "t")?;
        run(RunBackupRequest {
            name: "t".to_string(),
            config_dir: cfg.clone(),
            ignore_rules: IgnoreRules::backupignore_only(),
            dry_run: false,
            rehash: false,
            unchecked: crate::utils::stat::Unchecked::NONE,
            accept_unmounted: Vec::new(),
            temp_dir: None,
            progress: None,
            naming_key: keys.naming_key,
            catalog_key: keys.catalog_key,
            lock: CatalogLock::try_acquire(&cfg, "t")?,
        })
        .await?;
    }
    let mock = &mock::shared().0;
    let hidden = {
        let mut state = mock.state();
        (2..=5)
            .map(|generation| {
                let suffix = format!("/heads/{generation}");
                let key = state
                    .objects
                    .keys()
                    .find(|key| key.starts_with(&prefix) && key.ends_with(&suffix))
                    .cloned()
                    .ok_or_else(|| anyhow!("missing head {generation}"))?;
                let bytes = state
                    .objects
                    .remove(&key)
                    .ok_or_else(|| anyhow!("missing bytes"))?;
                Ok((key, bytes))
            })
            .collect::<Result<Vec<_>>>()?
    };
    let hidden = Arc::new(std::sync::Mutex::new(hidden));
    let reveal = hidden.clone();
    mock.add_hook(move |request, state| {
        if !request.query.contains_key("list-type")
            || !request
                .query
                .get("prefix")
                .is_some_and(|value| value.starts_with(&prefix) && value.ends_with("/heads/"))
        {
            return None;
        }
        let reply = state.answer(request);
        if let Ok(mut hidden) = reveal.lock()
            && !hidden.is_empty()
        {
            let (key, bytes) = hidden.remove(0);
            state.objects.insert(key, bytes);
        }
        Some(reply.into())
    });
    let result = Recovery::begin(&other, "t")?
        .recover(&target, None, move || Ok(Zeroizing::new(phrase)))
        .await;
    assert!(result.is_err_and(|err| format!("{err:#}").contains("advanced too many")));
    assert!(!other.join("t.db").exists());
    assert!(
        !std::fs::read_dir(&other)?.any(
            |entry| entry.is_ok_and(|entry| entry.file_name().as_bytes().starts_with(b".new-"))
        )
    );
    Ok(())
}

fn record_s3_aliases(
    cfg: &std::path::Path,
    target: &str,
    mirror: &str,
    legacy: [&str; 2],
) -> Result<()> {
    let conn = rusqlite::Connection::open(cfg.join("t.db"))?;
    let ident: Vec<u8> = conn.query_row(
        "SELECT ident FROM Destinations WHERE target = ?1",
        [&target],
        |row| row.get(0),
    )?;
    let mut other = ident.clone();
    if let Some(first) = other.first_mut() {
        *first ^= 0xff;
    }
    conn.execute(
        "INSERT INTO Destinations (kind, target, ident) VALUES ('s3', ?1, ?2)",
        rusqlite::params![mirror, other],
    )?;
    for legacy in legacy {
        conn.execute(
            "INSERT INTO Destinations (kind, target) VALUES ('s3', ?1)",
            [legacy],
        )?;
    }
    Ok(())
}

fn check_page_reads(prefix: &str, before: usize) {
    let state = mock::shared().0.state();
    let requests = state
        .log
        .iter()
        .skip(before)
        .filter(|request| request.contains(prefix));
    let mut pieces = std::collections::HashSet::new();
    let mut manifests = 0;
    for request in requests {
        assert!(
            request.starts_with("GET ") || request.starts_with("HEAD "),
            "{request}"
        );
        if request.starts_with("GET ") && request.contains("/catalog-pieces/") {
            assert!(pieces.insert(request), "piece fetched twice: {request}");
        }
        if request.starts_with("GET ") && request.contains("/catalog-manifests/") {
            manifests += 1;
        }
    }
    assert_eq!(manifests, 1);
    assert_eq!(pieces.len(), 1);
}

/// A recovery reads again, before it puts the catalog in place, the markers
/// of the other S3 destinations that told it which of them to detach: one
/// that answered with the marker of the destination recovered from, and has
/// its own again, is not detached.
#[tokio::test]
async fn a_recovery_reads_the_other_markers_again() -> Result<()> {
    use crate::engine::recover::Recovery;
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };
    use zeroize::Zeroizing;

    let tmp = crate::engine::testing::TempRoot::new()?;
    let cfg = tmp.path().join("cfg");
    std::fs::create_dir_all(&cfg)?;
    std::fs::create_dir_all(tmp.path().join("src"))?;
    std::fs::write(tmp.path().join("src/a.txt"), b"a")?;
    let (from, second) = (prefix(), prefix());
    let target = format!("s3://mock/bucket/{from}");
    let phrase = created(CreateBackupRequest {
        name: "t".to_string(),
        config_dir: cfg.clone(),
        directories: vec![tmp.path().join("src")],
        files: Vec::new(),
        destinations: vec![target.clone(), format!("s3://mock/bucket/{second}")],
    })?
    .recovery_phrase;
    let keys = wkey::cached_keys(&cfg, "t")?;
    run(RunBackupRequest {
        name: "t".to_string(),
        config_dir: cfg.clone(),
        ignore_rules: IgnoreRules::backupignore_only(),
        dry_run: false,
        rehash: false,
        unchecked: crate::utils::stat::Unchecked::NONE,
        accept_unmounted: Vec::new(),
        temp_dir: None,
        progress: None,
        naming_key: keys.naming_key.clone(),
        catalog_key: keys.catalog_key.clone(),
        lock: CatalogLock::try_acquire(&cfg, "t")?,
    })
    .await?;
    std::fs::remove_dir_all(&cfg)?;
    let marker = |prefix: &str| {
        names_under(prefix)
            .into_iter()
            .find(|name| name.ends_with("/destination"))
            .ok_or_else(|| anyhow!("no marker under {prefix}"))
    };
    let (source, own) = (marker(&from)?, marker(&second)?);

    // The first look at the second destination's marker finds the one of
    // the destination recovered from; the next ones, its own.
    let looks = Arc::new(AtomicUsize::new(0));
    let seen = Arc::clone(&looks);
    let (swapped, kept) = (own.clone(), Arc::new(std::sync::Mutex::new(None)));
    mock::shared().0.add_hook(move |request, state| {
        if request.key != swapped {
            return None;
        }
        let mut kept = kept.lock().ok()?;
        match seen.fetch_add(1, Ordering::SeqCst) {
            0 => {
                let other = state.objects.get(&source)?.clone();
                *kept = state.objects.insert(swapped.clone(), other);
            }
            2 => {
                if let Some(bytes) = kept.take() {
                    state.objects.insert(swapped.clone(), bytes);
                }
            }
            _ => {}
        }
        None
    });

    let other = tmp.path().join("other");
    std::fs::create_dir_all(&other)?;
    let given = Zeroizing::new(phrase.clone());
    let Err(error) = Recovery::begin(&other, "t")?
        .recover(&target, None, move || Ok(given))
        .await
    else {
        return Err(anyhow!("a recovery took a marker that changed"));
    };
    assert!(
        format!("{error:#}").contains("changed while the backup was recovered"),
        "{error:#}"
    );
    assert!(looks.load(Ordering::SeqCst) >= 3);
    assert!(!other.join("t.db").exists());

    // Read again, the second destination is another place: it is kept.
    let given = Zeroizing::new(phrase);
    let recovered = Recovery::begin(&other, "t")?
        .recover(&target, None, move || Ok(given))
        .await?;
    assert_eq!(recovered.generation, 1);
    assert!(
        recovered.rebound.detached.is_empty(),
        "{:?}",
        recovered.rebound
    );
    Ok(())
}

/// Before a command writes at an S3 destination, the provider is proved to
/// refuse a second create again: one that no longer does (a recovered
/// destination, a moved bucket) fails, and nothing there is written over or
/// added.
#[tokio::test]
async fn a_destination_whose_provider_writes_over_is_not_written_to() -> Result<()> {
    let tmp = crate::engine::testing::TempRoot::new()?;
    let cfg = tmp.path().join("cfg");
    let src = tmp.path().join("src");
    std::fs::create_dir_all(&cfg)?;
    std::fs::create_dir_all(&src)?;
    std::fs::write(src.join("a.txt"), b"first")?;
    let prefix = prefix();
    let target = format!("s3://mock/bucket/{prefix}");
    created(CreateBackupRequest {
        name: "t".to_string(),
        config_dir: cfg.clone(),
        directories: vec![src.clone()],
        files: Vec::new(),
        destinations: vec![target.clone()],
    })?;
    let keys = wkey::cached_keys(&cfg, "t")?;
    let request = || -> Result<RunBackupRequest> {
        Ok(RunBackupRequest {
            name: "t".to_string(),
            config_dir: cfg.clone(),
            ignore_rules: IgnoreRules::backupignore_only(),
            dry_run: false,
            rehash: false,
            unchecked: crate::utils::stat::Unchecked::NONE,
            accept_unmounted: Vec::new(),
            temp_dir: None,
            progress: None,
            naming_key: keys.naming_key.clone(),
            catalog_key: keys.catalog_key.clone(),
            lock: CatalogLock::try_acquire(&cfg, "t")?,
        })
    };
    run(request()?).await?;

    // From now on the provider takes a create where an object is: what is
    // there goes before the write.
    let under = format!("{prefix}/");
    mock::shared().0.add_hook(move |request, state| {
        if request.key.starts_with(&under)
            && request.headers.get("if-none-match").map(String::as_str) == Some("*")
        {
            state.objects.remove(&request.key);
        }
        None
    });
    let objects = || -> std::collections::BTreeMap<String, Vec<u8>> {
        let state = mock::shared().0.state();
        state
            .objects
            .iter()
            .filter(|(name, _)| name.starts_with(&format!("{prefix}/")))
            .map(|(name, bytes)| (name.clone(), bytes.clone()))
            .collect()
    };
    let before = objects();
    std::fs::write(src.join("a.txt"), b"second")?;
    let shown = match run(request()?).await {
        Ok(result) => format!("{:?}", result.destinations),
        Err(err) => format!("{err:#}"),
    };
    assert!(shown.contains("wrote over"), "{shown}");
    assert_eq!(objects(), before);
    Ok(())
}

/// Restore every file of the selected version of `t` in `cfg` into `out`.
async fn restore_version(
    cfg: &std::path::Path,
    phrase: &str,
    out: &std::path::Path,
    version: Option<i64>,
) -> Result<()> {
    use crate::engine::restore::{RestoreOptions, restore, select};
    use bip39::{Language, Mnemonic};
    let selection = select(cfg, "t", None, version)?.ok_or_else(|| anyhow!("no version"))?;
    let mnemonic = Mnemonic::parse_in_normalized(Language::English, phrase)?;
    std::fs::create_dir_all(out)?;
    let report = restore(
        selection,
        &mnemonic,
        &RestoreOptions {
            temp_dir: None,
            into: out.to_path_buf(),
            overwrite: false,
            wider_modes: false,
        },
    )
    .await?;
    assert!(report.failed.is_empty(), "{:?}", report.failed);
    Ok(())
}

/// A `new` whose enrollment fails at a destination takes back the markers
/// it wrote at the others: they would be of no backup, as nobody has the
/// phrase of the one that was not made.
#[test]
fn a_new_that_fails_leaves_no_marker() -> Result<()> {
    let tmp = crate::engine::testing::TempRoot::new()?;
    let (ok, refused) = (prefix(), prefix());
    // Only for the requests under `refused`: the shared bucket serves the
    // other tests meanwhile.
    let denied = refused.clone();
    mock::shared().0.add_hook(move |request, _| {
        (request.method == "PUT" && request.key.contains(&denied))
            .then(|| mock::Answer::Reply(mock::Reply::error(403, "AccessDenied")))
    });
    let disk = tmp.path().join("disk");
    std::fs::create_dir_all(tmp.path().join("cfg"))?;
    let created = created(CreateBackupRequest {
        name: "t".to_string(),
        config_dir: tmp.path().join("cfg"),
        directories: vec![PathBuf::from("/data")],
        files: Vec::new(),
        destinations: vec![
            disk.to_string_lossy().into_owned(),
            format!("s3://mock/bucket/{ok}"),
            format!("s3://mirror/bucket/{refused}"),
        ],
    });
    let Err(err) = created else {
        return Err(anyhow!("a backup was made"));
    };
    assert!(
        format!("{err:#}").contains("Cannot add the destination"),
        "{err:#}"
    );
    assert_eq!(names_under(&ok), Vec::<String>::new());
    let markers: Vec<PathBuf> = std::fs::read_dir(&disk)?
        .map(|entry| Ok(entry?.path().join("destination")))
        .collect::<Result<_>>()?;
    assert!(
        !markers.is_empty() && markers.iter().all(|marker| !marker.exists()),
        "{markers:?}"
    );
    Ok(())
}

/// An S3 destination on record whose target does not parse (an earlier
/// release kept what it was given) cannot be placed: an S3 destination is
/// not added beside it, which could be in its way, and it is named by its
/// label.
#[test]
fn an_s3_destination_is_not_added_beside_one_that_cannot_be_placed() -> Result<()> {
    let tmp = crate::engine::testing::TempRoot::new()?;
    created(CreateBackupRequest {
        name: "t".to_string(),
        config_dir: tmp.path().to_path_buf(),
        directories: vec![PathBuf::from("/data")],
        files: Vec::new(),
        destinations: Vec::new(),
    })?;
    let legacy = "s3://mock/bucket?CANARY".to_string();
    SqliteCatalog::open(&tmp.path().join("t.db"))?.set_destinations(
        std::slice::from_ref(&legacy),
        &crate::db::sqlite::Idents::new(),
    )?;
    let added = format!("s3://mock/bucket/{}", prefix());
    let add = |removed: Vec<String>| {
        edit(EditBackupRequest {
            name: "t".to_string(),
            config_dir: tmp.path().to_path_buf(),
            add_directories: Vec::new(),
            add_files: Vec::new(),
            add_destinations: vec![added.clone()],
            remove_directories: Vec::new(),
            remove_files: Vec::new(),
            remove_destinations: removed,
            remove_destination_ids: Vec::new(),
            ask_phrase: None,
        })
    };
    let Err(err) = add(Vec::new()) else {
        return Err(anyhow!("an S3 destination was added"));
    };
    let shown = format!("{err:#}");
    assert!(shown.contains("--rm-id"), "{shown}");
    assert!(!shown.contains("CANARY"), "{shown}");

    // Given up in the same edit, it is in nobody's way.
    let edited = add(vec![legacy])?;
    assert_eq!(edited.destinations, vec![added.clone()]);
    Ok(())
}
