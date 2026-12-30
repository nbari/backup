//! A backup at an S3 destination, from `new` to `verify`, against the
//! bucket on loopback that the tests' s3m config names `mock`.
mod concurrent;
mod outage;
mod retention;

use crate::{
    db::sqlite::{CATALOG_FORMAT, SqliteCatalog},
    engine::{
        create::{CreateBackupRequest, created},
        edit::{EditBackupRequest, edit},
        lock::CatalogLock,
        run::{DestinationOutcome, IgnoreRules, RunBackupRequest, run},
        verify::verify,
        wkey,
    },
    storage::{ObjectKey, s3::mock},
};
use anyhow::{Result, anyhow};
use std::{
    path::PathBuf,
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
};

/// A prefix no other test writes under.
fn prefix() -> String {
    format!("t{:016x}", rand::random::<u64>())
}

#[tokio::test]
async fn disk_and_s3_report_the_same_confirmed_catalog_code() -> Result<()> {
    use crate::engine::{
        publish::paged_testing::{Event, with_hook},
        run::run_reported,
    };

    let tmp = crate::engine::testing::TempRoot::new()?;
    let cfg = tmp.path().join("cfg");
    let src = tmp.path().join("src");
    let disk = tmp.path().join("disk");
    let prefix = prefix();
    crate::engine::create::make_config_dir(&cfg)?;
    std::fs::create_dir(&src)?;
    std::fs::write(src.join("data"), b"one catalog at both destinations")?;
    created(CreateBackupRequest {
        retention: Vec::new(),
        name: "t".into(),
        config_dir: cfg.clone(),
        directories: vec![src],
        files: Vec::new(),
        destinations: vec![
            disk.to_string_lossy().into_owned(),
            format!("s3://mock/bucket/{prefix}"),
        ],
    })?;
    let request = run_request(&cfg)?;
    let remote_id = request
        .lock
        .read_catalog()?
        .destinations()?
        .into_iter()
        .find(|site| site.kind == crate::storage::DestinationKind::S3)
        .ok_or_else(|| anyhow!("missing S3 destination"))?
        .id;
    let report = run_without_s3_reads_after_ack(request, &prefix, remote_id).await?;
    let [local, remote] = report.destinations.as_slice() else {
        anyhow::bail!("expected a disk and an S3 destination");
    };
    let code = local
        .catalog_code
        .ok_or_else(|| anyhow!("disk has no code"))?;
    assert_eq!(remote.catalog_code, Some(code));
    let checked = verify(&cfg, "t", None, None).await?;
    assert_eq!(
        checked
            .heads
            .iter()
            .map(|head| head.catalog_code)
            .collect::<Vec<_>>(),
        [Some(code); 2]
    );

    check_repair_code(&cfg, &prefix, remote_id, code).await?;

    // Both heads reach storage before the run stops short of acknowledging them.
    let mut partial = None;
    let error = with_hook(
        |event| {
            anyhow::ensure!(
                !matches!(event, Event::Head(_)),
                "stopped before acknowledgment"
            );
            Ok(())
        },
        run_reported(
            run_request(&cfg)?,
            &mut Vec::new(),
            None,
            None,
            (true, false),
            &mut partial,
        ),
    )
    .await
    .err()
    .ok_or_else(|| anyhow!("publication did not stop"))?;
    assert!(format!("{error:#}").contains("stopped before acknowledgment"));
    let partial = partial.ok_or_else(|| anyhow!("missing run report"))?;
    assert_eq!(
        partial
            .destinations
            .iter()
            .map(|site| site.catalog_code)
            .collect::<Vec<_>>(),
        [None; 2]
    );
    let checked = verify(&cfg, "t", None, None).await?;
    assert_eq!(
        checked
            .heads
            .iter()
            .map(|head| head.catalog_code)
            .collect::<Vec<_>>(),
        [None; 2]
    );
    Ok(())
}

async fn check_repair_code(
    cfg: &std::path::Path,
    prefix: &str,
    remote_id: i64,
    code: crate::utils::catalog_code::CatalogCode,
) -> Result<()> {
    // With nothing new to publish, repair uses the head matched at admission.
    let before = mock::shared().0.state().log.len();
    let lock = CatalogLock::try_acquire(cfg, "t")?;
    let keys = wkey::cached_keys(cfg, "t")?;
    let repaired = verify(cfg, "t", Some(lock), Some(keys)).await?;
    assert_eq!(
        requests_under(prefix, before)
            .iter()
            .filter(|request| request.starts_with("GET ") && request.ends_with("/destination?"))
            .count(),
        1
    );
    assert_eq!(
        repaired
            .heads
            .iter()
            .find(|head| head.id == remote_id)
            .and_then(|head| head.catalog_code),
        Some(code)
    );
    Ok(())
}

/// The S3 report uses the acknowledgment even if there is no further read.
async fn run_without_s3_reads_after_ack(
    request: RunBackupRequest,
    prefix: &str,
    remote_id: i64,
) -> Result<crate::engine::run::RunBackupResult> {
    use crate::engine::publish::paged_testing::{Event, with_hook};

    let acknowledged = Arc::new(AtomicBool::new(false));
    let after_ack = Arc::new(AtomicUsize::new(0));
    mock::shared().0.add_hook({
        let acknowledged = acknowledged.clone();
        let after_ack = after_ack.clone();
        let prefix = format!("{prefix}/");
        move |request, _| {
            if acknowledged.load(Ordering::Relaxed)
                && (request.key.starts_with(&prefix)
                    || request
                        .query
                        .get("prefix")
                        .is_some_and(|key| key.starts_with(&prefix)))
            {
                after_ack.fetch_add(1, Ordering::Relaxed);
            }
            None
        }
    });
    let report = with_hook(
        {
            let acknowledged = acknowledged.clone();
            move |event| {
                if event == Event::Acknowledged(remote_id) {
                    acknowledged.store(true, Ordering::Relaxed);
                }
                Ok(())
            }
        },
        run(request),
    )
    .await?;
    assert!(acknowledged.swap(false, Ordering::Relaxed));
    assert_eq!(after_ack.load(Ordering::Relaxed), 0);
    Ok(report)
}

#[tokio::test]
async fn new_edit_run_and_repair_accept_ignored_but_not_unknown_completion() -> Result<()> {
    let tmp = crate::engine::testing::TempRoot::new()?;
    let cfg = tmp.path().join("cfg");
    let src = tmp.path().join("src");
    crate::engine::create::make_config_dir(&cfg)?;
    std::fs::create_dir(&src)?;
    std::fs::write(src.join("data"), b"kept by a conditional PUT")?;
    let first = prefix();
    let second = prefix();
    let refused = prefix();
    let unknown = Arc::new(AtomicBool::new(false));
    let targets = [first.clone(), second.clone(), refused.clone()].map(|p| format!("{p}/"));
    let (mock, _) = mock::shared();
    mock.add_hook({
        let unknown = unknown.clone();
        move |request, state| {
            let which = targets.iter().position(|p| request.key.starts_with(p))?;
            if request.method != "POST" || !request.query.contains_key("uploadId") {
                return None;
            }
            if which == 2 || unknown.load(Ordering::Relaxed) {
                return Some(mock::Reply::error(403, "AccessDenied").into());
            }
            let mut forwarded = request.clone();
            forwarded.headers.remove("if-none-match");
            Some(state.answer(&forwarded).into())
        }
    });
    let create = |name: &str, at: &str| {
        created(CreateBackupRequest {
            retention: Vec::new(),
            name: name.into(),
            config_dir: cfg.clone(),
            directories: vec![src.clone()],
            files: Vec::new(),
            destinations: vec![format!("s3://mock/bucket/{at}")],
        })
    };
    assert!(create("refused", &refused).is_err());
    assert!(!cfg.join("refused.db").exists());
    assert_eq!(names_under(&refused), Vec::<String>::new());
    create("t", &first)?;
    let add = |at: &str| {
        edit(EditBackupRequest {
            retention: Vec::new(),
            name: "t".into(),
            config_dir: cfg.clone(),
            add_directories: Vec::new(),
            add_files: Vec::new(),
            add_destinations: vec![format!("s3://mock/bucket/{at}")],
            remove_directories: Vec::new(),
            remove_files: Vec::new(),
            remove_destinations: Vec::new(),
            remove_destination_ids: Vec::new(),
            size_limits: Vec::new(),
            version_edits: Vec::new(),
            ask_phrase: None,
        })
    };
    assert!(add(&refused).is_err());
    assert_eq!(names_under(&refused), Vec::<String>::new());
    add(&second)?;
    let checked = || {
        Ok::<_, anyhow::Error>((
            CatalogLock::try_acquire(&cfg, "t")?,
            wkey::cached_keys(&cfg, "t")?,
        ))
    };
    let backed_up = run(run_request(&cfg)?).await?;
    assert_eq!(backed_up.destinations.len(), 2);
    assert!(backed_up.destinations.iter().all(|at| at.sealed));
    let (lock, keys) = checked()?;
    let repaired = verify(&cfg, "t", Some(lock), Some(keys)).await?;
    assert!(repaired.troubles.is_empty(), "{:?}", repaired.troubles);

    let before = [names_under(&first), names_under(&second)];
    unknown.store(true, Ordering::Relaxed);
    let backed_up = run(run_request(&cfg)?).await?;
    assert_eq!(backed_up.destinations.len(), 2);
    assert!(backed_up.destinations.iter().all(|at| {
        !at.sealed
            && matches!(&at.outcome, DestinationOutcome::Failed(error) if
            error.contains("probe of the create condition"))
    }));
    let (lock, keys) = checked()?;
    let refused = verify(&cfg, "t", Some(lock), Some(keys)).await?;
    assert_eq!(refused.republished, Vec::<String>::new());
    assert_eq!(
        refused
            .troubles
            .iter()
            .filter(|err| err.contains("probe of the create condition"))
            .count(),
        2
    );
    assert_eq!([names_under(&first), names_under(&second)], before);
    Ok(())
}

fn hold_manifest(mock: &mock::Mock, prefix: &str) -> Arc<AtomicBool> {
    let stopped = Arc::new(AtomicBool::new(true));
    mock.add_hook({
        let under = format!("{prefix}/");
        let stopped = stopped.clone();
        move |request, state| {
            if !request.key.starts_with(&under) {
                return None;
            }
            if request.method == "POST" && request.query.contains_key("uploadId") {
                let mut forwarded = request.clone();
                forwarded.headers.remove("if-none-match");
                return Some(state.answer(&forwarded).into());
            }
            if request.method == "PUT" && request.key.contains("/catalog-manifests/") {
                if stopped.load(Ordering::Relaxed) {
                    return Some(mock::Reply::error(403, "AccessDenied").into());
                }
                if request
                    .headers
                    .get("if-none-match")
                    .is_none_or(|value| value != "*")
                {
                    return Some(mock::Reply::error(400, "InvalidRequest").into());
                }
            }
            None
        }
    });
    stopped
}

#[tokio::test]
async fn a_pending_manifest_at_an_ignoring_provider_resumes_by_conditional_put() -> Result<()> {
    use crate::{
        engine::{destination, publish, write::Recorder},
        storage::{
            Namespace, Store,
            s3::{S3Store, target::S3Target},
            spool::Scratch,
        },
    };
    let tmp = crate::engine::testing::TempRoot::new()?;
    let cfg = tmp.path().join("cfg");
    let src = tmp.path().join("src");
    crate::engine::create::make_config_dir(&cfg)?;
    std::fs::create_dir(&src)?;
    std::fs::write(src.join("data"), b"stored before the publication stopped")?;
    let prefix = prefix();
    let target = format!("s3://mock/bucket/{prefix}");
    let (mock, config) = mock::shared();
    let stopped = hold_manifest(mock, &prefix);
    created(CreateBackupRequest {
        retention: Vec::new(),
        name: "t".into(),
        config_dir: cfg.clone(),
        directories: vec![src],
        files: Vec::new(),
        destinations: vec![target.clone()],
    })?;
    let initial = run(run_request(&cfg)?).await?;
    assert!(matches!(initial.destinations.as_slice(), [at] if !at.sealed));
    stopped.store(false, Ordering::Relaxed);

    let lock = Arc::new(CatalogLock::try_acquire(&cfg, "t")?);
    let catalog = SqliteCatalog::open(&cfg.join("t.db"))?;
    let public = catalog.public_key()?;
    let dest = catalog
        .destinations()?
        .into_iter()
        .next()
        .ok_or_else(|| anyhow!("no destination"))?;
    let pending = catalog.pending_paged_publications()?;
    let [pending] = pending.as_slice() else {
        return Err(anyhow!("expected one pending publication"));
    };
    let blob = pending.publication.manifest;
    assert!(
        blob.len > 128,
        "test must force the long-object upload choice"
    );
    let s3 = S3Store::open(&S3Target::parse(&target)?, &Namespace::of(&public), config)?
        .test_part_size(128)?;
    let manifest = s3.name(&ObjectKey::CatalogManifest(blob));
    let key = wkey::cached_keys(&cfg, "t")?.catalog_key;
    let pinned = destination::admit(&catalog, &dest, &Store::S3(s3), &key).await?;
    let recorder = Recorder::new(catalog.clone(), lock);
    let publisher = publish::Publisher {
        recorder: &recorder,
        config_dir: &cfg,
        name: "t",
        key: &key,
        public_key: public,
        scratch: &Scratch::new(&cfg),
    };
    let start = mock.state().log.len();
    let trouble = publish::resume(
        &publisher,
        &[publish::Outlet {
            dest_id: dest.id,
            name: &target,
            store: &pinned.store,
            ident: dest.ident.ok_or_else(|| anyhow!("no marker"))?,
            seen: pinned.seen,
        }],
    )
    .await?;
    assert_eq!(trouble, Vec::new());
    assert!(
        catalog.pending_paged_publications()?.is_empty(),
        "manifest not acknowledged"
    );
    let state = mock.state();
    let archival_completions = state
        .log
        .iter()
        .skip(start)
        .filter(|entry| entry.ends_with("?uploadId") && entry.contains(&format!("POST {prefix}/")))
        .count();
    assert_eq!(archival_completions, 0);
    assert!(
        state
            .log
            .iter()
            .skip(start)
            .any(|entry| entry == &format!("PUT {manifest}?"))
    );
    Ok(())
}

#[tokio::test]
async fn run_and_repair_leave_archival_delete_intents_alone() -> Result<()> {
    let tmp = crate::engine::testing::TempRoot::new()?;
    let cfg = tmp.path().join("cfg");
    let src = tmp.path().join("src");
    crate::engine::create::make_config_dir(&cfg)?;
    std::fs::create_dir(&src)?;
    let prefix = prefix();
    let target = format!("s3://mock/bucket/{prefix}");
    created(CreateBackupRequest {
        retention: Vec::new(),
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
        label: None,
        name: "t".into(),
        config_dir: cfg.clone(),
        ignore_rules: IgnoreRules::backupignore_only(),
        dry_run: false,
        rehash: false,
        unchecked: crate::utils::stat::Unchecked::NONE,
        accept_unmounted: Vec::new(),
        carry_unmounted: None,
        allow_absent: false,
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

/// Take the objects under `prefix` whose names `pick` chooses out of the
/// mock bucket, to [`put_back`] once looked at without them.
fn take_objects(prefix: &str, pick: impl Fn(&str) -> bool) -> Vec<(String, Vec<u8>)> {
    names_under(prefix)
        .into_iter()
        .filter(|name| pick(name))
        .filter_map(|name| {
            let object = mock::shared().0.state().objects.remove(&name)?;
            Some((name, object))
        })
        .collect()
}

/// Put the objects [`take_objects`] took back in the mock bucket.
fn put_back(objects: Vec<(String, Vec<u8>)>) {
    for (name, object) in objects {
        mock::shared().0.state().objects.insert(name, object);
    }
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
    crate::engine::create::make_config_dir(&cfg)?;
    std::fs::create_dir_all(&src)?;
    std::fs::write(src.join("a.txt"), b"hello world")?;
    let prefix = prefix();
    let target = format!("s3://mock/bucket/{prefix}");

    let phrase = created(CreateBackupRequest {
        retention: Vec::new(),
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
            label: None,
            name: "t".to_string(),
            config_dir: cfg.clone(),
            ignore_rules: IgnoreRules::backupignore_only(),
            dry_run: false,
            rehash: false,
            unchecked: crate::utils::stat::Unchecked::NONE,
            accept_unmounted: Vec::new(),
            carry_unmounted: None,
            allow_absent: false,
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
        retention: Vec::new(),
        name: "t".to_string(),
        config_dir: tmp.path().to_path_buf(),
        directories: vec![PathBuf::from("/data")],
        files: Vec::new(),
        destinations: vec![target.clone()],
    })?;
    let before = mock::shared().0.state().log.len();
    let add = |value: String| {
        edit(EditBackupRequest {
            retention: Vec::new(),
            name: "t".to_string(),
            config_dir: tmp.path().to_path_buf(),
            add_directories: Vec::new(),
            add_files: Vec::new(),
            add_destinations: vec![value],
            remove_directories: Vec::new(),
            remove_files: Vec::new(),
            remove_destinations: Vec::new(),
            remove_destination_ids: Vec::new(),
            size_limits: Vec::new(),
            version_edits: Vec::new(),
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
    crate::engine::create::make_config_dir(&cfg)?;
    std::fs::create_dir_all(&src)?;
    std::fs::write(src.join("a.txt"), b"kept in a bucket")?;
    let prefix = prefix();
    let target = format!("s3://mock/bucket/{prefix}");
    let phrase = created(CreateBackupRequest {
        retention: Vec::new(),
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
            label: None,
            name: "t".to_string(),
            config_dir: cfg.clone(),
            ignore_rules: IgnoreRules::backupignore_only(),
            dry_run: false,
            rehash: false,
            unchecked: crate::utils::stat::Unchecked::NONE,
            accept_unmounted: Vec::new(),
            carry_unmounted: None,
            allow_absent: false,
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
    crate::engine::create::make_config_dir(&other)?;
    let given = Zeroizing::new(phrase.clone());
    let deny_metadata = refuse_head_metadata(&prefix);
    let recovered = Recovery::begin(&other, "t")?
        .recover(
            &format!("{target}/"),
            None,
            move || Ok(given),
            crate::engine::recover::CONFIRMED,
        )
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
    explicit_recovery_reads_its_head_at_each_check(tmp.path(), &target, &phrase, &prefix).await?;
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

/// At S3, where a backup's namespace is no directory, the first look of a
/// recovery tells the phrase of another backup (nothing under its namespace)
/// apart from objects of this backup without their marker, and neither with
/// advice for an installed backup.
#[tokio::test]
async fn a_recovery_at_s3_tells_another_phrase_from_a_missing_marker() -> Result<()> {
    use crate::engine::recover::Recovery;
    use zeroize::Zeroizing;
    let tmp = crate::engine::testing::TempRoot::new()?;
    let (cfg, src) = (tmp.path().join("cfg"), tmp.path().join("src"));
    crate::engine::create::make_config_dir(&cfg)?;
    std::fs::create_dir_all(&src)?;
    std::fs::write(src.join("a.txt"), b"kept in a bucket")?;
    let prefix = prefix();
    let target = format!("s3://mock/bucket/{prefix}");
    let phrase = created(CreateBackupRequest {
        retention: Vec::new(),
        name: "t".to_string(),
        config_dir: cfg.clone(),
        directories: vec![src],
        files: Vec::new(),
        destinations: vec![target.clone()],
    })?
    .recovery_phrase;
    let keys = wkey::cached_keys(&cfg, "t")?;
    run(RunBackupRequest {
        label: None,
        name: "t".to_string(),
        config_dir: cfg.clone(),
        ignore_rules: IgnoreRules::backupignore_only(),
        dry_run: false,
        rehash: false,
        unchecked: crate::utils::stat::Unchecked::NONE,
        accept_unmounted: Vec::new(),
        carry_unmounted: None,
        allow_absent: false,
        temp_dir: None,
        progress: None,
        naming_key: keys.naming_key,
        catalog_key: keys.catalog_key,
        lock: CatalogLock::try_acquire(&cfg, "t")?,
    })
    .await?;

    let other = tmp.path().join("other");
    crate::engine::create::make_config_dir(&other)?;
    let recover = |phrase: String| {
        let other = other.clone();
        let target = target.clone();
        async move {
            let Err(err) = Recovery::begin(&other, "t")?
                .recover(
                    &target,
                    None,
                    move || Ok(Zeroizing::new(phrase)),
                    crate::engine::recover::CONFIRMED,
                )
                .await
            else {
                anyhow::bail!("recovered");
            };
            let told = format!("{err:#}");
            assert!(!told.contains("backup edit"), "{told}");
            anyhow::Ok(told)
        }
    };
    let another =
        bip39::Mnemonic::generate_in(bip39::Language::English, bip39::WordCount::Words12)?;
    let told = recover(another.to_string()).await?;
    assert!(
        told.starts_with(&format!(
            "Neither a destination marker nor a catalog head of the backup of this recovery \
             phrase is at {target} (other objects were not looked for)"
        )),
        "{told}"
    );

    let kept = take_objects(&prefix, |name| name.ends_with("/destination"));
    anyhow::ensure!(kept.len() == 1, "missing marker");
    let told = recover(phrase.clone()).await;
    put_back(kept);
    let told = told?;
    assert!(
        told.contains(
            "no destination marker of the backup of this recovery phrase is there, but the name \
             of a catalog head is listed (generation "
        ) && told.contains("; that object was not read or checked)"),
        "{told}"
    );
    assert!(
        !told.contains("No backup of this recovery phrase"),
        "{told}"
    );

    // The marker and every head gone, the packs and catalog objects left:
    // what was looked at is told, and nothing is said of the rest.
    let kept = take_objects(&prefix, |name| {
        name.ends_with("/destination") || name.contains("/heads/")
    });
    assert!(kept.len() >= 2 && names_under(&prefix).len() > 1);
    let told = recover(phrase.clone()).await;
    put_back(kept);
    let told = told?;
    assert!(
        told.contains("Neither a destination marker nor a catalog head")
            && told.contains("(other objects were not looked for)")
            && !told.contains("No backup of this recovery phrase"),
        "{told}"
    );
    Ok(())
}

async fn explicit_recovery_reads_its_head_at_each_check(
    root: &std::path::Path,
    target: &str,
    phrase: &str,
    prefix: &str,
) -> Result<()> {
    use crate::engine::recover::Recovery;
    use zeroize::Zeroizing;

    let explicit_dir = root.join("explicit");
    crate::engine::create::make_config_dir(&explicit_dir)?;
    let before = mock::shared().0.state().log.len();
    Recovery::begin(&explicit_dir, "t")?
        .recover(
            target,
            Some(1),
            || Ok(Zeroizing::new(phrase.to_string())),
            crate::engine::recover::CONFIRMED,
        )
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
    // Once when it is selected, once in the final check of what was staged,
    // and once more before the catalog is installed, after the answer.
    assert_eq!(reads, 3);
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
    // The head is read when it is selected, checked twice once the catalog
    // is staged, and twice again once the recovery is confirmed.
    assert!(
        reads.len() == 5
            && reads
                .iter()
                .all(|read| read.starts_with("GET ") && read.ends_with(&key)),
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
    crate::engine::create::make_config_dir(&cfg)?;
    crate::engine::create::make_config_dir(&other)?;
    std::fs::create_dir_all(&src)?;
    std::fs::write(src.join("a"), b"head that is retired during assembly")?;
    let prefix = prefix();
    let target = format!("s3://mock/bucket/{prefix}");
    let phrase = created(CreateBackupRequest {
        retention: Vec::new(),
        name: "t".to_string(),
        config_dir: cfg.clone(),
        directories: vec![src],
        files: Vec::new(),
        destinations: vec![target.clone()],
    })?
    .recovery_phrase;
    let keys = wkey::cached_keys(&cfg, "t")?;
    run(RunBackupRequest {
        label: None,
        name: "t".to_string(),
        config_dir: cfg.clone(),
        ignore_rules: IgnoreRules::backupignore_only(),
        dry_run: false,
        rehash: false,
        unchecked: crate::utils::stat::Unchecked::NONE,
        accept_unmounted: Vec::new(),
        carry_unmounted: None,
        allow_absent: false,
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
        .recover(
            &target,
            explicit.then_some(1),
            move || Ok(Zeroizing::new(phrase)),
            crate::engine::recover::CONFIRMED,
        )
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
    crate::engine::create::make_config_dir(&cfg)?;
    crate::engine::create::make_config_dir(&other)?;
    std::fs::create_dir_all(&src)?;
    std::fs::write(src.join("a"), b"catalog for a final empty listing")?;
    let prefix = prefix();
    let target = format!("s3://mock/bucket/{prefix}");
    let phrase = created(CreateBackupRequest {
        retention: Vec::new(),
        name: "t".to_string(),
        config_dir: cfg.clone(),
        directories: vec![src],
        files: Vec::new(),
        destinations: vec![target.clone()],
    })?
    .recovery_phrase;
    let keys = wkey::cached_keys(&cfg, "t")?;
    run(RunBackupRequest {
        label: None,
        name: "t".to_string(),
        config_dir: cfg,
        ignore_rules: IgnoreRules::backupignore_only(),
        dry_run: false,
        rehash: false,
        unchecked: crate::utils::stat::Unchecked::NONE,
        accept_unmounted: Vec::new(),
        carry_unmounted: None,
        allow_absent: false,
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
        .recover(
            &target,
            None,
            move || Ok(Zeroizing::new(phrase)),
            crate::engine::recover::CONFIRMED,
        )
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
    crate::engine::create::make_config_dir(&cfg)?;
    crate::engine::create::make_config_dir(&other)?;
    std::fs::create_dir_all(&src)?;
    std::fs::write(src.join("a"), b"catalog for a cancelled recovery")?;
    let prefix = prefix();
    let target = format!("s3://mock/bucket/{prefix}");
    let phrase = created(CreateBackupRequest {
        retention: Vec::new(),
        name: "t".to_string(),
        config_dir: cfg.clone(),
        directories: vec![src],
        files: Vec::new(),
        destinations: vec![target.clone()],
    })?
    .recovery_phrase;
    let keys = wkey::cached_keys(&cfg, "t")?;
    run(RunBackupRequest {
        label: None,
        name: "t".to_string(),
        config_dir: cfg.clone(),
        ignore_rules: IgnoreRules::backupignore_only(),
        dry_run: false,
        rehash: false,
        unchecked: crate::utils::stat::Unchecked::NONE,
        accept_unmounted: Vec::new(),
        carry_unmounted: None,
        allow_absent: false,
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
        let recovering = Recovery::begin(&other, "t")?.recover(
            &target,
            None,
            move || Ok(Zeroizing::new(phrase)),
            crate::engine::recover::CONFIRMED,
        );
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
    crate::engine::create::make_config_dir(&cfg)?;
    crate::engine::create::make_config_dir(&other)?;
    std::fs::create_dir_all(&src)?;
    std::fs::write(src.join("a"), b"catalog for the final check")?;
    let prefix = prefix();
    let target = format!("s3://mock/bucket/{prefix}");
    let phrase = created(CreateBackupRequest {
        retention: Vec::new(),
        name: "t".to_string(),
        config_dir: cfg.clone(),
        directories: vec![src],
        files: Vec::new(),
        destinations: vec![target.clone()],
    })?
    .recovery_phrase;
    let keys = wkey::cached_keys(&cfg, "t")?;
    run(RunBackupRequest {
        label: None,
        name: "t".to_string(),
        config_dir: cfg.clone(),
        ignore_rules: IgnoreRules::backupignore_only(),
        dry_run: false,
        rehash: false,
        unchecked: crate::utils::stat::Unchecked::NONE,
        accept_unmounted: Vec::new(),
        carry_unmounted: None,
        allow_absent: false,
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
        .recover(
            &target,
            None,
            move || Ok(Zeroizing::new(phrase)),
            crate::engine::recover::CONFIRMED,
        )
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
    crate::engine::create::make_config_dir(&cfg)?;
    crate::engine::create::make_config_dir(&other)?;
    std::fs::create_dir_all(&src)?;
    std::fs::write(src.join("a"), b"five authenticated heads")?;
    let prefix = prefix();
    let target = format!("s3://mock/bucket/{prefix}");
    let phrase = created(CreateBackupRequest {
        retention: Vec::new(),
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
            label: None,
            name: "t".to_string(),
            config_dir: cfg.clone(),
            ignore_rules: IgnoreRules::backupignore_only(),
            dry_run: false,
            rehash: false,
            unchecked: crate::utils::stat::Unchecked::NONE,
            accept_unmounted: Vec::new(),
            carry_unmounted: None,
            allow_absent: false,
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
        .recover(
            &target,
            None,
            move || Ok(Zeroizing::new(phrase)),
            crate::engine::recover::CONFIRMED,
        )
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
    use crate::engine::recover::{CONFIRMED, Recovery};
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };
    use zeroize::Zeroizing;

    let tmp = crate::engine::testing::TempRoot::new()?;
    let cfg = tmp.path().join("cfg");
    crate::engine::create::make_config_dir(&cfg)?;
    std::fs::create_dir_all(tmp.path().join("src"))?;
    std::fs::write(tmp.path().join("src/a.txt"), b"a")?;
    let (from, second) = (prefix(), prefix());
    let target = format!("s3://mock/bucket/{from}");
    let phrase = created(CreateBackupRequest {
        retention: Vec::new(),
        name: "t".to_string(),
        config_dir: cfg.clone(),
        directories: vec![tmp.path().join("src")],
        files: Vec::new(),
        destinations: vec![target.clone(), format!("s3://mock/bucket/{second}")],
    })?
    .recovery_phrase;
    let keys = wkey::cached_keys(&cfg, "t")?;
    run(RunBackupRequest {
        label: None,
        name: "t".to_string(),
        config_dir: cfg.clone(),
        ignore_rules: IgnoreRules::backupignore_only(),
        dry_run: false,
        rehash: false,
        unchecked: crate::utils::stat::Unchecked::NONE,
        accept_unmounted: Vec::new(),
        carry_unmounted: None,
        allow_absent: false,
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
    crate::engine::create::make_config_dir(&other)?;
    let given = Zeroizing::new(phrase.clone());
    let Err(error) = Recovery::begin(&other, "t")?
        .recover(&target, None, move || Ok(given), CONFIRMED)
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
        .recover(&target, None, move || Ok(given), CONFIRMED)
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
    crate::engine::create::make_config_dir(&cfg)?;
    std::fs::create_dir_all(&src)?;
    std::fs::write(src.join("a.txt"), b"first")?;
    let prefix = prefix();
    let target = format!("s3://mock/bucket/{prefix}");
    created(CreateBackupRequest {
        retention: Vec::new(),
        name: "t".to_string(),
        config_dir: cfg.clone(),
        directories: vec![src.clone()],
        files: Vec::new(),
        destinations: vec![target.clone()],
    })?;
    let keys = wkey::cached_keys(&cfg, "t")?;
    let request = || -> Result<RunBackupRequest> {
        Ok(RunBackupRequest {
            label: None,
            name: "t".to_string(),
            config_dir: cfg.clone(),
            ignore_rules: IgnoreRules::backupignore_only(),
            dry_run: false,
            rehash: false,
            unchecked: crate::utils::stat::Unchecked::NONE,
            accept_unmounted: Vec::new(),
            carry_unmounted: None,
            allow_absent: false,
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

/// A `new` whose enrollment fails at a destination takes back the marker it
/// wrote at a disk, but never one at a bucket: no DELETE is sent there (it
/// could leave a delete marker), and the marker that is left is reported.
#[test]
fn a_new_that_fails_keeps_the_marker_at_a_bucket_and_reports_it() -> Result<()> {
    let tmp = crate::engine::testing::TempRoot::new()?;
    let (ok, refused) = (prefix(), prefix());
    // Only for the requests under `refused`: the shared bucket serves the
    // other tests meanwhile.
    let denied = refused.clone();
    let deletes = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let kept = std::sync::Arc::clone(&deletes);
    let watched = ok.clone();
    mock::shared().0.add_hook(move |request, _| {
        if request.method == "DELETE"
            && request.key.contains(&watched)
            && request.key.ends_with("/destination")
        {
            kept.lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(request.key.clone());
        }
        (request.method == "PUT" && request.key.contains(&denied))
            .then(|| mock::Answer::Reply(mock::Reply::error(403, "AccessDenied")))
    });
    let disk = tmp.path().join("disk");
    crate::engine::create::make_config_dir(&tmp.path().join("cfg"))?;
    let created = created(CreateBackupRequest {
        retention: Vec::new(),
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
    let marker = names_under(&ok)
        .into_iter()
        .find(|key| key.ends_with("/destination"))
        .ok_or_else(|| anyhow!("no marker left"))?;
    assert!(
        format!("{err:#}").contains(&format!("the marker written at s3://mock/bucket/{ok}"))
            && format!("{err:#}").contains(&marker),
        "{err:#}"
    );
    assert_eq!(names_under(&ok).len(), 1, "{:?}", names_under(&ok));
    assert!(
        names_under(&ok)
            .first()
            .is_some_and(|name| name.ends_with("/destination"))
    );
    assert!(
        deletes
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .is_empty()
    );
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
        retention: Vec::new(),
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
            retention: Vec::new(),
            name: "t".to_string(),
            config_dir: tmp.path().to_path_buf(),
            add_directories: Vec::new(),
            add_files: Vec::new(),
            add_destinations: vec![added.clone()],
            remove_directories: Vec::new(),
            remove_files: Vec::new(),
            remove_destinations: removed,
            remove_destination_ids: Vec::new(),
            size_limits: Vec::new(),
            version_edits: Vec::new(),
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

/// Names of objects in the bucket.
type Names = std::collections::BTreeSet<String>;

/// A run of the backup `t` in `cfg`, with the lock taken for it.
fn run_request(cfg: &std::path::Path) -> Result<RunBackupRequest> {
    let keys = wkey::cached_keys(cfg, "t")?;
    Ok(RunBackupRequest {
        label: None,
        name: "t".to_string(),
        config_dir: cfg.to_path_buf(),
        ignore_rules: IgnoreRules::backupignore_only(),
        dry_run: false,
        rehash: false,
        unchecked: crate::utils::stat::Unchecked::NONE,
        accept_unmounted: Vec::new(),
        carry_unmounted: None,
        allow_absent: false,
        temp_dir: None,
        progress: None,
        naming_key: keys.naming_key,
        catalog_key: keys.catalog_key,
        lock: CatalogLock::try_acquire(cfg, "t")?,
    })
}

/// `len` bytes that do not compress, the same for the same `seed`.
fn incompressible(seed: &[u8], len: usize) -> Vec<u8> {
    let mut bytes = vec![0; len];
    blake3::Hasher::new()
        .update(seed)
        .finalize_xof()
        .fill(&mut bytes);
    bytes
}

/// The pack objects in the bucket under `prefix`.
fn packs_under(prefix: &str) -> Names {
    names_under(prefix)
        .into_iter()
        .filter(|name| name.contains("/packs/"))
        .collect()
}

/// The requests in the bucket's log from `from` on that name an object
/// under `prefix`.
fn requests_under(prefix: &str, from: usize) -> Vec<String> {
    mock::shared()
        .0
        .state()
        .log
        .iter()
        .skip(from)
        .filter(|request| request.contains(&format!(" {prefix}/")))
        .cloned()
        .collect()
}

/// Takes out of the shared bucket, when it is dropped, what a test left
/// under its prefix: its objects and its uploads in parts. The bucket keeps
/// them in memory for the whole test run, and a test that fails would
/// otherwise leave them to the tests after it.
struct Forget(String);

impl Drop for Forget {
    fn drop(&mut self) {
        let under = format!("{}/", self.0);
        let mut state = mock::shared().0.state();
        state.objects.retain(|name, _| !name.starts_with(&under));
        state
            .uploads
            .retain(|_, upload| !upload.key.starts_with(&under));
    }
}

/// Whether the logged `request` is for one of the objects `names`.
fn names_any(request: &str, names: &Names) -> bool {
    request
        .split_once(' ')
        .and_then(|(_, rest)| rest.split_once('?'))
        .is_some_and(|(name, _)| names.contains(name))
}

/// Where a run at an S3 destination is stopped, before it records its
/// version. Its one scan worker seals three packs, one after the other.
#[derive(Clone, Copy, Debug)]
enum Interruption {
    /// Before the put of the second pack: the first is put and on record,
    /// the second is proposed and not put.
    BeforeSecondPut,
    /// Between the put of the second pack and the commit that records it:
    /// the first is put and on record, the second is put and not on record.
    BeforeSecondRecord,
}

/// What the run that went on from a stopped one did at the bucket.
struct Resumed {
    /// The pack objects in the bucket when it started.
    landed: Names,
    /// Those of them whose copy was on record.
    recorded: Names,
    /// Its requests for objects under the backup's prefix, in order.
    requests: Vec<String>,
    /// The objects it read a range of, rather than whole.
    ranged: Names,
}

impl Resumed {
    /// The requests that would write at the name of a pack that was in the
    /// bucket already: a put, the start of an upload in parts, a part or a
    /// completion.
    fn writes_to_landed(&self) -> Vec<&String> {
        self.requests
            .iter()
            .filter(|request| request.starts_with("PUT ") || request.starts_with("POST "))
            .filter(|request| names_any(request, &self.landed))
            .collect()
    }

    /// The requests for a pack whose copy was on record.
    fn sent_to_recorded(&self) -> Vec<&String> {
        self.requests
            .iter()
            .filter(|request| names_any(request, &self.recorded))
            .collect()
    }
}

/// Stop the first run of `t` in `cfg` as `interruption` says, and check
/// what it left: no version, one pack copy on record and one write that is
/// not. Gives the pack objects in the bucket under `prefix`, and those of
/// them whose copy is on record.
async fn stop_first_run(
    cfg: &std::path::Path,
    prefix: &str,
    interruption: Interruption,
) -> Result<(Names, Names)> {
    use crate::engine::run::pack_testing::{HOOKS, Hooks};
    use std::sync::atomic::AtomicUsize;

    let raw = rusqlite::Connection::open(cfg.join("t.db"))?;
    let puts = Arc::new(AtomicUsize::new(0));
    let hooks = Hooks {
        scan_workers: Some(1),
        before_write: matches!(interruption, Interruption::BeforeSecondPut).then(|| {
            Arc::new(move |_, _| {
                anyhow::ensure!(
                    puts.fetch_add(1, Ordering::SeqCst) == 0,
                    "stopped before the second put"
                );
                Ok(())
            }) as _
        }),
        ..Hooks::default()
    };
    if matches!(interruption, Interruption::BeforeSecondRecord) {
        raw.execute_batch(
            "CREATE TRIGGER stop_record BEFORE INSERT ON PackCopies
             WHEN (SELECT count(*) FROM PackCopies) >= 1
             BEGIN SELECT RAISE(ABORT, 'stopped before the second record'); END;",
        )?;
    }
    let stopped = HOOKS.scope(hooks, run(run_request(cfg)?)).await;
    let Err(err) = stopped else {
        return Err(anyhow!("the run was not stopped ({interruption:?})"));
    };
    assert!(
        format!("{err:#}").contains("stopped before the second"),
        "{err:#}"
    );
    raw.execute_batch("DROP TRIGGER IF EXISTS stop_record")?;
    let count = |table: &str| -> Result<i64> {
        Ok(
            raw.query_row(&format!("SELECT count(*) FROM {table}"), [], |row| {
                row.get(0)
            })?,
        )
    };
    assert_eq!(
        SqliteCatalog::open_to_read(&cfg.join("t.db"))?.latest_version()?,
        None
    );
    assert_eq!((count("PackCopies")?, count("WriteIntents")?), (1, 1));
    let landed = packs_under(prefix);
    let expected = match interruption {
        Interruption::BeforeSecondPut => 1,
        Interruption::BeforeSecondRecord => 2,
    };
    assert_eq!(landed.len(), expected, "{landed:?}");
    let recorded: Names = raw
        .prepare("SELECT p.hash FROM Packs AS p JOIN PackCopies USING (pack_id)")?
        .query_map([], |row| row.get::<_, Vec<u8>>(0))?
        .map(|hash| Ok(hex::encode(hash?)))
        .collect::<Result<Vec<String>>>()?
        .into_iter()
        .filter_map(|hash| landed.iter().find(|name| name.ends_with(&hash)).cloned())
        .collect();
    assert_eq!(recorded.len(), 1, "{landed:?}");
    Ok((landed, recorded))
}

/// Check that each pack object under `prefix` that is not in `landed` was
/// put once in `requests` and nothing else was sent for it, that there are
/// `stored_now` of them, and that the packs in the bucket hold the `files`
/// bytes of the files once, with the framing of their chunks: what had
/// landed was not sealed again under other names.
fn check_fresh_packs(
    prefix: &str,
    landed: &Names,
    requests: &[String],
    stored_now: usize,
    files: usize,
) {
    let packs = packs_under(prefix);
    let fresh: Vec<&String> = packs.difference(landed).collect();
    assert!(
        stored_now > 0 && stored_now == fresh.len(),
        "{stored_now} {fresh:?}"
    );
    for name in &fresh {
        let sent: Vec<&String> = requests
            .iter()
            .filter(|request| request.contains(&format!(" {name}?")))
            .collect();
        assert!(
            matches!(sent.as_slice(), [put] if **put == format!("PUT {name}?")),
            "{sent:?}"
        );
    }
    let stored: usize = {
        let state = mock::shared().0.state();
        packs
            .iter()
            .filter_map(|name| state.objects.get(name).map(Vec::len))
            .sum()
    };
    assert!(
        (files..files + (1 << 20)).contains(&stored),
        "{stored} bytes of packs for {files} bytes of files"
    );
}

/// A backup kept at an S3 destination alone, whose first run is stopped as
/// `interruption` says; the next run goes on from there. Checks what holds
/// whatever is sent again: the stopped run left no version and what it said
/// at the bucket; the run that goes on puts each pack that had not landed
/// once, completes its version, holds and seals it at the bucket, `verify`
/// that reads every byte finds nothing wrong, and the files restore from
/// the bucket byte for byte.
async fn stop_and_go_on(interruption: Interruption) -> Result<Resumed> {
    use crate::engine::verify::{Depth, verify_to};

    let tmp = crate::engine::testing::TempRoot::new()?;
    let cfg = tmp.path().join("cfg");
    let src = tmp.path().join("src");
    crate::engine::create::make_config_dir(&cfg)?;
    std::fs::create_dir_all(&src)?;
    // A pack is sealed by the chunk that takes it past 32 MiB, and a chunk
    // is at most 4 MiB: two packs hold less than 73 MiB whatever the cuts
    // (they follow the backup's own key), so this is three packs every time.
    let large = incompressible(b"three packs", 74 << 20);
    std::fs::write(src.join("large.bin"), &large)?;
    std::fs::write(src.join("a.txt"), b"a short file")?;
    let prefix = prefix();
    let _forget = Forget(prefix.clone());
    let target = format!("s3://mock/bucket/{prefix}");
    let phrase = created(CreateBackupRequest {
        retention: Vec::new(),
        name: "t".to_string(),
        config_dir: cfg.clone(),
        directories: vec![src.clone()],
        files: Vec::new(),
        destinations: vec![target],
    })?
    .recovery_phrase;
    let (landed, recorded) = stop_first_run(&cfg, &prefix, interruption).await?;

    // The log names a request's query, not its headers: whether a read was
    // of a range is noted here. The hook answers nothing.
    let read_in_ranges = Arc::new(Mutex::new(Names::new()));
    let noted = Arc::clone(&read_in_ranges);
    let under = format!("{prefix}/");
    mock::shared().0.add_hook(move |request, _| {
        if request.key.starts_with(&under) && request.headers.contains_key("range") {
            noted
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .insert(request.key.clone());
        }
        None
    });
    let from = mock::shared().0.state().log.len();
    let result = run(run_request(&cfg)?).await?;
    let requests = requests_under(&prefix, from);
    let ranged = read_in_ranges
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone();
    let [report] = result.destinations.as_slice() else {
        return Err(anyhow!("{:?}", result.destinations));
    };
    assert!(report.held && report.sealed, "{report:?}");
    assert_eq!(report.outcome, DestinationOutcome::Supplied);
    assert!(result.warnings.is_empty(), "{:?}", result.warnings);
    assert_eq!(
        SqliteCatalog::open_to_read(&cfg.join("t.db"))?.latest_version()?,
        Some(result.version)
    );
    // Every write the stopped run left is settled: counted, or given up.
    let intents: i64 = rusqlite::Connection::open(cfg.join("t.db"))?.query_row(
        "SELECT count(*) FROM WriteIntents",
        [],
        |row| row.get(0),
    )?;
    assert_eq!(intents, 0);
    check_fresh_packs(&prefix, &landed, &requests, report.stored, large.len());

    let checked = verify_to(&cfg, "t", None, None, Depth::Bytes, None).await?;
    assert!(checked.troubles.is_empty(), "{:?}", checked.troubles);
    assert_eq!((checked.missing, checked.damaged), (0, 0));
    let out = tmp.path().join("out");
    restore_version(&cfg, &phrase, &out, None).await?;
    let restored = out.join(src.strip_prefix("/")?);
    assert!(std::fs::read(restored.join("large.bin"))? == large);
    assert_eq!(std::fs::read(restored.join("a.txt"))?, b"a short file");
    Ok(Resumed {
        landed,
        recorded,
        requests,
        ranged,
    })
}

/// A run at an S3 destination that was stopped after a pack was put and
/// recorded, before its version, is gone on with by the next run, which
/// sends nothing to the name of that pack: no put, no upload in parts, not
/// even a read (the copy is on record). The pack that was proposed and not
/// put is given up and its chunks go in fresh packs, each put once.
#[tokio::test]
async fn a_run_stopped_at_s3_sends_no_recorded_pack_again() -> Result<()> {
    let resumed = Box::pin(stop_and_go_on(Interruption::BeforeSecondPut)).await?;
    assert_eq!(resumed.landed, resumed.recorded);
    assert_eq!(resumed.sent_to_recorded(), Vec::<&String>::new());
    Ok(())
}

/// A run at an S3 destination that was stopped between the put of a pack
/// and the commit that records it is gone on with by the next run: the
/// version is completed, held and sealed there, the pack that was put
/// earlier and on record gets no request at all, and the bytes of the pack
/// that was put and not recorded are not sealed again under another name.
/// That pack is reconciled without a write to its name: no put, upload in
/// parts or completion is sent for any pack that was in the bucket. The one
/// read of the unrecorded pack, whole, is what confirms it.
#[tokio::test]
async fn a_run_stopped_at_s3_between_put_and_record_sends_no_landed_pack_again() -> Result<()> {
    let resumed = Box::pin(stop_and_go_on(Interruption::BeforeSecondRecord)).await?;
    assert_eq!(resumed.sent_to_recorded(), Vec::<&String>::new());
    assert_eq!(
        resumed.writes_to_landed(),
        Vec::<&String>::new(),
        "{:?}",
        resumed.requests
    );
    let unrecorded: Names = resumed
        .landed
        .difference(&resumed.recorded)
        .cloned()
        .collect();
    let names: Vec<&String> = unrecorded.iter().collect();
    let [name] = names.as_slice() else {
        return Err(anyhow!("{unrecorded:?}"));
    };
    let sent: Vec<&String> = resumed
        .requests
        .iter()
        .filter(|request| names_any(request, &unrecorded))
        .collect();
    assert_eq!(sent, [&format!("GET {name}?")], "{:?}", resumed.requests);
    assert!(!resumed.ranged.contains(*name), "{:?}", resumed.ranged);
    Ok(())
}

/// The names of the pack objects below the directory `root` of a disk.
fn disk_packs(root: &std::path::Path) -> Result<Names> {
    let namespace = crate::engine::testing::namespace_dir(root)?;
    Ok(crate::engine::testing::tree(&namespace.join("packs"))?
        .into_keys()
        .filter_map(|path| Some(path.file_name()?.to_str()?.to_owned()))
        .collect())
}

/// For each destination of `t` in `cfg`, whether `version` is held and
/// sealed there.
fn seals(cfg: &std::path::Path, version: i64) -> Result<Vec<(bool, bool)>> {
    Ok(SqliteCatalog::open_to_read(&cfg.join("t.db"))?
        .version_seals(version)?
        .into_iter()
        .map(|seal| (seal.held_at.is_some(), seal.sealed))
        .collect())
}

/// Add `target` to the destinations of `t` in `cfg` as the command line
/// does.
fn add_destination(cfg: &std::path::Path, target: &str) -> Result<()> {
    use crate::cli::{
        actions::{self, Action},
        globals::GlobalArgs,
    };
    actions::edit::handle(
        Action::Edit {
            retention: Vec::new(),
            name: "t".to_string(),
            add_directories: Vec::new(),
            add_files: Vec::new(),
            add_destinations: vec![target.to_owned()],
            remove_directories: Vec::new(),
            remove_files: Vec::new(),
            remove_destinations: Vec::new(),
            remove_destination_ids: Vec::new(),
            size_limits: Vec::new(),
            version_edits: Vec::new(),
            add_recipient: None,
            remove_recipient: None,
        },
        &GlobalArgs::new(cfg, true),
    )
}

/// Check that the pack objects under `prefix`, `stored` of them, are the
/// pack copies on record at the S3 destination of `t` in `cfg`, none of
/// them under the name of a pack on the disk `disk`.
fn check_bucket_against_record(
    cfg: &std::path::Path,
    prefix: &str,
    disk: &std::path::Path,
    stored: usize,
) -> Result<()> {
    let in_bucket = packs_under(prefix);
    assert!(stored > 0 && stored == in_bucket.len(), "{in_bucket:?}");
    let on_record: Names = rusqlite::Connection::open(cfg.join("t.db"))?
        .prepare(
            "SELECT p.hash FROM Packs AS p JOIN PackCopies AS c USING (pack_id)
             JOIN Destinations AS d USING (dest_id)
             WHERE d.kind = 's3' AND c.state IN ('uploaded', 'verified')",
        )?
        .query_map([], |row| row.get::<_, Vec<u8>>(0))?
        .map(|hash| Ok(hex::encode(hash?)))
        .collect::<Result<_>>()?;
    let names: Names = in_bucket
        .iter()
        .filter_map(|name| name.rsplit('/').next().map(str::to_owned))
        .collect();
    assert_eq!(names, on_record);
    assert!(names.is_disjoint(&disk_packs(disk)?));
    Ok(())
}

#[tokio::test]
async fn s3_marker_errors_respect_a_supplied_reference() -> Result<()> {
    use crate::{
        engine::{catalog_pages::testing, recover::Recovery},
        utils::{crypto::backup_keys, recipient::Reference},
    };
    use zeroize::Zeroizing;

    let home = crate::engine::testing::temp_config()?;
    let keys = backup_keys(&bip39::Mnemonic::parse_in_normalized(
        bip39::Language::English,
        testing::FOUNDING_PHRASE,
    )?)?;
    let reference = Reference::of(&keys).to_string();
    let missing = format!("s3://mock/bucket/{}", prefix());
    let blocked = prefix();
    let unreadable = format!("s3://mock/bucket/{blocked}");
    let object_prefix = format!("{blocked}/");
    mock::shared().0.add_hook(move |request, _| {
        (request.key.starts_with(&object_prefix) && request.key.ends_with("/destination"))
            .then(|| mock::Reply::error(403, "AccessDenied").into())
    });

    for (target, message) in [
        (
            &missing,
            format!("No backup of this reference is at {missing}"),
        ),
        (
            &unreadable,
            format!("{unreadable}: the marker of the destination"),
        ),
    ] {
        let result = Recovery::begin(home.path(), "t")?
            .recover_recipient(
                target,
                &reference,
                None,
                || Ok(Zeroizing::new(testing::OTHER_PHRASE.to_owned())),
                crate::engine::recover::CONFIRMED,
            )
            .await;
        let err = result.err().ok_or_else(|| anyhow!("unexpected recovery"))?;
        let told = format!("{err:#}");
        assert!(told.starts_with(&message), "{told}");
        assert!(!told.contains("this recovery phrase"), "{told}");
        assert!(!told.contains("--reference"), "{told}");
        assert!(!home.path().join("t.db").exists());
    }
    Ok(())
}

/// A recipient added to a backup kept at an S3 destination recovers it from
/// the bucket alone, with their own phrase and the reference, and restores
/// its file.
#[tokio::test]
async fn a_recipient_added_to_a_backup_in_a_bucket_recovers_it() -> Result<()> {
    use crate::engine::{recipients, recover::Recovery};
    use zeroize::Zeroizing;

    const OTHER: &str =
        "legal winner thank year wave sausage worth useful legal winner thank yellow";
    let tmp = crate::engine::testing::TempRoot::new()?;
    let cfg = tmp.path().join("cfg");
    let src = tmp.path().join("src");
    crate::engine::create::make_config_dir(&cfg)?;
    std::fs::create_dir_all(&src)?;
    std::fs::write(src.join("a.txt"), b"kept in a bucket")?;
    let prefix = prefix();
    let target = format!("s3://mock/bucket/{prefix}");
    let phrase = created(CreateBackupRequest {
        retention: Vec::new(),
        name: "t".to_string(),
        config_dir: cfg.clone(),
        directories: vec![src.clone()],
        files: Vec::new(),
        destinations: vec![target.clone()],
    })?
    .recovery_phrase;
    let keys = wkey::cached_keys(&cfg, "t")?;
    let request = || -> Result<RunBackupRequest> {
        Ok(RunBackupRequest {
            label: None,
            name: "t".to_string(),
            config_dir: cfg.clone(),
            ignore_rules: IgnoreRules::backupignore_only(),
            dry_run: false,
            rehash: false,
            unchecked: crate::utils::stat::Unchecked::NONE,
            accept_unmounted: Vec::new(),
            carry_unmounted: None,
            allow_absent: false,
            temp_dir: None,
            progress: None,
            naming_key: keys.naming_key.clone(),
            catalog_key: keys.catalog_key.clone(),
            lock: CatalogLock::try_acquire(&cfg, "t")?,
        })
    };
    run(request()?).await?;

    let their_key = crate::utils::crypto::content_keypair(&bip39::Mnemonic::parse_in_normalized(
        bip39::Language::English,
        OTHER,
    )?)?;
    let added = recipients::add(
        (&cfg, "t"),
        &crate::utils::recipient::recipient_string(&their_key.1),
        Box::new({
            let phrase = phrase.clone();
            move || Ok(Zeroizing::new(phrase))
        }),
        &|_| {},
    )?;
    run(request()?).await?;
    std::fs::remove_dir_all(&cfg)?;

    let other = tmp.path().join("other");
    crate::engine::create::make_config_dir(&other)?;
    let recovered = Recovery::begin(&other, "t")?
        .recover_recipient(
            &target,
            &added.reference,
            None,
            || Ok(Zeroizing::new(OTHER.to_string())),
            crate::engine::recover::CONFIRMED,
        )
        .await?;
    assert_eq!(recovered.at, target);
    let out = tmp.path().join("out");
    restore_version(&other, OTHER, &out, None).await?;
    let relative = src.strip_prefix("/").unwrap_or(&src);
    assert_eq!(
        std::fs::read(out.join(relative).join("a.txt"))?,
        b"kept in a bucket"
    );
    Ok(())
}

/// Recover `t` from `target` alone, with `phrase`, into a configuration
/// directory below `root`; check that it is recovered at `version` and restore
/// that version below `root`, which is given.
async fn recover_and_restore(
    root: &std::path::Path,
    target: &str,
    phrase: &str,
    version: i64,
) -> Result<PathBuf> {
    use crate::engine::recover::Recovery;
    use zeroize::Zeroizing;

    let other = root.join("other");
    crate::engine::create::make_config_dir(&other)?;
    let given = Zeroizing::new(phrase.to_owned());
    let recovered = Recovery::begin(&other, "t")?
        .recover(
            target,
            None,
            move || Ok(given),
            crate::engine::recover::CONFIRMED,
        )
        .await?;
    assert_eq!(recovered.at, target);
    assert_eq!(i64::try_from(recovered.version)?, version);
    let out = root.join("out");
    restore_version(&other, phrase, &out, None).await?;
    Ok(out)
}

/// An S3 destination that `edit` adds to a backup kept on a disk is supplied
/// by the next run from the disk: the source is not read again, every pack
/// copy on record there is an object in the bucket, under a fresh name, and
/// what is backed up now is held and sealed there. As at a disk added later,
/// what goes there is what the packs of the files backed up now hold for
/// a content on record, and a version is held there when all of it is:
/// the run's own and the one before it; the first too, as its file that is
/// gone shares a pack with a file backed up now; not the second, whose
/// older content of the changed file is in a pack of its own. With the
/// configuration directory and the disk gone, the backup is recovered from
/// the bucket alone and its latest version restores.
#[tokio::test]
async fn an_s3_destination_added_later_is_backfilled_from_the_disk() -> Result<()> {
    use crate::engine::run::pack_testing::{HOOKS, Hooks};
    use std::sync::atomic::AtomicUsize;

    let tmp = crate::engine::testing::TempRoot::new()?;
    let cfg = tmp.path().join("cfg");
    let src = tmp.path().join("src");
    let disk = tmp.path().join("disk");
    crate::engine::create::make_config_dir(&cfg)?;
    std::fs::create_dir_all(&src)?;
    // In the first pack, with the files that stay.
    std::fs::write(
        src.join("gone.txt"),
        incompressible(b"only in version 1", 64 << 10),
    )?;
    std::fs::write(src.join("stable.txt"), b"unchanged in every version")?;
    std::fs::write(src.join("changed.txt"), b"one")?;
    let phrase = created(CreateBackupRequest {
        retention: Vec::new(),
        name: "t".to_string(),
        config_dir: cfg.clone(),
        directories: vec![src.clone()],
        files: Vec::new(),
        destinations: vec![
            disk.to_str()
                .ok_or_else(|| anyhow!("disk path"))?
                .to_owned(),
        ],
    })?
    .recovery_phrase;
    let v1 = run(run_request(&cfg)?).await?.version;
    std::fs::remove_file(src.join("gone.txt"))?;
    std::fs::write(src.join("changed.txt"), b"two!")?;
    let v2 = run(run_request(&cfg)?).await?.version;
    std::fs::write(src.join("changed.txt"), b"three")?;
    // Past the racy margin, the next run's look at each file is one the run
    // after it trusts. Setting the times back would not do: the change time
    // counts too, a change of the times sets it to now, and only the system
    // can set it back.
    tokio::time::sleep(crate::utils::stat::RACY_MARGIN + std::time::Duration::from_millis(50))
        .await;
    let v3 = run(run_request(&cfg)?).await?.version;

    let prefix = prefix();
    let _forget = Forget(prefix.clone());
    let target = format!("s3://mock/bucket/{prefix}");
    add_destination(&cfg, &target)?;
    assert_eq!(seals(&cfg, v3)?, [(true, true), (false, false)]);
    assert!(packs_under(&prefix).is_empty());

    let opened = Arc::new(AtomicUsize::new(0));
    let reads = Arc::new(AtomicUsize::new(0));
    let seen = opened.clone();
    let hooks = Hooks {
        source_opened: Some(Arc::new(move |_| {
            seen.fetch_add(1, Ordering::SeqCst);
            Ok(())
        })),
        read_attempts: Some(reads.clone()),
        ..Hooks::default()
    };
    let v4 = HOOKS.scope(hooks, run(run_request(&cfg)?)).await?;
    assert_eq!(v4.read_files, 0);
    assert_eq!(opened.load(Ordering::SeqCst), 0);
    assert!(reads.load(Ordering::SeqCst) > 0);
    let [at_disk, at_s3] = v4.destinations.as_slice() else {
        return Err(anyhow!("{:?}", v4.destinations));
    };
    assert_eq!(
        (at_disk.stored, at_disk.held, at_disk.sealed),
        (0, true, true)
    );
    assert!(at_s3.held && at_s3.sealed, "{at_s3:?}");
    check_bucket_against_record(&cfg, &prefix, &disk, at_s3.stored)?;
    for (version, expected) in [
        (v1, [(true, true), (true, true)]),
        (v2, [(true, true), (false, false)]),
        (v3, [(true, true), (true, true)]),
        (v4.version, [(true, true), (true, true)]),
    ] {
        assert_eq!(seals(&cfg, version)?, expected, "version {version}");
    }

    std::fs::remove_dir_all(&cfg)?;
    std::fs::remove_dir_all(&disk)?;
    let restored = recover_and_restore(tmp.path(), &target, &phrase, v4.version)
        .await?
        .join(src.strip_prefix("/")?);
    assert_eq!(
        std::fs::read(restored.join("stable.txt"))?,
        b"unchanged in every version"
    );
    assert_eq!(std::fs::read(restored.join("changed.txt"))?, b"three");
    assert!(!restored.join("gone.txt").exists());
    Ok(())
}

/// A recovery from a disk reads the newest head of the S3 destination on
/// record as a witness, by its target, without writing there: the same
/// catalog is told as such, and a newer one there refuses a recovery of the
/// latest catalog of the disk.
#[tokio::test]
async fn an_s3_destination_witnesses_a_recovery_from_a_disk() -> Result<()> {
    use crate::engine::recover::{Recovery, Selection, Trusted, Witnessed};
    use std::sync::Mutex;
    use zeroize::Zeroizing;

    let tmp = crate::engine::testing::TempRoot::new()?;
    let (cfg, src, disk) = (
        tmp.path().join("cfg"),
        tmp.path().join("src"),
        tmp.path().join("disk"),
    );
    crate::engine::create::make_config_dir(&cfg)?;
    std::fs::create_dir_all(&src)?;
    std::fs::write(src.join("a"), b"witnessed")?;
    let prefix = prefix();
    let target = format!("s3://mock/bucket/{prefix}");
    let phrase = created(CreateBackupRequest {
        retention: Vec::new(),
        name: "t".to_string(),
        config_dir: cfg.clone(),
        directories: vec![src.clone()],
        files: Vec::new(),
        destinations: vec![disk.to_string_lossy().into_owned(), target.clone()],
    })?
    .recovery_phrase;
    let keys = wkey::cached_keys(&cfg, "t")?;
    let run_once = || -> Result<_> {
        Ok(run(RunBackupRequest {
            label: None,
            name: "t".to_string(),
            config_dir: cfg.clone(),
            ignore_rules: IgnoreRules::backupignore_only(),
            dry_run: false,
            rehash: false,
            unchecked: crate::utils::stat::Unchecked::NONE,
            accept_unmounted: Vec::new(),
            carry_unmounted: None,
            allow_absent: false,
            temp_dir: None,
            progress: None,
            naming_key: keys.naming_key.clone(),
            catalog_key: keys.catalog_key.clone(),
            lock: CatalogLock::try_acquire(&cfg, "t")?,
        }))
    };
    run_once()?.await?;
    let recover = |host: &str, seen: Arc<Mutex<Option<Trusted>>>| -> Result<_> {
        let other = tmp.path().join(host);
        crate::engine::create::make_config_dir(&other)?;
        let phrase = Zeroizing::new(phrase.clone());
        let from = disk.to_string_lossy().into_owned();
        Ok(async move {
            Recovery::begin(&other, "t")?
                .recover(
                    &from,
                    Selection::default(),
                    move || Ok(phrase),
                    |trusted| {
                        *seen.lock().map_err(|_| anyhow!("poisoned"))? = Some(trusted.clone());
                        Ok(true)
                    },
                )
                .await
        })
    };

    let seen = Arc::new(Mutex::new(None));
    let before = names_under(&prefix);
    recover("first-host", seen.clone())?.await?;
    let witnesses = seen
        .lock()
        .map_err(|_| anyhow!("poisoned"))?
        .clone()
        .ok_or_else(|| anyhow!("nothing shown"))?
        .witnesses;
    assert_eq!(witnesses.len(), 1, "{witnesses:?}");
    assert!(
        witnesses
            .iter()
            .all(|witness| witness.name == target && witness.seen == Witnessed::Same),
        "{witnesses:?}"
    );
    assert_eq!(names_under(&prefix), before);

    // The disk is away while the backup runs again: the bucket alone gets
    // generation 2.
    let away = tmp.path().join("away");
    std::fs::rename(&disk, &away)?;
    std::fs::write(src.join("a"), b"witnessed again")?;
    run_once()?.await?;
    std::fs::rename(&away, &disk)?;
    let Err(err) = recover("second-host", Arc::new(Mutex::new(None)))?.await else {
        return Err(anyhow!("an older catalog was installed beside a newer one"));
    };
    let told = format!("{err:#}");
    assert!(
        told.contains(&format!("{target} holds generation 2 of the catalog")),
        "{told}"
    );
    assert!(!tmp.path().join("second-host").join("t.db").exists());
    Ok(())
}

/// After the answer, the bindings and markers are looked at before the
/// selected head, which is looked at last: a newer head that is published
/// at the S3 destination recovered from while its marker is read again is
/// seen, and nothing is installed.
#[tokio::test]
async fn a_head_published_during_the_marker_read_after_the_answer_is_seen() -> Result<()> {
    use crate::engine::recover::Recovery;
    let tmp = crate::engine::testing::TempRoot::new()?;
    let (cfg, src, out) = (
        tmp.path().join("cfg"),
        tmp.path().join("src"),
        tmp.path().join("out"),
    );
    crate::engine::create::make_config_dir(&cfg)?;
    crate::engine::create::make_config_dir(&out)?;
    std::fs::create_dir(&src)?;
    let prefix = prefix();
    let target = format!("s3://mock/bucket/{prefix}");
    let phrase = created(CreateBackupRequest {
        retention: Vec::new(),
        name: "t".to_string(),
        config_dir: cfg.clone(),
        directories: vec![src.clone()],
        files: Vec::new(),
        destinations: vec![target.clone()],
    })?
    .recovery_phrase;
    let keys = wkey::cached_keys(&cfg, "t")?;
    for payload in [b"one", b"two"] {
        std::fs::write(src.join("a"), payload)?;
        run(RunBackupRequest {
            label: None,
            name: "t".to_string(),
            config_dir: cfg.clone(),
            ignore_rules: IgnoreRules::backupignore_only(),
            dry_run: false,
            rehash: false,
            unchecked: crate::utils::stat::Unchecked::NONE,
            accept_unmounted: Vec::new(),
            carry_unmounted: None,
            allow_absent: false,
            temp_dir: None,
            progress: None,
            naming_key: keys.naming_key.clone(),
            catalog_key: keys.catalog_key.clone(),
            lock: CatalogLock::try_acquire(&cfg, "t")?,
        })
        .await?;
    }
    // Head 2 is taken away, to come back during the first marker read after
    // the answer.
    let head = names_under(&prefix)
        .into_iter()
        .find(|name| name.ends_with("/heads/2"))
        .ok_or_else(|| anyhow!("no second head"))?;
    let bytes = mock::shared()
        .0
        .state()
        .objects
        .remove(&head)
        .ok_or_else(|| anyhow!("no bytes of the second head"))?;
    let armed = Arc::new(AtomicBool::new(false));
    let arm = armed.clone();
    let marker_prefix = format!("{prefix}/");
    mock::shared().0.add_hook(move |request, state| {
        if request.key.starts_with(&marker_prefix)
            && request.key.ends_with("/destination")
            && request.method == "GET"
            && armed.swap(false, Ordering::Relaxed)
        {
            state.objects.insert(head.clone(), bytes.clone());
        }
        None
    });
    let result = Recovery::begin(&out, "t")?
        .recover(
            &target,
            None,
            || Ok(zeroize::Zeroizing::new(phrase)),
            |trusted| {
                assert_eq!(trusted.generation, 1);
                arm.store(true, Ordering::Relaxed);
                Ok(true)
            },
        )
        .await;
    assert!(
        !arm.load(Ordering::Relaxed),
        "the marker was not read again"
    );
    let Err(err) = result else {
        return Err(anyhow!("a catalog was installed past a newer head"));
    };
    let told = format!("{err:#}");
    assert!(told.starts_with("Nothing was installed"), "{told}");
    assert!(
        told.contains("changed while the recovery waited for its answer"),
        "{told}"
    );
    assert!(!out.join("t.db").exists());
    Ok(())
}

/// A recovery reads the source's marker whole, with no other request: a
/// store that answers a read of the marker and refuses a HEAD of it is
/// recovered from. The marker is read when the
/// destination is selected, in the look once the catalog is staged, and in
/// the look after the answer.
#[tokio::test]
async fn a_recovery_reads_the_source_marker_without_a_head_request() -> Result<()> {
    use crate::engine::recover::Recovery;
    use zeroize::Zeroizing;

    let tmp = crate::engine::testing::TempRoot::new()?;
    let cfg = tmp.path().join("cfg");
    let src = tmp.path().join("src");
    crate::engine::create::make_config_dir(&cfg)?;
    std::fs::create_dir(&src)?;
    std::fs::write(src.join("a"), b"one")?;
    let prefix = prefix();
    let target = format!("s3://mock/bucket/{prefix}");
    let phrase = created(CreateBackupRequest {
        retention: Vec::new(),
        name: "t".into(),
        config_dir: cfg.clone(),
        directories: vec![src],
        files: Vec::new(),
        destinations: vec![target.clone()],
    })?
    .recovery_phrase;
    let keys = wkey::cached_keys(&cfg, "t")?;
    run(RunBackupRequest {
        label: None,
        name: "t".into(),
        config_dir: cfg.clone(),
        ignore_rules: IgnoreRules::backupignore_only(),
        dry_run: false,
        rehash: false,
        unchecked: crate::utils::stat::Unchecked::NONE,
        accept_unmounted: Vec::new(),
        carry_unmounted: None,
        allow_absent: false,
        temp_dir: None,
        progress: None,
        naming_key: keys.naming_key.clone(),
        catalog_key: keys.catalog_key.clone(),
        lock: CatalogLock::try_acquire(&cfg, "t")?,
    })
    .await?;
    let marker = names_under(&prefix)
        .into_iter()
        .find(|name| name.ends_with("/destination"))
        .ok_or_else(|| anyhow!("no marker under {prefix}"))?;
    let refusing = Arc::new(AtomicBool::new(true));
    let (deny, key) = (Arc::clone(&refusing), marker.clone());
    mock::shared().0.add_hook(move |request, _| {
        (deny.load(Ordering::Relaxed) && request.method == "HEAD" && request.key == key)
            .then(|| mock::Answer::Reply(mock::Reply::error(403, "AccessDenied")))
    });

    let other = tmp.path().join("other");
    crate::engine::create::make_config_dir(&other)?;
    let before = mock::shared().0.state().log.len();
    let recovered = Recovery::begin(&other, "t")?
        .recover(
            &target,
            None,
            move || Ok(Zeroizing::new(phrase)),
            crate::engine::recover::CONFIRMED,
        )
        .await;
    refusing.store(false, Ordering::Relaxed);
    recovered?;
    assert!(other.join("t.db").is_file());
    let log = mock::shared().0.state().log.clone();
    let on_marker: Vec<&String> = log
        .iter()
        .skip(before)
        .filter(|request| request.contains(&marker))
        .collect();
    assert!(
        on_marker.len() == 3 && on_marker.iter().all(|request| request.starts_with("GET ")),
        "{on_marker:?}"
    );
    Ok(())
}

/// A bucket with Object Lock (a default retention) is a destination: it is
/// added, written to and verified, and every create there carries the
/// SHA-256 checksum the bucket demands. Where its lock configuration cannot
/// be read at the next run, nothing is written there.
#[tokio::test]
async fn a_bucket_with_object_lock_takes_a_backup_with_checksummed_writes() -> Result<()> {
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    use sha2::{Digest, Sha256};
    let tmp = crate::engine::testing::TempRoot::new()?;
    let cfg = tmp.path().join("cfg");
    let src = tmp.path().join("src");
    crate::engine::create::make_config_dir(&cfg)?;
    std::fs::create_dir_all(&src)?;
    std::fs::write(src.join("a.txt"), b"first")?;
    let prefix = prefix();
    let under = format!("{prefix}/");
    let readable = Arc::new(AtomicBool::new(true));
    let lock_reads = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let reads = Arc::clone(&lock_reads);
    let writes: Arc<Mutex<Vec<mock::Request>>> = Arc::default();
    let (open, kept, name) = (Arc::clone(&readable), Arc::clone(&writes), under.clone());
    mock::locked().add_hook(move |request, _| {
        if request.query.contains_key("object-lock") && !open.load(Ordering::Relaxed) {
            reads.fetch_add(1, Ordering::Relaxed);
            return Some(mock::Reply::error(403, "ExpiredToken").into());
        }
        if request.key.starts_with(&name) && matches!(request.method.as_str(), "PUT" | "POST") {
            kept.lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(request.clone());
        }
        None
    });
    let phrase = created(CreateBackupRequest {
        retention: Vec::new(),
        name: "t".to_string(),
        config_dir: cfg.clone(),
        directories: vec![src.clone()],
        files: Vec::new(),
        destinations: vec![format!("s3://locked/bucket/{prefix}")],
    })?
    .recovery_phrase;
    run(run_request(&cfg)?).await?;
    let keys = wkey::cached_keys(&cfg, "t")?;
    verify(
        &cfg,
        "t",
        Some(CatalogLock::try_acquire(&cfg, "t")?),
        Some(keys),
    )
    .await?;

    let objects = || -> Vec<String> {
        mock::locked()
            .state()
            .objects
            .keys()
            .filter(|name| name.starts_with(&under))
            .cloned()
            .collect()
    };
    let sent = writes
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone();
    let creates = sent.iter().filter(|request| request.method == "PUT");
    assert!(creates.clone().count() > 3);
    for request in creates {
        assert_eq!(
            request.headers.get("x-amz-checksum-sha256"),
            Some(&STANDARD.encode(Sha256::digest(&request.body))),
            "{}",
            request.key
        );
        assert_eq!(
            request
                .headers
                .get("x-amz-sdk-checksum-algorithm")
                .map(String::as_str),
            Some("SHA256")
        );
    }
    let (before, written) = (objects(), sent.len());
    assert!(before.iter().any(|name| name.contains("/packs/")));
    assert!(before.iter().any(|name| name.contains("/heads/")));

    readable.store(false, Ordering::Relaxed);
    read_from_locked_bucket(tmp.path(), &cfg, &prefix, &phrase).await?;
    assert_eq!(lock_reads.load(Ordering::Relaxed), 0);
    assert_eq!(
        writes.lock().unwrap_or_else(PoisonError::into_inner).len(),
        written,
        "status, plain verify, restore and recover send no creates"
    );

    std::fs::write(src.join("a.txt"), b"second")?;
    let shown = match run(run_request(&cfg)?).await {
        Ok(result) => format!("{:?}", result.destinations),
        Err(err) => format!("{err:#}"),
    };
    assert!(shown.contains("Object Lock configuration"), "{shown}");
    assert_eq!(objects(), before);
    assert_eq!(
        writes.lock().unwrap_or_else(PoisonError::into_inner).len(),
        written
    );
    readable.store(true, Ordering::Relaxed);
    Ok(())
}

async fn read_from_locked_bucket(
    root: &std::path::Path,
    cfg: &std::path::Path,
    prefix: &str,
    phrase: &str,
) -> Result<()> {
    crate::engine::status::status(cfg, "t", jiff::Timestamp::now().as_second(), None, None)?;
    let key = wkey::cached_keys(cfg, "t")?;
    verify(cfg, "t", None, Some(key)).await?;
    restore_version(cfg, phrase, &root.join("out"), None).await?;
    let target = format!("s3://locked/bucket/{prefix}");
    let (generation, _) = SqliteCatalog::open_to_read(&cfg.join("t.db"))?
        .destinations()?
        .first()
        .and_then(|dest| dest.heads.floor)
        .ok_or_else(|| anyhow!("no published head"))?;
    recovered_retentions(root, 1, &target, generation, phrase).await?;
    Ok(())
}

fn locked_names_under(prefix: &str) -> Vec<String> {
    mock::retained()
        .state()
        .objects
        .keys()
        .filter(|name| name.starts_with(&format!("{prefix}/")))
        .cloned()
        .collect()
}

fn retention_edit(
    cfg: &std::path::Path,
    retention: Vec<(String, Option<crate::storage::retention::Retention>)>,
) -> Result<crate::engine::edit::EditBackupResult> {
    edit(EditBackupRequest {
        retention,
        name: "t".to_string(),
        config_dir: cfg.to_path_buf(),
        add_directories: Vec::new(),
        add_files: Vec::new(),
        add_destinations: Vec::new(),
        remove_directories: Vec::new(),
        remove_files: Vec::new(),
        remove_destinations: Vec::new(),
        remove_destination_ids: Vec::new(),
        size_limits: Vec::new(),
        version_edits: Vec::new(),
        ask_phrase: None,
    })
}

fn recorded_retention(
    db: &std::path::Path,
) -> Result<Option<crate::storage::retention::Retention>> {
    Ok(SqliteCatalog::open(db)?
        .destinations()?
        .first()
        .and_then(|destination| destination.retention))
}

fn owed(db: &std::path::Path) -> Result<bool> {
    Ok(rusqlite::Connection::open(db)?.query_row(
        "SELECT copies_changed_gen > catalog_gen FROM Generations",
        [],
        |row| row.get(0),
    )?)
}

/// A destination's explicit retention goes on every archival object created
/// there (the marker, packs, heads, catalog manifests and pieces), is on
/// record, and an edit of it is owed a fresh publication only when it
/// changes.
#[tokio::test]
async fn an_explicit_retention_is_on_every_archival_object_and_its_change_is_owed() -> Result<()> {
    use crate::storage::{retention::Retention, s3::protection::RetentionMode};
    let tmp = crate::engine::testing::TempRoot::new()?;
    let cfg = tmp.path().join("cfg");
    let src = tmp.path().join("src");
    crate::engine::create::make_config_dir(&cfg)?;
    std::fs::create_dir_all(&src)?;
    std::fs::write(src.join("a.txt"), b"first")?;
    let prefix = prefix();
    let target = format!("s3://retained/bucket/{prefix}");
    let thirty = Retention::new(RetentionMode::Compliance, 30)?;
    let sixty = Retention::new(RetentionMode::Compliance, 60)?;
    created(CreateBackupRequest {
        retention: vec![(target.clone(), thirty)],
        name: "t".to_string(),
        config_dir: cfg.clone(),
        directories: vec![src.clone()],
        files: Vec::new(),
        destinations: vec![target.clone()],
    })?;
    let db = cfg.join("t.db");
    assert_eq!(recorded_retention(&db)?, Some(thirty));
    run(run_request(&cfg)?).await?;

    let held = mock::retained().state().held.clone();
    let stored = locked_names_under(&prefix);
    assert!(stored.len() > 4, "{stored:?}");
    for name in &stored {
        let (mode, until) = held.get(name).cloned().unwrap_or_default();
        assert_eq!(mode.as_deref(), Some("COMPLIANCE"), "{name}");
        assert!(until.is_some(), "{name}");
    }

    assert!(!owed(&db)?);
    retention_edit(&cfg, vec![(target.clone(), Some(thirty))])?;
    assert!(!owed(&db)?, "an identical setting owes nothing");
    let shown = retention_edit(&cfg, vec![(target.clone(), Some(sixty))])?;
    assert!(owed(&db)?, "a changed setting is owed a publication");
    assert_eq!(recorded_retention(&db)?, Some(sixty));
    drop(shown);
    let dest = SqliteCatalog::open_to_read(&db)?
        .destinations()?
        .first()
        .ok_or_else(|| anyhow!("no destination"))?
        .id;
    run_stopped_at(
        &cfg,
        [crate::engine::publish::paged_testing::Event::Manifest(dest)],
    )
    .await?;
    let pending = pending_heads(&db)?;
    let [(old, _)] = pending.as_slice() else {
        return Err(anyhow!("no stopped publication: {pending:?}"));
    };
    let at_stop = stored_under(&prefix);
    retention_edit(&cfg, vec![(target, None)])?;
    assert_eq!(recorded_retention(&db)?, None);
    assert_eq!(pending_heads(&db)?, pending);
    std::fs::write(src.join("b"), b"after clearing the retention")?;
    let outcome = run(run_request(&cfg)?).await?;
    assert!(outcome.destinations.iter().any(|dest| dest.sealed));
    let after = stored_under(&prefix);
    for (name, object) in &at_stop {
        if !name.contains("/.tmp/") {
            assert_eq!(after.get(name), Some(object), "{name}");
        }
    }
    let mut resumed_head = false;
    for (name, (_, held)) in &after {
        if !at_stop.contains_key(name) && !name.contains("/.tmp/") {
            // The mock records explicit headers, not the inherited bucket
            // default. It still requires checksums on all these writes.
            assert_eq!(*held, (None, None), "{name}");
            resumed_head |= name.ends_with(&format!("/heads/{old}"));
        }
    }
    assert!(resumed_head, "the stopped head was not sent");
    Ok(())
}

/// A retention is refused where the bucket cannot take it, before anything
/// is written: a bucket without Object Lock, or a shorter one than the
/// bucket default, or one for a target that is not an S3 destination.
#[test]
fn moving_a_retained_destination_checks_its_new_bucket_before_writing() -> Result<()> {
    use crate::storage::{retention::Retention, s3::protection::RetentionMode};
    let tmp = crate::engine::testing::TempRoot::new()?;
    let cfg = tmp.path().join("cfg");
    crate::engine::create::make_config_dir(&cfg)?;
    let prefix = prefix();
    let from = format!("s3://retained/bucket/{prefix}");
    let to = format!("s3://mock/bucket/{prefix}");
    let policy = Retention::new(RetentionMode::Compliance, 30)?;
    created(CreateBackupRequest {
        retention: vec![(from.clone(), policy)],
        name: "t".into(),
        config_dir: cfg.clone(),
        directories: vec![tmp.path().to_path_buf()],
        files: Vec::new(),
        destinations: vec![from.clone()],
    })?;
    for (name, (bytes, _)) in stored_under(&prefix) {
        mock::shared().0.state().objects.insert(name, bytes);
    }
    let writes = Arc::new(AtomicBool::new(false));
    let sent = Arc::clone(&writes);
    mock::shared().0.add_hook(move |request, _| {
        if request.key.starts_with(&format!("{prefix}/"))
            && matches!(request.method.as_str(), "PUT" | "POST")
        {
            sent.store(true, Ordering::Relaxed);
        }
        None
    });
    let moved = |retention| {
        edit(EditBackupRequest {
            retention,
            name: "t".into(),
            config_dir: cfg.clone(),
            add_directories: Vec::new(),
            add_files: Vec::new(),
            add_destinations: vec![to.clone()],
            remove_directories: Vec::new(),
            remove_files: Vec::new(),
            remove_destinations: vec![from.clone()],
            remove_destination_ids: Vec::new(),
            size_limits: Vec::new(),
            version_edits: Vec::new(),
            ask_phrase: None,
        })
    };
    let err = moved(Vec::new())
        .err()
        .ok_or_else(|| anyhow!("the move was accepted"))?;
    assert!(format!("{err:#}").contains("Object Lock off"), "{err:#}");
    assert!(!writes.load(Ordering::Relaxed));
    let db = cfg.join("t.db");
    assert_eq!(retentions(&db)?, [(from.clone(), Some(policy))]);
    moved(vec![(to.clone(), None)])?;
    assert_eq!(retentions(&db)?, [(to, None)]);
    Ok(())
}

#[test]
fn a_retention_that_cannot_be_taken_is_refused_before_a_marker_is_made() -> Result<()> {
    use crate::storage::{retention::Retention, s3::protection::RetentionMode};
    let tmp = crate::engine::testing::TempRoot::new()?;
    let cfg = tmp.path().join("cfg");
    crate::engine::create::make_config_dir(&cfg)?;
    let (open, short, disk) = (prefix(), prefix(), tmp.path().join("disk"));
    let attempt = |target: String, retention: Retention, others: Vec<String>| {
        let mut destinations = others;
        destinations.push(target.clone());
        created(CreateBackupRequest {
            retention: vec![(target, retention)],
            name: "t".to_string(),
            config_dir: cfg.clone(),
            directories: vec![PathBuf::from("/data")],
            files: Vec::new(),
            destinations,
        })
    };
    let one = Retention::new(RetentionMode::Compliance, 1)?;
    let target = format!("s3://mock/bucket/{open}");
    let Err(err) = attempt(target, one, Vec::new()) else {
        return Err(anyhow!("a retention was taken at a bucket without a lock"));
    };
    assert!(format!("{err:#}").contains("Object Lock off"), "{err:#}");
    assert_eq!(names_under(&open), Vec::<String>::new());

    let target = format!("s3://retained/bucket/{short}");
    let ok = format!("s3://retained/bucket/{}", prefix());
    let Err(err) = attempt(target, one, vec![ok.clone()]) else {
        return Err(anyhow!("a retention shorter than the default was taken"));
    };
    assert!(format!("{err:#}").contains("shorter"), "{err:#}");
    assert_eq!(locked_names_under(&short), Vec::<String>::new());
    assert_eq!(
        locked_names_under(ok.rsplit('/').next().unwrap_or_default()),
        Vec::<String>::new()
    );

    let Err(err) = attempt(disk.to_string_lossy().into_owned(), one, Vec::new()) else {
        return Err(anyhow!("a retention was taken for a disk"));
    };
    assert!(format!("{err:#}").contains("not one"), "{err:#}");
    assert!(!disk.exists());
    Ok(())
}

type Stored = std::collections::BTreeMap<String, (Vec<u8>, mock::Held)>;

type Retentions = Vec<(String, Option<crate::storage::retention::Retention>)>;

/// What the bucket `retained` holds under `prefix`, each object with the lock it
/// was created with.
fn stored_under(prefix: &str) -> Stored {
    let state = mock::retained().state();
    let under = format!("{prefix}/");
    state
        .objects
        .iter()
        .filter(|(name, _)| name.starts_with(&under))
        .map(|(name, bytes)| {
            (
                name.clone(),
                (
                    bytes.clone(),
                    state.held.get(name).cloned().unwrap_or_default(),
                ),
            )
        })
        .collect()
}

/// Whole days from now to a retain-until date, to the nearest day.
fn days_ahead(until: &str) -> Result<i64> {
    let until: jiff::Timestamp = until.parse()?;
    Ok((until.as_second() - jiff::Timestamp::now().as_second() + 43_200).div_euclid(86_400))
}

/// Check that every archival object of `stored` that is not in `except` (a probe
/// under `.tmp/` is no archival object) was created COMPLIANCE for `days` days.
fn check_locked(stored: &Stored, except: &Stored, days: i64) -> Result<()> {
    let mut checked = 0;
    for (name, (_, (mode, until))) in stored {
        if name.contains(".tmp/") || except.contains_key(name) {
            continue;
        }
        assert_eq!(mode.as_deref(), Some("COMPLIANCE"), "{name}");
        let until = until.as_deref().ok_or_else(|| anyhow!("{name}: no date"))?;
        assert_eq!(days_ahead(until)?, days, "{name}");
        checked += 1;
    }
    assert!(checked > 0, "no new object was checked");
    Ok(())
}

/// The target and the retention of each row of the catalog at `db`.
fn retentions(db: &std::path::Path) -> Result<Retentions> {
    Ok(SqliteCatalog::open(db)?
        .destinations()?
        .into_iter()
        .map(|destination| (destination.target, destination.retention))
        .collect())
}

/// The generation and destination of each pending publication head.
fn pending_heads(db: &std::path::Path) -> Result<Vec<(i64, i64)>> {
    let conn = rusqlite::Connection::open(db)?;
    let mut stmt = conn.prepare(
        "SELECT gen, dest_id FROM PublicationHeads WHERE state = 'pending' ORDER BY dest_id",
    )?;
    let rows = stmt
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

/// Whether the catalog at `db` owes a publication at any destination.
fn publication_owed(db: &std::path::Path) -> Result<Vec<bool>> {
    Ok(SqliteCatalog::open_to_read(db)?
        .status()?
        .destinations
        .iter()
        .map(|destination| destination.publication.owed)
        .collect())
}

/// A run of `t` that is stopped when its publication reaches `stop`.
async fn run_stopped_at<const N: usize>(
    cfg: &std::path::Path,
    stops: [crate::engine::publish::paged_testing::Event; N],
) -> Result<()> {
    use crate::engine::publish::paged_testing::with_hook;
    let outcome = with_hook(
        move |event| {
            anyhow::ensure!(!stops.contains(&event), "stopped at {event:?}");
            Ok(())
        },
        run(run_request(cfg)?),
    )
    .await;
    match outcome {
        Err(err) if format!("{err:#}").contains("stopped at") => Ok(()),
        Err(err) => Err(err),
        Ok(_) => Err(anyhow!("the run was not stopped")),
    }
}

/// The retention of each row of the catalog recovered from `from` at
/// `generation`, in a recovery directory of its own.
async fn recovered_retentions(
    root: &std::path::Path,
    n: usize,
    from: &str,
    generation: u64,
    phrase: &str,
) -> Result<Retentions> {
    use crate::engine::recover::Recovery;
    use zeroize::Zeroizing;
    let dir = root.join(format!("recovery-{n}"));
    crate::engine::create::make_config_dir(&dir)?;
    let phrase = Zeroizing::new(phrase.to_string());
    let recovered = Recovery::begin(&dir, "t")?
        .recover(
            from,
            Some(generation),
            move || Ok(phrase),
            crate::engine::recover::CONFIRMED,
        )
        .await?;
    assert_eq!(recovered.generation, generation);
    retentions(&recovered.db_path)
}

/// A publication stopped at one of two destinations, an edit of the
/// retention of that one, and the run that goes on: the pending head stays
/// as it was made and what is at the bucket is not locked again, the edit is
/// still owed after the old generation is acknowledged, the next publication
/// and the objects created from then on carry the new setting, and a
/// recovery of the old image and of the next one, at each destination, has
/// the setting each was made with. An identical edit owes nothing, and an
/// edit that fails inside its transaction changes nothing.
#[tokio::test]
async fn a_retention_edited_while_a_publication_is_stopped_is_owed_and_recovered() -> Result<()> {
    use crate::{
        engine::publish::paged_testing::Event,
        storage::{retention::Retention, s3::protection::RetentionMode},
    };
    let tmp = crate::engine::testing::TempRoot::new()?;
    let cfg = tmp.path().join("cfg");
    let src = tmp.path().join("src");
    crate::engine::create::make_config_dir(&cfg)?;
    std::fs::create_dir_all(&src)?;
    std::fs::write(src.join("a.txt"), b"first")?;
    let (pa, pb) = (prefix(), prefix());
    let (ta, tb) = (
        format!("s3://retained/bucket/{pa}"),
        format!("s3://retained/bucket/{pb}"),
    );
    let thirty = Retention::new(RetentionMode::Compliance, 30)?;
    let sixty = Retention::new(RetentionMode::Compliance, 60)?;
    let phrase = created(CreateBackupRequest {
        retention: vec![(ta.clone(), thirty), (tb.clone(), thirty)],
        name: "t".to_string(),
        config_dir: cfg.clone(),
        directories: vec![src.clone()],
        files: Vec::new(),
        destinations: vec![ta.clone(), tb.clone()],
    })?
    .recovery_phrase;
    let db = cfg.join("t.db");
    let destinations = SqliteCatalog::open(&db)?.destinations()?;
    let [a, b] = destinations.as_slice() else {
        return Err(anyhow!("expected two destinations"));
    };
    assert_eq!([&a.target, &b.target], [&ta, &tb]);

    // Stopped with both heads of the first generation written and acknowledged
    // nowhere: both destinations have it pending.
    run_stopped_at(&cfg, [Event::Head(a.id), Event::Head(b.id)]).await?;
    let pending = pending_heads(&db)?;
    let [(old, _), (same, _)] = pending.as_slice() else {
        return Err(anyhow!("{pending:?}"));
    };
    assert_eq!(old, same);
    let old = *old;
    let at_stop = stored_under(&pa);
    let head = format!("/heads/{old}");
    let Some((_, (_, (_, until)))) = at_stop.iter().find(|(name, _)| name.ends_with(&head)) else {
        return Err(anyhow!("the old head is not at a: {:?}", at_stop.keys()));
    };
    assert_eq!(days_ahead(until.as_deref().unwrap_or_default())?, 30);

    // The edit changes a's setting, and is owed everywhere; the pending head
    // stays as it was made.
    let thirties = vec![(ta.clone(), Some(thirty)), (tb.clone(), Some(thirty))];
    assert_eq!(retentions(&db)?, thirties);
    retention_edit(&cfg, vec![(ta.clone(), Some(sixty))])?;
    assert!(owed(&db)?);
    let edited = vec![(ta.clone(), Some(sixty)), (tb.clone(), Some(thirty))];
    assert_eq!(retentions(&db)?, edited);
    assert_eq!(pending_heads(&db)?, pending);

    // Resumed, the old generation is acknowledged at a, and the edit is
    // still owed there.
    std::fs::write(
        src.join("b.bin"),
        incompressible(b"after the edit", 300_000),
    )?;
    run_stopped_at(&cfg, [Event::Acknowledged(a.id)]).await?;
    let status = SqliteCatalog::open_to_read(&db)?.status()?;
    let at_a = status
        .destinations
        .iter()
        .find(|destination| destination.dest_id == a.id)
        .ok_or_else(|| anyhow!("no status of a"))?;
    assert_eq!(at_a.publication.credited_gen, Some(u64::try_from(old)?));
    assert!(at_a.publication.owed, "{:?}", at_a.publication);
    let mid_b = stored_under(&pb);

    let result = run(run_request(&cfg)?).await?;
    for report in &result.destinations {
        assert!(report.held && report.sealed, "{report:?}");
    }
    assert_eq!(publication_owed(&db)?, [false, false]);
    let newest: i64 = rusqlite::Connection::open(&db)?.query_row(
        "SELECT acked_gen FROM DestinationState WHERE dest_id = ?1",
        [a.id],
        |row| row.get(0),
    )?;
    assert!(newest > old, "{newest} {old}");

    // What was there is as it was, bytes and lock; what was created after
    // the edit carries the setting of its destination.
    let (now_a, now_b) = (stored_under(&pa), stored_under(&pb));
    for (name, was) in &at_stop {
        assert_eq!(now_a.get(name), Some(was), "{name}");
    }
    for (name, was) in &mid_b {
        assert_eq!(now_b.get(name), Some(was), "{name}");
    }
    check_locked(&now_a, &at_stop, 60)?;
    check_locked(&now_b, &mid_b, 30)?;

    // Each image has the setting it was made with, at each destination.
    let (old, newest) = (u64::try_from(old)?, u64::try_from(newest)?);
    let mut n = 0;
    for (from, generation, expected) in [
        (&ta, old, &thirties),
        (&tb, old, &thirties),
        (&ta, newest, &edited),
        (&tb, newest, &edited),
    ] {
        n += 1;
        let found = recovered_retentions(tmp.path(), n, from, generation, &phrase).await?;
        assert_eq!(&found, expected, "{from} at generation {generation}");
    }

    an_edit_that_changes_nothing_or_fails_changes_nothing(&cfg, &ta, &edited)
}

/// An identical edit of the retention of `target` owes nothing, and one that
/// fails inside its transaction changes nothing: `recorded` stays on record.
fn an_edit_that_changes_nothing_or_fails_changes_nothing(
    cfg: &std::path::Path,
    target: &str,
    recorded: &Retentions,
) -> Result<()> {
    use crate::storage::{retention::Retention, s3::protection::RetentionMode};
    let db = cfg.join("t.db");
    let same = recorded
        .iter()
        .find(|(name, _)| name == target)
        .and_then(|(_, retention)| *retention)
        .ok_or_else(|| anyhow!("no retention recorded"))?;
    retention_edit(cfg, vec![(target.to_string(), Some(same))])?;
    assert_eq!(publication_owed(&db)?, [false, false]);
    let raw = rusqlite::Connection::open(&db)?;
    raw.execute_batch(
        "CREATE TRIGGER stop_edit BEFORE UPDATE ON Generations
         BEGIN SELECT RAISE(ABORT, 'stopped inside the edit'); END;",
    )?;
    let ninety = Retention::new(RetentionMode::Compliance, 90)?;
    let failed = retention_edit(cfg, vec![(target.to_string(), Some(ninety))]);
    raw.execute_batch("DROP TRIGGER stop_edit")?;
    let err = failed
        .err()
        .ok_or_else(|| anyhow!("the edit was not stopped"))?;
    assert!(
        format!("{err:#}").contains("stopped inside the edit"),
        "{err:#}"
    );
    assert_eq!(&retentions(&db)?, recorded);
    assert_eq!(publication_owed(&db)?, [false, false]);
    Ok(())
}

/// A catalog recovered from an S3 destination keeps the retention of its
/// rows, that of the detached row of another name of the same place
/// included.
#[tokio::test]
async fn a_recovered_catalog_keeps_the_retention_of_every_row() -> Result<()> {
    use crate::{
        db::sqlite::Destination,
        engine::recover::Recovery,
        storage::{DestinationKind, retention::Retention, s3::protection::RetentionMode},
    };
    use zeroize::Zeroizing;
    let tmp = crate::engine::testing::TempRoot::new()?;
    let cfg = tmp.path().join("cfg");
    let src = tmp.path().join("src");
    crate::engine::create::make_config_dir(&cfg)?;
    std::fs::create_dir_all(&src)?;
    std::fs::write(src.join("a.txt"), b"kept with a retention")?;
    let prefix = prefix();
    let target = format!("s3://retained/bucket/{prefix}");
    let mirror = format!("s3://retainedmirror/bucket/{prefix}");
    let thirty = Retention::new(RetentionMode::Compliance, 30)?;
    let phrase = created(CreateBackupRequest {
        retention: vec![(target.clone(), thirty)],
        name: "t".to_string(),
        config_dir: cfg.clone(),
        directories: vec![src.clone()],
        files: Vec::new(),
        destinations: vec![target.clone()],
    })?
    .recovery_phrase;
    // Another name of the same place, as an earlier release could keep it,
    // with a setting of its own.
    let conn = rusqlite::Connection::open(cfg.join("t.db"))?;
    let mut other: Vec<u8> = conn.query_row(
        "SELECT ident FROM Destinations WHERE target = ?1",
        [&target],
        |row| row.get(0),
    )?;
    if let Some(first) = other.first_mut() {
        *first ^= 0xff;
    }
    conn.execute(
        "INSERT INTO Destinations (kind, target, ident, s3_retention_mode, s3_retention_days)
         VALUES ('s3', ?1, ?2, 'GOVERNANCE', 7)",
        rusqlite::params![mirror, other],
    )?;
    drop(conn);
    let result = run(run_request(&cfg)?).await?;
    assert!(
        result
            .destinations
            .iter()
            .any(|report| report.target == target && report.held && report.sealed),
        "{:?}",
        result.destinations
    );
    std::fs::remove_dir_all(&cfg)?;

    let other = tmp.path().join("other");
    crate::engine::create::make_config_dir(&other)?;
    let given = Zeroizing::new(phrase);
    let recovered = Recovery::begin(&other, "t")?
        .recover(
            &target,
            None,
            move || Ok(given),
            crate::engine::recover::CONFIRMED,
        )
        .await?;
    assert!(
        matches!(recovered.rebound.detached.as_slice(), [(was, _)] if *was == mirror),
        "{:?}",
        recovered.rebound.detached
    );
    let rows: Vec<Destination> = SqliteCatalog::open(&recovered.db_path)?.destinations()?;
    let of_kind = |kind| {
        rows.iter()
            .filter(|row| row.kind == kind)
            .map(|row| row.retention)
            .collect::<Vec<_>>()
    };
    assert_eq!(of_kind(DestinationKind::S3), [Some(thirty)]);
    assert_eq!(
        of_kind(DestinationKind::Detached),
        [Some(Retention::new(RetentionMode::Governance, 7)?)]
    );
    Ok(())
}

/// A default raised at the bucket after the setting was saved (past the
/// saved days, or of another mode) refuses that destination at admission,
/// before anything is sent there, with the reason; the other destination goes
/// on, and the refused one is written to again once the default allows it.
#[tokio::test]
async fn a_default_raised_at_the_bucket_refuses_that_destination_at_admission() -> Result<()> {
    use crate::storage::{retention::Retention, s3::protection::RetentionMode};
    let tmp = crate::engine::testing::TempRoot::new()?;
    let cfg = tmp.path().join("cfg");
    let src = tmp.path().join("src");
    crate::engine::create::make_config_dir(&cfg)?;
    std::fs::create_dir_all(&src)?;
    std::fs::write(src.join("a.txt"), b"first")?;
    let (raised, kept) = (
        format!("s3://raised/bucket/{}", prefix()),
        format!("s3://retained/bucket/{}", prefix()),
    );
    let ten = Retention::new(RetentionMode::Compliance, 10)?;
    created(CreateBackupRequest {
        retention: vec![(raised.clone(), ten), (kept.clone(), ten)],
        name: "t".to_string(),
        config_dir: cfg.clone(),
        directories: vec![src.clone()],
        files: Vec::new(),
        destinations: vec![raised.clone(), kept.clone()],
    })?;
    let report_of = |result: &crate::engine::run::RunBackupResult, target: &str| {
        result
            .destinations
            .iter()
            .find(|report| report.target == target)
            .cloned()
            .ok_or_else(|| anyhow!("{:?}", result.destinations))
    };
    let first = run(run_request(&cfg)?).await?;
    for target in [&raised, &kept] {
        let report = report_of(&first, target)?;
        assert!(report.held && report.sealed, "{report:?}");
    }

    for (mode, days, told) in [
        (
            "COMPLIANCE",
            90,
            "shorter than the bucket default's 90 days",
        ),
        ("GOVERNANCE", 7, "another mode"),
    ] {
        mock::raised().state().lock = Some(format!(
            "<ObjectLockConfiguration><ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule>\
             <DefaultRetention><Mode>{mode}</Mode><Days>{days}</Days></DefaultRetention></Rule>\
             </ObjectLockConfiguration>"
        ));
        std::fs::write(src.join("a.txt"), format!("changed for {mode}"))?;
        let sent = mock::raised().state().log.len();
        let result = run(run_request(&cfg)?).await?;
        let refused = report_of(&result, &raised)?;
        let DestinationOutcome::Failed(why) = &refused.outcome else {
            return Err(anyhow!("{refused:?}"));
        };
        assert!(why.contains(told), "{why}");
        assert!(!refused.sealed, "{refused:?}");
        let others = report_of(&result, &kept)?;
        assert!(others.held && others.sealed, "{others:?}");
        let writes: Vec<String> = mock::raised()
            .state()
            .log
            .iter()
            .skip(sent)
            .filter(|request| !request.starts_with("GET ") && !request.starts_with("HEAD "))
            .cloned()
            .collect();
        assert_eq!(writes, Vec::<String>::new());
    }

    mock::raised().state().lock = Some(mock::DEFAULT_RETENTION.to_string());
    std::fs::write(src.join("a.txt"), b"allowed again")?;
    let result = run(run_request(&cfg)?).await?;
    let report = report_of(&result, &raised)?;
    assert!(report.held && report.sealed, "{report:?}");
    assert_eq!(report.outcome, DestinationOutcome::Supplied);
    Ok(())
}

#[tokio::test]
async fn s3_capacity_uses_catalog_sizes_and_keeps_earlier_objects() -> Result<()> {
    use crate::engine::{capacity::Pressure, status::status_with_limits};
    let tmp = crate::engine::testing::TempRoot::new()?;
    let cfg = tmp.path().join("cfg");
    let src = tmp.path().join("src");
    let prefix = prefix();
    crate::engine::create::make_config_dir(&cfg)?;
    std::fs::create_dir(&src)?;
    std::fs::write(src.join("data"), b"initial version")?;
    created(CreateBackupRequest {
        retention: Vec::new(),
        name: "t".into(),
        config_dir: cfg.clone(),
        directories: vec![src.clone()],
        files: Vec::new(),
        destinations: vec![format!("s3://mock/bucket/{prefix}")],
    })?;
    let first = run(run_request(&cfg)?).await?;
    let before = names_under(&prefix);
    std::fs::write(src.join("data"), b"next version with different bytes")?;
    let next = run(run_request(&cfg)?).await?;
    let after = names_under(&prefix);
    assert!(after.len() > before.len());
    assert!(
        before
            .iter()
            .filter(|name| !name.contains(".tmp/"))
            .all(|name| after.contains(name))
    );
    let site = next
        .destinations
        .first()
        .ok_or_else(|| anyhow!("missing site"))?;
    let capacity = site
        .capacity
        .as_ref()
        .ok_or_else(|| anyhow!("missing capacity"))?;
    let used = capacity
        .used_bytes
        .ok_or_else(|| anyhow!("missing used bytes"))?;
    assert!(capacity.growth_bytes.is_some_and(|bytes| bytes > 0));
    let body = mock::shared().0.state().log.len();
    let now = jiff::Timestamp::now().as_second();
    for (limit, expected) in [
        (None, Pressure::Unbounded),
        (Some(used), Pressure::LimitReached),
        (Some(used + used / 8), Pressure::Low),
    ] {
        let limits = limit.map_or_else(Vec::new, |bytes| vec![(site.id, bytes)]);
        let status = status_with_limits(&cfg, "t", now, None, None, &limits)?;
        assert!(status.ok());
        assert_eq!(status.catalog.oldest_restorable, Some(first.version));
        let measure = status
            .capacity
            .get(&site.id)
            .ok_or_else(|| anyhow!("missing status capacity"))?;
        assert_eq!(
            (measure.pressure, measure.used_bytes, measure.growth_bytes),
            (expected, Some(used), capacity.growth_bytes)
        );
        if limit.is_some() {
            let warning = measure
                .warning("t", &site.target, site.kind)
                .ok_or_else(|| anyhow!("missing warning"))?;
            assert!(warning.contains("backup prune t --dry-run"), "{warning}");
            assert!(
                warning.contains("and recorded catalog pieces once per object"),
                "{warning}"
            );
        }
    }
    assert_eq!(requests_under(&prefix, body), Vec::<String>::new());
    Ok(())
}
