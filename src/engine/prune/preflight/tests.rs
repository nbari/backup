use super::*;
use crate::{
    cli::{
        actions::{self, Action},
        globals::GlobalArgs,
    },
    engine::{
        create::{CreateBackupRequest, created},
        testing::TempRoot,
    },
    storage::{
        ObjectFamily,
        s3::{
            mock::{Answer, Mock, Reply, Request, shared},
            mocked,
        },
    },
};
use std::{
    collections::{BTreeMap, BTreeSet},
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::PathBuf,
    sync::{
        Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

fn config(dir: &Path, key: &str, endpoint: &str) -> Result<PathBuf> {
    let path = dir.join(format!("{key}.yml"));
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)?;
    writeln!(
        file,
        "hosts:\n  mock:\n    endpoint: {endpoint}\n    region: us-east-1\n    access_key: {key}\n    secret_key: private-secret"
    )?;
    Ok(path)
}

#[test]
fn prune_aws_variables_alone_stop_all_store_opening() {
    let destinations = [
        Destination {
            id: 1,
            kind: DestinationKind::Filesystem,
            target: "/a".into(),
            ident: Some([1; 16]),
            heads: crate::db::sqlite::KnownHeads::default(),
        },
        Destination {
            id: 2,
            kind: DestinationKind::S3,
            target: "s3://mock/bucket".into(),
            ident: Some([2; 16]),
            heads: crate::db::sqlite::KnownHeads::default(),
        },
    ];
    for var in ["AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY"] {
        for value in ["", "override"] {
            let mut opened = false;
            let result = open_stores(
                &destinations,
                |name| (name == var).then(|| value.into()),
                |_| {
                    opened = true;
                    Err(anyhow::anyhow!("opened a store"))
                },
            );
            assert!(!opened);
            assert!(result.is_err_and(|err| err.to_string().contains(var)));
        }
    }
}

struct Fixture {
    _tmp: TempRoot,
    config: PathBuf,
    disk: PathBuf,
    file: PathBuf,
    target: String,
    prefix: String,
    namespace: Namespace,
}

impl Fixture {
    fn new() -> Result<Self> {
        let tmp = TempRoot::new()?;
        let cfg = tmp.path().join("cfg");
        let disk = tmp.path().join("disk");
        let source = tmp.path().join("src");
        fs::create_dir(&cfg)?;
        fs::create_dir(&source)?;
        let file = source.join("file");
        fs::write(&file, b"first")?;
        let prefix = format!("prune-{:032x}", rand::random::<u128>());
        let target = format!("s3://mock/bucket/{prefix}");
        created(CreateBackupRequest {
            name: "t".into(),
            config_dir: cfg.clone(),
            directories: vec![source],
            files: Vec::new(),
            destinations: vec![
                disk.to_str().context("non-text disk path")?.into(),
                target.clone(),
            ],
        })?;
        let namespace =
            Namespace::of(&SqliteCatalog::open_to_read(&cfg.join("t.db"))?.public_key()?);
        Ok(Self {
            _tmp: tmp,
            config: cfg,
            disk,
            file,
            target,
            prefix,
            namespace,
        })
    }

    async fn run(&self) -> Result<()> {
        actions::run::handle(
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
            GlobalArgs::new(&self.config, true),
        )
        .await
    }

    async fn live(&self, admin: &Path) -> Result<()> {
        actions::prune::handle(
            Action::Prune {
                name: "t".into(),
                policy: crate::engine::prune::Retention::default(),
                min_dead_percent: 50,
                max_repack: 0,
                s3_admin_config: Some(admin.to_path_buf()),
                wait: false,
                dry_run: false,
            },
            &GlobalArgs::new(&self.config, true),
        )
        .await
    }

    fn staging(&self) -> PathBuf {
        self.config.join(".backup-scratch-prune-t")
    }
}

fn disk_tree(root: &Path) -> Result<BTreeMap<PathBuf, Option<Vec<u8>>>> {
    let mut snapshot = BTreeMap::new();
    let mut directories = vec![root.to_path_buf()];
    while let Some(path) = directories.pop() {
        for entry in fs::read_dir(path)? {
            let entry = entry?;
            let path = entry.path();
            let bytes = if entry.file_type()?.is_dir() {
                directories.push(path.clone());
                None
            } else {
                Some(fs::read(&path)?)
            };
            snapshot.insert(path.strip_prefix(root)?.to_path_buf(), bytes);
        }
    }
    Ok(snapshot)
}

fn objects(mock: &Mock, prefix: &str) -> BTreeMap<String, Vec<u8>> {
    mock.state()
        .objects
        .iter()
        .filter(|(name, _)| name.starts_with(prefix))
        .map(|(name, bytes)| (name.clone(), bytes.clone()))
        .collect()
}

fn matching_uploads(mock: &Mock, prefix: &str) -> BTreeSet<String> {
    mock.state()
        .uploads
        .values()
        .filter(|upload| upload.key.starts_with(prefix))
        .map(|upload| upload.key.clone())
        .collect()
}

fn journaled(fx: &Fixture) -> Result<Canary> {
    let mut journals = fs::read_dir(fx.staging())?;
    let journal = journals.next().context("missing S3 journal")??;
    assert!(journals.next().is_none());
    read_journal(&journal.path(), true)?.context("missing S3 canary")
}

async fn assert_hidden(store: &Store, key: &ObjectKey) -> Result<()> {
    assert!(store.head(key).await?.is_some());
    assert!(store.list_packs().await?.iter().all(|(hash, _)| {
        !matches!(key, ObjectKey::PruneCanary(digest) if hash.as_bytes() == &digest.hash)
    }));
    let key = key.clone();
    store.inventory(ObjectFamily::Packs, move |entry| {
        assert!(!matches!((&key, entry.key), (ObjectKey::PruneCanary(digest), ObjectKey::Pack(hash, _)) if hash.as_bytes() == &digest.hash));
        Ok(())
    }).await
}

fn signed_by(request: &crate::storage::s3::mock::Request, key: &str) -> bool {
    request
        .headers
        .get("authorization")
        .is_some_and(|auth| auth.contains(&format!("Credential={key}/")))
}

async fn run_and_verify(fx: &Fixture) -> Result<()> {
    fx.run().await?;
    fx.run().await?;
    fs::write(&fx.file, b"changed")?;
    fx.run().await?;
    for repair in [false, true] {
        actions::verify::handle(
            Action::Verify {
                name: "t".into(),
                repair,
                temp_dir: None,
                deep: true,
                wait: false,
            },
            &GlobalArgs::new(&fx.config, true),
        )
        .await?;
    }
    Ok(())
}

fn refuse_archive_deletes(mock: &Mock, prefix: String, temp_key: String) -> Arc<AtomicUsize> {
    let refused = Arc::new(AtomicUsize::new(0));
    mock.add_hook({
        let refused = refused.clone();
        move |request, state| {
            let batch = request.query.contains_key("delete")
                && std::str::from_utf8(&request.body).is_ok_and(|body| body.contains(&prefix));
            let single = request.method == "DELETE"
                && request.key.starts_with(&prefix)
                && !request.key.contains("/.tmp/")
                && !request.query.contains_key("uploadId");
            let archives = batch || single;
            if batch && signed_by(request, &temp_key) {
                let key = state.objects.keys().find(|key| key.starts_with(&prefix) && key.ends_with(".canary"))?;
                refused.fetch_add(1, Ordering::Relaxed);
                return Some(Reply::new(200).body(format!(
                    "<DeleteResult><Error><Key>{key}</Key><Code>AccessDenied</Code></Error></DeleteResult>"
                )).into());
            }
            if archives && signed_by(request, "AKIA") {
                refused.fetch_add(1, Ordering::Relaxed);
                return Some(Reply::error(403, "AccessDenied").into());
            }
            None
        }
    });
    refused
}

#[tokio::test]
async fn prune_temp_only_grant_fails_at_delete_and_admin_passes_with_catalog_unchanged()
-> Result<()> {
    let fx = Fixture::new()?;
    let (mock, routine) = shared();
    let temp_key = format!("temp-{}", fx.prefix);
    let refused = refuse_archive_deletes(mock, fx.prefix.clone(), temp_key.clone());
    run_and_verify(&fx).await?;
    assert_eq!(refused.load(Ordering::Relaxed), 0);

    let writer = rusqlite::Connection::open(fx.config.join("t.db"))?;
    writer.execute_batch(
        "PRAGMA wal_autocheckpoint=0;
         UPDATE Destinations SET acked_gen=0, acked_state_digest=NULL, floor_gen=0, floor_head=NULL
         WHERE kind='filesystem';
         INSERT INTO WriteIntents (pack_id, dest_id, state, attempt)
         SELECT pack_id, dest_id, 'intended', 1 FROM PackCopies LIMIT 1;",
    )?;
    let read = || {
        ["t.db", "t.db-wal", "t.wkey"]
            .into_iter()
            .map(|name| fs::read(fx.config.join(name)))
            .collect::<std::io::Result<Vec<_>>>()
    };
    let before = read()?;
    let store = Store::S3(S3Store::open(
        &S3Target::parse(&fx.target)?,
        &fx.namespace,
        routine,
    )?);
    let disk_before = disk_tree(&fx.disk)?;
    let prefix = format!("{}/", fx.prefix);
    let remote_before = objects(mock, &prefix);
    let admin = config(&fx.config, &temp_key, &mock.endpoint())?;
    assert!(!fx.staging().exists());
    let err = fx
        .live(&admin)
        .await
        .err()
        .context("temp-only grant passed")?;
    let shown = format!("{err:#}");
    assert!(shown.contains("Cannot prove deletion"), "{shown}");
    assert!(shown.contains("grants in the S3 admin config"), "{shown}");
    assert!(
        !shown.contains("config.yml") && !shown.contains(&escaped_path(&admin)),
        "{shown}"
    );
    assert_eq!(refused.load(Ordering::Relaxed), 1);
    assert_eq!(before, read()?);
    assert_eq!(disk_tree(&fx.disk)?, disk_before);
    let canary = journaled(&fx)?;
    assert_hidden(&store, &canary.key()).await?;
    let Store::S3(s3) = &store else {
        anyhow::bail!("expected S3")
    };
    let mut refused_objects = objects(mock, &prefix);
    assert!(refused_objects.remove(&s3.name(&canary.key())).is_some());
    assert_eq!(refused_objects, remote_before);
    assert!(matching_uploads(mock, &prefix).is_empty());

    let admin = config(
        &fx.config,
        &format!("admin-{}", fx.prefix),
        &mock.endpoint(),
    )?;
    assert_preflight_passes(&fx, &admin).await?;
    assert_eq!(before, read()?);
    assert_eq!(disk_tree(&fx.disk)?, disk_before);
    assert_eq!(objects(mock, &prefix), remote_before);

    let ident = SqliteCatalog::open_to_read(&fx.config.join("t.db"))?
        .destinations()?
        .into_iter()
        .find(|dest| dest.kind == DestinationKind::S3)
        .and_then(|dest| dest.ident)
        .context("missing S3 identity")?;
    let err = prove_delete(&store, &fx.staging(), ident)
        .await
        .err()
        .context("routine grant passed")?;
    assert!(format!("{err:#}").contains("s3m's config.yml"), "{err:#}");
    assert_eq!(refused.load(Ordering::Relaxed), 2);
    let mut refused_objects = objects(mock, &prefix);
    assert!(
        refused_objects
            .remove(&s3.name(&journaled(&fx)?.key()))
            .is_some()
    );
    assert_eq!(refused_objects, remote_before);
    assert_preflight_passes(&fx, &admin).await?;
    assert_eq!(before, read()?);
    assert_eq!(disk_tree(&fx.disk)?, disk_before);
    assert_eq!(objects(mock, &prefix), remote_before);
    assert!(matching_uploads(mock, &prefix).is_empty());
    Ok(())
}

async fn assert_preflight_passes(fx: &Fixture, admin: &Path) -> Result<()> {
    let err = fx.live(admin).await.err().context("live prune succeeded")?;
    assert!(
        err.to_string().contains("Prune preflight passed"),
        "{err:#}"
    );
    assert!(!fx.staging().exists());
    Ok(())
}

#[tokio::test]
async fn prune_refuses_same_key_endpoint_marker_offline_and_detached() -> Result<()> {
    let fx = Fixture::new()?;
    let (mock, _) = shared();
    let other = Mock::start().await;
    let same = config(&fx.config, "AKIA", &mock.endpoint())?;
    let remote = config(&fx.config, "other-endpoint", &other.endpoint())?;
    let real = config(&fx.config, "separate", &mock.endpoint())?;
    let requests = Arc::new(AtomicUsize::new(0));
    mock.add_hook({
        let (prefix, requests) = (fx.prefix.clone(), requests.clone());
        move |request, _| {
            if request.key.starts_with(&prefix)
                || request
                    .query
                    .get("prefix")
                    .is_some_and(|key| key.starts_with(&prefix))
            {
                requests.fetch_add(1, Ordering::Relaxed);
            }
            None
        }
    });
    let prefix = format!("{}/", fx.prefix);
    let disk_before = disk_tree(&fx.disk)?;
    let remote_before = objects(mock, &prefix);
    for (path, expected) in [(&same, "must differ"), (&remote, "endpoint does not match")] {
        let err = fx.live(path).await.err().context("invalid config passed")?;
        assert!(format!("{err:#}").contains(expected), "{err:#}");
        assert!(!fx.staging().exists());
        assert_eq!(disk_tree(&fx.disk)?, disk_before);
        assert_eq!(objects(mock, &prefix), remote_before);
    }
    assert_eq!(requests.load(Ordering::Relaxed), 0);
    assert_eq!(other.state().log, Vec::<String>::new());

    let offline = fx.config.join("offline");
    fs::rename(&fx.disk, &offline)?;
    let err = fx.live(&real).await.err().context("offline disk passed")?;
    assert!(
        format!("{err:#}").contains("is its disk mounted"),
        "{err:#}"
    );
    assert!(!fx.disk.exists());
    assert_eq!(disk_tree(&offline)?, disk_before);
    assert_eq!(objects(mock, &prefix), remote_before);
    fs::rename(&offline, &fx.disk)?;

    let key = wkey::cached_keys(&fx.config, "t")?;
    let marker = format!("{}/{}/destination", fx.prefix, fx.namespace);
    mock.state().objects.insert(
        marker,
        crate::engine::published::marker(&key.catalog_key, &[42; 16]),
    );
    let remote_before = objects(mock, &prefix);
    let err = fx.live(&real).await.err().context("wrong marker passed")?;
    assert!(
        format!("{err:#}").contains("its marker is that of another"),
        "{err:#}"
    );
    assert!(!fx.staging().exists());

    assert_eq!(disk_tree(&fx.disk)?, disk_before);
    assert_eq!(objects(mock, &prefix), remote_before);
    let conn = rusqlite::Connection::open(fx.config.join("t.db"))?;
    conn.execute(
        "UPDATE Destinations SET kind='detached', target='detached:1' WHERE kind='filesystem'",
        [],
    )?;
    let err = fx.live(&real).await.err().context("detached disk passed")?;
    assert!(
        format!("{err:#}").contains("the destination is detached"),
        "{err:#}"
    );
    assert_eq!(disk_tree(&fx.disk)?, disk_before);
    assert_eq!(objects(mock, &prefix), remote_before);
    Ok(())
}

#[tokio::test]
async fn prune_disk_stopped_canary_keeps_nonregular_obstruction_and_refuses() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let root = dir.path().join("disk");
    fs::create_dir(&root)?;
    let store = Store::Local(crate::storage::local::LocalStore::new(&root));
    let staging = dir.path().join("canaries");
    let ident = [1; 16];
    let bytes = [15; CANARY_LEN];
    let digest = BlobDigest::of(&bytes);
    let hash = hex::encode(digest.hash);
    let path = root
        .join("packs")
        .join(hash.get(..2).context("digest shard")?)
        .join(format!("{hash}.canary"));
    fs::create_dir_all(path.parent().context("pack shard")?)?;
    fs::create_dir(&path)?;
    let disk_before = disk_tree(&root)?;
    let dir = private_staging(&staging)?;
    let journal = staging.join(hex::encode(ident));
    Canary {
        hash: digest.hash,
        state: State::Disk(0),
        modified: SystemTime::now(),
    }
    .save(&journal, &dir, true)?;

    let err = prove_delete(&store, &staging, ident)
        .await
        .err()
        .context("obstruction removed")?;
    assert!(
        format!("{err:#}").contains("not a regular object"),
        "{err:#}"
    );
    assert!(path.is_dir());
    assert_eq!(disk_tree(&root)?, disk_before);
    assert!(journal.is_file());
    fs::remove_dir(&path)?;
    let disk_before = disk_tree(&root)?;
    prove_delete(&store, &staging, ident).await?;
    assert_eq!(disk_tree(&root)?, disk_before);
    assert!(!journal.exists());
    Ok(())
}

#[test]
fn prune_rejects_bare_hash_canary_journals() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let journal = dir.path().join("journal");
    for bytes in [vec![0; 32], [vec![0; 32], vec![0x80]].concat()] {
        fs::write(&journal, &bytes)?;
        assert!(read_journal(&journal, false).is_err());
        assert_eq!(fs::read(&journal)?, bytes);
    }
    Ok(())
}

#[tokio::test]
async fn prune_can_derive_the_catalog_key_without_writing_a_cache() -> Result<()> {
    let tmp = TempRoot::new()?;
    let cfg = tmp.path().join("cfg");
    let src = tmp.path().join("src");
    let disk = tmp.path().join("disk");
    fs::create_dir(&cfg)?;
    fs::create_dir(&src)?;
    let backup = created(CreateBackupRequest {
        name: "t".into(),
        config_dir: cfg.clone(),
        directories: vec![src],
        files: Vec::new(),
        destinations: vec![disk.to_str().context("non-text disk path")?.into()],
    })?;
    let cache = wkey::wkey_path(&cfg, "t");
    fs::remove_file(&cache)?;
    let lock = Arc::new(CatalogLock::try_acquire(&cfg, "t")?);
    let before = fs::read(&backup.db_path)?;
    let disk_before = disk_tree(&disk)?;
    check(&cfg, "t", None, lock, || {
        Ok(Zeroizing::new(backup.recovery_phrase))
    })
    .await?;
    assert_eq!(fs::read(&backup.db_path)?, before);
    assert!(!cache.exists());
    assert_eq!(disk_tree(&disk)?, disk_before);
    Ok(())
}

#[tokio::test]
async fn prune_canary_is_the_only_name_mutated_by_s3_preflight() -> Result<()> {
    let fx = Fixture::new()?;
    let (mock, routine) = shared();
    let s3 = S3Store::open(&S3Target::parse(&fx.target)?, &fx.namespace, routine)?;
    let admin_key = format!("admin-mutations-{}", fx.prefix);
    let admin = config(&fx.config, &admin_key, &mock.endpoint())?;
    let ident = SqliteCatalog::open_to_read(&fx.config.join("t.db"))?
        .destinations()?
        .into_iter()
        .find(|dest| dest.kind == DestinationKind::S3)
        .and_then(|dest| dest.ident)
        .context("missing S3 identity")?;
    let journal = fx.staging().join(hex::encode(ident));
    let prefix = format!("{}/", fx.prefix);
    let requests = Arc::new(Mutex::new(Vec::new()));
    mock.add_hook({
        let requests = requests.clone();
        let prefix = prefix.clone();
        move |request, _| {
            let at_destination = signed_by(request, &admin_key)
                || request.key.starts_with(&prefix)
                || (request.query.contains_key("delete")
                    && std::str::from_utf8(&request.body).is_ok_and(|body| body.contains(&prefix)));
            if at_destination && matches!(request.method.as_str(), "POST" | "PUT" | "DELETE") {
                requests
                    .lock()
                    .ok()?
                    .push((request.clone(), read_journal(&journal, true).ok().flatten()));
            }
            None
        }
    });
    let before = objects(mock, &prefix);
    let disk_before = disk_tree(&fx.disk)?;
    assert_preflight_passes(&fx, &admin).await?;
    assert_eq!(objects(mock, &prefix), before);
    assert_eq!(disk_tree(&fx.disk)?, disk_before);
    assert!(matching_uploads(mock, &prefix).is_empty());

    let requests = requests
        .lock()
        .map_err(|_| anyhow::anyhow!("request log poisoned"))?;
    assert_eq!(requests.len(), 7);
    let first = requests
        .first()
        .context("missing first create")?
        .0
        .key
        .as_str();
    assert!(first.contains("/packs/") && first.ends_with(".canary"));
    let mut puts = 0;
    let mut completions = 0;
    for (request, recorded) in &*requests {
        let key = recorded
            .as_ref()
            .context("mutation before the canary journal")?
            .key();
        assert_eq!(s3.name(&key), first);
        if request.query.contains_key("delete") {
            let body = std::str::from_utf8(&request.body)?;
            assert_eq!(body.matches("<Key>").count(), 1, "{body}");
            assert!(body.contains(&format!("<Key>{first}</Key>")), "{body}");
        } else {
            assert_eq!(request.key, first);
        }
        if request.method == "PUT" && !request.query.contains_key("partNumber")
            || request.method == "POST" && request.query.contains_key("uploadId")
        {
            assert_eq!(
                request.headers.get("if-none-match").map(String::as_str),
                Some("*")
            );
            puts += usize::from(request.method == "PUT");
            completions += usize::from(request.method == "POST");
        }
    }
    assert_eq!((puts, completions), (2, 1));
    Ok(())
}

#[tokio::test]
async fn prune_canary_recovers_a_late_put_after_its_retry_succeeded() -> Result<()> {
    prune_canary_waits_for_a_late_put(|| Answer::Disconnect).await
}

#[tokio::test]
async fn prune_canary_waits_after_a_bare_408() -> Result<()> {
    prune_canary_waits_for_a_late_put(|| Reply::new(408).into()).await
}

#[tokio::test]
async fn prune_canary_waits_after_a_gateway_timeout_with_a_refusal_code() -> Result<()> {
    prune_canary_waits_for_a_late_put(|| Reply::error(504, "AccessDenied").into()).await
}

async fn prune_canary_waits_for_a_late_put(
    reply: impl Fn() -> Answer + Send + 'static,
) -> Result<()> {
    let (mock, s3) = mocked().await?;
    let store = Store::S3(s3.clone());
    let dir = tempfile::tempdir()?;
    let staging = dir.path().join("journal");
    let ident = [5; 16];
    let journal = staging.join(hex::encode(ident));
    let pending = Arc::new(Mutex::new(None::<Request>));
    mock.hook({
        let pending = pending.clone();
        move |request, _| {
            if request.method == "PUT" && !request.query.contains_key("partNumber") {
                let mut pending = pending.lock().ok()?;
                if pending.is_none() {
                    *pending = Some(request.clone());
                    return Some(reply());
                }
            }
            None
        }
    });
    let before = objects(&mock, "");
    let err = prove_delete(&store, &staging, ident)
        .await
        .err()
        .context("lost create passed")?;
    assert!(format!("{err:#}").contains("may still arrive"), "{err:#}");
    assert_eq!(objects(&mock, ""), before);
    let canary = read_journal(&journal, true)?.context("lost canary journal")?;
    assert!(matches!(canary.state, State::Waiting));
    let request = pending
        .lock()
        .ok()
        .and_then(|mut pending| pending.take())
        .context("missing late PUT")?;
    assert_eq!(request.key, s3.name(&canary.key()));
    mock.hook(|_, _| None);
    // Apply the first request after preflight has attempted cleanup.
    assert_eq!(mock.state().answer(&request).status, 200);
    assert_hidden(&store, &canary.key()).await?;
    let err = prove_delete(&store, &staging, ident)
        .await
        .err()
        .context("young journal released")?;
    assert!(format!("{err:#}").contains("may still arrive"), "{err:#}");
    assert_eq!(objects(&mock, ""), before);

    // Check once more after the staging window before releasing the exact key.
    assert_eq!(mock.state().answer(&request).status, 200);
    File::options()
        .write(true)
        .open(&journal)?
        .set_modified(SystemTime::now() - destination::STAGING_IDLE - Duration::from_secs(1))?;
    prove_delete(&store, &staging, ident).await?;
    assert_eq!(objects(&mock, ""), before);
    assert!(mock.state().uploads.is_empty());
    assert!(!staging.exists());
    Ok(())
}

#[tokio::test]
async fn prune_canary_versioned_delete_refuses_and_releases_the_journal() -> Result<()> {
    let (mock, s3) = mocked().await?;
    let store = Store::S3(s3);
    let dir = tempfile::tempdir()?;
    let staging = dir.path().join("journal");
    let before = objects(&mock, "");
    let mut remnant = None::<(String, Vec<u8>)>;
    mock.hook(move |request, state| {
        if request.query.contains_key("delete") {
            let key = state.objects.keys().find(|name| name.ends_with(".canary"))?.clone();
            let bytes = state.objects.remove(&key)?;
            remnant = Some((key.clone(), bytes));
            return Some(Reply::new(200).body(format!(
                "<DeleteResult><Deleted><Key>{key}</Key><DeleteMarker>true</DeleteMarker>                 <DeleteMarkerVersionId>marker</DeleteMarkerVersionId></Deleted></DeleteResult>"
            )).into());
        }
        if request.query.contains_key("versions") {
            let (key, bytes) = remnant.as_ref()?;
            return Some(Reply::new(200).body(format!(
                "<ListVersionsResult><Name>bucket</Name><Prefix>{key}</Prefix><MaxKeys>1000</MaxKeys>                 <IsTruncated>false</IsTruncated>                 <Version><Key>{key}</Key><VersionId>old</VersionId><IsLatest>false</IsLatest>                 <LastModified>2026-12-01T00:00:00Z</LastModified><Size>{}</Size></Version>                 <DeleteMarker><Key>{key}</Key><VersionId>marker</VersionId><IsLatest>true</IsLatest></DeleteMarker>                 </ListVersionsResult>", bytes.len()
            )).into());
        }
        None
    });
    let err = prove_delete(&store, &staging, [6; 16])
        .await
        .err()
        .context("versioned delete passed")?;
    let shown = format!("{err:#}");
    for part in [
        "versioning",
        "ListObjectVersions",
        "/packs/",
        ".canary",
        "noncurrent versions",
        "delete markers by version ID",
    ] {
        assert!(shown.contains(part), "{shown}");
    }
    assert_eq!(objects(&mock, ""), before);
    assert!(mock.state().uploads.is_empty());
    assert!(!staging.exists());
    Ok(())
}

#[tokio::test]
async fn prune_canary_keeps_the_journal_when_delete_evidence_is_uncertain() -> Result<()> {
    let dir = tempfile::tempdir()?;
    for (step, field) in [
        ("delete", "<DeleteMarker>true</DeleteMarker>"),
        ("delete", "<DeleteMarker>false</DeleteMarker>"),
        ("delete", "<VersionId>null</VersionId>"),
        (
            "delete",
            "<DeleteMarkerVersionId>marker</DeleteMarkerVersionId>",
        ),
        (
            "delete",
            "<s:Error xmlns:s=\"urn:s3\"><Code>AccessDenied</Code></s:Error>",
        ),
        ("delete", "<NextMarker>more</NextMarker>"),
        (
            "versions",
            "<CommonPrefixes><Prefix>group</Prefix></CommonPrefixes>",
        ),
        ("versions", "<Delimiter>/</Delimiter>"),
        ("versions", "<Error><Code>AccessDenied</Code></Error>"),
        (
            "versions",
            "<Version><Key>{key}</Key><VersionId>old</VersionId><IsLatest>false</IsLatest>\
             <LastModified>2026-12-01T00:00:00Z</LastModified><Size>16</Size>\
             <Error><Code>AccessDenied</Code></Error></Version>",
        ),
        ("versions", "<NextMarker>more</NextMarker>"),
        (
            "versions",
            "<NextContinuationToken>more</NextContinuationToken>",
        ),
        ("versions", "<NextKeyMarker>more</NextKeyMarker>"),
        (
            "versions",
            "<NextVersionIdMarker>more</NextVersionIdMarker>",
        ),
        ("versions", "<Versions><Version/></Versions>"),
    ] {
        let (mock, s3) = mocked().await?;
        let store = Store::S3(s3);
        let staging = dir.path().join("journal");
        let ident = [7; 16];
        let journal = staging.join(hex::encode(ident));
        let before = objects(&mock, "");
        mock.hook(move |request, state| {
            if request.query.contains_key("delete") && step == "delete" {
                let key = state.objects.keys().find(|name| name.ends_with(".canary"))?.clone();
                state.answer(request);
                return Some(Reply::new(200).body(format!(
                    "<DeleteResult><Deleted><Key>{key}</Key>{field}</Deleted></DeleteResult>"
                )).into());
            }
            if request.query.contains_key("versions") && step == "versions" {
                let key = request.query.get("prefix")?;
                let field = field.replace("{key}", key);
                return Some(Reply::new(200).body(format!(
                    "<ListVersionsResult><Name>bucket</Name><Prefix>{key}</Prefix><MaxKeys>1000</MaxKeys>                     <IsTruncated>false</IsTruncated>{field}</ListVersionsResult>"
                )).into());
            }
            if request.query.contains_key("versions") && field.starts_with("<s:Error") {
                let key = request.query.get("prefix")?;
                return Some(Reply::new(200).body(format!(
                    "<ListVersionsResult><Name>bucket</Name><Prefix>{key}</Prefix><MaxKeys>1000</MaxKeys>\
                     <IsTruncated>false</IsTruncated><DeleteMarker><Key>{key}</Key><VersionId>old</VersionId>\
                     </DeleteMarker></ListVersionsResult>"
                )).into());
            }
            None
        });
        assert!(
            prove_delete(&store, &staging, ident).await.is_err(),
            "{field}"
        );
        assert!(read_journal(&journal, true)?.is_some(), "{field}");
        assert_eq!(objects(&mock, ""), before);
        assert!(mock.state().uploads.is_empty());
        mock.hook(|_, _| None);
        prove_delete(&store, &staging, ident).await?;
        assert_eq!(objects(&mock, ""), before);
        assert!(!staging.exists());
    }
    Ok(())
}

#[tokio::test]
async fn s3_xml_canary_recovery_preserves_journal_and_bytes() -> Result<()> {
    let (mock, s3) = mocked().await?;
    let store = Store::S3(s3.clone());
    let dir = tempfile::tempdir()?;
    let staging = dir.path().join("journal");
    let ident = [7; 16];
    let journal = staging.join(hex::encode(ident));
    mock.hook(|request, _| {
        request
            .query
            .contains_key("delete")
            .then(|| Reply::error(403, "AccessDenied").into())
    });
    assert!(prove_delete(&store, &staging, ident).await.is_err());
    let saved = fs::read(&journal)?;
    let canary =
        read_journal(&journal, true)?.context("missing canary journal after delete refusal")?;
    let key = canary.key();
    let name = s3.name(&key);
    let bytes = store.get_whole(&key, CANARY_LEN as u64).await?;

    for field in [
        "<NextMarker>more</NextMarker>",
        "<NextKeyMarker>more</NextKeyMarker>",
        "<NextVersionIdMarker>more</NextVersionIdMarker>",
        "<NextContinuationToken>more</NextContinuationToken>",
        "<Error><Code>InternalError</Code></Error>",
        "InternalError",
        "&lt;Error&gt;InternalError&lt;/Error&gt;",
        "<![CDATA[<Error><Code>InternalError</Code></Error>]]>",
    ] {
        let name = name.clone();
        mock.hook(move |request, _| {
            if request.method == "HEAD" && request.key == name {
                return Some(Reply::error(404, "NoSuchKey").into());
            }
            if request.query.get("prefix")? != &name || !request.query.contains_key("list-type") {
                return None;
            }
            let max = request.query.get("max-keys")?;
            Some(Reply::new(200).body(format!(
                "<ListBucketResult><Name>bucket</Name><Prefix>{name}</Prefix><MaxKeys>{max}</MaxKeys>\
                 <KeyCount>0</KeyCount><IsTruncated>false</IsTruncated>{field}</ListBucketResult>"
            )).into())
        });
        let err = prove_delete(&store, &staging, ident)
            .await
            .err()
            .with_context(|| format!("the contradictory listing settled the journal: {field}"))?;
        assert!(
            matches!(
                err.downcast_ref::<S3Error>().map(|err| err.kind),
                Some(Kind::Protocol(_))
            ),
            "{field}: {err:#}"
        );
        assert_eq!(fs::read(&journal)?, saved, "{field}");
        assert_eq!(
            store.get_whole(&key, CANARY_LEN as u64).await?,
            bytes,
            "{field}"
        );
    }
    Ok(())
}

#[tokio::test]
async fn s3_xml_canary_keeps_journal_after_false_delete_acknowledgment() -> Result<()> {
    let (mock, s3) = mocked().await?;
    let store = Store::S3(s3);
    let dir = tempfile::tempdir()?;
    let staging = dir.path().join("journal");
    let ident = [7; 16];
    let journal = staging.join(hex::encode(ident));
    for field in [
        "<Error><Code>InternalError</Code></Error>",
        "InternalError",
        "<![CDATA[<Error><Code>InternalError</Code></Error>]]>",
        "<NextKeyMarker>more</NextKeyMarker>",
        "<NextVersionIdMarker>more</NextVersionIdMarker>",
        "<NextMarker>more</NextMarker>",
        "<NextContinuationToken>more</NextContinuationToken>",
        "&lt;Error&gt;InternalError&lt;/Error&gt;",
    ] {
        mock.hook(move |request, state| {
            if request.query.contains_key("delete") {
                let key = state.objects.keys().find(|name| name.ends_with(".canary"))?;
                return Some(Reply::new(200).body(format!(
                    "<DeleteResult><Deleted><Key>{key}</Key></Deleted></DeleteResult>"
                )).into());
            }
            let start = request.query.get("start-after")?;
            let prefix = request.query.get("prefix")?;
            Some(Reply::new(200).body(format!(
                "<ListBucketResult><Name>bucket</Name><Prefix>{prefix}</Prefix><MaxKeys>1000</MaxKeys>\
                 <IsTruncated>false</IsTruncated><KeyCount>0</KeyCount><StartAfter>{start}</StartAfter>\
                 {field}</ListBucketResult>"
            )).into())
        });
        assert!(
            prove_delete(&store, &staging, ident).await.is_err(),
            "{field}"
        );
        let canary = read_journal(&journal, true)?.context("lost canary journal")?;
        let bytes = store.get_whole(&canary.key(), CANARY_LEN as u64).await?;
        assert_eq!(BlobDigest::of(&bytes).hash, canary.hash, "{field}");
        mock.hook(|_, _| None);
        prove_delete(&store, &staging, ident).await?;
        assert!(!staging.exists());
    }
    Ok(())
}

#[tokio::test]
async fn prune_refuses_contradictory_object_lock_responses() -> Result<()> {
    let (mock, s3) = mocked().await?;
    let dir = tempfile::tempdir()?;
    let staging = dir.path().join("journal");
    let before = objects(&mock, "");
    let store = Store::S3(s3);
    for (status, xml) in [
        (
            200,
            "<Error><Code>InternalError</Code><ObjectLockEnabled>Disabled</ObjectLockEnabled></Error>",
        ),
        (
            200,
            "<ObjectLockConfiguration><ObjectLockEnabled>Disabled</ObjectLockEnabled><Error><Code>AccessDenied</Code></Error></ObjectLockConfiguration>",
        ),
        (
            404,
            "<Error><Code>ObjectLockConfigurationNotFoundError</Code><Error><Code>AccessDenied</Code></Error></Error>",
        ),
    ] {
        mock.hook(move |request, _| {
            request
                .query
                .contains_key("object-lock")
                .then(|| Reply::new(status).body(xml).into())
        });
        assert!(
            prove_delete(&store, &staging, [3; 16]).await.is_err(),
            "{xml}"
        );
    }
    assert_eq!(objects(&mock, ""), before);
    assert_eq!(mock.state().log, ["GET ?object-lock"; 3]);
    assert!(!staging.exists());
    Ok(())
}

#[tokio::test]
async fn prune_admin_config_path_and_contents_are_absent_from_the_full_error() -> Result<()> {
    let fx = Fixture::new()?;
    let (mock, _) = shared();
    let prefix = format!("{}/", fx.prefix);
    let remote_before = objects(mock, &prefix);
    let disk_before = disk_tree(&fx.disk)?;
    let path = fx.config.join("private-admin-path.yml");
    for (contents, mode, expected) in [
        (None, 0o600, "cannot read the S3 admin config"),
        (
            Some("private-text: ["),
            0o600,
            "the S3 admin config is invalid",
        ),
        (Some("hosts: {}"), 0o600, "is not in the S3 admin config"),
        (
            Some("hosts: {}"),
            0o644,
            "the S3 admin config must be a private regular file",
        ),
    ] {
        if let Some(contents) = contents {
            fs::write(&path, contents)?;
            fs::set_permissions(&path, fs::Permissions::from_mode(mode))?;
        }
        let err = fx
            .live(&path)
            .await
            .err()
            .context("invalid admin config passed")?;
        let shown = format!("{err:#}");
        assert!(shown.contains(expected), "{shown}");
        assert!(
            !shown.contains("private-admin-path") && !shown.contains("private-text"),
            "{shown}"
        );
        assert_eq!(disk_tree(&fx.disk)?, disk_before);
        assert_eq!(objects(mock, &prefix), remote_before);
    }
    Ok(())
}
