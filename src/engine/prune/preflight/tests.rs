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

mod credentials;
mod history;
mod r2;
mod versioning;

// Copy only each authenticated marker to a private loopback bucket. Tests
// can now change bucket-wide policy without affecting other fixtures.
pub(super) fn versioned_sites(mocks: &[&Mock]) -> Result<(TempRoot, PathBuf, Admitted)> {
    let hosts = if mocks.len() == 1 {
        &["mock"][..]
    } else {
        &["mock", "locked"][..]
    };
    let fx = Fixture::with_hosts(hosts)?;
    let lock = Arc::new(CatalogLock::try_acquire(&fx.config, "t")?);
    let catalog = fx.catalog()?;
    let key = catalog.prune_writer()?;
    let mut entries = Vec::new();
    let mut servers = mocks.iter();
    for dest in catalog.destinations()? {
        let store = if dest.kind == DestinationKind::S3 {
            let mock = servers.next().context("missing private bucket")?;
            let target = S3Target::parse(&dest.target)?;
            let config = config(&fx.config, &format!("key-{}", dest.id), &mock.endpoint())?;
            let config = if target.host() == "mock" {
                config
            } else {
                fs::write(
                    &config,
                    fs::read_to_string(&config)?.replace("  mock:", "  locked:"),
                )?;
                config
            };
            let s3 = S3Store::for_prune(&target, &fx.namespace, &config, None)?;
            let marker = s3.name(&ObjectKey::Format1Marker);
            let original = if target.host() == "mock" {
                &shared().0
            } else {
                crate::storage::s3::mock::locked()
            };
            let bytes = original
                .state()
                .objects
                .get(&marker)
                .context("missing marker")?
                .clone();
            mock.state().objects.insert(marker, bytes);
            Store::S3(s3)
        } else {
            open_store(&dest, &fx.namespace, None)?
        };
        entries.push((
            dest.clone(),
            dest.label(),
            store.holding(lock.clone()),
            None,
        ));
    }
    let staging = fx.staging();
    Ok((
        fx.root,
        staging,
        Admitted {
            refused: Vec::new(),
            versioned: BTreeSet::new(),
            catalog,
            key: Arc::new(key),
            entries,
        },
    ))
}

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
            retention: None,
        },
        Destination {
            id: 2,
            kind: DestinationKind::S3,
            target: "s3://mock/bucket".into(),
            ident: Some([2; 16]),
            heads: crate::db::sqlite::KnownHeads::default(),
            retention: None,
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
    root: TempRoot,
    config: PathBuf,
    disk: PathBuf,
    file: PathBuf,
    target: String,
    prefix: String,
    namespace: Namespace,
    phrase: String,
}

impl Fixture {
    /// A backup at a disk and at an S3 destination.
    fn new() -> Result<Self> {
        Self::with_hosts(&["mock"])
    }

    /// A backup at a disk alone.
    fn on_disk() -> Result<Self> {
        Self::with_hosts(&[])
    }

    fn with_hosts(hosts: &[&str]) -> Result<Self> {
        let tmp = TempRoot::new()?;
        let cfg = tmp.path().join("cfg");
        let disk = tmp.path().join("disk");
        let source = tmp.path().join("src");
        crate::engine::create::make_config_dir(&cfg)?;
        fs::create_dir(&source)?;
        let file = source.join("file");
        fs::write(&file, b"first")?;
        let prefix = format!("prune-{:032x}", rand::random::<u128>());
        let target = format!("s3://{}/bucket/{prefix}", hosts.first().unwrap_or(&"mock"));
        let mut destinations = vec![disk.to_str().context("non-text disk path")?.to_owned()];
        destinations.extend(
            hosts
                .iter()
                .map(|host| format!("s3://{host}/bucket/{prefix}")),
        );
        let backup = created(CreateBackupRequest {
            retention: Vec::new(),
            name: "t".into(),
            config_dir: cfg.clone(),
            directories: vec![source],
            files: Vec::new(),
            destinations,
        })?;
        let namespace =
            Namespace::format1(&SqliteCatalog::open_to_read(&cfg.join("t.db"))?.backup_id()?);
        Ok(Self {
            root: tmp,
            config: cfg,
            disk,
            file,
            target,
            prefix,
            namespace,
            phrase: backup.recovery_phrase,
        })
    }

    async fn run(&self) -> Result<()> {
        Box::pin(actions::run::handle(
            Action::Run {
                label: None,
                strict: false,
                s3_limits: Vec::new(),
                json: false,
                name: "t".into(),
                gitignore: false,
                no_ignore: false,
                exclude_caches: false,
                dry_run: false,
                metadata_only: false,
                rehash: false,
                ignore_inode: false,
                ignore_ctime: false,
                accept_unmounted: Vec::new(),
                carry_unmounted: false,
                allow_absent: false,
                temp_dir: None,
                wait: false,
            },
            GlobalArgs::new(&self.config, true),
        ))
        .await
    }

    async fn live(&self, admin: Option<&Path>) -> Result<()> {
        self.live_with_approval(admin, None).await
    }

    async fn live_with_approval(
        &self,
        admin: Option<&Path>,
        allow_large: Option<u64>,
    ) -> Result<()> {
        Box::pin(actions::prune::handle(
            Action::Prune {
                yes: true,
                abandon: None,
                json: false,
                name: "t".into(),
                policy: crate::engine::prune::Retention {
                    last: 1,
                    ..Default::default()
                },
                min_dead_percent: 50,
                max_repack: 0,
                s3_admin_config: admin.map(Path::to_path_buf),
                deep: false,
                allow_large,
                wait: false,
                dry_run: false,
            },
            &GlobalArgs::new(&self.config, true),
        ))
        .await
    }

    fn staging(&self) -> PathBuf {
        self.config.join(".backup-scratch-prune-t")
    }
}

async fn restore_head(fx: &Fixture, generation: u64, expected: &[u8]) -> Result<()> {
    use crate::engine::{
        recover::Recovery,
        restore::{RestoreOptions, restore, select},
    };
    let config = fx.root.path().join(format!("recovered-{generation}"));
    crate::engine::create::make_config_dir(&config)?;
    Box::pin(Recovery::begin(&config, "t")?.recover(
        &fx.target,
        Some(generation),
        || Ok(Zeroizing::new(fx.phrase.clone())),
        crate::engine::recover::CONFIRMED,
    ))
    .await?;
    let into = fx.root.path().join(format!("out-{generation}"));
    fs::create_dir(&into)?;
    let selected = select(&config, "t", None, None)?.context("recovered version")?;
    let restored = Box::pin(restore(
        selected,
        crate::engine::recipients::parse_phrase(&fx.phrase)?,
        &RestoreOptions {
            into: into.clone(),
            overwrite: false,
            wider_modes: false,
            temp_dir: None,
        },
    ))
    .await?;
    assert_eq!(fs::read(into.join(fx.file.strip_prefix("/")?))?, expected);
    assert!(restored.is_complete(), "{restored:?}");
    Ok(())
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

/// Each file of a catalog by its name, with its bytes when it is there.
type CatalogFiles = Vec<(&'static str, Option<Vec<u8>>)>;

/// The bytes of the catalog of `t` in `config`, of its WAL where there is
/// one, and of its key cache: what a refused prune leaves as it was.
fn catalog_files(config: &Path) -> Result<CatalogFiles> {
    ["t.db", "t.db-wal", "t.writer"]
        .into_iter()
        .map(|name| match fs::read(config.join(name)) {
            Ok(bytes) => Ok((name, Some(bytes))),
            Err(err) if name == "t.db-wal" && err.kind() == std::io::ErrorKind::NotFound => {
                Ok((name, None))
            }
            Err(err) => Err(err.into()),
        })
        .collect()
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
        Box::pin(actions::verify::handle(
            Action::Verify {
                json: false,
                name: "t".into(),
                repair,
                temp_dir: None,
                depth: crate::engine::verify::Depth::Bytes,
                wait: false,
                protection: false,
            },
            &GlobalArgs::new(&fx.config, true),
        ))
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
    fx.history().await?;
    run_and_verify(&fx).await?;
    assert_eq!(refused.load(Ordering::Relaxed), 0);

    let writer = rusqlite::Connection::open(fx.config.join("t.db"))?;
    writer.execute_batch("PRAGMA wal_autocheckpoint=0")?;
    writer.query_row("SELECT COUNT(*) FROM Versions", [], |row| {
        row.get::<_, i64>(0)
    })?;
    let read = || catalog_files(&fx.config);
    let before = read()?;
    assert!(before.iter().all(|(_, bytes)| bytes.is_some()));
    let store = Store::S3(S3Store::open(
        &S3Target::parse(&fx.target)?,
        &fx.namespace,
        routine,
    )?);
    let disk_before = disk_tree(&fx.disk)?;
    let prefix = format!("{}/", fx.prefix);
    let remote_before = objects(mock, &prefix);
    let temp_admin = config(&fx.config, &temp_key, &mock.endpoint())?;
    assert!(!fx.staging().exists());
    let err = fx
        .live_with_approval(None, Some(5))
        .await
        .err()
        .context("routine key without archival delete passed")?;
    let shown = format!("{err:#}");
    assert!(shown.contains("Cannot prove deletion"), "{shown}");
    assert!(
        shown.contains("with the destination key") && shown.contains("--s3-admin-config FILE"),
        "{shown}"
    );
    assert!(
        !shown.contains("config.yml") && !shown.contains(&escaped_path(&temp_admin)),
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

    let err = fx
        .live_with_approval(Some(&temp_admin), Some(5))
        .await
        .err()
        .context("override without archival delete passed")?;
    let shown = format!("{err:#}");
    assert!(shown.contains("grants in the S3 admin config"), "{shown}");
    assert!(!shown.contains(&escaped_path(&temp_admin)), "{shown}");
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
    fx.live_with_approval(Some(&admin), Some(5)).await?;
    Ok(())
}

async fn assert_preflight_passes(fx: &Fixture, admin: &Path) -> Result<()> {
    let lock = Arc::new(CatalogLock::try_acquire(&fx.config, "t")?);
    check(&fx.config, "t", Some(admin), lock, || {
        anyhow::bail!("missing cached key")
    })
    .await?;
    assert!(!fx.staging().exists());
    Ok(())
}

#[tokio::test]
async fn prune_mixed_delete_settles_only_confirmed_keys_and_reports_both_refusals() -> Result<()> {
    let fx = Fixture::new()?;
    let catalog = SqliteCatalog::open(&fx.config.join("t.db"))?;
    let dest = catalog
        .destinations()?
        .into_iter()
        .find(|dest| dest.kind == DestinationKind::S3)
        .context("S3 destination")?;
    let ident = dest.ident.context("marker")?;
    let store = open_store(&dest, &fx.namespace, None)?;
    // Five distinct names go in a single POST, not single-key windows.
    let keys = [1, 2, 3, 4, 5].map(|id| {
        ObjectKey::CatalogPiece(BlobDigest {
            hash: [id; 32],
            len: 1,
        })
    });
    catalog.record_delete_intents(dest.id, ident, &keys, 1, 0)?;
    let [gone, unsupported, denied, unknown, _] = keys.each_ref().map(|key| store.object_name(key));
    shared().0.add_hook(move |request, _| {
        let body = std::str::from_utf8(&request.body).ok()?;
        (request.query.contains_key("delete") && body.contains(&gone)).then(|| {
            Reply::new(200).body(format!(
                "<DeleteResult><Deleted><Key>{gone}</Key></Deleted>\
                 <Error><Key>{denied}</Key><Code>AccessDenied</Code><Message>PRIVATE</Message></Error>\
                 <Error><Key>{unsupported}</Key><Code>UnsupportedOperation</Code><Message>PRIVATE</Message></Error>\
                 <Error><Key>{unknown}</Key><Code>PRIVATE</Code></Error></DeleteResult>"
            )).into()
        })
    });
    let cache = catalog.prune_writer()?;
    let err = crate::engine::prune::delete::resume(&catalog, &dest, &store, &cache)
        .await
        .err()
        .context("mixed delete passed")?;
    let pending = catalog.delete_intents_page(ident, "pending", true, 0, 10)?;
    let [gone, unsupported, denied, unknown, omitted] = keys;
    let reason = |key: &ObjectKey| {
        pending
            .iter()
            .find(|row| row.key == *key)
            .and_then(|row| row.reason.as_deref())
    };
    assert_eq!(pending.len(), 4);
    assert!(reason(&gone).is_none());
    for (key, expected) in [
        (unsupported, "provider does not support"),
        (denied, "--s3-admin-config FILE"),
        (unknown, "per-object deletion error"),
        (omitted, "not acknowledged"),
    ] {
        let text = reason(&key).context("missing refusal")?;
        assert!(
            text.contains(expected) && !text.contains("PRIVATE"),
            "{text}"
        );
    }
    let shown = format!("{err:#}");
    assert!(
        shown.contains("provider does not support")
            && shown.contains("--s3-admin-config FILE")
            && !shown.contains("PRIVATE"),
        "{shown}"
    );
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
    let catalog_before = catalog_files(&fx.config)?;
    for (path, expected) in [(&same, "must differ"), (&remote, "endpoint does not match")] {
        let err = fx
            .live(Some(path))
            .await
            .err()
            .context("invalid config passed")?;
        assert!(format!("{err:#}").contains(expected), "{err:#}");
        assert!(!fx.staging().exists());
        assert_eq!(disk_tree(&fx.disk)?, disk_before);
        assert_eq!(objects(mock, &prefix), remote_before);
        assert_eq!(catalog_files(&fx.config)?, catalog_before);
    }
    assert_eq!(requests.load(Ordering::Relaxed), 0);
    assert_eq!(other.state().log, Vec::<String>::new());

    let offline = fx.config.join("offline");
    fs::rename(&fx.disk, &offline)?;
    let err = fx
        .live(Some(&real))
        .await
        .err()
        .context("offline disk passed")?;
    assert!(
        format!("{err:#}").contains("mount the original disk"),
        "{err:#}"
    );
    assert!(!fx.disk.exists());
    assert_eq!(disk_tree(&offline)?, disk_before);
    assert_eq!(objects(mock, &prefix), remote_before);
    assert_eq!(catalog_files(&fx.config)?, catalog_before);
    fs::rename(&offline, &fx.disk)?;

    let key = fx.catalog()?.prune_writer()?;
    let marker = format!("{}/{}/destination", fx.prefix, fx.namespace);
    mock.state().objects.insert(
        marker,
        crate::format1::marker::Marker::new(
            crate::format1::tree::DestinationId::parse(&[42; 16])?,
            key.certificate().identity().clone(),
        )
        .encode()
        .to_vec(),
    );
    let remote_before = objects(mock, &prefix);
    let err = fx
        .live(Some(&real))
        .await
        .err()
        .context("wrong marker passed")?;
    assert!(
        format!("{err:#}").contains("Destination marker does not match"),
        "{err:#}"
    );
    assert!(!fx.staging().exists());

    assert_eq!(disk_tree(&fx.disk)?, disk_before);
    assert_eq!(objects(mock, &prefix), remote_before);
    assert_eq!(catalog_files(&fx.config)?, catalog_before);
    let conn = rusqlite::Connection::open(fx.config.join("t.db"))?;
    conn.execute(
        "UPDATE Destinations SET kind='detached', target='detached:1' WHERE kind='filesystem'",
        [],
    )?;
    let catalog_before = catalog_files(&fx.config)?;
    let err = fx
        .live(Some(&real))
        .await
        .err()
        .context("detached disk passed")?;
    assert!(
        format!("{err:#}").contains("the destination is detached"),
        "{err:#}"
    );
    assert_eq!(disk_tree(&fx.disk)?, disk_before);
    assert_eq!(objects(mock, &prefix), remote_before);
    assert_eq!(catalog_files(&fx.config)?, catalog_before);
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
        r2: false,
        modified: SystemTime::now(),
    }
    .save(&journal, &dir, true)?;

    let err = prove_delete(&store, &staging, ident, None)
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
    prove_delete(&store, &staging, ident, None).await?;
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
async fn prune_refuses_a_missing_writer_without_touching_the_destination() -> Result<()> {
    let tmp = TempRoot::new()?;
    let cfg = tmp.path().join("cfg");
    let src = tmp.path().join("src");
    let disk = tmp.path().join("disk");
    crate::engine::create::make_config_dir(&cfg)?;
    fs::create_dir(&src)?;
    let backup = created(CreateBackupRequest {
        retention: Vec::new(),
        name: "t".into(),
        config_dir: cfg.clone(),
        directories: vec![src],
        files: Vec::new(),
        destinations: vec![disk.to_str().context("non-text disk path")?.into()],
    })?;
    let cache = cfg.join("t.writer");
    fs::remove_file(&cache)?;
    let lock = Arc::new(CatalogLock::try_acquire(&cfg, "t")?);
    let before = fs::read(&backup.db_path)?;
    let disk_before = disk_tree(&disk)?;
    let told = check(&cfg, "t", None, lock, || {
        Ok(Zeroizing::new(backup.recovery_phrase))
    })
    .await
    .err()
    .context("went on without a writer")?;
    assert!(told.to_string().contains("t.writer is missing"), "{told:#}");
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
    let err = prove_delete(&store, &staging, ident, None)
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
    let err = prove_delete(&store, &staging, ident, None)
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
    prove_delete(&store, &staging, ident, None).await?;
    assert_eq!(objects(&mock, ""), before);
    assert!(mock.state().uploads.is_empty());
    assert!(!staging.exists());
    Ok(())
}

#[tokio::test]
async fn key_only_prune_accepts_ignored_completion_but_journals_a_wrong_receipt() -> Result<()> {
    let (mock, s3) = mocked().await?;
    let store = Store::S3(s3);
    let dir = tempfile::tempdir()?;
    let staging = dir.path().join("journal");
    let ident = [6; 16];
    mock.hook(|request, state| {
        if request.method != "POST" || !request.query.contains_key("uploadId") {
            return None;
        }
        let mut forwarded = request.clone();
        forwarded.headers.remove("if-none-match");
        let mut answer = state.answer(&forwarded);
        answer.body = String::from_utf8_lossy(&answer.body)
            .replace("<Bucket>bucket</Bucket>", "<Bucket>other</Bucket>")
            .into_bytes();
        Some(answer.into())
    });
    let before = objects(&mock, "");
    let err = prove_delete(&store, &staging, ident, None)
        .await
        .err()
        .context("completion for another bucket passed")?;
    assert!(format!("{err:#}").contains("may still arrive"), "{err:#}");
    let journal = staging.join(hex::encode(ident));
    let saved = read_journal(&journal, true)?.context("missing journal")?;
    assert!(matches!(saved.state, State::Waiting));
    assert_eq!(objects(&mock, ""), before);

    File::options()
        .write(true)
        .open(&journal)?
        .set_modified(SystemTime::now() - destination::STAGING_IDLE - Duration::from_secs(1))?;
    mock.hook(|request, state| {
        if request.method != "POST" || !request.query.contains_key("uploadId") {
            return None;
        }
        let mut forwarded = request.clone();
        forwarded.headers.remove("if-none-match");
        Some(state.answer(&forwarded).into())
    });
    prove_delete(&store, &staging, ident, None).await?;
    assert_eq!(objects(&mock, ""), before);
    assert!(mock.state().uploads.is_empty());
    assert!(!staging.exists());
    Ok(())
}

#[tokio::test]
async fn a_canary_put_version_id_outside_r2_stops_prune() -> Result<()> {
    let (mock, s3) = mocked().await?;
    mock.hook(|request, state| {
        (request.method == "PUT" && request.query.is_empty()).then(|| {
            state
                .answer(request)
                .header("x-amz-version-id", "upload-id")
                .into()
        })
    });
    let dir = tempfile::tempdir()?;
    let proof = prove_delete(&Store::S3(s3), &dir.path().join("journal"), [6; 16], None).await;
    assert!(proof.is_err_and(|err| format!("{err:#}").contains("version ID")));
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
    let err = prove_delete(&store, &staging, [6; 16], None)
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
            prove_delete(&store, &staging, ident, None).await.is_err(),
            "{field}"
        );
        assert!(read_journal(&journal, true)?.is_some(), "{field}");
        assert_eq!(objects(&mock, ""), before);
        assert!(mock.state().uploads.is_empty());
        mock.hook(|_, _| None);
        prove_delete(&store, &staging, ident, None).await?;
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
    assert!(prove_delete(&store, &staging, ident, None).await.is_err());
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
        let err = prove_delete(&store, &staging, ident, None)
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
            prove_delete(&store, &staging, ident, None).await.is_err(),
            "{field}"
        );
        let canary = read_journal(&journal, true)?.context("lost canary journal")?;
        let bytes = store.get_whole(&canary.key(), CANARY_LEN as u64).await?;
        assert_eq!(BlobDigest::of(&bytes).hash, canary.hash, "{field}");
        mock.hook(|_, _| None);
        prove_delete(&store, &staging, ident, None).await?;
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
            prove_delete(&store, &staging, [3; 16], None).await.is_err(),
            "{xml}"
        );
    }
    assert_eq!(objects(&mock, ""), before);
    assert_eq!(mock.state().log, ["GET ?object-lock"; 3]);
    assert!(!staging.exists());
    Ok(())
}

#[tokio::test]
async fn prune_unsupported_lock_read_prevents_archival_deletion() -> Result<()> {
    let (mock, s3) = mocked().await?;
    mock.hook(|request, _| {
        request
            .query
            .contains_key("object-lock")
            .then(|| Reply::error(501, "NotImplemented").into())
    });
    let dir = tempfile::tempdir()?;
    let refused = prove_delete(&Store::S3(s3), &dir.path().join("journal"), [3; 16], None).await;
    assert_eq!(mock.state().log, ["GET ?object-lock"]);
    let err = refused
        .err()
        .context("unsupported lock read allowed prune")?;
    let shown = format!("{err:#}");
    assert!(
        shown.contains("GetObjectLockConfiguration") && shown.contains("provider does not support"),
        "{shown}"
    );
    Ok(())
}

#[tokio::test]
async fn prune_missing_routine_keys_require_config_even_with_an_override() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let endpoint = shared().0.endpoint();
    let routine = config(dir.path(), "routine", &endpoint)?;
    let admin = config(dir.path(), "admin", &endpoint)?;
    fs::write(
        &routine,
        fs::read_to_string(&routine)?.replace("private-secret", "''"),
    )?;
    let target = S3Target::parse("s3://mock/bucket")?;
    let namespace = Namespace::format1(&crate::format1::sign::BackupId::parse(&[1; 32])?);
    let ordinary = S3Store::open(&target, &namespace, &routine)
        .err()
        .context("missing routine secret passed")?
        .to_string();
    assert!(ordinary.contains("AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY"));
    for path in [None, Some(admin.as_path())] {
        let err = S3Store::for_prune(&target, &namespace, &routine, path)
            .err()
            .context("prune accepted a missing routine secret")?;
        let shown = format!("{err:#}");
        assert!(
            shown.contains("config.yml") && !shown.contains("AWS_"),
            "{shown}"
        );
    }
    Ok(())
}

#[tokio::test]
async fn prune_admin_config_path_and_contents_are_absent_from_the_full_error() -> Result<()> {
    let fx = Fixture::new()?;
    let (mock, _) = shared();
    let prefix = format!("{}/", fx.prefix);
    let remote_before = objects(mock, &prefix);
    let disk_before = disk_tree(&fx.disk)?;
    let traffic = Traffic::watch(&fx);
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
        let result = fx.live(Some(&path)).await;
        assert_eq!(traffic.reads.load(Ordering::Relaxed), 0);
        let err = result.err().context("invalid admin config passed")?;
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

struct Traffic {
    writes: AtomicUsize,
    reads: AtomicUsize,
    closure_gets: Mutex<BTreeMap<String, usize>>,
    deny_packs: AtomicUsize,
    deny_pins: AtomicUsize,
}

impl Traffic {
    fn watch(fx: &Fixture) -> Arc<Self> {
        let traffic = Arc::new(Self {
            writes: AtomicUsize::new(0),
            reads: AtomicUsize::new(0),
            closure_gets: Mutex::new(BTreeMap::new()),
            deny_packs: AtomicUsize::new(0),
            deny_pins: AtomicUsize::new(0),
        });
        let counters = traffic.clone();
        let prefix = format!("{}/", fx.prefix);
        shared().0.add_hook(move |request, _| {
            let body = std::str::from_utf8(&request.body).unwrap_or_default();
            if !request.key.starts_with(&prefix)
                && !request.query.values().any(|value| value.contains(&prefix))
                && !body.contains(&prefix)
            {
                return None;
            }
            counters.reads.fetch_add(1, Ordering::Relaxed);
            if matches!(request.method.as_str(), "POST" | "PUT" | "DELETE") {
                counters.writes.fetch_add(1, Ordering::Relaxed);
            }
            if request.method == "GET"
                && request.key.contains("/catalog-")
                && let Ok(mut by_key) = counters.closure_gets.lock()
            {
                *by_key.entry(request.key.clone()).or_default() += 1;
            }
            let denied = (counters.deny_packs.load(Ordering::Relaxed) != 0
                && request.query.contains_key("delete")
                && body.contains("/packs/")
                && !body.contains(".canary"))
                || (counters.deny_pins.load(Ordering::Relaxed) != 0
                    && request
                        .query
                        .get("prefix")
                        .is_some_and(|name| name.contains("/catalog-pieces/")));
            denied.then(|| Reply::error(403, "AccessDenied").into())
        });
        traffic
    }
}

impl Fixture {
    async fn history(&self) -> Result<()> {
        let source = self.file.parent().context("source directory")?;
        fs::write(source.join("stable"), b"unchanged")?;
        fs::write(source.join("dead"), b"only in the first version")?;
        self.run().await?;
        fs::remove_file(source.join("dead"))?;
        fs::write(&self.file, b"second")?;
        self.run().await?;
        fs::write(&self.file, b"third")?;
        self.run().await
    }

    fn catalog(&self) -> Result<SqliteCatalog> {
        SqliteCatalog::open_to_read(&self.config.join("t.db"))
    }

    fn head_name(&self, n: u64) -> Result<String> {
        Ok(format!(
            "{}/{}/{}",
            self.prefix,
            self.namespace,
            crate::engine::prune::testing::name(&self.catalog()?, n)?
        ))
    }
    fn admin(&self) -> Result<PathBuf> {
        config(
            &self.config,
            &format!("admin-{}", self.prefix),
            &shared().0.endpoint(),
        )
    }

    async fn prune(
        &self,
        admin: Option<&Path>,
        last: u64,
    ) -> Result<(Result<()>, crate::engine::prune::live::Summary)> {
        use crate::engine::prune::{Event, RepackLimits, Request, Retention, run};
        let mut summary = None;
        let lock = Arc::new(CatalogLock::try_acquire(&self.config, "t")?);
        let result = Box::pin(run(
            &Request {
                config: &self.config,
                name: "t",
                admin,
                policy: &Retention {
                    last,
                    ..Retention::default()
                },
                limits: RepackLimits::default(),
                deep: false,
                allow_large: None,
            },
            lock,
            || anyhow::bail!("unexpected request for previous-term recovery words"),
            |event| {
                if let Event::Summary(value) = event {
                    summary = Some(value.clone());
                }
                Ok(())
            },
        ))
        .await;
        if let Some(summary) = summary {
            Ok((result, summary))
        } else {
            result?;
            anyhow::bail!("live prune did not report")
        }
    }

    async fn loose_piece(&self, store: &Store, bytes: &[u8], old: bool) -> Result<ObjectKey> {
        let spool = Spooled::of(bytes.to_vec());
        let digest = spool.digest();
        let key = ObjectKey::CatalogPiece(digest);
        store.create_spooled(&key, &spool).await?;
        if old && matches!(store, Store::Local(_)) {
            self.age_disk_piece(&key)?;
        }
        Ok(key)
    }

    fn age_disk_piece(&self, key: &ObjectKey) -> Result<()> {
        let ObjectKey::CatalogPiece(digest) = key else {
            anyhow::bail!("expected a catalog piece");
        };
        let hash = hex::encode(digest.hash);
        fs::File::open(
            self.disk
                .join(self.namespace.as_str())
                .join("catalog-pieces")
                .join(hash.get(..2).context("piece shard")?)
                .join(hash),
        )?
        .set_modified(SystemTime::now() - destination::STAGING_IDLE - Duration::from_secs(60))?;
        Ok(())
    }

    async fn recover_kept(&self, target: &str, slot: &str) -> Result<()> {
        self.recover_since(target, slot, 2).await
    }

    async fn recover_since(&self, target: &str, slot: &str, first: i64) -> Result<()> {
        use crate::engine::{
            recover::Recovery,
            restore::{RestoreOptions, restore, select},
        };
        let config = self.root.path().join(slot);
        crate::engine::create::make_config_dir(&config)?;
        let recovered = Box::pin(Recovery::begin(&config, "t")?.recover(
            target,
            None,
            || Ok(Zeroizing::new(self.phrase.clone())),
            crate::engine::recover::CONFIRMED,
        ))
        .await?;
        assert_eq!(recovered.version, 3);
        assert!(select(&config, "t", None, Some(1)).is_err());
        // Leave only the chosen destination available to the reader.
        let catalog = SqliteCatalog::open(&recovered.db_path)?;
        for at in catalog.destinations()? {
            if at.target != target && at.kind != DestinationKind::Detached {
                let db = rusqlite::Connection::open(&recovered.db_path)?;
                db.execute(
                    "UPDATE Destinations SET kind = 'detached', target = ?1 WHERE dest_id = ?2",
                    (format!("detached-test:{}", at.id), at.id),
                )?;
            }
        }
        for (version, expected) in [(2, b"second".as_slice()), (3, b"third")] {
            if version < first {
                assert!(select(&config, "t", None, Some(version)).is_err());
                continue;
            }
            let into = self.root.path().join(format!("{slot}-restore-{version}"));
            fs::create_dir(&into)?;
            let selection = select(&config, "t", None, Some(version))?.context("kept version")?;
            let report = Box::pin(restore(
                selection,
                crate::engine::recipients::parse_phrase(&self.phrase)?,
                &RestoreOptions {
                    into: into.clone(),
                    overwrite: false,
                    wider_modes: false,
                    temp_dir: None,
                },
            ))
            .await?;
            assert!(report.is_complete(), "{report:?}");
            let src = into.join(self.file.parent().context("source")?.strip_prefix("/")?);
            assert_eq!(fs::read(src.join("file"))?, expected);
            assert_eq!(fs::read(src.join("stable"))?, b"unchanged");
            assert!(!src.join("dead").exists());
        }
        Ok(())
    }
}

#[tokio::test]
async fn live_prune_with_routine_key_reclaims_both_destinations_and_restores_kept_history()
-> Result<()> {
    let fx = Fixture::new()?;
    fx.history().await?;
    let admin = fx.admin()?;
    let disk = Store::open(
        DestinationKind::Filesystem,
        fx.disk.to_str().context("disk")?,
        &fx.namespace,
    )?
    .context("disk store")?;
    let remote = Store::S3(S3Store::open(
        &S3Target::parse(&fx.target)?,
        &fx.namespace,
        &shared().1,
    )?);
    let old_disk = fx.loose_piece(&disk, b"aged disk piece", true).await?;
    let young = fx.loose_piece(&disk, b"young disk piece", false).await?;
    let old_remote = fx.loose_piece(&remote, b"aged remote piece", true).await?;
    let traffic = Traffic::watch(&fx);

    let prefix = format!("{}/", fx.prefix);
    let before = (
        fs::read(fx.config.join("t.db"))?,
        disk_tree(&fx.disk)?,
        objects(&shared().0, &prefix),
    );
    Box::pin(actions::prune::handle(
        Action::Prune {
            yes: true,
            abandon: None,
            json: false,
            name: "t".into(),
            policy: crate::engine::prune::Retention {
                last: 2,
                ..Default::default()
            },
            min_dead_percent: 50,
            max_repack: 0,
            s3_admin_config: None,
            deep: false,
            allow_large: None,
            wait: false,
            dry_run: true,
        },
        &GlobalArgs::new(&fx.config, true),
    ))
    .await?;
    assert_eq!(traffic.reads.load(Ordering::Relaxed), 0);
    assert_eq!(
        before,
        (
            fs::read(fx.config.join("t.db"))?,
            disk_tree(&fx.disk)?,
            objects(&shared().0, &prefix)
        )
    );

    shared().0.add_hook({
        let prefix = prefix.clone();
        move |request, _| {
            (request.query.contains_key("delete")
                && std::str::from_utf8(&request.body).is_ok_and(|body| body.contains(&prefix))
                && !signed_by(request, "AKIA"))
            .then(|| Reply::error(403, "AccessDenied").into())
        }
    });
    let (result, summary) = fx.prune(None, 2).await?;
    result?;
    assert_eq!(summary.versions, 1);
    for at in &summary.destinations {
        assert!(
            at.packs > 0 && at.bytes > 0 && at.heads >= 2 && at.catalog > 0,
            "{at:?}"
        );
    }
    assert!(summary.destinations.iter().any(|at| at.young > 0));
    assert!(disk.head(&old_disk).await?.is_none());
    assert!(remote.head(&old_remote).await?.is_none());
    assert!(disk.head(&young).await?.is_some());
    assert!(crate::engine::restore::select(&fx.config, "t", None, Some(1)).is_err());
    let writes = traffic.writes.load(Ordering::Relaxed);
    let catalog = fs::read(fx.config.join("t.db"))?;
    for last in [2, 0] {
        let (result, summary) = fx.prune(Some(&admin), last).await?;
        result?;
        assert_eq!(summary.versions, 0);
        assert_eq!(traffic.writes.load(Ordering::Relaxed), writes);
        assert_eq!(fs::read(fx.config.join("t.db"))?, catalog);
    }
    fx.age_disk_piece(&young)?;
    let (result, sweep) = fx.prune(None, 0).await?;
    result?;
    assert_eq!(sweep.versions, 0);
    assert!(disk.head(&young).await?.is_none());
    run_verify(&fx, false).await?;
    run_verify(&fx, true).await?;
    fx.recover_kept(fx.disk.to_str().context("disk")?, "from-disk")
        .await?;
    fx.recover_kept(&fx.target, "from-s3").await
}

async fn run_verify(fx: &Fixture, deep: bool) -> Result<()> {
    Box::pin(actions::verify::handle(
        Action::Verify {
            json: false,
            name: "t".into(),
            repair: false,
            temp_dir: None,
            depth: if deep {
                crate::engine::verify::Depth::Bytes
            } else {
                crate::engine::verify::Depth::Size
            },
            wait: false,
            protection: false,
        },
        &GlobalArgs::new(&fx.config, true),
    ))
    .await
}

#[tokio::test]
async fn live_prune_keeps_all_packs_on_a_failed_catalog_listing_then_resumes() -> Result<()> {
    let fx = Fixture::new()?;
    fx.history().await?;
    let admin = fx.admin()?;
    let traffic = Traffic::watch(&fx);
    traffic.deny_pins.store(1, Ordering::Relaxed);
    let (result, summary) = fx.prune(Some(&admin), 2).await?;
    assert_eq!(
        crate::cli::exit::status(&result.err().context("failure did not affect status")?),
        1
    );
    assert_eq!(summary.versions, 1);
    assert!(summary.destinations.iter().any(|at| {
        at.label.starts_with("s3://")
            && at
                .reasons
                .iter()
                .any(|reason| reason.contains("catalog sweep"))
    }));
    assert!(
        summary
            .destinations
            .iter()
            .any(|at| !at.label.starts_with("s3://") && at.heads > 0)
    );
    assert!(summary.destinations.iter().all(|at| at.packs == 0));
    let clean_proof = traffic
        .closure_gets
        .lock()
        .map_err(|_| anyhow::anyhow!("request counters"))?
        .clone();
    let pieces = format!("{}/{}/catalog-pieces/", fx.prefix, fx.namespace);
    let before = objects(&shared().0, &pieces);
    traffic.deny_pins.store(0, Ordering::Relaxed);
    traffic.deny_packs.store(1, Ordering::Relaxed);
    traffic
        .closure_gets
        .lock()
        .map_err(|_| anyhow::anyhow!("request counters"))?
        .clear();
    let (result, summary) = fx.prune(None, 0).await?;
    assert!(result.is_err());
    assert_eq!(summary.versions, 0);
    assert!(
        summary.destinations.iter().any(|at| at
            .reasons
            .iter()
            .any(|r| r.contains("pack deletion") && r.contains("--s3-admin-config FILE"))),
        "{summary:?}"
    );
    let resumed_proof = traffic
        .closure_gets
        .lock()
        .map_err(|_| anyhow::anyhow!("request counters"))?
        .clone();
    // The first pass could not list pieces. On retry it also reads the
    // unpinned pieces by hash before deleting them, once each.
    let retained = retained_reads(&fx)?;
    assert!(!retained.is_empty());
    let after = objects(&shared().0, &pieces);
    for name in before.keys().filter(|name| !after.contains_key(*name)) {
        assert_eq!(resumed_proof.get(name), Some(&1), "{name}");
    }
    for name in retained.keys() {
        assert!(clean_proof.contains_key(name));
        assert_eq!(resumed_proof.get(name), Some(&1));
    }
    for (name, count) in &resumed_proof {
        assert_eq!(*count, 1);
        if !retained.contains_key(name) {
            assert!(
                name.contains("/catalog-pieces/") && !shared().0.state().objects.contains_key(name)
            );
        }
    }
    traffic.deny_packs.store(0, Ordering::Relaxed);
    traffic
        .closure_gets
        .lock()
        .map_err(|_| anyhow::anyhow!("request counters"))?
        .clear();
    let (result, summary) = fx.prune(Some(&admin), 0).await?;
    result?;
    assert!(summary.destinations.iter().any(|at| at.packs > 0));
    assert_eq!(
        *traffic
            .closure_gets
            .lock()
            .map_err(|_| anyhow::anyhow!("request counters"))?,
        retained
    );
    assert_eq!(fx.catalog()?.latest_version()?, Some(3));
    Ok(())
}

fn retained_reads(fx: &Fixture) -> Result<BTreeMap<String, usize>> {
    let catalog = fx.catalog()?;
    let dest = catalog
        .destinations()?
        .into_iter()
        .find(|d| d.target == fx.target)
        .context("bucket")?;
    let store = open_store(&dest, &fx.namespace, None)?;
    let mut retained = BTreeMap::new();
    for head in crate::engine::prune::testing::witnesses(&catalog, dest.id)? {
        crate::engine::prune::testing::closure(&catalog, dest.id, head, |key| {
            if !matches!(key, ObjectKey::Format1Head(_)) {
                retained.insert(store.object_name(&key), 1);
            }
            Ok(())
        })?;
    }
    Ok(retained)
}

#[tokio::test]
async fn live_prune_refuses_aws_overrides_with_either_config_before_s3_requests() -> Result<()> {
    const CHILD: &str = "BACKUP_PRUNE_REFUSAL_CONFIG";
    if let Some(cfg) = std::env::var_os(CHILD) {
        let cfg = PathBuf::from(cfg);
        let rejected = Box::pin(actions::prune::handle(
            Action::Prune {
                yes: true,
                abandon: None,
                json: false,
                name: "t".into(),
                policy: crate::engine::prune::Retention::default(),
                min_dead_percent: 50,
                max_repack: 0,
                s3_admin_config: std::env::var_os("BACKUP_PRUNE_REFUSAL_ADMIN").map(PathBuf::from),
                deep: false,
                allow_large: None,
                dry_run: false,
                wait: false,
            },
            &GlobalArgs::new(&cfg, true),
        ))
        .await
        .err()
        .context("prune unexpectedly succeeded")?;
        let var = ["AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY"]
            .into_iter()
            .find(|var| std::env::var_os(var).is_some())
            .context("missing AWS override")?;
        let expected = format!("Unset {var}");
        assert!(format!("{rejected:#}").contains(&expected), "{rejected:#}");
        return Ok(());
    }

    let fx = Fixture::new()?;
    let admin = fx.admin()?;
    let traffic = Traffic::watch(&fx);
    let catalog_before = catalog_files(&fx.config)?;
    for (var, explicit) in [
        ("AWS_ACCESS_KEY_ID", false),
        ("AWS_SECRET_ACCESS_KEY", false),
        ("AWS_ACCESS_KEY_ID", true),
        ("AWS_SECRET_ACCESS_KEY", true),
    ] {
        let mut child = std::process::Command::new(std::env::current_exe()?);
        child
            .args([
                "live_prune_refuses_aws_overrides_with_either_config_before_s3_requests",
                "--nocapture",
            ])
            .env(CHILD, &fx.config)
            .env_remove("BACKUP_PRUNE_REFUSAL_ADMIN")
            .env_remove("AWS_ACCESS_KEY_ID")
            .env_remove("AWS_SECRET_ACCESS_KEY")
            .env(var, "");
        if explicit {
            child.env("BACKUP_PRUNE_REFUSAL_ADMIN", &admin);
        }
        let output = child.output()?;
        assert!(
            output.status.success(),
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed"));
        assert_eq!(catalog_files(&fx.config)?, catalog_before);
    }
    assert_eq!(traffic.reads.load(Ordering::Relaxed), 0);
    assert_eq!(traffic.writes.load(Ordering::Relaxed), 0);
    Ok(())
}

/// The directories below `root`, `root` included.
fn directories(root: &Path) -> Result<Vec<PathBuf>> {
    let mut found = vec![root.to_path_buf()];
    let mut next = 0;
    while let Some(directory) = found.get(next).cloned() {
        next += 1;
        for entry in fs::read_dir(&directory)? {
            let entry = entry?;
            if entry.file_type()?.is_dir() {
                found.push(entry.path());
            }
        }
    }
    Ok(found)
}

/// Directories made read-only, given back the modes they had when this is
/// released or dropped: a test that fails leaves nothing it cannot remove.
struct ReadOnly(Vec<(PathBuf, fs::Permissions)>);

impl ReadOnly {
    fn of(directories: &[PathBuf]) -> Result<Self> {
        let mut locked = Self(Vec::new());
        for directory in directories {
            let mode = fs::metadata(directory)?.permissions();
            fs::set_permissions(directory, fs::Permissions::from_mode(0o555))?;
            locked.0.push((directory.clone(), mode));
        }
        Ok(locked)
    }

    /// Every directory is given its mode back, also after one fails: the
    /// first failure is what is returned.
    fn release(mut self) -> Result<()> {
        let mut failed = Ok(());
        for (directory, mode) in std::mem::take(&mut self.0) {
            if let Err(err) = fs::set_permissions(directory, mode)
                && failed.is_ok()
            {
                failed = Err(err.into());
            }
        }
        failed
    }
}

impl Drop for ReadOnly {
    fn drop(&mut self) {
        for (directory, mode) in std::mem::take(&mut self.0) {
            if let Err(err) = fs::set_permissions(&directory, mode) {
                eprintln!(
                    "cannot give {} its mode back: {err}",
                    crate::utils::format::escaped_path(&directory)
                );
            }
        }
    }
}

/// A live prune with a retention rule at a disk whose pack directories
/// refuse writes fails as a failure, with the proof's message, when the
/// proof's object cannot be made there, before it changes anything: the
/// catalog and the key cache are byte for byte as they were, its WAL holds
/// the bytes it held (none where there was no WAL), the disk holds what it
/// held, and nothing of the proof is left there. Once the disk allows it
/// again, the same prune expires the first version and the versions it keeps
/// restore. A disk that creates and does not delete is not made here: that
/// takes root (an append-only attribute) or another user.
#[tokio::test]
async fn live_prune_at_a_disk_that_refuses_writes_changes_nothing() -> Result<()> {
    if rustix::process::geteuid().is_root() {
        eprintln!("skipped: root removes files whatever the permissions of their directory");
        return Ok(());
    }
    let fx = Fixture::on_disk()?;
    fx.history().await?;
    let globals = GlobalArgs::new(&fx.config, true);
    let prune = || {
        actions::prune::handle(
            Action::Prune {
                yes: true,
                abandon: None,
                json: false,
                name: "t".into(),
                policy: crate::engine::prune::Retention {
                    last: 2,
                    ..Default::default()
                },
                min_dead_percent: 50,
                max_repack: 0,
                s3_admin_config: None,
                deep: false,
                allow_large: None,
                wait: false,
                dry_run: false,
            },
            &globals,
        )
    };
    let packs = fx.disk.join(fx.namespace.as_str()).join("packs");
    let locked = directories(&packs)?;
    let catalog_before = catalog_files(&fx.config)?;
    let disk_before = disk_tree(&fx.disk)?;
    let read_only = ReadOnly::of(&locked)?;
    let refused = prune().await;
    read_only.release()?;
    let err = refused
        .err()
        .context("a prune went on at a disk that refuses writes")?;
    assert_eq!(crate::cli::exit::status(&err), 1);
    assert!(
        format!("{err:#}").contains("Cannot prove deletion at"),
        "{err:#}"
    );
    for ((name, before), (_, after)) in catalog_before.iter().zip(&catalog_files(&fx.config)?) {
        if *name == "t.db-wal" {
            assert_eq!(
                before.as_deref().unwrap_or_default(),
                after.as_deref().unwrap_or_default(),
                "{name}"
            );
        } else {
            assert_eq!(before, after, "{name}");
        }
    }
    assert_eq!(disk_tree(&fx.disk)?, disk_before);
    assert!(!fx.staging().exists());

    prune().await?;
    let catalog = fx.catalog()?;
    assert_eq!(catalog.latest_version()?, Some(3));
    assert!(crate::engine::restore::select(&fx.config, "t", None, Some(1)).is_err());
    fx.recover_kept(fx.disk.to_str().context("disk")?, "from-disk")
        .await
}

async fn backup_with_recorded_retention() -> Result<Fixture> {
    let fx = Fixture::new()?;
    fx.history().await?;
    // The same marker and heads are reachable, but the endpoint now serves
    // a bucket without Object Lock.
    rusqlite::Connection::open(fx.config.join("t.db"))?.execute(
        "UPDATE Destinations SET s3_retention_mode = 'COMPLIANCE', s3_retention_days = 30
         WHERE target = ?1",
        [&fx.target],
    )?;
    Ok(fx)
}

#[tokio::test]
async fn prune_with_the_destination_key_refuses_a_recorded_retention() -> Result<()> {
    let fx = backup_with_recorded_retention().await?;
    let traffic = Traffic::watch(&fx);
    for last in [1, 0] {
        let error = fx
            .prune(None, last)
            .await
            .err()
            .context("prune accepted the unlocked bucket")?;
        assert!(
            format!("{error:#}").contains("--clear-s3-retention"),
            "{error:#}"
        );
        assert_eq!(traffic.writes.load(Ordering::Relaxed), 0);
    }
    Ok(())
}

#[tokio::test]
async fn live_prune_refuses_a_recorded_retention_at_an_unlocked_bucket() -> Result<()> {
    let fx = backup_with_recorded_retention().await?;
    let admin = fx.admin()?;
    let traffic = Traffic::watch(&fx);
    for last in [1, 0] {
        let result = Box::pin(crate::engine::prune::run(
            &crate::engine::prune::Request {
                config: &fx.config,
                name: "t",
                admin: Some(&admin),
                policy: &crate::engine::prune::Retention {
                    last,
                    ..Default::default()
                },
                limits: crate::engine::prune::RepackLimits::default(),
                deep: false,
                allow_large: None,
            },
            Arc::new(CatalogLock::try_acquire(&fx.config, "t")?),
            || anyhow::bail!("missing key"),
            |_| Ok(()),
        ))
        .await;
        let error = result.err().context("prune accepted the unlocked bucket")?;
        let words = format!("{error:#}");
        assert!(words.contains("--clear-s3-retention"), "{words}");
        assert_eq!(traffic.writes.load(Ordering::Relaxed), 0);
    }
    Ok(())
}

#[tokio::test]
async fn a_denied_lock_read_with_an_admin_config_names_the_admin_key() -> Result<()> {
    let fx = backup_with_recorded_retention().await?;
    let admin = fx.admin()?;
    let key = format!("admin-{}", fx.prefix);
    shared().0.add_hook(move |request, _| {
        (request.query.contains_key("object-lock") && signed_by(request, &key))
            .then(|| Reply::error(403, "AccessDenied").into())
    });

    let error = fx
        .live(Some(&admin))
        .await
        .err()
        .context("prune accepted an unconfirmed retention")?;
    let words = format!("{error:#}");
    assert!(
        words.contains(
            "allow s3:GetBucketObjectLockConfiguration for the admin key in the S3 admin config"
        ) && !words.contains("routine key"),
        "{words}"
    );
    Ok(())
}

#[tokio::test]
async fn live_prune_clean_s3_path_checks_object_lock_without_a_version_canary() -> Result<()> {
    let fx = Fixture::new()?;
    fx.history().await?;
    let admin = fx.admin()?;
    fx.prune(Some(&admin), 2).await?.0?;
    let key = format!("admin-{}", fx.prefix);
    let checks = Arc::new(AtomicUsize::new(0));
    let locks = checks.clone();
    let deny = Arc::new(AtomicUsize::new(0));
    let enabled = deny.clone();
    shared().0.add_hook(move |request, _| {
        if !signed_by(request, &key) {
            return None;
        }
        if request.query.contains_key("versions") {
            return Some(Reply::error(403, "AccessDenied").into());
        }
        if request.query.contains_key("object-lock") {
            locks.fetch_add(1, Ordering::Relaxed);
            if enabled.load(Ordering::Relaxed) != 0 {
                return Some(Reply::new(200)
                    .body("<ObjectLockConfiguration><ObjectLockEnabled>Enabled</ObjectLockEnabled></ObjectLockConfiguration>")
                    .into());
            }
        }
        None
    });
    let traffic = Traffic::watch(&fx);
    fx.prune(Some(&admin), 0).await?.0?;
    assert_eq!(checks.load(Ordering::Relaxed), 1);
    assert_eq!(traffic.writes.load(Ordering::Relaxed), 0);
    deny.store(1, Ordering::Relaxed);
    let refusal = Box::pin(crate::engine::prune::run(
        &crate::engine::prune::Request {
            config: &fx.config,
            name: "t",
            admin: Some(&admin),
            policy: &crate::engine::prune::Retention::default(),
            limits: crate::engine::prune::RepackLimits::default(),
            deep: false,
            allow_large: None,
        },
        Arc::new(CatalogLock::try_acquire(&fx.config, "t")?),
        || anyhow::bail!("missing key"),
        |_| Ok(()),
    ))
    .await;
    assert!(refusal.is_err());
    assert_eq!(checks.load(Ordering::Relaxed), 2);
    assert_eq!(traffic.writes.load(Ordering::Relaxed), 0);
    Ok(())
}

#[tokio::test]
async fn full_prune_overlaps_pack_reads_and_stops_at_the_first_s3_denial() -> Result<()> {
    use crate::engine::run::pack_testing::{HOOKS, Hooks};

    let fx = Fixture::new()?;
    let (mock, _) = shared();
    for len in 1..=4 {
        fs::write(&fx.file, vec![b'x'; len])?;
        fx.run().await?;
    }
    let prefix = format!("{}/", fx.prefix);
    let remote = objects(mock, &prefix);
    let disk = disk_tree(&fx.disk)?;
    // Opening a catalog can leave an empty log. It holds no change.
    let changed = || -> Result<_> {
        let mut files = catalog_files(&fx.config)?;
        files.retain(|(name, bytes)| {
            *name != "t.db-wal" || bytes.as_ref().is_some_and(|log| !log.is_empty())
        });
        Ok(files)
    };
    let catalog = changed()?;
    let reads = Arc::new(AtomicUsize::new(0));
    let writes = Arc::new(AtomicUsize::new(0));
    let (release, hold) = tokio::sync::oneshot::channel();
    let mut hold = Some(hold);
    mock.add_hook({
        let reads = reads.clone();
        let writes = writes.clone();
        let prefix = prefix.clone();
        move |req, _| {
            if !req.key.starts_with(&prefix) {
                return None;
            }
            if ["PUT", "POST", "DELETE"].contains(&req.method.as_str()) {
                writes.fetch_add(1, Ordering::Relaxed);
            }
            if req.method != "GET" || !req.key.contains("/packs/") {
                return None;
            }
            reads.fetch_add(1, Ordering::Relaxed);
            Some(if let Some(wait) = hold.take() {
                Answer::Await(wait)
            } else {
                Reply::error(403, "AccessDenied").into()
            })
        }
    });
    let result = tokio::time::timeout(
        Duration::from_secs(10),
        HOOKS.scope(
            Hooks {
                scan_workers: Some(2),
                ..Default::default()
            },
            actions::prune::handle(
                Action::Prune {
                    yes: true,
                    abandon: None,
                    json: false,
                    name: "t".into(),
                    policy: crate::engine::prune::Retention {
                        last: 3,
                        ..Default::default()
                    },
                    min_dead_percent: 50,
                    max_repack: 0,
                    s3_admin_config: None,
                    deep: true,
                    allow_large: None,
                    wait: false,
                    dry_run: false,
                },
                &GlobalArgs::new(&fx.config, true),
            ),
        ),
    )
    .await;
    drop(release);
    let error = result
        .context("the first pack read blocked its peer or prune waited after denial")?
        .err()
        .context("S3 read denial let prune continue")?;
    let shown = format!("{error:#}");
    assert!(
        shown.contains("the first unreadable pack") && shown.contains(&fx.target),
        "{shown}"
    );
    assert!(
        shown.contains("access denied") && !shown.contains("--repair"),
        "{shown}"
    );
    assert_eq!(reads.load(Ordering::Relaxed), 2);
    assert_eq!(writes.load(Ordering::Relaxed), 0);
    assert!(!fx.staging().exists());
    assert_eq!(objects(mock, &prefix), remote);
    assert_eq!(disk_tree(&fx.disk)?, disk);
    assert!(changed()? == catalog, "prune changed the catalog");
    Ok(())
}
