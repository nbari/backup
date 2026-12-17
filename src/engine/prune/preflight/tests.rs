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
    storage::s3::mock::{Mock, Reply, shared},
    utils::hash::BlobDigest,
};
use std::{
    os::unix::fs::OpenOptionsExt,
    path::PathBuf,
    sync::atomic::{AtomicUsize, Ordering},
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

#[tokio::test]
async fn prune_temp_only_grant_fails_at_delete_and_admin_passes_with_catalog_unchanged()
-> Result<()> {
    let fx = Fixture::new()?;
    let (mock, routine) = shared();
    let prefix = fx.prefix.clone();
    let temp_key = format!("temp-{}", fx.prefix);
    let refused = Arc::new(AtomicUsize::new(0));
    mock.add_hook({
        let (temp_key, refused) = (temp_key.clone(), refused.clone());
        move |request, _| {
            let batch = request.query.contains_key("delete")
                && std::str::from_utf8(&request.body).is_ok_and(|body| body.contains(&prefix));
            let single = request.method == "DELETE"
                && request.key.starts_with(&prefix)
                && !request.key.contains("/.tmp/")
                && !request.query.contains_key("uploadId");
            let archives = batch || single;
            if archives && (signed_by(request, &temp_key) || signed_by(request, "AKIA")) {
                refused.fetch_add(1, Ordering::Relaxed);
                return Some(Reply::error(403, "AccessDenied").into());
            }
            None
        }
    });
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
    assert!(format!("{err:#}").contains("delete"), "{err:#}");
    assert_eq!(refused.load(Ordering::Relaxed), 1);

    let admin = config(&fx.config, &temp_key, &mock.endpoint())?;
    let err = fx
        .live(&admin)
        .await
        .err()
        .context("temp-only grant passed")?;
    assert!(
        format!("{err:#}").contains("Cannot prove deletion"),
        "{err:#}"
    );
    assert_eq!(refused.load(Ordering::Relaxed), 2);
    assert_eq!(before, read()?);
    assert!(read_journal(&fx.staging().join(hex::encode(ident)))?.is_some());

    let admin = config(
        &fx.config,
        &format!("admin-{}", fx.prefix),
        &mock.endpoint(),
    )?;
    let err = fx
        .live(&admin)
        .await
        .err()
        .context("live prune succeeded")?;
    assert!(
        err.to_string().contains("Prune preflight passed"),
        "{err:#}"
    );
    assert_eq!(before, read()?);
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
    for (path, expected) in [(&same, "must differ"), (&remote, "endpoint does not match")] {
        let err = fx.live(path).await.err().context("invalid config passed")?;
        assert!(format!("{err:#}").contains(expected), "{err:#}");
        assert!(!fx.staging().exists());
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
    fs::rename(&offline, &fx.disk)?;

    let key = wkey::cached_keys(&fx.config, "t")?;
    let marker = format!("{}/{}/destination", fx.prefix, fx.namespace);
    mock.state().objects.insert(
        marker,
        crate::engine::published::marker(&key.catalog_key, &[42; 16]),
    );
    let err = fx.live(&real).await.err().context("wrong marker passed")?;
    assert!(
        format!("{err:#}").contains("its marker is that of another"),
        "{err:#}"
    );
    assert!(!fx.staging().exists());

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
        .join(&hash);
    fs::create_dir_all(path.parent().context("pack shard")?)?;
    fs::create_dir(&path)?;
    private_staging(&staging)?;
    let journal = staging.join(hex::encode(ident));
    fs::write(&journal, digest.hash)?;

    let err = prove_delete(&store, &staging, ident)
        .await
        .err()
        .context("obstruction removed")?;
    assert!(
        format!("{err:#}").contains("not a regular object"),
        "{err:#}"
    );
    assert!(path.is_dir());
    assert!(journal.is_file());
    fs::remove_dir(&path)?;
    prove_delete(&store, &staging, ident).await?;
    assert!(!journal.exists());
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
    check(&cfg, "t", None, lock, || {
        Ok(Zeroizing::new(backup.recovery_phrase))
    })
    .await?;
    assert_eq!(fs::read(&backup.db_path)?, before);
    assert!(!cache.exists());
    Ok(())
}
