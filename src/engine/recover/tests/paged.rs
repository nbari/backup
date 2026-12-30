use super::*;
use crate::{
    engine::catalog_pages::{
        ManifestAt,
        manifest::{Image, Manifest, seal_manifest},
        testing as pages,
    },
    storage::{local::LocalStore, spool::Spooled},
};

pub(super) async fn publish_snapshot(
    fx: &Fixture,
    snapshot: &Path,
    generation: u64,
    version: u64,
) -> Result<()> {
    let store = LocalStore::new(namespace_dir(fx.dest(0)?)?);
    let keys = pages::keys(&fx.phrase)?;
    let marker = store
        .get_whole(&ObjectKey::Marker, MARKER_LEN as u64)
        .await?;
    let ident = read_marker(&keys.catalog_key, &marker)?;
    pages::publish(
        &store,
        snapshot,
        (&keys, ident),
        (generation, version),
        None,
    )
    .await?;
    Ok(())
}

#[tokio::test]
async fn issue_70_recover_counts_only_the_current_attempts_staged_pieces() -> Result<()> {
    use crate::engine::{
        catalog_pages::recovery::{PiecePause, READER_PIECE_PAUSE},
        progress::Count,
    };
    use std::sync::Arc;

    let fx = fixture_of(1).await?;
    let snapshot = fx.tmp.path().join("progress-image");
    pages::snapshot(&fx.cfg, &snapshot)?;
    publish_snapshot(&fx, &snapshot, 2, 1).await?;
    let bytes = fs::metadata(&snapshot)?.len();
    let cfg = fx.other_host("progress-recovery")?;
    let from = fx.dest(0)?.to_string_lossy();
    let progress = Arc::new(Progress::default());
    let recovery = Recovery::begin(&cfg, "t")?.with_progress(Some(progress.clone()));
    let pause = Arc::new(PiecePause {
        started: tokio::sync::Notify::new(),
        resume: tokio::sync::Notify::new(),
    });
    let mut staged = Box::pin(READER_PIECE_PAUSE.scope(
        pause.clone(),
        recovery.recover(
            &from,
            Selection::default(),
            || Ok(Zeroizing::new(fx.phrase.clone())),
            CONFIRMED,
        ),
    ));
    tokio::select! {
        biased;
        () = pause.started.notified() => {},
        _ = &mut staged => anyhow::bail!("the first assembly was not paused"),
    }
    // An authentic advance after assembly started, without changing the
    // image dimensions. Both attempts have one piece in this fixture.
    publish_snapshot(&fx, &snapshot, 3, 1).await?;
    pause.resume.notify_one();
    tokio::select! {
        biased;
        () = pause.started.notified() => {},
        _ = &mut staged => anyhow::bail!("no second assembly after head advanced"),
    }
    let retried = progress.snapshot().context("missing progress at retry")?;
    assert_eq!(retried.done, Count::default());
    assert_eq!((retried.items, retried.bytes), (Some(1), Some(bytes)));
    pause.resume.notify_one();
    let report = tokio::time::timeout(std::time::Duration::from_secs(10), staged).await??;
    assert_eq!(report.generation, 3);
    assert!(progress.snapshot().is_none());
    assert_eq!(
        progress
            .counting_snapshot()
            .context("missing final progress")?
            .done,
        Count { items: 1, bytes }
    );
    Ok(())
}

#[tokio::test]
async fn every_version_restores_from_a_single_paged_publication() -> Result<()> {
    let fx = fixture().await?;
    let snapshots = ["first", "unchanged", "second", "third"].map(|name| fx.tmp.path().join(name));
    let [first, unchanged, second, third] = &snapshots;
    pages::snapshot(&fx.cfg, first)?;
    let original = crate::engine::testing::tree(&fx.src)?;
    run_in(&fx.cfg).await?;
    pages::snapshot(&fx.cfg, unchanged)?;

    fs::write(fx.src.join("a.txt"), b"changed")?;
    fs::write(fx.src.join("new"), b"added")?;
    let edited = crate::engine::testing::tree(&fx.src)?;
    run_in(&fx.cfg).await?;
    pages::snapshot(&fx.cfg, second)?;

    fs::remove_file(fx.src.join("dir/b.bin"))?;
    let deleted = crate::engine::testing::tree(&fx.src)?;
    run_in(&fx.cfg).await?;
    pages::snapshot(&fx.cfg, third)?;

    let from = fx.dest(0)?;
    let namespace = namespace_dir(from)?;
    check_history(&fx, &namespace).await?;
    publish_history(&fx, &namespace, [first, unchanged, second, third]).await?;
    fs::remove_dir_all(&fx.cfg)?;
    fs::remove_dir_all(&fx.src)?;
    fs::remove_dir_all(fx.dest(1)?)?;
    let cfg = fx.other_host("restored-host")?;
    let recovered = fx.recover(&cfg, from, None, &fx.phrase).await?;
    assert_eq!((recovered.version, recovered.generation), (4, 8));
    assert_eq!(
        SqliteCatalog::open_to_read(&recovered.db_path)?.credited_publications()?,
        []
    );
    for (version, expected) in (1..=4).zip([original.clone(), original, edited, deleted]) {
        let out = fx.tmp.path().join(format!("out-{version}"));
        fx.restore_version(&cfg, &out, Some(version)).await?;
        let actual = crate::engine::testing::tree(&out.join(fx.src.strip_prefix("/")?))?;
        assert_eq!(actual, expected);
    }
    Ok(())
}

async fn publish_history(fx: &Fixture, namespace: &Path, snapshots: [&Path; 4]) -> Result<()> {
    let store = LocalStore::new(namespace.to_path_buf());
    let keys = pages::keys(&fx.phrase)?;
    let marker = store
        .get_whole(&ObjectKey::Marker, MARKER_LEN as u64)
        .await?;
    let ident = read_marker(&keys.catalog_key, &marker)?;
    let mut baseline = None;
    let mut earlier_manifests = Vec::new();
    for (version, snapshot) in (1..=4).zip(snapshots) {
        let (head, next) = pages::publish(
            &store,
            snapshot,
            (&keys, ident),
            (version + 4, version),
            baseline.as_ref(),
        )
        .await?;
        if version < 4 {
            earlier_manifests.push(object_path(namespace, "catalog-manifests", head.manifest)?);
        } else {
            let current = next.pieces().collect::<Result<Vec<_>>>()?;
            let old = baseline.as_ref().context("missing baseline")?;
            assert!(
                old.pieces()
                    .collect::<Result<Vec<_>>>()?
                    .iter()
                    .any(|piece| current.contains(piece))
            );
        }
        baseline = Some(next);
    }
    for manifest in earlier_manifests {
        fs::remove_file(manifest)?;
    }
    Ok(())
}

async fn check_history(fx: &Fixture, namespace: &Path) -> Result<()> {
    let keys = pages::keys(&fx.phrase)?;
    let ns = Namespace::of(&keys.public_key);
    let from = fx.dest(0)?;
    let store = Store::open(DestinationKind::Filesystem, &from.to_string_lossy(), &ns)?
        .context("missing store")?;
    let marker = fs::read(namespace.join("destination"))?;
    let ident = read_marker(&keys.catalog_key, &marker)?;
    let mut earlier_manifests = Vec::new();
    for number in 1..=4 {
        let (head, _) = read_head(&store, &keys, ident, Generation::new(number)?).await?;
        let path = object_path(namespace, "catalog-manifests", head.manifest)?;
        assert_eq!(BlobDigest::of(&fs::read(&path)?), head.manifest);
        if number < 4 {
            earlier_manifests.push(path);
        }
    }
    let earlier = fx.other_host("earlier")?;
    assert_eq!(
        fx.recover(&earlier, from, Some(1), &fx.phrase).await?.newer,
        Some(4)
    );
    let earlier = fx.other_host("earlier-paged")?;
    let recovered = fx.recover(&earlier, from, Some(3), &fx.phrase).await?;
    assert_eq!((recovered.version, recovered.newer), (3, Some(4)));
    for manifest in earlier_manifests {
        fs::remove_file(manifest)?;
    }
    let cfg = fx.other_host("latest-run")?;
    let recovered = fx.recover(&cfg, from, None, &fx.phrase).await?;
    assert_eq!((recovered.version, recovered.generation), (4, 4));
    Ok(())
}

#[tokio::test]
async fn recovery_refuses_an_invalid_head_length_without_installing() -> Result<()> {
    let fx = fixture().await?;
    let from = fx.dest(0)?;
    let cfg = fx.other_host("invalid-head")?;
    let path = namespace_dir(from)?.join("heads/1");
    let head = fs::read(&path)?;
    for length in [head.len() - 1, head.len() + 1] {
        let mut invalid = head.clone();
        invalid.resize(length, 0);
        overwrite(&path, &invalid)?;
        refused(&fx, &cfg, &fx.phrase, "invalid length of head").await?;
    }
    Ok(())
}

pub(super) fn object_path(namespace: &Path, kind: &str, digest: BlobDigest) -> Result<PathBuf> {
    let hash = hex::encode(digest.hash);
    Ok(namespace
        .join(kind)
        .join(hash.get(..2).context("no shard")?)
        .join(&hash))
}

#[tokio::test]
async fn paged_recovery_authenticates_piece_image_and_head_before_install() -> Result<()> {
    let fx = fixture().await?;
    let cfg = fx.other_host("refused")?;
    let from = fx.dest(0)?;
    let namespace = namespace_dir(from)?;
    let store = LocalStore::new(namespace.clone());
    let keys = pages::keys(&fx.phrase)?;
    let marker = store
        .get_whole(&ObjectKey::Marker, MARKER_LEN as u64)
        .await?;
    let ident = read_marker(&keys.catalog_key, &marker)?;
    let snapshot = fx.tmp.path().join("snapshot");
    pages::snapshot(&fx.cfg, &snapshot)?;
    let (head, state) = pages::publish(&store, &snapshot, (&keys, ident), (2, 1), None).await?;
    let piece = state.pieces().next().context("no piece")??;
    let path = object_path(&namespace, "catalog-pieces", piece.sealed)?;
    let original = fs::read(&path)?;
    let mut damaged = original.clone();
    *damaged.last_mut().context("empty piece")? ^= 1;
    overwrite(&path, &damaged)?;
    refused(&fx, &cfg, &fx.phrase, "is damaged").await?;
    overwrite(&path, &original)?;

    let scratch = Scratch::new(fx.tmp.path());
    let scope = Namespace::of(&keys.public_key);
    let manifest_key = ObjectKey::CatalogManifest(head.manifest);
    let sealed = Spooled::of(store.get_whole(&manifest_key, head.manifest.len).await?);
    let at = ManifestAt {
        namespace: &scope,
        destination: ident,
        generation: head.generation,
    };
    let map = Manifest::open(&sealed, head.manifest, &keys.private_key, at, &scratch)?;
    let generation = Generation::new(3)?;
    let broken = seal_manifest(
        Image {
            digest: [0; 32],
            ..map.image()
        },
        &map.pieces().collect::<Result<Vec<_>>>()?,
        u32::try_from(map.runs().len())?,
        map.runs(),
        &[keys.public_key],
        ManifestAt { generation, ..at },
        &scratch,
    )?;
    store
        .create_spooled(&ObjectKey::CatalogManifest(broken.digest()), &broken)
        .await?;
    let broken_head = Head {
        generation,
        manifest: broken.digest(),
        ..head
    };
    put_head(&store, &keys, broken_head).await?;
    refused(&fx, &cfg, &fx.phrase, "image digest differs").await?;

    let head_path = namespace.join("heads/2");
    overwrite(
        &head_path,
        &Head {
            image_commitment: [0; 32],
            ..head
        }
        .encode(&keys.catalog_key, &[])?,
    )?;
    let Err(err) = fx.recover(&cfg, from, Some(2), &fx.phrase).await else {
        anyhow::bail!("accepted the wrong image commitment");
    };
    assert!(format!("{err:#}").contains("tag"), "{err:#}");
    nothing_in(&cfg)?;
    overwrite(&head_path, &head.encode(&keys.catalog_key, &[])?)?;
    let other = Mnemonic::generate_in(Language::English, bip39::WordCount::Words12)?;
    refused(
        &fx,
        &cfg,
        &other.to_string(),
        "No backup of this recovery phrase",
    )
    .await?;
    fx.recover(&cfg, from, Some(2), &fx.phrase).await?;
    Ok(())
}

async fn put_head(store: &LocalStore, keys: &BackupKeys, head: Head) -> Result<()> {
    store
        .create_spooled(
            &ObjectKey::Head(head.generation),
            &Spooled::of(head.encode(&keys.catalog_key, &[])?),
        )
        .await
}

async fn refused(fx: &Fixture, cfg: &Path, phrase: &str, reason: &str) -> Result<()> {
    let Err(err) = fx.recover(cfg, fx.dest(0)?, None, phrase).await else {
        anyhow::bail!("recovery accepted {reason}");
    };
    assert!(format!("{err:#}").contains(reason), "{err:#}");
    nothing_in(cfg)
}

#[tokio::test]
async fn a_changed_or_compacted_page_that_moves_after_hashing_gets_no_head_or_credit() -> Result<()>
{
    use crate::engine::catalog_pages::{PAGE_SIZE, PIECE_PAGES};
    use std::os::unix::fs::FileExt as _;

    let fx = fixture().await?;
    let namespace = namespace_dir(fx.dest(0)?)?;
    let store = LocalStore::new(namespace.clone());
    let keys = pages::keys(&fx.phrase)?;
    let marker = store
        .get_whole(&ObjectKey::Marker, MARKER_LEN as u64)
        .await?;
    let ident = read_marker(&keys.catalog_key, &marker)?;
    let snapshot = fx.tmp.path().join("snapshot");
    let catalog = SqliteCatalog::open_to_read(&fx.cfg.join("t.db"))?;
    catalog.paged_snapshot_into(&snapshot)?;
    let file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&snapshot)?;
    let size = file.metadata()?.len();
    let pos = size - 1;
    let mut old = [0];
    file.read_exact_at(&mut old, pos)?;

    // Give the baseline one piece with many dead slots after truncation.
    file.set_len(u64::from(PIECE_PAGES) * u64::from(PAGE_SIZE))?;
    let (_, baseline) = pages::publish(&store, &snapshot, (&keys, ident), (2, 1), None).await?;
    file.set_len(size)?;
    let (_, compacted) =
        pages::publish(&store, &snapshot, (&keys, ident), (3, 1), Some(&baseline)).await?;
    let prior = baseline.pieces().collect::<Result<Vec<_>>>()?;
    assert!(
        compacted
            .pieces()
            .collect::<Result<Vec<_>>>()?
            .iter()
            .all(|piece| !prior.contains(piece))
    );
    assert_eq!(
        compacted
            .pieces()
            .collect::<Result<Vec<_>>>()?
            .iter()
            .map(|piece| u64::from(piece.pages))
            .sum::<u64>(),
        size / u64::from(PAGE_SIZE),
    );

    let credit = catalog.credited_publications()?;
    for baseline in [None, Some(&baseline)] {
        let result =
            pages::publish_after_hash(&store, &snapshot, (&keys, ident), (4, 1), baseline, || {
                let [byte] = old;
                file.write_all_at(&[byte ^ 1], pos)?;
                Ok(())
            })
            .await;
        let Err(err) = result else {
            anyhow::bail!("sealed a changed snapshot");
        };
        assert!(
            format!("{err:#}").contains("changed after hashing"),
            "{err:#}"
        );
        // The planner must fail before the snapshot can produce a head.
        assert_eq!(catalog.credited_publications()?, credit);
        assert!(!namespace.join("heads/4").exists());
        file.write_all_at(&old, pos)?;
    }
    Ok(())
}

#[tokio::test]
async fn paged_publication_admits_a_late_recovered_sibling_by_image_commitment() -> Result<()> {
    use crate::engine::{
        destination,
        verify::{HeadState, verify},
    };
    use crate::storage::Store;

    let fx = fixture().await?;
    run_in(&fx.cfg).await?;
    fs::write(fx.src.join("a.txt"), b"edited")?;
    run_in(&fx.cfg).await?;
    let a = fx.dest(0)?;
    let b = fx.dest(1)?;
    let namespace = namespace_dir(b)?;
    let tip = namespace.join("heads/3");
    let genuine = fs::read(&tip)?;
    let away = fx.tmp.path().join("away");
    fs::rename(b, &away)?;
    let cfg = fx.other_host("recovered")?;
    let recovered = fx.recover(&cfg, a, Some(3), &fx.phrase).await?;
    assert_eq!(recovered.generation, 3);
    let catalog = SqliteCatalog::open(&cfg.join("t.db"))?;
    assert_eq!(catalog.credited_publications()?, []);
    let destinations = catalog.destinations()?;
    let sibling = destinations
        .iter()
        .find(|dest| Path::new(&dest.target) == b)
        .context("missing sibling")?;
    let ident = sibling.ident.context("missing sibling marker")?;
    assert!(
        sibling
            .heads
            .floor
            .is_some_and(|(generation, _)| generation < 3)
    );
    assert!(catalog.head_evidence(sibling.id, 3)?.ours.is_none());

    fs::rename(away, b)?;
    let keys = wkey::cached_keys(&cfg, "t")?;
    let generation = Generation::new(3)?;
    let valid = crate::engine::catalog_pages::head::Head::decode(
        &keys.catalog_key,
        &genuine,
        generation,
        ident,
    )?;
    let unrelated = crate::engine::catalog_pages::head::Head {
        image_commitment: [7; 32],
        ..valid
    };
    fs::write(&tip, unrelated.encode(&keys.catalog_key, &[])?)?;
    let namespace = Namespace::of(&catalog.public_key()?);
    let lock = CatalogLock::try_acquire(&cfg, "t")?;
    let store =
        Store::open(sibling.kind, &sibling.target, &namespace)?.context("sibling store missing")?;
    assert!(
        destination::admit(&catalog, sibling, &store, &keys.catalog_key)
            .await
            .is_err()
    );
    let sibling_report = || async {
        verify(&cfg, "t", None, None)
            .await?
            .heads
            .into_iter()
            .find(|head| Path::new(&head.name) == b)
            .map(|head| head.state)
            .context("missing sibling head report")
    };
    assert!(matches!(
        sibling_report().await?,
        HeadState::Refused { summary, .. } if summary.starts_with("NEWER: generation 3,")
    ));
    assert_eq!(catalog.credited_publications()?, []);

    fs::write(&tip, &genuine)?;
    assert_eq!(
        sibling_report().await?,
        HeadState::Current {
            generation: 3,
            version: Some(3),
            ahead: true
        }
    );
    let store =
        Store::open(sibling.kind, &sibling.target, &namespace)?.context("sibling store missing")?;
    let admitted = destination::admit(&catalog, sibling, &store, &keys.catalog_key).await?;
    assert_eq!(admitted.seen, 3);
    assert_eq!(catalog.credited_publications()?, []);
    drop(lock);
    run_in(&cfg).await?;
    let credits = catalog.credited_publications()?;
    assert!(matches!(credits.as_slice(), [first, second]
        if [first, second].iter().all(|credit| credit.generation == 4)));
    let original = fs::read(fx.src.join("dir").join("b.bin"))?;
    fs::remove_dir_all(&fx.src)?;
    for (version, bytes) in [(2, b"the first file".as_slice()), (3, b"edited".as_slice())] {
        let into = fx.tmp.path().join(format!("restore-{version}"));
        let (changed, steady) = fx.restored(&cfg, &into, Some(version)).await?;
        assert_eq!(changed, bytes);
        assert_eq!(steady, original);
    }
    Ok(())
}
