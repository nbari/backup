use super::*;
use crate::{
    engine::catalog_pages::{
        ManifestAt,
        manifest::{Image, Manifest, seal_manifest},
        testing as pages,
    },
    storage::{local::LocalStore, spool::Spooled},
};

pub(super) async fn publish_latest(fx: &Fixture, generation: u64) -> Result<()> {
    let store = LocalStore::new(namespace_dir(fx.dest(0)?)?);
    pages::publish_latest(&store, &fx.cfg, &fx.phrase, generation).await
}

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
async fn every_version_restores_from_a_single_whole_or_paged_publication() -> Result<()> {
    for paged in [false, true] {
        restore_history(paged).await?;
    }
    Ok(())
}

async fn restore_history(paged: bool) -> Result<()> {
    let fx = fixture().await?;
    let first = fx.tmp.path().join("first");
    let second = fx.tmp.path().join("second");
    let third = fx.tmp.path().join("third");
    let unchanged = fx.tmp.path().join("unchanged");
    let original = crate::engine::testing::tree(&fx.src)?;
    pages::snapshot(&fx.cfg, &first)?;
    run_in(&fx.cfg).await?;
    pages::snapshot(&fx.cfg, &unchanged)?;

    fs::write(fx.src.join("a.txt"), b"changed")?;
    fs::write(fx.src.join("new"), b"added")?;
    let edited = crate::engine::testing::tree(&fx.src)?;
    run_in(&fx.cfg).await?;
    pages::snapshot(&fx.cfg, &second)?;

    fs::remove_file(fx.src.join("dir/b.bin"))?;
    let deleted = crate::engine::testing::tree(&fx.src)?;
    run_in(&fx.cfg).await?;
    pages::snapshot(&fx.cfg, &third)?;

    let from = fx.dest(0)?;
    let namespace = namespace_dir(from)?;
    if paged {
        publish_history(&fx, &namespace, [&first, &unchanged, &second, &third]).await?;
        fs::remove_dir_all(namespace.join("catalog"))?;
    }
    fs::remove_dir_all(&fx.cfg)?;
    fs::remove_dir_all(&fx.src)?;
    fs::remove_dir_all(fx.dest(1)?)?;
    let cfg = fx.other_host("restored-host")?;
    let recovered = fx.recover(&cfg, from, None, &fx.phrase).await?;
    assert_eq!(
        (recovered.version, recovered.generation),
        (4, if paged { 8 } else { 4 })
    );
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
            assert!(baseline.as_ref().is_some_and(|old| {
                old.pieces()
                    .iter()
                    .any(|piece| next.pieces().contains(piece))
            }));
        }
        baseline = Some(next);
    }
    // Asking for a whole-file generation can still report a newer paged head.
    let earlier = fx.other_host("earlier")?;
    assert_eq!(
        fx.recover(&earlier, fx.dest(0)?, Some(1), &fx.phrase)
            .await?
            .newer,
        Some(8)
    );
    let earlier = fx.other_host("earlier-paged")?;
    let recovered = fx
        .recover(&earlier, fx.dest(0)?, Some(7), &fx.phrase)
        .await?;
    assert_eq!((recovered.version, recovered.newer), (3, Some(8)));
    for manifest in earlier_manifests {
        fs::remove_file(manifest)?;
    }
    Ok(())
}

fn object_path(namespace: &Path, kind: &str, digest: BlobDigest) -> Result<PathBuf> {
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
    let piece = state.pieces().first().context("no piece")?;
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
        map.pieces(),
        u32::try_from(map.runs().len())?,
        map.runs(),
        &keys.public_key,
        ManifestAt { generation, ..at },
        &scratch,
    )?;
    store
        .create_spooled(&ObjectKey::CatalogManifest(broken.digest()), &broken)
        .await?;
    let broken_head = PagedHead {
        generation,
        manifest: broken.digest(),
        ..head
    };
    put_head(&store, &keys, broken_head).await?;
    refused(&fx, &cfg, &fx.phrase, "image digest differs").await?;

    let head_path = namespace.join("heads/2");
    overwrite(
        &head_path,
        &PagedHead {
            image_commitment: [0; 32],
            ..head
        }
        .encode(&keys.catalog_key)?,
    )?;
    let Err(err) = fx.recover(&cfg, from, Some(2), &fx.phrase).await else {
        anyhow::bail!("accepted the wrong image commitment");
    };
    assert!(format!("{err:#}").contains("tag"), "{err:#}");
    nothing_in(&cfg)?;
    overwrite(&head_path, &head.encode(&keys.catalog_key)?)?;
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

async fn put_head(store: &LocalStore, keys: &BackupKeys, head: PagedHead) -> Result<()> {
    store
        .create_spooled(
            &ObjectKey::Head(head.generation),
            &Spooled::of(head.encode(&keys.catalog_key)?),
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
    assert!(
        compacted
            .pieces()
            .iter()
            .all(|piece| !baseline.pieces().contains(piece))
    );
    assert_eq!(
        compacted
            .pieces()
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
        // Commit 4 will exercise these assertions through publication and
        // acknowledgment. Here the helper stops in planning and never credits.
        assert_eq!(catalog.credited_publications()?, credit);
        assert!(!namespace.join("heads/4").exists());
        file.write_all_at(&old, pos)?;
    }
    Ok(())
}
