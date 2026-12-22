use super::super::{FOUNDING_PHRASE, SqliteCatalog};
use super::{Bucket, Capture, CatalogLock, Working};
use crate::{
    engine::{
        destination::admit,
        prune::r2_testing::{BUCKET, answers},
        testing::tree,
    },
    storage::{Namespace, Store, s3::mock},
};
use anyhow::{Context as _, Result};
use std::path::Path;
use zeroize::Zeroizing;

impl Working {
    async fn admit_tips(&self) -> Result<()> {
        let cfg = self.cfg.path();
        let _lock = CatalogLock::try_acquire(cfg, "t")?;
        let key = self.unlock()?.catalog_key;
        let catalog = SqliteCatalog::open(&cfg.join("t.db"))?;
        let namespace = Namespace::of(&catalog.public_key()?);
        let sites = catalog.destinations()?;
        assert_eq!(sites.len(), 2);
        for site in sites {
            let store = Store::open(site.kind, &site.target, &namespace)?.context("store")?;
            let admitted = admit(&catalog, &site, &store, &key).await?;
            assert_eq!(admitted.seen, 9);
        }
        let get = format!("GET {}", self.remote.prefix);
        let tip = format!("{get}heads/9?");
        let catalog = format!("{get}catalog-");
        let (read_tip, read_catalog) = {
            let state = mock::shared().0.state();
            (
                state.log.contains(&tip),
                state.log.iter().any(|line| line.starts_with(&catalog)),
            )
        };
        assert!(read_tip, "missing {tip}");
        assert!(!read_catalog, "unexpected GET of a catalog object");
        Ok(())
    }

    fn check_heads(&self, capture: &Capture, candidate: bool) -> Result<()> {
        let [disk, peer] = &capture.destinations;
        let local = self.cfg.path().join("disk").join(&disk.namespace);
        let remote = self.remote.objects();
        for (site, heads) in [
            (disk, tree(&local.join("heads"))?),
            (
                peer,
                remote
                    .iter()
                    .filter_map(|(key, bytes)| {
                        let name = key
                            .strip_prefix(&self.remote.prefix)?
                            .strip_prefix("heads/")?;
                        Some((Path::new(name).to_owned(), bytes.clone()))
                    })
                    .collect(),
            ),
        ] {
            let mut expected = tree(&site.current().join("heads"))?;
            assert_eq!(expected.len(), 2);
            if candidate {
                expected.extend(tree(&site.candidate().join("heads"))?);
            }
            assert_eq!(
                heads.contains_key(Path::new("1")),
                candidate,
                "candidate at {}",
                site.id
            );
            for name in ["8", "9"] {
                assert!(
                    heads.contains_key(Path::new(name)),
                    "witness {name} at {}",
                    site.id
                );
            }
            assert_eq!(heads, expected, "heads at {}", site.id);
        }
        Ok(())
    }
}

#[tokio::test]
async fn release_051_admits_tips_and_prunes_only_the_older_candidate() -> Result<()> {
    let capture = Capture::read()?;
    let backup = capture.working(Bucket::Shared)?;
    backup.admit_tips().await?;
    let [disk, peer] = &capture.destinations;
    capture.put(
        &disk.candidate(),
        &backup.cfg.path().join("disk").join(&disk.namespace),
    )?;
    backup.remote.put(&peer.candidate())?;
    backup.check_heads(&capture, true)?;
    let cleanup = backup
        .prune(0, || anyhow::bail!("unexpected phrase request"))
        .await;
    backup.check_heads(&capture, false)?;
    let (expired, reports) = cleanup?;
    backup.check_retained(&capture).await?;
    assert_eq!(expired, 0);
    for at in reports {
        assert_eq!(
            (at.witnesses, at.heads, at.foreign_heads),
            (2, 1, 0),
            "{at:?}"
        );
    }
    Ok(())
}

fn aged(request: &mock::Request, state: &mut mock::State) -> Option<mock::Answer> {
    request.query.contains_key("list-type").then(|| {
        let mut reply = state.answer(request);
        reply.body = String::from_utf8_lossy(&reply.body)
            .replace("2026-12-01T00:00:00.000Z", "2001-01-01T00:00:00.000Z")
            .into_bytes();
        reply.into()
    })
}

#[tokio::test]
async fn release_051_locked_head_pins_its_sealed_manifest_until_unlock() -> Result<()> {
    let _guard = BUCKET.lock().await;
    let capture = Capture::read()?;
    let [_, peer] = &capture.destinations;
    let backup = capture.working(Bucket::Cloud)?;
    {
        let _lock = CatalogLock::try_acquire(backup.cfg.path(), "t")?;
        backup.unlock()?;
    }
    assert!(
        !backup
            .cfg
            .path()
            .join(".t.publish/1.2.state")
            .try_exists()?
    );
    backup.remote.put(&peer.candidate())?;
    let candidate = tree(&peer.candidate())?;
    assert_eq!(candidate.len(), 3);
    let prefix = &backup.remote.prefix;
    let keys = candidate
        .keys()
        .map(|name| Ok(format!("{prefix}{}", name.to_str().context("object name")?)))
        .collect::<Result<Vec<_>>>()?;
    let manifest = keys
        .iter()
        .find(|key| key.contains("/catalog-manifests/"))
        .context("candidate manifest")?;
    let head = format!("{prefix}heads/1");
    let pack = format!("{prefix}packs/67/");
    answers(move |request, state| {
        aged(request, state)
            .or_else(|| state.r2_rule(request, |key| key == head || key.starts_with(&pack)))
    });
    backup.frozen_deletes(&[42, 43])?;
    let mut asked = false;
    let (_, reports) = backup
        .prune(0, || {
            asked = true;
            Ok(Zeroizing::new(FOUNDING_PHRASE.to_owned()))
        })
        .await?;
    let at = reports.iter().find(|at| at.id == peer.id).context("R2")?;
    assert_eq!(
        (at.locked_heads, at.locked_count, at.deferred_packs),
        (1, 2, 1),
        "{at:?}"
    );
    assert!(asked);
    let read_manifest = mock::cloud()
        .state()
        .log
        .contains(&format!("GET {manifest}?"));
    assert!(read_manifest, "missing GET of {manifest}");
    let locked = backup.remote.objects();
    for (name, bytes) in &candidate {
        let key = format!("{prefix}{}", name.to_str().context("object name")?);
        assert_eq!(locked.get(&key), Some(bytes), "{key}");
    }
    backup.frozen_deletes(&[42])?;
    answers(aged);
    backup.prune(0, || anyhow::bail!("no locked head")).await?;
    backup.frozen_deletes(&[])?;
    backup.settled()?;
    let after = backup.remote.objects();
    assert!(keys.iter().all(|key| !after.contains_key(key)));
    answers(|_, _| None);
    Ok(())
}
