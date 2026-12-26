use super::*;
use crate::engine::prune::preflight::history::inventory as head_inventory;
use std::sync::atomic::AtomicBool;

async fn unique_closure(
    fx: &Fixture,
    remote: &Destination,
    original: &BTreeMap<String, Vec<u8>>,
) -> Result<()> {
    use crate::engine::publish::{Evidence, visit_closure_objects};
    let store = open_store(remote, &fx.namespace, None)?;
    let pair = fx.catalog()?.retained_closures(remote.id)?;
    ensure!(pair.len() == 2, "missing retained pair");
    for witness in pair {
        let at = witness.publication;
        let proof = visit_closure_objects(
            (&fx.config, "t"),
            &Scratch::new(&fx.config),
            (remote.id, at.generation, at.state_digest, at.manifest),
            |key| {
                ensure!(
                    !original.contains_key(&store.object_name(&key)),
                    "shared object"
                );
                Ok(())
            },
        )
        .await?;
        ensure!(matches!(proof, Evidence::Valid(())), "invalid witness");
    }
    Ok(())
}

#[tokio::test]
async fn hidden_generation_preserves_its_unique_closure_and_retiring_data() -> Result<()> {
    let fx = Fixture::new()?;
    fx.run().await?;
    let mock = &shared().0;
    let root = format!("{}/{}/", fx.prefix, fx.namespace);
    let original = objects(mock, &root);
    let name = format!("{root}heads/1");
    let head = original.get(&name).context("head 1")?.clone();
    let remote = fx
        .catalog()?
        .destinations()?
        .into_iter()
        .find(|d| d.target == fx.target)
        .context("remote")?;
    SqliteCatalog::open(&fx.config.join("t.db"))?.require_fresh_publication(remote.id)?;
    fs::write(&fx.file, b"second")?;
    fx.run().await?;
    fs::write(&fx.file, b"third")?;
    fx.run().await?;
    stopped(&fx, false).await?;
    unique_closure(&fx, &remote, &original).await?;
    let debt = retiring(&fx)?;
    ensure!(
        debt.iter().any(|(id, hash)| *id == remote.id
            && original
                .keys()
                .any(|key| key.contains("/packs/") && key.ends_with(hash))),
        "first pack not retiring"
    );
    let old = head.clone();
    let reinstated = Arc::new(AtomicUsize::new(0));
    let copied = reinstated.clone();
    bucket(&fx, move |state, prefix| {
        let key = format!("{prefix}1");
        let rows = current(state, prefix);
        if copied.load(Ordering::Relaxed) == 1 {
            let latest = data(&key, &old, true);
            let history = latest.replace("original", "copy")
                + &marker(&key, "rollback", false)
                + &data(&key, &old, false);
            rows.replace(&latest, &history)
        } else if state.objects.contains_key(&key) {
            rows
        } else {
            marker(&key, "rollback", true) + &data(&key, &old, false) + &rows
        }
    });
    let mut expected = objects(mock, &root);
    expected.remove(&name);
    let summary = resume(&fx, |_| {
        mock.state().objects.remove(&name);
    })
    .await?;
    let reasons = &summary
        .destinations
        .iter()
        .find(|at| at.label == fx.target)
        .context("S3 report")?
        .reasons;
    let mut actual = objects(mock, &root);
    let probes: Vec<_> = actual
        .keys()
        .filter(|key| {
            key.starts_with(&format!("{root}.tmp/probe-")) && !expected.contains_key(*key)
        })
        .cloned()
        .collect();
    let [probe] = probes.as_slice() else {
        anyhow::bail!("expected one temporary versioned probe, saw {probes:?}");
    };
    assert_eq!(actual.remove(probe).as_deref(), Some(b"first".as_slice()));
    assert!(
        reasons
            .iter()
            .any(|reason| reason.contains("delete marker") && reason.contains(&name))
            && actual == expected
            && retiring(&fx)? == debt,
        "{summary:?}"
    );
    mock.state().objects.insert(name.clone(), head);
    reinstated.store(1, Ordering::Relaxed);
    let admin = fx.config.join(format!("admin-{}.yml", fx.prefix));
    let Store::S3(s3) = open_store(&remote, &fx.namespace, Some(&admin))? else {
        anyhow::bail!("expected remote")
    };
    let scratch = scratch_directory(&fx.config)?;
    assert!(
        head_inventory(&s3, scratch.path())
            .await
            .is_err_and(|e| e.to_string().contains(&name))
    );
    fs::rename(&fx.disk, fx.root.path().join("offline"))?;
    super::restore_head(&fx, 1, b"first").await
}

#[tokio::test]
async fn a_new_marker_before_sweep_or_pack_cleanup_stops_dependent_work() -> Result<()> {
    for (phase, reason) in [
        (Point::BeforeSweep, "catalog sweep withheld"),
        (Point::AfterHeads, "pack cleanup withheld"),
    ] {
        let fx = Fixture::new()?;
        fx.history().await?;
        stopped(&fx, true).await?;
        let debt = retiring(&fx)?;
        ensure!(!debt.is_empty(), "missing retirement");
        let remote = fx
            .catalog()?
            .destinations()?
            .into_iter()
            .find(|d| d.target == fx.target)
            .context("remote")?;
        let store = open_store(&remote, &fx.namespace, None)?;
        let loose = if phase == Point::BeforeSweep {
            Some(fx.loose_piece(&store, b"aged piece", true).await?)
        } else {
            None
        };
        let hidden = Arc::new(AtomicBool::new(false));
        let trigger = hidden.clone();
        let inject = move |point| {
            if point == phase {
                trigger.store(true, Ordering::Relaxed);
            }
            Ok(())
        };
        bucket(&fx, move |state, prefix| {
            let rows = current(state, prefix);
            if hidden.load(Ordering::Relaxed) {
                marker(&format!("{prefix}1"), "hidden", true) + &rows
            } else {
                rows
            }
        });
        let report = HOOK.scope(Box::new(inject), resume(&fx, |_| {})).await?;
        let preserved = match loose {
            Some(key) => store.head(&key).await?.is_some(),
            None => true,
        };
        assert!(
            report
                .destinations
                .iter()
                .flat_map(|d| &d.reasons)
                .any(|r| r.contains(reason) && r.contains("delete marker"))
                && retiring(&fx)? == debt
                && preserved,
            "{phase:?}: {report:?}"
        );
    }
    Ok(())
}
