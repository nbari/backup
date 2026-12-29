use super::*;
use crate::engine::publish::{self, Evidence};

fn remote(fx: &Fixture) -> Result<Destination> {
    fx.catalog()?
        .destinations()?
        .into_iter()
        .find(|at| at.target == fx.target)
        .context("R2")
}

fn catalog_names(fx: &Fixture) -> BTreeSet<String> {
    objects(cloud(), &format!("{}/{}/catalog-", fx.prefix, fx.namespace))
        .into_keys()
        .collect()
}

#[tokio::test]
async fn dispatched_locked_piece_is_given_up_when_pinned() -> Result<()> {
    let _guard = BUCKET.lock().await;
    let fx = history(&["cloud"]).await?;
    let dest = remote(&fx)?;
    let ident = dest.ident.context("marker")?;
    let store = open_store(&dest, &fx.namespace, None)?;
    let db = SqliteCatalog::open(&fx.config.join("t.db"))?;
    let at = db
        .retained_closures(dest.id)?
        .pop()
        .context("witness")?
        .publication;
    let mut piece = None;
    publish::visit_closure_objects(
        (&fx.config, "t"),
        &crate::storage::spool::Scratch::new(&fx.config),
        (dest.id, at.generation, at.state_digest, at.manifest),
        |key| {
            if matches!(key, ObjectKey::CatalogPiece(_)) {
                piece = Some(key);
            }
            Ok(())
        },
    )
    .await?;
    let key = piece.context("retained piece")?;
    db.record_archival_deletes(dest.id, ident, std::slice::from_ref(&key), 0)?;
    answers(|request, state| state.r2_rule(request, |name| name.contains("/catalog-pieces/")));
    crate::engine::prune::delete::resume_family(
        &db,
        &dest,
        &store,
        &wkey::cached_keys(&fx.config, "t")?.catalog_key,
        "piece",
    )
    .await?;
    let pending = db.delete_intents_name_page(ident, None, 2)?;
    answers(|_, _| None);
    let (result, summary) = fx.prune(None, 0).await?;
    assert!(
        matches!(pending.as_slice(), [row] if row.started && !row.confirmed)
            && result.is_ok()
            && db.pending_sweep_deletes(ident, "piece")? == 0
            && store.head(&key).await?.is_some(),
        "{pending:?}, {summary:?}"
    );
    Ok(())
}

#[tokio::test]
async fn a_pending_head_delete_needs_a_current_lock_refusal() -> Result<()> {
    use crate::{
        engine::{prune, publish::Publisher, write::Recorder},
        storage::spool::Scratch,
    };

    let _guard = BUCKET.lock().await;
    let fx = history(&["cloud"]).await?;
    let dest = remote(&fx)?;
    let lock = Arc::new(CatalogLock::try_acquire(&fx.config, "t")?);
    let catalog = SqliteCatalog::open(&fx.config.join("t.db"))?;
    let publisher = Publisher {
        recorder: &Recorder::new(catalog.clone(), lock),
        config_dir: &fx.config,
        name: "t",
        key: &wkey::cached_keys(&fx.config, "t")?.catalog_key,
        public_key: catalog.public_key()?,
        scratch: &Scratch::new(&fx.config),
    };
    let mut outlet = Outlet {
        dest_id: dest.id,
        name: &fx.target,
        store: &open_store(&dest, &fx.namespace, None)?,
        ident: dest.ident.context("marker")?,
        seen: dest.heads.floor.context("floor")?.0,
    };
    answers(|request, state| state.r2_rule(request, |key| key.contains("/heads/")));
    let heads = prune::heads::remove_old_heads(&publisher, &[outlet], &[]).await;
    assert!(matches!(heads.as_slice(), [at] if at.reason.is_none() && at.deferred == 1));

    // Keep the proof and journal but give the sweep a store that saw no refusal.
    let fresh = open_store(&dest, &fx.namespace, None)?;
    outlet.store = &fresh;
    let error = prune::sweep_catalog_objects(&publisher, &[outlet], &heads)
        .await
        .err()
        .context("swept on a stale refusal")?;
    assert!(
        error
            .to_string()
            .contains("head 1 has no current lock refusal")
    );
    Ok(())
}

#[tokio::test]
async fn locked_heads_keep_only_their_closures_until_unlock() -> Result<()> {
    let _guard = BUCKET.lock().await;
    let fx = history(&["cloud"]).await?;
    fs::write(&fx.file, b"fourth")?;
    fx.run().await?;
    let dest = remote(&fx)?;
    let store = open_store(&dest, &fx.namespace, None)?;
    let all = catalog_names(&fx);
    let mut retained = BTreeSet::new();
    for witness in fx.catalog()?.retained_closures(dest.id)? {
        let at = witness.publication;
        let evidence = publish::visit_closure_objects(
            (&fx.config, "t"),
            &crate::storage::spool::Scratch::new(&fx.config),
            (dest.id, at.generation, at.state_digest, at.manifest),
            |key| {
                if !matches!(key, ObjectKey::Head(_)) {
                    retained.insert(store.object_name(&key));
                }
                Ok(())
            },
        )
        .await?;
        anyhow::ensure!(matches!(evidence, Evidence::Valid(())), "witness state");
    }

    // The prefix rule has expired for a stray object. Age the entire
    // inventory beyond STAGING_IDLE, including the locked heads' pieces.
    let loose = store.object_name(&fx.loose_piece(&store, b"stray", false).await?);
    let prefix = format!("{}/", fx.prefix);
    answers(move |request, state| {
        if request.query.contains_key("list-type") {
            let mut reply = state.answer(request);
            reply.body = String::from_utf8_lossy(&reply.body)
                .replace("2026-12-01T00:00:00.000Z", "2001-01-01T00:00:00.000Z")
                .into_bytes();
            return Some(reply.into());
        }
        state.r2_rule(request, |key| key.starts_with(&prefix) && key != loose)
    });
    let (result, summary) = fx.prune(None, 0).await?;
    result?;
    let at = summary
        .destinations
        .iter()
        .find(|at| at.label == fx.target)
        .context("R2")?;
    assert_eq!(catalog_names(&fx), all);
    assert_eq!((at.catalog, at.pinned), (1, u64::try_from(all.len())?));
    assert_eq!(at.locked_heads, 2);

    // Make the old catalog objects deletable even though the heads are
    // still locked. The second sweep must pin them again from scratch.
    answers(|request, state| state.r2_rule(request, |key| key.contains("/heads/")));
    fx.prune(None, 0).await?.0?;
    fs::rename(&fx.disk, fx.root.path().join("offline"))?;
    restore_head(&fx, 1, b"first").await?;
    restore_head(&fx, 2, b"second").await?;
    fs::rename(fx.root.path().join("offline"), &fx.disk)?;
    answers(|_, _| None);
    fx.prune(None, 0).await?.0?;
    assert_eq!(catalog_names(&fx), retained);
    assert!(
        !fx.config
            .join(format!(".t.publish/1.{}.state", dest.id))
            .exists()
    );
    assert_eq!(
        objects(cloud(), &format!("{}/{}/heads/", fx.prefix, fx.namespace))
            .into_keys()
            .collect::<Vec<_>>(),
        [3, 4].map(|n| format!("{}/{}/heads/{n}", fx.prefix, fx.namespace))
    );
    Ok(())
}

#[tokio::test]
async fn an_unauthenticated_locked_head_withholds_the_sweep_even_in_quiet_mode() -> Result<()> {
    let _guard = BUCKET.lock().await;
    let fx = history(&["cloud"]).await?;
    let store = open_store(&remote(&fx)?, &fx.namespace, None)?;
    let loose = fx.loose_piece(&store, b"leave until checked", true).await?;
    let old = format!("{}/{}/heads/1", fx.prefix, fx.namespace);
    // Fail authentication *after* classification, at the same name and
    // length, while a matching local publication state is still available.
    let mut changed = false;
    answers(move |request, state| {
        if !changed && deleted_name(request) == Some(&old) {
            *state.objects.get_mut(&old)?.last_mut()? ^= 1;
            changed = true;
        }
        state.r2_rule(request, |key| key.contains("/heads/"))
    });
    let (result, summary) = fx.prune(None, 0).await?;
    let at = summary
        .destinations
        .iter()
        .find(|at| at.label == fx.target)
        .context("R2")?;
    assert!(
        result.is_err()
            && at
                .reasons
                .iter()
                .any(|why| why.contains("catalog sweep withheld")
                    && why.contains("locked head 1")
                    && why.contains("authenticate")),
        "{summary:?}"
    );
    assert!(store.head(&loose).await?.is_some());
    let err = fx.live(None).await.err().context("quiet prune succeeded")?;
    let message = format!("{err:#}");
    assert!(
        message.contains("catalog sweep withheld") && message.contains("1 object(s) still locked"),
        "{message}"
    );
    Ok(())
}

#[tokio::test]
async fn missing_local_state_requires_a_checked_remote_manifest() -> Result<()> {
    use crate::engine::prune::{Event, RepackLimits, Request, Retention, run};

    let _guard = BUCKET.lock().await;
    answers(|_, _| None);
    let fx = Fixture::with_hosts(&["cloud"])?;
    fx.run().await?;
    let dest = remote(&fx)?;
    // Neither witness may inherit the piece only the remote map can pin.
    SqliteCatalog::open(&fx.config.join("t.db"))?.require_fresh_publication(dest.id)?;
    fx.run().await?;
    fx.run().await?;
    let store = open_store(&dest, &fx.namespace, None)?;
    let original = catalog_names(&fx);
    let loose = fx.loose_piece(&store, b"unreferenced", true).await?;
    fs::remove_file(fx.config.join(format!(".t.publish/1.{}.state", dest.id)))?;
    answers(|request, state| state.r2_rule(request, |key| key.contains("/heads/")));
    let (result, summary) = fx.prune(None, 0).await?;
    assert!(
        result.is_err()
            && summary.destinations.iter().any(|at| at.label == fx.target
                && at
                    .reasons
                    .iter()
                    .any(|reason| reason.contains("catalog sweep withheld")
                        && reason.contains("closure of locked head 1"))),
        "{summary:?}"
    );
    assert!(store.head(&loose).await?.is_some());

    let mut pinned = 0;
    run(
        &Request {
            config: &fx.config,
            name: "t",
            admin: None,
            policy: &Retention::default(),
            limits: RepackLimits::default(),
            deep: false,
            allow_large: None,
        },
        Arc::new(CatalogLock::try_acquire(&fx.config, "t")?),
        || Ok(Zeroizing::new(fx.phrase.clone())),
        |event| {
            if let Event::Summary(summary) = event {
                pinned = summary
                    .destinations
                    .iter()
                    .find(|at| at.label == fx.target)
                    .context("R2")?
                    .locked_heads;
            }
            Ok(())
        },
    )
    .await?;
    assert_eq!(pinned, 1);
    assert_eq!(catalog_names(&fx), original);
    Ok(())
}
