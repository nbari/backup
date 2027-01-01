use super::*;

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
    // No catalog piece goes while an old head is still there, so those go first.
    answers(|_, _| None);
    fx.prune(None, 0).await?.0?;
    let dest = remote(&fx)?;
    let ident = dest.ident.context("marker")?;
    let store = open_store(&dest, &fx.namespace, None)?;
    let db = SqliteCatalog::open(&fx.config.join("t.db"))?;
    let at = crate::engine::prune::testing::witnesses(&db, dest.id)?
        .pop()
        .context("witness")?;
    let mut piece = None;
    crate::engine::prune::testing::closure(&fx.catalog()?, dest.id, at, |key| {
        if matches!(key, ObjectKey::CatalogPiece(_)) {
            piece = Some(key);
        }
        Ok(())
    })?;
    let key = piece.context("retained piece")?;
    db.record_archival_deletes(dest.id, ident, std::slice::from_ref(&key), 0)?;
    answers(|request, state| state.r2_rule(request, |name| name.contains("/catalog-pieces/")));
    crate::engine::prune::delete::resume_family(
        &db,
        &dest,
        &store,
        &fx.catalog()?.prune_writer()?,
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
        engine::{prune, prune::Context as PruneContext, write::Recorder},
        storage::spool::Scratch,
    };

    let _guard = BUCKET.lock().await;
    let fx = history(&["cloud"]).await?;
    let dest = remote(&fx)?;
    let lock = Arc::new(CatalogLock::try_acquire(&fx.config, "t")?);
    let catalog = SqliteCatalog::open(&fx.config.join("t.db"))?;
    let publisher = PruneContext {
        now: jiff::Timestamp::now(),
        prior: None,
        turned_away: crate::engine::prune::TurnedAway::default(),
        recorder: &Recorder::new(catalog.clone(), lock),
        config_dir: &fx.config,
        name: "t",
        key: &fx.catalog()?.prune_writer()?,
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
    for witness in crate::engine::prune::testing::witnesses(&fx.catalog()?, dest.id)? {
        let at = witness;
        crate::engine::prune::testing::closure(&fx.catalog()?, dest.id, at, |key| {
            if !matches!(key, ObjectKey::Format1Head(_)) {
                retained.insert(store.object_name(&key));
            }
            Ok(())
        })?;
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
    let reads = Arc::new(std::sync::Mutex::new(std::collections::BTreeMap::new()));
    let count = reads.clone();
    answers(move |request, state| {
        if request.method == "GET" && request.key.contains("/catalog-pieces/") {
            *count
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .entry(request.key.clone())
                .or_insert(0usize) += 1;
        }
        state.r2_rule(request, |key| key.contains("/heads/"))
    });
    fx.prune(None, 0).await?.0?;
    assert_eq!(
        reads
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .values()
            .copied()
            .max(),
        Some(1),
        "piece downloads per kept head"
    );
    fs::rename(&fx.disk, fx.root.path().join("offline"))?;
    restore_head(&fx, 1, b"first").await?;
    restore_head(&fx, 2, b"second").await?;
    fs::rename(fx.root.path().join("offline"), &fx.disk)?;
    answers(|_, _| None);
    fx.prune(None, 0).await?.0?;
    assert_eq!(catalog_names(&fx), retained);
    assert!(!rusqlite::Connection::open(fx.catalog()?.db_path())?.query_one("SELECT EXISTS(SELECT 1 FROM CatalogObjects WHERE dest_id=? AND first_gen <=1 AND last_gen>=1)",[dest.id],|r|r.get::<_,bool>(0))?);
    assert_eq!(
        objects(cloud(), &format!("{}/{}/heads/", fx.prefix, fx.namespace))
            .into_keys()
            .collect::<Vec<_>>(),
        [3, 4]
            .into_iter()
            .map(|n| fx.head_name(n))
            .collect::<Result<Vec<_>>>()?
    );
    Ok(())
}

#[tokio::test]
async fn an_unauthenticated_locked_head_withholds_the_sweep_even_in_quiet_mode() -> Result<()> {
    let _guard = BUCKET.lock().await;
    let fx = history(&["cloud"]).await?;
    let store = open_store(&remote(&fx)?, &fx.namespace, None)?;
    let loose = fx.loose_piece(&store, b"leave until checked", true).await?;
    let old = fx.head_name(1)?;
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
                .any(|why| why.contains("authenticate") && why.contains("heads/")),
        "{summary:?}"
    );
    assert!(store.head(&loose).await?.is_some());
    let err = fx.live(None).await.err().context("quiet prune succeeded")?;
    let message = format!("{err:#}");
    assert!(message.contains("heads/"), "{message}");
    assert!(store.head(&loose).await?.is_some());
    Ok(())
}

/// A founder takes the catalog back from the disk, and runs twice at both:
/// the S3 destination has an old head whose manifest is not on record there.
pub(in crate::engine::prune::preflight::tests) async fn recovered_from_the_disk(
    host: &str,
) -> Result<Fixture> {
    let mut fx = Fixture::with_hosts(&[host])?;
    fx.history().await?;
    let config = fx.root.path().join("founder");
    crate::engine::create::make_config_dir(&config)?;
    Box::pin(
        crate::engine::recover::Recovery::begin(&config, "t")?.recover(
            fx.disk.to_str().context("disk")?,
            None,
            || Ok(Zeroizing::new(fx.phrase.clone())),
            crate::engine::recover::CONFIRMED,
        ),
    )
    .await?;
    fx.config = config;
    for content in [b"fourth", b"fifth!"] {
        fs::write(&fx.file, content)?;
        fx.run().await?;
    }
    // The catalog that came back told of the two before it, not of itself.
    let recorded: Vec<i64> = rusqlite::Connection::open(fx.catalog()?.db_path())?
        .prepare(
            "SELECT first_gen FROM CatalogObjects WHERE dest_id=? AND kind='manifest'
             ORDER BY first_gen",
        )?
        .query_map([remote(&fx)?.id], |r| r.get(0))?
        .collect::<rusqlite::Result<_>>()?;
    assert_eq!(recorded, [1, 2, 4, 5]);
    Ok(fx)
}

/// A live prune that gives the recovery words when it asks for them, and
/// whether it did.
pub(in crate::engine::prune::preflight::tests) async fn prune_with_words(
    fx: &Fixture,
    admin: Option<&Path>,
    last: u64,
) -> Result<(Result<()>, crate::engine::prune::live::Summary, bool)> {
    use crate::engine::prune::{Event, RepackLimits, Request, Retention, run};
    let (mut summary, asked) = (None, std::cell::Cell::new(false));
    let result = Box::pin(run(
        &Request {
            config: &fx.config,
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
        Arc::new(CatalogLock::try_acquire(&fx.config, "t")?),
        || {
            asked.set(true);
            Ok(Zeroizing::new(fx.phrase.clone()))
        },
        |event| {
            if let Event::Summary(value) = event {
                summary = Some(value.clone());
            }
            Ok(())
        },
    ))
    .await;
    Ok((result, summary.context("no summary")?, asked.get()))
}

fn reasons(fx: &Fixture, summary: &crate::engine::prune::live::Summary) -> Result<String> {
    Ok(summary
        .destinations
        .iter()
        .find(|at| at.label == fx.target)
        .context("R2")?
        .reasons
        .join("; "))
}

/// The manifest of that old head is read by the digest in the head. While it
/// is gone, damaged or not readable every head stays, and without the words.
fn original_manifest(fx: &Fixture) -> Result<String> {
    let store = open_store(&remote(fx)?, &fx.namespace, None)?;
    // The catalog from before the recovery has the manifest on record.
    let (hash, len): ([u8; 32], i64) =
        rusqlite::Connection::open(fx.root.path().join("cfg").join("t.db"))?.query_one(
            "SELECT hash,len FROM CatalogObjects WHERE kind='manifest' AND first_gen=3
             AND dest_id=(SELECT dest_id FROM Destinations WHERE ident=?)",
            [remote(fx)?.ident.context("marker")?],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
    let len = u64::try_from(len)?;
    Ok(store.object_name(&ObjectKey::CatalogManifest(BlobDigest { len, hash })))
}

#[tokio::test]
async fn old_heads_from_before_a_recovery_at_the_disk_do_not_block_r2_for_ever() -> Result<()> {
    let _guard = BUCKET.lock().await;
    answers(|_, _| None);
    let fx = recovered_from_the_disk("cloud").await?;
    let all = heads_there(&fx);
    assert_eq!(all.len(), 5);
    let (result, summary) = fx.prune(None, 0).await?;
    assert!(result.is_err(), "{summary:?}");
    let why = reasons(&fx, &summary)?;
    assert!(why.contains("recovery words"), "{why}");
    assert_eq!(heads_there(&fx), all);
    let manifest = original_manifest(&fx)?;
    let bytes = cloud()
        .state()
        .objects
        .get(&manifest)
        .context("manifest")?
        .clone();
    for (damage, expected) in [
        ("gone", "missing or damaged"),
        ("bad", "missing or damaged"),
        ("unread", "Cannot read"),
    ] {
        match damage {
            "gone" => {
                cloud().state().objects.remove(&manifest);
            }
            "bad" => {
                let bad = bytes.iter().map(|byte| byte ^ 1).collect();
                cloud().state().objects.insert(manifest.clone(), bad);
            }
            _ => {
                let denied = manifest.clone();
                answers(move |request, _| {
                    (request.key == denied).then(|| Reply::error(403, "AccessDenied").into())
                });
            }
        }
        let (result, summary, _) = prune_with_words(&fx, None, 0).await?;
        assert!(result.is_err(), "{damage}: {summary:?}");
        let why = reasons(&fx, &summary)?;
        assert!(
            why.contains("no old head is deleted here") && why.contains(expected),
            "{damage}: {why}"
        );
        assert_eq!(heads_there(&fx), all, "{damage}: {why}");
        answers(|_, _| None);
        cloud()
            .state()
            .objects
            .insert(manifest.clone(), bytes.clone());
    }

    // A lock keeps that head: what it needs stays, by its manifest alone.
    let locked = all.get(2).context("third head")?.clone();
    let rule = locked.clone();
    answers(move |request, state| {
        if request.query.contains_key("list-type") {
            let mut reply = state.answer(request);
            reply.body = String::from_utf8_lossy(&reply.body)
                .replace("2026-12-01T00:00:00.000Z", "2001-01-01T00:00:00.000Z")
                .into_bytes();
            return Some(reply.into());
        }
        state.r2_rule(request, |key| key == rule)
    });
    let (result, summary, asked) = prune_with_words(&fx, None, 2).await?;
    result.with_context(|| format!("{summary:?}"))?;
    assert!(asked);
    let kept = heads_there(&fx);
    assert!(kept.len() == 3 && kept.contains(&locked), "{kept:?}");
    assert!(
        fx.catalog()?.prune_manifest_recorded(remote(&fx)?.id, 3)?,
        "sibling removed without recording recovered closure"
    );
    fs::rename(&fx.disk, fx.root.path().join("offline"))?;
    restore_head(&fx, 3, b"third").await?;
    fs::rename(fx.root.path().join("offline"), &fx.disk)?;

    answers(|_, _| None);
    let (result, summary, _) = prune_with_words(&fx, None, 0).await?;
    result.with_context(|| format!("{summary:?}"))?;
    assert_eq!(heads_there(&fx).len(), 2);
    // No words are needed from here on, and no pack waits anywhere.
    fx.prune(None, 0).await?.0?;
    let waiting: i64 = rusqlite::Connection::open(fx.catalog()?.db_path())?.query_one(
        "SELECT count(*) FROM PackCopies WHERE state='retiring'",
        [],
        |r| r.get(0),
    )?;
    assert_eq!(waiting, 0);
    Ok(())
}

/// Even an unlocked bucket may keep the ancestor after an interrupted send.
#[tokio::test]
async fn old_heads_from_before_a_recovery_go_at_a_plain_bucket_with_words() -> Result<()> {
    let fx = recovered_from_the_disk("mock").await?;
    let admin = fx.admin()?;
    let (result, summary, asked) = prune_with_words(&fx, Some(&admin), 2).await?;
    result.with_context(|| format!("{summary:?}"))?;
    assert!(asked);
    let prefix = format!("{}/{}/heads/", fx.prefix, fx.namespace);
    assert_eq!(objects(&shared().0, &prefix).len(), 2);
    assert_eq!(
        disk_tree(&fx.disk.join(fx.namespace.as_str()).join("heads"))?
            .values()
            .flatten()
            .count(),
        2
    );
    Ok(())
}

#[tokio::test]
async fn unrecorded_locked_head_requires_its_manifest_at_the_destination() -> Result<()> {
    use crate::engine::prune::{Event, RepackLimits, Request, Retention, run};

    let _guard = BUCKET.lock().await;
    answers(|_, _| None);
    let fx = Fixture::with_hosts(&["cloud"])?;
    fx.run().await?;
    let dest = remote(&fx)?;
    // Neither witness may inherit the piece only the remote map can pin.
    SqliteCatalog::open(&fx.config.join("t.db"))?
        .format1_writer(&CatalogLock::try_acquire(&fx.config, "t")?)?
        .require_fresh(dest.id)?;
    fx.run().await?;
    fx.run().await?;
    let store = open_store(&dest, &fx.namespace, None)?;
    let original = catalog_names(&fx);
    let loose = fx.loose_piece(&store, b"unreferenced", true).await?;
    let db = rusqlite::Connection::open(fx.catalog()?.db_path())?;
    let (hash,len):([u8;32],i64)=db.query_one("DELETE FROM CatalogObjects WHERE dest_id=? AND kind='manifest' AND first_gen=1 RETURNING hash,len",[dest.id],|r|Ok((r.get(0)?,r.get(1)?)))?;
    let len = u64::try_from(len)?;
    let manifest = store.object_name(&ObjectKey::CatalogManifest(BlobDigest { len, hash }));
    let bytes = cloud().state().objects.remove(&manifest);
    let bytes = bytes.context("manifest")?;
    answers(|request, state| state.r2_rule(request, |key| key.contains("/heads/")));
    let (result, summary) = fx.prune(None, 0).await?;
    assert!(
        result.is_err()
            && summary.destinations.iter().any(|at| at.label == fx.target
                && at.reasons.iter().any(
                    |reason| reason.contains("missing or damaged") && reason.contains("heads/")
                )),
        "{summary:?}"
    );
    assert!(store.head(&loose).await?.is_some());

    // The manifest itself is enough. It is not on record again.
    cloud().state().objects.insert(manifest, bytes);
    let mut pinned = 0;
    Box::pin(run(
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
    ))
    .await?;
    assert_eq!(pinned, 1);
    assert_eq!(catalog_names(&fx), original);
    Ok(())
}

/// Four runs, the first with catalog pieces of its own, and one of those.
async fn history_with_an_own_piece() -> Result<(Fixture, String)> {
    answers(|_, _| None);
    let fx = Fixture::with_hosts(&["cloud"])?;
    fx.run().await?;
    let first = catalog_names(&fx);
    let dest = remote(&fx)?;
    SqliteCatalog::open(&fx.config.join("t.db"))?
        .format1_writer(&CatalogLock::try_acquire(&fx.config, "t")?)?
        .require_fresh(dest.id)?;
    for content in [b"second", b"third!", b"fourth"] {
        fs::write(&fx.file, content)?;
        fx.run().await?;
    }
    let store = open_store(&dest, &fx.namespace, None)?;
    let mut shared = BTreeSet::new();
    for witness in crate::engine::prune::testing::witnesses(&fx.catalog()?, dest.id)? {
        crate::engine::prune::testing::closure(&fx.catalog()?, dest.id, witness, |key| {
            shared.insert(store.object_name(&key));
            Ok(())
        })?;
    }
    let own = first
        .difference(&shared)
        .find(|name| !name.contains("manifest"))
        .context("a piece only the first head needs")?
        .clone();
    Ok((fx, own))
}

fn heads_there(fx: &Fixture) -> Vec<String> {
    objects(cloud(), &format!("{}/{}/heads/", fx.prefix, fx.namespace))
        .into_keys()
        .collect()
}

/// A lock keeps head 1, whose catalog lacks a piece. Nothing tells that before
/// a delete is refused, so head 2, which could go, stays as well: in a new
/// prune, and in one that goes on with the deletes of a stopped one.
#[tokio::test]
async fn no_old_head_goes_before_every_older_catalog_is_proved() -> Result<()> {
    let _guard = BUCKET.lock().await;
    for resumed in [false, true] {
        let (fx, own) = history_with_an_own_piece().await?;
        if resumed {
            answers(|request, state| state.r2_rule(request, |key| key.contains("/heads/")));
            fx.prune(None, 0).await?.0?;
            let ident = remote(&fx)?.ident.context("marker")?;
            assert_eq!(fx.catalog()?.pending_head_deletes(ident)?, 2);
        }
        let all = heads_there(&fx);
        assert_eq!(all.len(), 4);
        let piece = cloud()
            .state()
            .objects
            .remove(&own)
            .context("the piece is gone")?;
        let locked = fx.head_name(1)?;
        answers(move |request, state| state.r2_rule(request, |key| key == locked));

        let (result, summary) = fx.prune(None, 0).await?;
        assert!(result.is_err(), "{summary:?}");
        assert_eq!(heads_there(&fx), all, "resumed: {resumed}, {summary:?}");
        let at = summary
            .destinations
            .iter()
            .find(|at| at.label == fx.target)
            .context("R2")?;
        assert!(
            at.reasons
                .iter()
                .any(|why| why.contains("no old head is deleted here") && why.contains("missing")),
            "{summary:?}"
        );

        cloud().state().objects.insert(own, piece);
        fx.prune(None, 0).await?.0?;
        let gone = fx.head_name(2)?;
        assert_eq!(
            heads_there(&fx),
            all.into_iter()
                .filter(|name| *name != gone)
                .collect::<Vec<_>>()
        );
    }
    Ok(())
}
