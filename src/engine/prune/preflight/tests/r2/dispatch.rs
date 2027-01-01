use super::*;

#[tokio::test]
async fn another_barrier_pass_does_not_retry_a_locked_head() -> Result<()> {
    let _guard = BUCKET.lock().await;
    let fx = history(&["cloud"]).await?;
    // No retention change: the first cleanup has the full publication
    // budget. Only the disk needs a replacement for its older witness.
    let catalog = SqliteCatalog::open(&fx.config.join("t.db"))?;
    let disk = catalog
        .destinations()?
        .into_iter()
        .find(|at| at.kind == DestinationKind::Filesystem)
        .context("disk")?;
    let older = crate::engine::prune::testing::witnesses(&catalog, disk.id)?
        .last()
        .context("older witness")?
        .generation;
    catalog.advance_prune_barrier(disk.id, older + 1)?;
    let requests = Arc::new(Mutex::new(Vec::new()));
    let seen = requests.clone();
    answers(move |request, _| {
        let name = deleted_name(request)?;
        if !name.contains("/heads/") {
            return None;
        }
        seen.lock().ok()?.push(name.to_owned());
        Some(locked(name))
    });

    let (result, summary) = fx.prune(None, 0).await?;
    result?;
    let cleaned = summary
        .destinations
        .iter()
        .find(|at| at.label == disk.label())
        .context("disk report")?;
    let remote = summary
        .destinations
        .iter()
        .find(|at| at.label == fx.target)
        .context("R2 report")?;
    assert_eq!(remote.heads, 0, "{summary:?}");
    // The disk can only remove its two old heads on the second pass.
    // Its replacement went to R2 as well and made a second head old there.
    let asked = requests
        .lock()
        .map_err(|_| anyhow::anyhow!("requests"))?
        .clone();
    assert_eq!(cleaned.heads, 2, "{summary:?}");
    assert_eq!(
        asked.iter().collect::<BTreeSet<_>>().len(),
        asked.len(),
        "a locked head was tried twice: {asked:?}"
    );
    let ident = catalog
        .destinations()?
        .into_iter()
        .find(|at| at.target == fx.target)
        .and_then(|at| at.ident)
        .context("R2 marker")?;
    let pending = catalog.delete_intents_name_page(ident, None, 10)?;
    assert_eq!(pending.len(), 2, "{pending:?}");
    for head in &pending {
        let name = format!("{}/{}/{}", fx.prefix, fx.namespace, head.name);
        assert!(matches!(head.key, ObjectKey::Format1Head(_)) && !head.confirmed);
        assert!(asked.contains(&name));
        assert!(objects(cloud(), &name).contains_key(&name));
    }
    Ok(())
}

#[tokio::test]
async fn locked_heads_do_not_hide_a_pack_delete_denial() -> Result<()> {
    let _guard = BUCKET.lock().await;
    answers(|_, _| None);
    let fx = Fixture::with_hosts(&["cloud"])?;
    // A mixed pack would still contain a live chunk in the locked head.
    for bytes in [b"first".as_slice(), b"second", b"third"] {
        fs::write(&fx.file, bytes)?;
        fx.run().await?;
    }
    // The first prune removes the old heads and leaves the delete of a pack
    // that no later head needs.
    answers(|request, state| state.r2_rule(request, |key| key.contains("/packs/")));
    fx.prune(None, 2).await?.0?;
    for bytes in [b"fourth".as_slice(), b"fifth"] {
        fs::write(&fx.file, bytes)?;
        fx.run().await?;
    }
    answers(|request, _| {
        let name = deleted_name(request)?;
        if name.contains("/heads/") {
            return Some(locked(name));
        }
        name.contains("/packs/")
            .then(|| Reply::error(403, "AccessDenied").into())
    });
    let (result, summary) = fx.prune(None, 0).await?;
    let remote = summary
        .destinations
        .iter()
        .find(|at| at.label == fx.target)
        .context("R2")?;
    assert!(
        result.is_err()
            && remote
                .reasons
                .iter()
                .any(|why| why.contains("destination key"))
            && remote
                .locked
                .as_ref()
                .is_some_and(|why| why.contains("still locked")),
        "{summary:?}"
    );
    Ok(())
}

#[tokio::test]
async fn a_lock_on_the_first_page_does_not_stop_later_pages() -> Result<()> {
    let _guard = BUCKET.lock().await;
    answers(|_, _| None);
    let fx = Fixture::with_hosts(&["cloud"])?;
    let catalog = SqliteCatalog::open(&fx.config.join("t.db"))?;
    let dest = catalog
        .destinations()?
        .into_iter()
        .find(|at| at.target == fx.target)
        .context("R2")?;
    let ident = dest.ident.context("marker")?;
    let store = open_store(&dest, &fx.namespace, None)?;
    let cache = fx.catalog()?.prune_writer()?;
    // Three journal pages in name order, all under the same fence.
    let mut pieces = (0..2005_u32)
        .map(|id| {
            let bytes = id.to_be_bytes();
            let key = ObjectKey::CatalogPiece(BlobDigest::of(&bytes));
            cloud()
                .state()
                .objects
                .insert(store.object_name(&key), bytes.to_vec());
            key
        })
        .collect::<Vec<_>>();
    pieces.sort_by_cached_key(|key| store.object_name(key));
    for page in pieces.chunks(1000) {
        catalog.record_delete_intents(dest.id, ident, page, 1, 0)?;
    }
    let first = store.object_name(pieces.first().context("first piece")?);
    let refused = first.clone();
    answers(move |request, state| state.r2_rule(request, |key| key == refused));
    cloud().state().log.clear();
    crate::engine::prune::delete::resume_family(&catalog, &dest, &store, &cache, "piece").await?;
    let posts = cloud()
        .state()
        .log
        .iter()
        .filter(|line| line.ends_with("?delete"))
        .count();
    let pending = catalog.delete_intents_name_page(ident, None, 2)?;
    assert!(
        matches!(pending.as_slice(), [row] if !row.confirmed
        && row.reason.as_ref().is_some_and(|why| why.contains(&first))
        && posts == 3),
        "{pending:?}, {posts} posts"
    );
    let outlets = [Outlet {
        dest_id: dest.id,
        name: &fx.target,
        store: &store,
        ident,
        seen: 0,
    }];
    let matches = || crate::engine::prune::delete::pending_matches_locks(&catalog, &outlets);
    assert!(matches()?);
    catalog.deactivate_sweep_intent(pending.first().context("locked piece")?, "now pinned")?;
    assert!(!matches()?, "the lock has no pending intent");
    let other = pieces.last().context("another piece")?;
    catalog.record_archival_deletes(dest.id, ident, std::slice::from_ref(other), 0)?;
    assert!(!matches()?, "one intent and one lock, but different keys");
    Ok(())
}
