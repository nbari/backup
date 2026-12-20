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
    let older = catalog
        .retained_closures(disk.id)?
        .last()
        .context("older witness")?
        .publication
        .generation;
    catalog.invalidate_retained(disk.id, older)?;
    let requests = Arc::new(AtomicUsize::new(0));
    let seen = requests.clone();
    answers(move |request, _| {
        let name = deleted_name(request)?;
        name.contains("/heads/").then(|| {
            seen.fetch_add(1, Ordering::Relaxed);
            locked(name)
        })
    });

    let (result, summary) = fx.prune(None, 0).await?;
    let cleaned = summary
        .destinations
        .iter()
        .find(|at| at.label == disk.label())
        .context("disk report")?;
    // The disk can only remove its two old heads on the second pass.
    assert_eq!(
        (
            result.is_err(),
            cleaned.heads,
            requests.load(Ordering::Relaxed)
        ),
        (true, 2, 1),
        "{summary:?}"
    );
    Ok(())
}

#[tokio::test]
async fn a_lock_on_the_first_page_stops_dispatch_and_settlement() -> Result<()> {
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
    let cache = wkey::cached_keys(&fx.config, "t")?;
    // Three journal pages in name order, all under the same fence.
    let pieces = (0..2005_u32)
        .map(|id| {
            let mut hash = [0; 32];
            hash.get_mut(..4)
                .context("hash prefix")?
                .copy_from_slice(&id.to_be_bytes());
            Ok(ObjectKey::CatalogPiece(BlobDigest { hash, len: 1 }))
        })
        .collect::<Result<Vec<_>>>()?;
    for page in pieces.chunks(1000) {
        catalog.record_delete_intents(dest.id, ident, page, 1, 0)?;
    }
    let first = store.object_name(pieces.first().context("first piece")?);
    answers(move |request, _| {
        let name = deleted_name(request)?;
        (name == first).then(|| locked(name))
    });
    cloud().state().log.clear();
    let error = crate::engine::prune::delete::resume_family(
        &catalog,
        &dest,
        &store,
        &cache.catalog_key,
        "piece",
    )
    .await
    .err()
    .context("locked page passed")?;
    let posts = cloud()
        .state()
        .log
        .iter()
        .filter(|line| line.ends_with("?delete"))
        .count();
    assert_eq!(
        (
            posts,
            catalog.pending_sweep_deletes(ident, "piece")?,
            format!("{error:#}").contains("R2 bucket lock")
        ),
        (1, 2005, true),
        "{error:#}"
    );
    Ok(())
}
