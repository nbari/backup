use super::*;

// Two obsolete packs at each destination, with no shared chunks.
async fn two_retirements() -> Result<Fixture> {
    let fx = Fixture::new()?;
    fx.run().await?;
    for bytes in [b"second".as_slice(), b"third"] {
        fs::write(&fx.file, bytes)?;
        fx.run().await?;
    }
    stopped(&fx, true).await?;
    Ok(fx)
}

#[tokio::test]
async fn null_piece_defers_only_its_name_and_allows_pack_cleanup_everywhere() -> Result<()> {
    let fx = two_retirements().await?;
    let mut pieces = [piece(&fx, b"one")?, piece(&fx, b"two")?];
    pieces.sort_unstable();
    let [legacy, ordinary] = pieces;
    let first = legacy.clone();
    let bad = serve(&fx, move |r, state| {
        (r.query.contains_key("versions") && r.query.get("prefix") == Some(&first))
            .then(|| page(&first, &current(state, &first).replace("original", "null")))
    });

    let summary = pass(&fx, |_| {}, ActionAt::Clean, clock(0)).await?;
    let site = summary
        .destinations
        .iter()
        .find(|d| d.label == fx.target)
        .context("S3")?;
    let state = objects(&shared().0, &fx.prefix);
    assert!(
        state.contains_key(&legacy)
            && !state.contains_key(&ordinary)
            && site
                .reasons
                .iter()
                .any(|s| s.contains(&legacy) && s.contains("null"))
            && summary.destinations.iter().all(|d| d.packs == 2)
            && retiring(&fx)?.is_empty()
            && pending(&fx)?.is_empty()
            && bad.load(Ordering::Relaxed) == 0,
        "{summary:?}"
    );
    Ok(())
}

#[tokio::test]
async fn landed_key_only_delete_after_abandon_stays_retiring_but_next_pack_goes() -> Result<()> {
    let fx = two_retirements().await?;
    let dest = remote(&fx)?;
    let ident = dest.ident.context("marker")?;
    let db = SqliteCatalog::open(&fx.config.join("t.db"))?;
    let (key, barrier) =
        transitions::retiring_pack(&rusqlite::Connection::open(db.db_path())?, &dest)?;
    let name = open_store(&dest, &fx.namespace, None)?.object_name(&key);
    let attempt = db.record_archival_deletes(dest.id, ident, &[key], barrier)?;
    db.start_delete_page(&db.delete_attempt_rows(ident, attempt)?)?;
    shared().0.state().objects.remove(&name).context("pack")?;
    let bad = serve(&fx, |_, _| None);
    // Interrupt the mode change before either pack is processed.
    let stop = HOOK
        .scope(
            Box::new(|p| {
                ensure!(p != Point::BeforeSweep, "before sweep");
                Ok(())
            }),
            clean(&fx, 0),
        )
        .await;
    ensure!(stop.is_err_and(|e| e.to_string() == "before sweep"));
    pass(&fx, |_| {}, ActionAt::Abandon(attempt), clock(1)).await?;

    let report = clean(&fx, 2).await?;
    let retry = clean(&fx, 3).await?;
    let left = retiring(&fx)?;
    assert!(
        report.packs == 1
            && retry.packs == 0
            && [&report, &retry].iter().all(|d| d.deferred_packs == 1
                && d.reasons.iter().any(|s| s.contains(&name)
                    && s.contains("absent with no version history")
                    && !s.contains("verify --repair")))
            && matches!(left.as_slice(), [(id, hash)] if *id == dest.id && name.ends_with(hash))
            && pending(&fx)?.is_empty()
            && bad.load(Ordering::Relaxed) == 0,
        "{report:?}, {retry:?}, {left:?}"
    );
    Ok(())
}
