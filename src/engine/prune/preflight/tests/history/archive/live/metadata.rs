use super::*;

#[tokio::test]
async fn denied_piece_head_is_local_to_the_name() -> Result<()> {
    let fx = Fixture::new()?;
    fx.history().await?;
    let dest = remote(&fx)?;
    let bytes = b"aged blocked piece";
    let name = piece(&fx, bytes)?;
    let sibling = piece(&fx, b"aged healthy piece")?;
    SqliteCatalog::open(fx.catalog()?.db_path())?.record_version_delete(
        dest.id,
        dest.ident.context("marker")?,
        &ObjectKey::CatalogPiece(BlobDigest::of(bytes)),
        0,
        ID,
    )?;
    let blocked = name.clone();
    serve(&fx, move |r, _| {
        (r.method == "HEAD" && r.key == blocked).then(|| Reply::error(403, "AccessDenied").into())
    });
    let (code, doc) = command(&fx, 0, &["--keep-last", "2"]).await?;
    assert_eq!(code, 1, "{doc}");
    assert!(doc.to_string().contains(&name));
    assert!(shared().0.state().objects.contains_key(&name));
    assert!(!shared().0.state().objects.contains_key(&sibling));
    assert_eq!(fx.catalog()?.status()?.completed, 2, "blocked rule: {doc}");
    Ok(())
}

#[tokio::test]
async fn unreadable_pack_history_is_local_to_the_name() -> Result<()> {
    let fx = Fixture::new()?;
    fx.history().await?;
    let stop = |p| {
        ensure!(p != Point::AfterMark, "stop");
        Ok(())
    };
    let dest = remote(&fx)?;
    let blocked = Arc::new(Mutex::new(String::new()));
    let key = blocked.clone();
    serve(&fx, move |r, _| {
        (r.query.contains_key("versions") && r.query.get("prefix")? == &*key.lock().ok()?)
            .then(|| Reply::error(403, "AccessDenied").into())
    });
    let (code, doc) = HOOK
        .scope(Box::new(stop), command(&fx, 0, &["--keep-last", "2"]))
        .await?;
    assert_eq!(code, 1, "{doc}");
    let (key, _) =
        transitions::retiring_pack(&rusqlite::Connection::open(fx.catalog()?.db_path())?, &dest)?;
    let name = open_store(&dest, &fx.namespace, None)?.object_name(&key);
    blocked
        .lock()
        .map_err(|_| anyhow::anyhow!("name"))?
        .clone_from(&name);
    let (code, doc) = command(&fx, 1, &["--keep-last", "1"]).await?;
    assert_eq!(code, 1, "{doc}");
    assert!(doc.to_string().contains(&name));
    assert!(shared().0.state().objects.contains_key(&name));
    assert_eq!(fx.catalog()?.status()?.completed, 1, "blocked rule: {doc}");
    Ok(())
}

#[tokio::test]
async fn deferred_names_beyond_the_sample_do_not_block_selection() -> Result<()> {
    let fx = Fixture::new()?;
    fx.history().await?;
    let dest = remote(&fx)?;
    piece(&fx, b"earlier work")?;
    SqliteCatalog::open(fx.catalog()?.db_path())?.record_version_delete(
        dest.id,
        dest.ident.context("marker")?,
        &ObjectKey::CatalogPiece(BlobDigest::of(b"earlier work")),
        0,
        ID,
    )?;
    let names = (0..101_u8)
        .map(|i| piece(&fx, &[i]))
        .collect::<Result<BTreeSet<_>>>()?;
    let blocked = names.clone();
    serve(&fx, move |r, _| {
        (r.method == "GET" && r.query.contains_key("versionId") && blocked.contains(&r.key))
            .then(|| Reply::error(403, "AccessDenied").into())
    });
    let (code, doc) = command(&fx, 0, &["--keep-last", "1"]).await?;
    assert_eq!(code, 1, "{doc}");
    assert!(doc.to_string().contains("1 more names deferred"));
    assert!(
        names
            .iter()
            .all(|name| shared().0.state().objects.contains_key(name))
    );
    assert_eq!(
        fx.catalog()?.status()?.completed,
        1,
        "sample blocked retention"
    );
    Ok(())
}
