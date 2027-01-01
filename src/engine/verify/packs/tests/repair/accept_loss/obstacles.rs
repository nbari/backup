use super::*;

#[tokio::test]
async fn full_search_scratch_leaves_the_recoverable_pack_for_retry() -> Result<()> {
    let fx = Backup::with_destinations(1, None)?;
    let mut bytes = vec![0; 256 * 1024];
    StdRng::seed_from_u64(123).fill_bytes(&mut bytes);
    fs::write(fx.source.join("a"), &bytes)?;
    fx.run().await?;
    let (hash, path) = fx.pack().await?;
    let id = *fx.ids()?.first().context("disk")?;
    fx.catalog()?.record_pack_lost(hash, id)?;
    fs::rename(fx.source.join("a"), fx.root().join("aside"))?;
    let err = crate::db::sqlite::FULL_SEARCH
        .scope((), fx.accept(no_question))
        .await
        .err()
        .context("scratch limit ignored")?;
    assert!(
        matches!(err.downcast_ref::<rusqlite::Error>(),Some(rusqlite::Error::SqliteFailure(error,_)) if error.code==rusqlite::ErrorCode::DiskFull),
        "{err:#}"
    );
    assert_eq!(fx.accepted()?, 0);
    assert!(path.is_file() && fx.copies(id)?.is_empty());
    fx.accept(no_question).await?;
    fx.assert_restore(1, &bytes).await
}

#[tokio::test]
async fn jurisdiction_search_confirms_absence_without_version_listing() -> Result<()> {
    let prefix = format!("jurisdiction-{:016x}", rand::random::<u64>());
    let fx = Backup::with_destinations(0, Some(&format!("s3://cloud-eu/bucket/{prefix}")))?;
    fx.run().await?;
    fs::rename(fx.source.join("a"), fx.root().join("aside"))?;
    let bucket = mock::cloud();
    bucket
        .state()
        .objects
        .retain(|k, _| !k.starts_with(&prefix) || !k.contains("/packs/"));
    let queries = Arc::new(AtomicUsize::new(0));
    let seen = queries.clone();
    bucket.add_hook(move |req, _| {
        if req.query.contains_key("versions")
            && req
                .query
                .get("prefix")
                .is_some_and(|k| k.starts_with(&prefix))
        {
            seen.fetch_add(1, Ordering::Relaxed);
            return Some(Reply::error(501, "NotImplemented").into());
        }
        None
    });
    fx.accept(|n| Ok(n == 1)).await?;
    assert_eq!(fx.accepted()?, 1);
    assert_eq!(queries.load(Ordering::Relaxed), 0);
    Ok(())
}

#[tokio::test]
async fn a_second_catalog_handle_cannot_expand_consent() -> Result<()> {
    let fx = Backup::with_destinations(1, None)?;
    let first = seed_local_pack(&fx, &[CONTENT], 0).await?;
    let next = seed_local_pack(&fx, &[b"next"], 0).await?;
    fs::write(fx.source.join("b"), b"next")?;
    fx.run().await?;
    fs::rename(fx.pack_path(0, first)?, fx.root().join("missing"))?;
    fs::rename(fx.source.join("a"), fx.root().join("aside"))?;
    let id = *fx.ids()?.first().context("disk")?;
    let err = fx
        .accept(|n| {
            assert_eq!(n, 1);
            fx.catalog()?.record_pack_lost(next, id)?;
            Ok(true)
        })
        .await
        .err()
        .context("accepted a changed catalog")?;
    assert!(format!("{err:#}").contains("changed"), "{err:#}");
    assert_eq!(fx.accepted()?, 0);
    Ok(())
}

#[tokio::test]
async fn unreadable_intended_pack_blocks_consent_without_losing_the_attempt() -> Result<()> {
    let fx = gone().await?;
    let ids = fx.ids()?;
    let (pack, intents) = fx.propose(&ids)?;
    store_pack(&fx.store(0)?, &pack).await?;
    let err = crate::storage::local::BAD_BYTE
        .scope(16, fx.accept(no_question))
        .await
        .err()
        .context("unread write allowed")?;
    assert!(
        format!("{err:#}").contains(&intents.first().context("intent")?.hash.to_hex()),
        "{err:#}"
    );
    assert_eq!(fx.catalog()?.write_intents(&ids)?, intents);
    assert_eq!(fx.accepted()?, 0);
    Ok(())
}

#[tokio::test]
async fn source_read_and_attribute_refusal_need_a_decision_before_consent() -> Result<()> {
    use crate::utils::attributes::{SYSTEM, encoding::test_snapshot};
    for attribute in [false, true] {
        let fx = Backup::with_destinations(1, None)?;
        let path = fx.source.join("a");
        if attribute {
            fs::write(&path, b"")?;
            let name: &[u8] = if SYSTEM == 3 { b"large" } else { b"user.large" };
            let snapshot = test_snapshot(name, &vec![42; 100 * 1024]);
            let file = path.clone();
            let hooks = Hooks {
                attribute_capture: Some(Arc::new(move |p| (p == file).then(|| snapshot.clone()))),
                ..Hooks::default()
            };
            HOOKS.scope(hooks, fx.run()).await?;
        } else {
            fx.run().await?;
        }
        fx.lose_local_copies().await?;
        let hooks = Hooks {
            source_read: Some(Arc::new(|_| {
                Err(std::io::Error::from_raw_os_error(libc::EIO).into())
            })),
            attribute_open: Some(Arc::new(|_| {
                Err(std::io::Error::from_raw_os_error(libc::ENOTSUP))
            })),
            ..Hooks::default()
        };
        let err = HOOKS
            .scope(hooks, fx.accept(no_question))
            .await
            .err()
            .context("source failure ignored")?;
        let why = format!("{err:#}");
        assert!(
            why.contains("out of the source") && why.contains(&escaped_path(&path)),
            "{why}"
        );
        assert_eq!(fx.accepted()?, 0);
        fs::rename(path, fx.root().join("aside"))?;
        fx.accept(|n| Ok(n == 1)).await?;
        assert!(fx.accepted()? > 0);
    }
    Ok(())
}
