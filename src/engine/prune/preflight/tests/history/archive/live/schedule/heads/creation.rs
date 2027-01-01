use super::*;

#[tokio::test]
async fn locked_r2_keeps_applying_policy_beside_dated_heads() -> Result<()> {
    let _guard = r2::BUCKET.lock().await;
    let fx = Box::pin(r2_fixture(true)).await?;
    let mut dates = BTreeMap::new();
    let stamp = |dates: &mut BTreeMap<_, _>, at| {
        for key in objects(&shared().0, &fx.prefix).into_keys() {
            dates.entry(key).or_insert(at + 300);
        }
    };
    stamp(&mut dates, 0);
    for (at, keep, expired, remaining) in [
        (0, "2", 1, 2),
        (301, "1", 1, 1),
        (400, "2", 1, 2),
        (701, "1", 1, 1),
        (801, "1", 0, 1),
        (1001, "1", 0, 1),
    ] {
        if at == 400 {
            for (created, bytes) in [(350, b"fourth".as_slice()), (360, b"fifth")] {
                fs::write(&fx.file, bytes)?;
                fx.run().await?;
                stamp(&mut dates, created);
            }
        }
        // Keys not yet stamped were created during this prune.
        let retained = dates.clone();
        let bad = serve(&fx, move |r, _| {
            r.query
                .contains_key("retention")
                .then(|| dated(retained.get(&r.key).copied().unwrap_or(at + 300)).into())
        });
        let (code, doc) = command(&fx, at, &["--keep-last", keep]).await?;
        assert!(
            code == 0
                && doc.pointer("/summary/versions") == Some(&json!(expired))
                && fx.catalog()?.status()?.completed == remaining
                && bad.load(Ordering::Relaxed) == 0,
            "t={at}: {doc}"
        );
        if at == 400 {
            // The heads created at 301 are still protected.
            assert!(
                doc.pointer("/summary/selection_deferred") == Some(&Value::Bool(false))
                    && destination(&doc)["waiting_for_heads"] == true
                    && destination(&doc)["earliest_retry"] == NOW + 601
                    && site(&doc)["locked_count"].as_u64().is_some_and(|n| n != 0)
                    && retiring_here(&fx)? == 3
                    && retiring(&fx)?.len() == 6,
                "t={at}: {doc}"
            );
        }
        stamp(&mut dates, at);
    }
    Ok(())
}
