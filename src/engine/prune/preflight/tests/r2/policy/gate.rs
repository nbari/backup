use super::*;

#[tokio::test]
async fn an_undispatched_r2_intent_delays_the_scheduled_policy() -> Result<()> {
    let _guard = BUCKET.lock().await;
    let fx = scheduled().await?;
    let dest = fx
        .catalog()?
        .destinations()?
        .into_iter()
        .find(|at| at.target == fx.target)
        .context("R2")?;
    let ident = dest.ident.context("marker")?;
    let path = fx.config.join("t.db");
    let piece = ObjectKey::CatalogPiece(BlobDigest {
        hash: [59; 32],
        len: 1,
    });
    let stray = piece.clone();
    let (result, summary) = HOOK
        .scope(
            Box::new(move |point| {
                // The sweep is over. No dispatch can give this intent a
                // lock refusal or a failure reason during settlement.
                if point == Point::AfterHeads {
                    SqliteCatalog::open(&path)?.record_archival_deletes(
                        dest.id,
                        ident,
                        std::slice::from_ref(&stray),
                        0,
                    )?;
                }
                Ok(())
            }),
            fx.prune(None, 1),
        )
        .await?;

    assert_eq!((summary.versions, kept_versions(&fx)?), (0, vec![2, 3]));
    let error = result.err().context("ignored the undispatched intent")?;
    assert_eq!(crate::cli::exit::status(&error), 1);
    assert!(summary.retention_pending.is_some());
    assert!(summary.destinations.iter().all(|at| at.reasons.is_empty()));
    let pending = fx
        .catalog()?
        .delete_intents_page(ident, "pending", true, 0, 1000)?;
    let row = pending
        .iter()
        .find(|row| row.key == piece)
        .context("missing undispatched piece")?;
    assert!(!row.confirmed && row.reason.is_none(), "{row:?}");
    Ok(())
}

fn only_r2_locks(fx: &Fixture, pinned: u64) -> Result<usize> {
    let catalog = fx.catalog()?;
    let mut count = 0;
    for dest in catalog.destinations()? {
        let ident = dest.ident.context("marker")?;
        if dest.target == fx.target {
            let pending = catalog.delete_intents_page(ident, "pending", true, 0, 1000)?;
            count = pending.len();
            assert!(pending.iter().all(|row| {
                !row.confirmed
                    && row
                        .reason
                        .as_deref()
                        .is_some_and(|why| why.starts_with(S3Store::LOCK_REASON))
            }));
        } else {
            assert_eq!(catalog.retiring_count(dest.id)?, pinned);
            assert!(!catalog.archival_pending(ident)?, "{}", dest.label());
            assert!(!catalog.prune_input_pending(dest.id)?, "{}", dest.label());
        }
    }
    assert_ne!(count, 0, "expected pending R2 locks");
    Ok(count)
}

#[tokio::test]
async fn pinned_disk_and_s3_allow_a_scheduled_policy_with_only_r2_locks() -> Result<()> {
    let _guard = BUCKET.lock().await;
    let fx = scheduled_at(&["cloud", "mock"]).await?;
    only_r2_locks(&fx, 1)?;

    let (result, summary) = fx.prune(None, 1).await?;
    assert_eq!((summary.versions, kept_versions(&fx)?), (1, vec![3]));
    result.with_context(|| format!("{summary:?}"))?;
    let remote = summary
        .destinations
        .iter()
        .find(|at| at.label == fx.target)
        .context("R2")?;
    let count = only_r2_locks(&fx, 2)?;
    // The packs of the locked heads stay, and nobody asks for their deletion.
    assert_eq!(summary.destinations.len(), 3);
    for at in &summary.destinations {
        assert_eq!((at.preserved_packs, at.deferred_packs, at.packs), (2, 0, 0));
    }
    let locked = remote.locked.as_deref().context("missing lock report")?;
    assert!(
        locked.contains(&format!("{count} object(s) still locked")),
        "{locked}"
    );

    locks::deep_verify_and_restore(&fx, "mixed-r2").await?;
    fx.recover_since(fx.disk.to_str().context("disk")?, "mixed-disk", 3)
        .await?;
    let s3 = format!("s3://mock/bucket/{}", fx.prefix);
    fx.recover_since(&s3, "mixed-s3", 3).await
}
