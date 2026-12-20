use super::*;
use crate::engine::prune::fault::{HOOK, Point};

mod gate;

async fn stop_after_mark(fx: &Fixture) -> Result<()> {
    fx.history().await?;
    let (result, summary) = HOOK
        .scope(
            Box::new(|point| {
                anyhow::ensure!(point != Point::AfterMark, "stopped after mark");
                Ok(())
            }),
            fx.prune(None, 2),
        )
        .await?;
    assert_eq!(
        result.err().context("missed stop")?.to_string(),
        "stopped after mark"
    );
    assert_eq!((summary.versions, kept_versions(fx)?), (1, vec![2, 3]));
    Ok(())
}

#[tokio::test]
async fn mixed_restart_settles_disk_and_s3_before_a_later_policy() -> Result<()> {
    let _guard = BUCKET.lock().await;
    answers(|_, _| None);
    let fx = Fixture::with_hosts(&["cloud", "mock"])?;
    stop_after_mark(&fx).await?;
    let (result, summary) = fx.prune(None, 1).await?;
    assert_eq!((summary.versions, kept_versions(&fx)?), (0, vec![2, 3]));
    let error = result.err().context("applied the policy on restart")?;
    assert_eq!(crate::cli::exit::status(&error), 1);
    assert!(
        summary
            .retention_pending
            .as_deref()
            .is_some_and(|reason| reason.contains("later invocation"))
    );
    assert_eq!(summary.destinations.len(), 3);
    let catalog = fx.catalog()?;
    for dest in catalog.destinations()? {
        let at = summary
            .destinations
            .iter()
            .find(|at| at.label == dest.label())
            .context("destination")?;
        assert!(at.packs > 0 && at.reasons.is_empty(), "{at:?}");
        assert!(!catalog.prune_work_pending(dest.id, dest.ident.context("marker")?)?);
    }
    fx.live(None).await?;
    assert_eq!(kept_versions(&fx)?, [3]);
    Ok(())
}

#[tokio::test]
async fn r2_restart_under_a_standing_lock_applies_the_scheduled_policy() -> Result<()> {
    let _guard = BUCKET.lock().await;
    answers(|request, state| state.r2_rule(request, |key| !key.contains(".tmp/")));
    let fx = Fixture::with_hosts(&["cloud"])?;
    crate::engine::testing::set_destinations(&fx.config, "t", &[Path::new(&fx.target)])?;
    stop_after_mark(&fx).await?;
    let (result, summary) = fx.prune(None, 1).await?;
    assert_eq!((summary.versions, kept_versions(&fx)?), (1, vec![3]));
    result.with_context(|| format!("{summary:?}"))?;
    let [at] = summary.destinations.as_slice() else {
        anyhow::bail!("expected just R2");
    };
    assert_eq!(at.label, fx.target);
    assert!(at.locked_heads > 0 && at.deferred_packs == 2, "{at:?}");
    Ok(())
}

// The first scheduled prune leaves locked deletes. A run then gives the
// next prune a version to expire, not just those deletes to retry.
async fn scheduled() -> Result<Fixture> {
    scheduled_at(&["cloud"]).await
}

async fn scheduled_at(hosts: &[&str]) -> Result<Fixture> {
    answers(|request, state| state.r2_rule(request, |key| !key.contains(".tmp/")));
    let fx = Fixture::with_hosts(hosts)?;
    fx.run().await?;
    fs::write(&fx.file, b"second")?;
    fx.run().await?;
    fx.live(None).await?;
    assert_eq!(kept_versions(&fx)?, [2]);
    fs::write(&fx.file, b"third")?;
    fs::write(fx.file.with_file_name("stable"), b"unchanged")?;
    fx.run().await?;
    Ok(fx)
}

fn pending_retirements(fx: &Fixture) -> Result<Vec<(i64, i64)>> {
    let db = rusqlite::Connection::open(fx.config.join("t.db"))?;
    let mut query = db.prepare(
        "SELECT pc.pack_id, pc.retired_gen, d.prune_barrier_gen
         FROM Destinations d JOIN PackCopies pc USING (dest_id)
         JOIN Packs p USING (pack_id)
         JOIN DeleteIntents i ON i.ident = d.ident AND i.hash = p.hash
         WHERE d.target = ?1 AND pc.state = 'retiring' AND i.kind = 'pack'
           AND i.active = 1 AND i.state = 'pending' AND i.confirmed = 0
         ORDER BY pc.retired_gen",
    )?;
    let mut rows = query.query([&fx.target])?;
    let mut packs = Vec::new();
    while let Some(row) = rows.next()? {
        let retired: i64 = row.get(1)?;
        let barrier: i64 = row.get(2)?;
        assert!(retired > 0 && barrier >= retired, "{barrier} vs {retired}");
        packs.push((row.get(0)?, retired));
    }
    Ok(packs)
}

#[tokio::test]
async fn scheduled_policy_expires_versions_under_a_standing_prefix_lock() -> Result<()> {
    let _guard = BUCKET.lock().await;
    let fx = scheduled().await?;
    let before = pending_retirements(&fx)?;
    let [original] = before.as_slice() else {
        anyhow::bail!("expected one locked retirement: {before:?}");
    };
    let (result, summary) = fx.prune(None, 1).await?;
    result.with_context(|| format!("{summary:?}"))?;
    assert_eq!((summary.versions, kept_versions(&fx)?), (1, vec![3]));
    let remote = summary
        .destinations
        .iter()
        .find(|at| at.label == fx.target)
        .context("R2")?;
    let heads = format!("{}/{}/heads/", fx.prefix, fx.namespace);
    let old = objects(cloud(), &heads).len() - 2;
    assert_eq!(remote.locked_heads, u64::try_from(old)?);
    assert_eq!(remote.deferred_packs, 2);
    let after = pending_retirements(&fx)?;
    let [earlier, new] = after.as_slice() else {
        anyhow::bail!("expected both locked retirements: {after:?}");
    };
    assert_eq!(earlier, original);
    assert_ne!(new.0, earlier.0);
    assert!(new.1 > earlier.1);
    let locked = remote.locked.as_deref().context("missing lock report")?;
    assert!(
        locked.contains(&format!(
            "{heads}1 pending; {} object(s) still locked",
            old + 2
        )),
        "{locked}"
    );
    answers(|request, state| state.r2_rule(request, |_| false));
    let (result, settled) = fx.prune(None, 1).await?;
    result?;
    assert_eq!(
        settled
            .destinations
            .iter()
            .find(|at| at.label == fx.target)
            .map(|at| at.packs),
        Some(2)
    );
    locks::deep_verify_and_restore(&fx, "after-scheduled").await
}

#[tokio::test]
async fn a_locked_canary_still_blocks_the_scheduled_policy() -> Result<()> {
    let _guard = BUCKET.lock().await;
    let fx = scheduled().await?;
    answers(|request, state| state.r2_rule(request, |_| true));
    let (result, summary) = fx.prune(None, 1).await?;
    let error = result.err().context("pruned without a deletion proof")?;
    assert_eq!(crate::cli::exit::status(&error), 1);
    assert!(
        summary
            .retention_pending
            .as_deref()
            .is_some_and(|reason| reason.contains("locked R2 canary")),
        "{summary:?}"
    );
    assert_eq!(kept_versions(&fx)?, [2, 3]);
    Ok(())
}

#[tokio::test]
async fn an_unacknowledged_pack_among_locked_heads_delays_the_policy() -> Result<()> {
    let _guard = BUCKET.lock().await;
    let fx = scheduled().await?;
    answers(|request, state| {
        if deleted_name(request).is_some_and(|name| name.contains("/packs/")) {
            return Some(Reply::new(200).body("<DeleteResult/>").into());
        }
        state.r2_rule(request, |key| key.contains("/heads/"))
    });
    let (result, summary) = fx.prune(None, 1).await?;
    assert_eq!((summary.versions, kept_versions(&fx)?), (0, vec![2, 3]));
    let error = result.err().context("ignored an uncertain delete")?;
    assert_eq!(crate::cli::exit::status(&error), 1);
    assert!(summary.retention_pending.is_some());
    let at = summary
        .destinations
        .iter()
        .find(|at| at.label == fx.target)
        .context("R2")?;
    assert!(at.locked_heads > 0 && at.deferred_packs == 1, "{at:?}");
    assert!(
        at.reasons
            .iter()
            .any(|reason| reason.contains("deletion was not acknowledged")),
        "{at:?}"
    );
    Ok(())
}

#[tokio::test]
async fn a_denied_pack_among_locked_heads_blocks_the_scheduled_policy() -> Result<()> {
    let _guard = BUCKET.lock().await;
    let fx = scheduled().await?;
    answers(|request, state| {
        if deleted_name(request).is_some_and(|name| name.contains("/packs/")) {
            return Some(Reply::error(403, "AccessDenied").into());
        }
        state.r2_rule(request, |key| key.contains("/heads/"))
    });
    let (result, summary) = fx.prune(None, 1).await?;
    let error = result.err().context("ignored a denied pack delete")?;
    assert_eq!(
        (crate::cli::exit::status(&error), kept_versions(&fx)?),
        (1, vec![2, 3]),
        "{summary:?}"
    );
    Ok(())
}

#[tokio::test]
async fn lifting_the_rule_settles_and_applies_the_policy_in_one_prune() -> Result<()> {
    let _guard = BUCKET.lock().await;
    let fx = scheduled().await?;
    answers(|request, state| state.r2_rule(request, |_| false));
    fx.live(None).await?;
    let catalog = fx.catalog()?;
    let dest = catalog
        .destinations()?
        .into_iter()
        .find(|at| at.target == fx.target)
        .context("R2")?;
    assert!(!catalog.prune_work_pending(dest.id, dest.ident.context("marker")?)?);
    assert_eq!(kept_versions(&fx)?, [3]);
    locks::deep_verify_and_restore(&fx, "after-unlock").await
}

#[tokio::test]
async fn status_reports_a_retry_not_expired_history_for_an_r2_lock() -> Result<()> {
    let _guard = BUCKET.lock().await;
    let fx = scheduled().await?;
    let mut text = Vec::new();
    crate::engine::status::status(&fx.config, "t", 0, None, None)?.write_text(&mut text)?;
    let text = String::from_utf8(text)?;
    assert!(
        text.contains(&format!(
            "  Locked delete:      head: R2 bucket lock: {}/{}/heads/1 pending; the next prune tries it again",
            fx.prefix, fx.namespace
        )) && !text.contains("Refused delete:")
            && !text.contains("history may already have expired"),
        "{text}"
    );
    Ok(())
}
