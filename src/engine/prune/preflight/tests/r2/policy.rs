use super::*;
use crate::cli::{commands, dispatch::handler};
use crate::engine::prune::fault::{HOOK, Point};
use serde_json::Value;

mod gate;

#[tokio::test]
async fn locked_canary_stays_pending_during_settlement() -> Result<()> {
    use crate::engine::format1::{publish, with_stop};
    let _guard = BUCKET.lock().await;
    let fx = history(&["cloud"]).await?;
    let catalog = SqliteCatalog::open(&fx.config.join("t.db"))?;
    let lock = Arc::new(CatalogLock::try_acquire(&fx.config, "t")?);
    with_stop("manifest", publish(&catalog, lock, false)).await?;
    let sites = catalog.destinations()?;
    assert_eq!(sites.len(), 2);
    for site in &sites {
        assert!(catalog.has_pending_publication(site.id)?);
    }
    answers(|request, state| state.r2_rule(request, |_| true));
    let (result, summary) = fx.prune(None, 1).await?;
    assert!(
        result.is_err() && summary.retention_pending.is_some(),
        "{summary:?}"
    );
    for site in sites {
        assert_eq!(
            catalog.has_pending_publication(site.id)?,
            site.label() == fx.target,
            "{summary:?}"
        );
    }
    Ok(())
}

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
    assert!(
        at.locked_heads > 0 && at.preserved_packs == 2 && at.deferred_packs == 0,
        "{at:?}"
    );
    Ok(())
}

// The first scheduled prune leaves locked deletes. A run then gives the
// next prune a version to expire, not just those deletes to retry.
async fn scheduled() -> Result<Fixture> {
    scheduled_at(&["cloud"]).await
}

async fn scheduled_at(hosts: &[&str]) -> Result<Fixture> {
    scheduled_under(hosts, |key| !key.contains(".tmp/")).await
}

// Only the packs are locked in the first prune: its old heads go, and the
// delete of the retired pack is journaled and waits.
async fn scheduled_with_a_pack_delete() -> Result<Fixture> {
    scheduled_under(&["cloud"], |key| key.contains("/packs/")).await
}

async fn scheduled_under(hosts: &[&str], locked: fn(&str) -> bool) -> Result<Fixture> {
    answers(move |request, state| state.r2_rule(request, locked));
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

/// The retired packs a locked head still needs: no delete is on record.
fn pending_retirements(fx: &Fixture) -> Result<Vec<(i64, i64)>> {
    let db = rusqlite::Connection::open(fx.config.join("t.db"))?;
    let mut query = db.prepare(
        "SELECT pc.pack_id, pc.retired_gen, d.prune_barrier_gen
         FROM DestinationState d JOIN PackCopies pc USING (dest_id)
         JOIN Packs p USING (pack_id)
         WHERE d.target = ?1 AND pc.state = 'retiring'
           AND NOT EXISTS (SELECT 1 FROM DeleteIntents i
                           WHERE i.ident = d.ident AND i.kind = 'pack' AND i.hash = p.hash)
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
    assert_eq!((remote.preserved_packs, remote.deferred_packs), (2, 0));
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
            "{} pending; {} object(s) still locked",
            fx.head_name(1)?,
            old
        )),
        "{locked}"
    );
    answers(|request, state| state.r2_rule(request, |_| false));
    settle_after_unlock(&fx, 2).await?;
    assert_eq!(kept_versions(&fx)?, [3]);
    fx.live(None).await?;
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
    let fx = scheduled_with_a_pack_delete().await?;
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

async fn live(config: &std::path::Path, json: bool) -> Result<(u8, String)> {
    let args = ["backup", "prune", "t", "--yes"];
    let matches = commands::new(config.to_owned())
        .try_get_matches_from(args.into_iter().chain(json.then_some("--json")))?;
    let mut output = Vec::new();
    let globals = GlobalArgs::new(config, false);
    let result = actions::prune::live_to(handler(&matches)?, &globals, &mut output).await;
    let status = result.as_ref().err().map_or(0, crate::cli::exit::status);
    Ok((status, String::from_utf8(output)?))
}

#[tokio::test]
async fn a_failed_fence_after_a_lock_refusal_does_not_make_the_locks_uncertain() -> Result<()> {
    let _guard = BUCKET.lock().await;
    let fx = scheduled().await?;
    let marker = format!("{}/{}/destination", fx.prefix, fx.namespace);
    let refused = std::sync::atomic::AtomicBool::new(false);
    answers(move |request, state| {
        use std::sync::atomic::Ordering::Relaxed;
        if request.method == "GET" && request.key == marker && refused.load(Relaxed) {
            return Some(Reply::error(403, "AccessDenied").into());
        }
        if deleted_name(request).is_some_and(|name| name.contains("/heads/")) {
            refused.store(true, Relaxed);
        }
        state.r2_rule(request, |key| key.contains("/heads/"))
    });
    let (code, output) = live(&fx.config, true).await?;
    answers(|_, _| None);
    let doc: Value = serde_json::from_str(&output)?;
    let at = doc
        .pointer("/summary/destinations/1")
        .context("R2 summary")?;
    assert_eq!(code, 1, "{doc}");
    let locked = at.get("locked_count").and_then(Value::as_u64);
    assert!(locked.is_some_and(|n| n > 0), "{at}");
    let catalog = fx.catalog()?;
    let dest = catalog.destinations()?.into_iter().nth(1).context("R2")?;
    let rows =
        catalog.delete_intents_page(dest.ident.context("marker")?, "pending", true, 0, 1000)?;
    // The immediate recheck stops before another send. Keep the lock
    // answer on the row, and report the failed marker read separately.
    assert!(at["reasons"].to_string().contains("marker"), "{at}");
    assert!(
        rows.iter().any(|row| row.started
            && row
                .reason
                .as_deref()
                .is_some_and(|why| why.starts_with(crate::storage::s3::S3Store::LOCK_REASON))),
        "{at}"
    );
    assert_eq!(at.get("uncertain").and_then(Value::as_u64), Some(0), "{at}");
    Ok(())
}

#[tokio::test]
async fn live_json_reports_an_unacknowledged_r2_delete_until_settled() -> Result<()> {
    let _guard = BUCKET.lock().await;
    let fx = scheduled_with_a_pack_delete().await?;
    answers(|request, state| {
        if deleted_name(request).is_some_and(|name| name.contains("/packs/")) {
            return Some(Reply::new(200).body("<DeleteResult/>").into());
        }
        state.r2_rule(request, |key| key.contains("/heads/"))
    });
    let (text_code, text) = live(&fx.config, false).await?;
    assert_eq!(text_code, 1);
    assert!(
        text.contains("deletion was not acknowledged") && !text.contains("to recheck"),
        "{text}"
    );
    let (code, output) = live(&fx.config, true).await?;
    let first: Value = serde_json::from_str(&output)?;
    let at = first
        .pointer("/summary/destinations/1")
        .context("R2 summary")?;
    assert_eq!(code, 1, "{first}");
    assert_eq!(
        at.get("label").and_then(Value::as_str),
        Some(fx.target.as_str())
    );
    assert!(
        at.get("locked_count")
            .and_then(Value::as_u64)
            .is_some_and(|n| n > 0),
        "{at}"
    );
    assert!(
        at.get("reasons")
            .and_then(Value::as_array)
            .is_some_and(|reasons| reasons
                .iter()
                .filter_map(Value::as_str)
                .any(|reason| reason.contains("deletion was not acknowledged"))),
        "{at}"
    );
    let dest = fx
        .catalog()?
        .destinations()?
        .into_iter()
        .find(|dest| dest.target == fx.target)
        .context("R2 destination")?;
    let ident = dest.ident.context("marker")?;
    let rows = fx
        .catalog()?
        .delete_intents_page(ident, "pending", true, 0, 1000)?;
    assert_eq!(
        rows.iter()
            .filter(|row| row.started
                && !row.confirmed
                && row.wait.is_none()
                && row.reason.as_deref() == Some("deletion was not acknowledged"))
            .count(),
        1
    );
    assert_eq!(at.get("uncertain").and_then(Value::as_u64), Some(1), "{at}");
    assert_eq!(
        first
            .pointer("/summary/destinations/0/uncertain")
            .and_then(Value::as_u64),
        Some(0)
    );

    // A count that fails hides neither the summary nor the error before it.
    let fault = |point| match point {
        Point::BeforeCount => Err(anyhow::anyhow!("count failed")),
        _ => Ok(()),
    };
    let (code, output) = HOOK.scope(Box::new(fault), live(&fx.config, true)).await?;
    let both: Value = serde_json::from_str(&output)?;
    assert_eq!(code, 1, "{both}");
    assert!(both.pointer("/summary/destinations/1/reasons").is_some());
    let error = both.get("error").and_then(Value::as_str).context("error")?;
    assert!(!error.contains("count failed"), "{error}");

    answers(|_, _| None);
    let (code, output) = live(&fx.config, true).await?;
    let last: Value = serde_json::from_str(&output)?;
    assert_eq!(code, 0, "{last}");
    assert_eq!(
        last.pointer("/summary/destinations/1/uncertain")
            .and_then(Value::as_u64),
        Some(0)
    );
    assert!(!fx.catalog()?.archival_pending(ident)?);
    Ok(())
}

#[tokio::test]
async fn a_denied_pack_among_locked_heads_blocks_the_scheduled_policy() -> Result<()> {
    let _guard = BUCKET.lock().await;
    let fx = scheduled_with_a_pack_delete().await?;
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

async fn settle_after_unlock(fx: &Fixture, packs: u64) -> Result<()> {
    let (result, summary) = fx.prune(None, 1).await?;
    assert_eq!(
        crate::cli::exit::status(&result.err().context("expected settlement")?),
        1
    );
    assert!(summary.retention_pending.is_some(), "{summary:?}");
    assert_eq!(summary.versions, 0);
    assert_eq!(summary.destinations.len(), 2);
    assert!(
        summary
            .destinations
            .iter()
            .all(|at| at.packs == packs && at.reasons.is_empty()),
        "{summary:?}"
    );
    Ok(())
}

#[tokio::test]
async fn lifting_the_rule_settles_the_disk_before_the_next_policy() -> Result<()> {
    let _guard = BUCKET.lock().await;
    let fx = scheduled().await?;
    answers(|request, state| state.r2_rule(request, |_| false));
    settle_after_unlock(&fx, 1).await?;
    assert_eq!(kept_versions(&fx)?, [2, 3]);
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
            "  Locked delete:      head: R2 bucket lock: {} pending; the next prune tries it again",
            fx.head_name(1)?
        )) && !text.contains("Refused delete:")
            && !text.contains("history may already have expired"),
        "{text}"
    );
    Ok(())
}
