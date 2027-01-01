use super::*;
use std::sync::atomic::{AtomicBool, AtomicU64};

const POLICY: &[&str] = &["--keep-last", "1"];

mod heads;
mod restart;

#[tokio::test]
async fn daily_locked_heads_seven_days() -> Result<()> {
    daily_locked_heads(7).await
}

#[tokio::test]
async fn daily_locked_heads_thirty_days() -> Result<()> {
    daily_locked_heads(30).await
}

fn bucket_default(fx: &Fixture, days: u64) {
    use crate::storage::s3::mock::DEFAULT_RETENTION;
    let signer = format!("admin-{}", fx.prefix);
    shared().0.add_hook(move |r, state| {
        if !signed_by(r, &signer) {
            return None;
        }
        if r.query.contains_key("object-lock") {
            let xml = DEFAULT_RETENTION.replace("<Days>7</Days>", &format!("<Days>{days}</Days>"));
            return Some(Reply::new(200).body(xml).into());
        }
        r.key.ends_with(".canary").then(|| {
            let old = state.lock.replace(DEFAULT_RETENTION.into());
            let answer = qualified::tests::versioned(r, state).unwrap_or_else(|| state.answer(r));
            state.lock = old;
            answer.into()
        })
    });
}

async fn daily_locked_heads(days: u64) -> Result<()> {
    let fx = single_site("mock").await?;
    let expiry = Arc::new(Mutex::new(BTreeMap::new()));
    let dates = expiry.clone();
    let day = Arc::new(AtomicU64::new(0));
    let today = day.clone();
    let bad = serve(&fx, move |r, _| {
        let now = today.load(Ordering::Relaxed);
        if r.query.contains_key("retention") {
            // A publication made during prune already has the bucket default.
            let mut map = dates.lock().ok()?;
            let until = map.entry(r.key.clone()).or_insert(now + days);
            return Some(dated(*until * 86400).into());
        }
        if r.method == "DELETE"
            && r.query.contains_key("versionId")
            && dates
                .lock()
                .ok()?
                .get(&r.key)
                .is_some_and(|until| *until > now)
        {
            return Some(Reply::error(403, "AccessDenied").into());
        }
        None
    });
    bucket_default(&fx, days);
    let mut peak = 0;
    let stamp = |n: u64| -> Result<()> {
        let mut dates = expiry.lock().map_err(|_| anyhow::anyhow!("dates"))?;
        for name in objects(&shared().0, &fx.prefix).into_keys() {
            dates.entry(name).or_insert(n + days);
        }
        Ok(())
    };
    // Ten consecutive daily runs. For a longer lock, jump to the first
    // expirations and check that both of the next days make room.
    let expiry_days = days.max(10)..=(days + 1).max(10);
    let mut waits = 0;
    for n in (0..10).chain(expiry_days) {
        day.store(n, Ordering::Relaxed);
        if n > 0 {
            fs::write(&fx.file, n.to_le_bytes())?;
            fx.run().await?;
        }
        stamp(n)?;
        let now = n * 86400;
        let (mut code, mut doc) = command(&fx, now, POLICY).await?;
        assert_eq!(code, 0, "day {n}: {doc}");
        if destination(&doc)["canary"].is_string() {
            waits += 1;
            assert_eq!(destination(&doc)["earliest_retry"], NOW + now + 60);
            (code, doc) = command(&fx, now + 60, POLICY).await?;
        }
        stamp(n)?;
        assert_eq!(code, 0, "day {n}: {doc}");
        assert_eq!(
            fx.catalog()?.status()?.completed,
            1,
            "day {n}: later rule blocked"
        );
        let count = objects(&shared().0, &fx.prefix)
            .keys()
            .filter(|k| k.contains("/heads/") || k.contains("/packs/") || k.contains("/catalog-"))
            .count();
        if n < days {
            peak = peak.max(count);
        }
        assert!(count <= peak, "day {n}: {count} objects exceeds {peak}");
    }
    assert!(waits > 0, "the canary never waited");
    assert_eq!(bad.load(Ordering::Relaxed), 0);
    Ok(())
}

async fn single_site(host: &str) -> Result<Fixture> {
    let fx = Fixture::with_hosts(&[host])?;
    crate::engine::testing::set_destinations(&fx.config, "t", &[Path::new(&fx.target)])?;
    fx.history().await?;
    Ok(fx)
}

fn destination(doc: &Value) -> &Value {
    doc.pointer("/summary/destinations/0")
        .unwrap_or(&Value::Null)
}

#[tokio::test]
async fn a_date_after_an_uncertain_dispatch_does_not_clear_the_restart() -> Result<()> {
    let fx = single_site("mock").await?;
    let name = piece(&fx, b"retained after dispatch")?;
    let mut sent = false;
    serve(&fx, move |r, _| {
        if r.key == name {
            if !sent && r.method == "DELETE" {
                sent = true;
                return Some(Reply::error(403, "AccessDenied").into());
            }
            if sent && r.query.contains_key("retention") {
                return Some(dated(10).into());
            }
        }
        None
    });
    let (first, _) = command(&fx, 0, &[]).await?;
    let uncertain = pending(&fx)?;
    let (retry, _) = command(&fx, 1, &[]).await?;
    let timed = pending(&fx)?;
    let (code, done) = command(&fx, 11, POLICY).await?;
    assert!(
        (first, retry, code) == (1, 0, 1)
            && matches!((uncertain.as_slice(), timed.as_slice()), ([u], [t])
                if u.wait == Some(DeleteWait::Uncertain) && t.started && u.receipt == t.receipt
                    && matches!(t.wait, Some(DeleteWait::Timed(_))))
            && pending(&fx)?.is_empty()
            && fx.catalog()?.status()?.completed == 3,
        "{uncertain:?}, {timed:?}, {done}"
    );
    Ok(())
}

#[tokio::test]
async fn scheduled_prune_applies_the_policy_as_soon_as_dated_packs_settle() -> Result<()> {
    let fx = single_site("scheduled").await?;
    let oldest = fx.head_name(1)?;
    let held_name = oldest.clone();
    let hold = Arc::new(AtomicBool::new(true));
    let active = hold.clone();
    let expiry = Arc::new(AtomicU64::new(300));
    let until = expiry.clone();
    let bad = serve_signed("SCHEDULED".into(), move |r, _| {
        if r.key == held_name
            && r.query.contains_key("legal-hold")
            && active.load(Ordering::Relaxed)
        {
            return Some(
                Reply::new(200)
                    .body("<LegalHold><Status>ON</Status></LegalHold>")
                    .into(),
            );
        }
        if r.key.contains("/packs/") && r.query.contains_key("retention") {
            return Some(dated(until.load(Ordering::Relaxed)).into());
        }
        None
    });
    // The runs between prunes also use the routine signer. Their staging
    // probes are not version-qualified archive deletes.
    let probes = format!("{}/{}/.tmp/probe-", fx.prefix, fx.namespace);
    shared().0.add_hook(move |r, state| {
        (r.method == "DELETE" && r.key.starts_with(&probes)).then(|| state.answer(r).into())
    });
    let prune = |delta| invoke(&fx, delta, POLICY, None);
    let (code, first) = prune(0).await?;
    let journal = fx
        .staging()
        .join(hex::encode(remote(&fx)?.ident.context("marker")?));
    let receipt = fs::read(&journal)?;
    assert!(
        code == 1
            && destination(&first)["held"] == 1
            && destination(&first)["reasons"].to_string().contains(&oldest)
            && first.pointer("/summary/versions") == Some(&json!(2)),
        "{first}"
    );
    hold.store(false, Ordering::Relaxed);
    let (code, waiting) = prune(10).await?;
    let packs = retiring(&fx)?;
    assert!(
        code == 0
            && waiting.pointer("/summary/selection_deferred") == Some(&Value::Bool(false))
            && destination(&waiting)["timed"] == 2
            && destination(&waiting)["earliest_retry"] == NOW + 300
            && packs.len() == 2,
        "{waiting}"
    );
    let (code, done) = prune(301).await?;
    assert!(fs::read(&journal)? == receipt && qualified::only_receipts(&fx.staging())?);
    check_staging(&fx)?;
    let remaining = objects(&shared().0, &fx.prefix);
    assert!(
        code == 0
            && done.pointer("/summary/selection_deferred") == Some(&Value::Bool(false))
            && destination(&done)["packs"] == 2
            && packs
                .iter()
                .all(|(_, hash)| !remaining.keys().any(|k| k.ends_with(hash)))
            && pending(&fx)?.is_empty(),
        "{done}"
    );

    // A second cycle has a version to expire while the first delete waits.
    fs::write(&fx.file, b"fourth")?;
    fx.run().await?;
    expiry.store(700, Ordering::Relaxed);
    let (code, next) = prune(400).await?;
    assert!(code == 0 && destination(&next)["timed"] == 1, "{next}");
    fs::write(&fx.file, b"fifth")?;
    fx.run().await?;
    let (code, early) = prune(500).await?;
    assert!(
        code == 0
            && early.pointer("/summary/selection_deferred") == Some(&Value::Bool(false))
            && early.pointer("/summary/versions") == Some(&json!(1))
            && destination(&early)["timed"] == 2
            && fx.catalog()?.status()?.completed == 1,
        "{early}"
    );
    let (code, last) = prune(701).await?;
    assert!(
        code == 0
            && last.pointer("/summary/versions") == Some(&json!(0))
            && destination(&last)["packs"] == 2
            && fx.catalog()?.status()?.completed == 1
            && retiring(&fx)?.is_empty()
            && bad.load(Ordering::Relaxed) == 0,
        "{last}"
    );
    Ok(())
}

fn check_staging(fx: &Fixture) -> Result<()> {
    let selected =
        crate::engine::restore::select(&fx.config, "t", None, None)?.context("latest")?;
    let mut notices = Vec::new();
    let leftover = selected.scratch_left_behind(None, |notice| notices.push(notice));
    assert!(
        leftover.is_none() && notices.is_empty(),
        "{leftover:?}, {notices:?}"
    );
    Ok(())
}

#[tokio::test]
async fn a_released_hold_among_expired_dates_still_requires_a_later_policy() -> Result<()> {
    let fx = single_site("mock").await?;
    let held = piece(&fx, b"held")?;
    let dated_piece = piece(&fx, b"dated")?;
    let release = Arc::new(AtomicBool::new(false));
    let released = release.clone();
    serve(&fx, move |r, _| {
        if r.key == held && r.query.contains_key("legal-hold") && !released.load(Ordering::Relaxed)
        {
            return Some(
                Reply::new(200)
                    .body("<LegalHold><Status>ON</Status></LegalHold>")
                    .into(),
            );
        }
        if r.key == dated_piece && r.query.contains_key("retention") {
            return Some(dated(10).into());
        }
        None
    });
    let (code, first) = command(&fx, 0, &[]).await?;
    assert!(
        code == 1 && destination(&first)["held"] == 1 && destination(&first)["timed"] == 1,
        "{first}"
    );
    release.store(true, Ordering::Relaxed);
    let (code, retry) = command(&fx, 11, POLICY).await?;
    assert!(
        code == 1
            && retry
                .pointer("/summary/retention_pending")
                .is_some_and(Value::is_string)
            && pending(&fx)?.is_empty()
            && fx.catalog()?.status()?.completed == 3,
        "{retry}"
    );
    Ok(())
}

#[tokio::test]
async fn one_dated_attempt_cannot_cover_a_second_unjournaled_retirement() -> Result<()> {
    let fx = single_site("mock").await?;
    serve(&fx, |r, _| {
        (r.key.contains("/packs/") && r.query.contains_key("retention")).then(|| dated(10).into())
    });
    let (code, first) = command(&fx, 0, POLICY).await?;
    assert!(code == 0 && destination(&first)["timed"] == 2, "{first}");
    let rows = pending(&fx)?;
    let row = rows.first().context("pack attempt")?;
    let (code, cancelled) = command(
        &fx,
        1,
        &[
            "--abandon-delete",
            &remote(&fx)?.id.to_string(),
            &row.attempt.to_string(),
        ],
    )
    .await?;
    assert!(
        code == 0 && pending(&fx)?.len() == 1 && retiring(&fx)?.len() == 2,
        "{cancelled}"
    );
    let (code, retry) = command(&fx, 11, POLICY).await?;
    assert!(
        code == 1
            && retry
                .pointer("/summary/retention_pending")
                .is_some_and(Value::is_string)
            && destination(&retry)["packs"] == 2
            && retiring(&fx)?.is_empty(),
        "{retry}"
    );
    Ok(())
}

#[tokio::test]
async fn repeated_version_denial_allows_later_rule() -> Result<()> {
    let fx = single_site("mock").await?;
    let name = fx.head_name(1)?;
    let denied = name.clone();
    let bad = serve(&fx, move |r, _| {
        (r.method == "DELETE" && r.key == denied).then(|| Reply::error(403, "AccessDenied").into())
    });
    let _first = command(&fx, 0, &[]).await?;
    let (code, doc) = command(&fx, 1, POLICY).await?;
    assert_eq!(code, 1, "{doc}");
    assert_eq!(
        fx.catalog()?.status()?.completed,
        1,
        "version refusal blocked rule {doc}"
    );
    assert!(shared().0.state().objects.contains_key(&name));
    assert_eq!(bad.load(Ordering::Relaxed), 0);
    Ok(())
}
