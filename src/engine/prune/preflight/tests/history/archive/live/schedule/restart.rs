use super::*;

#[derive(Clone, Copy, Debug)]
enum Change {
    Binding,
    Expiry,
    Stop,
}

#[tokio::test]
async fn a_changed_binding_before_selection_refuses_the_mark() -> Result<()> {
    restart(Change::Binding).await
}

#[tokio::test]
async fn a_receipt_expiring_during_settlement_refuses_the_mark() -> Result<()> {
    restart(Change::Expiry).await
}

#[tokio::test]
async fn a_stop_after_settlement_leaves_a_fresh_selection_for_next_time() -> Result<()> {
    restart(Change::Stop).await
}

async fn restart(change: Change) -> Result<()> {
    let fx = single_site("mock").await?;
    serve(&fx, |r, _| {
        (r.key.contains("/packs/") && r.query.contains_key("retention")).then(|| dated(10).into())
    });
    let (code, first) = command(&fx, 0, &["--keep-last", "2"]).await?;
    ensure!(code == 0 && destination(&first)["timed"] == 1, "{first}");
    let signer = format!("admin-{}", fx.prefix);
    let admin = fx.config.join(format!("{signer}.yml"));
    let changed = Arc::new(AtomicBool::new(false));
    let binding = changed.clone();
    shared().0.add_hook(move |r, _| {
        (signed_by(r, &signer)
            && r.query.contains_key("versioning")
            && binding.load(Ordering::Relaxed))
        .then(|| {
            Reply::new(200)
                .body(
                    "<VersioningConfiguration><Status>Enabled</Status>\
                 <MfaDelete>Disabled</MfaDelete></VersioningConfiguration>",
                )
                .into()
        })
    });
    let time = Arc::new(AtomicU64::new(11));
    let elapsed = time.clone();
    let now: Clock = Arc::new(move || clock(elapsed.load(Ordering::Relaxed))());
    let hook = move |point| {
        if point == Point::BeforeSelection {
            match change {
                Change::Binding => changed.store(true, Ordering::Relaxed),
                Change::Expiry => time.store(48 * 3600, Ordering::Relaxed),
                Change::Stop => anyhow::bail!("stop before selection"),
            }
        }
        Ok(())
    };
    let (code, interrupted) = HOOK
        .scope(Box::new(hook), invoke_at(&fx, now, POLICY, Some(admin)))
        .await?;
    let expected = match change {
        Change::Binding => "binding changed",
        Change::Expiry => "expired canary receipt",
        Change::Stop => "stop before selection",
    };
    let completed = fx.catalog()?.status()?.completed;
    let settled = pending(&fx)?.is_empty() && retiring(&fx)?.is_empty();
    let (next, done) = command(&fx, 48 * 3600 + 1, POLICY).await?;
    assert!(
        code == 1
            && interrupted.to_string().contains(expected)
            && completed == 2
            && settled
            && next == 0
            && done.pointer("/summary/versions") == Some(&json!(1))
            && fx.catalog()?.status()?.completed == 1,
        "{change:?}: {interrupted}, {done}"
    );
    Ok(())
}
