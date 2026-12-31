use super::*;
use crate::engine::prune::{Event, RepackLimits, Retention, run};
use crate::storage::retention::Retention as S3Retention;

fn versioning(fields: &str) -> Reply {
    Reply::new(200).body(format!(
        "<VersioningConfiguration>{fields}</VersioningConfiguration>"
    ))
}

fn refusals() -> [(Reply, bool, &'static str); 9] {
    let enabled = "<Status>Enabled</Status>";
    [
        (versioning(""), true, "versioning was never set"),
        (
            versioning(&format!("{enabled}<MfaDelete>Enabled</MfaDelete>")),
            true,
            "MFA Delete enabled",
        ),
        (
            versioning("<Status>Suspended</Status>"),
            true,
            "versioning is suspended",
        ),
        (
            versioning(&format!("{enabled}<MfaDelete>Enabled</MfaDelete>")),
            false,
            "MFA Delete enabled",
        ),
        (
            versioning("<Status>Suspended</Status>"),
            false,
            "versioning is suspended",
        ),
        (
            versioning("<MfaDelete>Disabled</MfaDelete>"),
            false,
            "without a versioning status",
        ),
        (
            Reply::error(501, "NotImplemented"),
            false,
            "does not support",
        ),
        (
            Reply::error(403, "AccessDenied"),
            false,
            "grants in the S3 admin config",
        ),
        (
            Reply::new(200).body("<VersioningConfiguration>"),
            false,
            "cannot confirm bucket versioning",
        ),
    ]
}

#[tokio::test]
async fn canary_rechecks_recorded_retention_before_writing_to_s3() -> Result<()> {
    let fx = Fixture::new()?;
    let lock = Arc::new(CatalogLock::try_acquire(&fx.config, "t")?);
    let mut admitted = open(&fx.config, "t", None, lock, |_| {
        anyhow::bail!("missing key")
    })
    .await?;
    // Admission itself refuses a recorded retention on this unlocked bucket.
    // Set it here to exercise the recheck independently of admission.
    let (dest, _, _, _) = admitted
        .entries
        .iter_mut()
        .find(|(dest, _, _, _)| dest.kind == DestinationKind::S3)
        .context("missing S3 destination")?;
    dest.retention = Some(S3Retention::from_record("COMPLIANCE", 30)?);
    let traffic = Traffic::watch(&fx);
    let error = admitted
        .prove(&fx.config, "t")
        .await
        .err()
        .context("accepted the unlocked bucket")?;
    assert!(
        format!("{error:#}").contains("--clear-s3-retention"),
        "{error:#}"
    );
    assert_eq!(traffic.writes.load(Ordering::Relaxed), 0);
    Ok(())
}

#[tokio::test]
async fn live_recheck_refuses_versioning_enabled_after_the_canary() -> Result<()> {
    let fx = Fixture::new()?;
    fx.history().await?;
    let admin = fx.admin()?;
    let signer = format!("admin-{}", fx.prefix);
    // Don't mistake a reader's empty WAL for a writable catalog open.
    rusqlite::Connection::open(fx.config.join("t.db"))?
        .execute_batch("PRAGMA journal_mode = DELETE")?;
    let before = catalog_files(&fx.config)?;
    let mut deleted = false;
    shared().0.add_hook(move |request, _| {
        if !signed_by(request, &signer) {
            return None;
        }
        // The key-only canary checks history after confirming current absence.
        if request.query.contains_key("versions")
            && request.query.get("prefix")?.ends_with(".canary")
        {
            deleted = true;
        }
        (deleted && request.query.contains_key("versioning"))
            .then(|| versioning("<Status>Enabled</Status>").into())
    });
    let error = fx
        .live(Some(&admin))
        .await
        .err()
        .context("accepted a changed delete mode")?;
    assert_eq!(
        error.to_string(),
        format!("Delete mode changed at {}", fx.target)
    );
    assert_eq!(catalog_files(&fx.config)?, before);
    Ok(())
}

#[tokio::test]
async fn live_refusals_leave_even_the_first_disk_and_catalog_untouched() -> Result<()> {
    let fx = Fixture::new()?;
    fx.history().await?;
    let admin = fx.admin()?;
    // Two versions remain and all earlier work is settled. No policy is
    // a clean return; keeping only the latest has real work to do.
    fx.prune(Some(&admin), 2).await?.0?;
    let traffic = Traffic::watch(&fx);
    let db = fx.config.join("t.db");
    // A writable catalog open switches this back to WAL, even without a commit.
    rusqlite::Connection::open(&db)?.execute_batch("PRAGMA journal_mode = DELETE")?;
    let before = catalog_files(&fx.config)?;
    // A disk canary goes through this directory even if it is removed again.
    let tmp = File::open(fx.disk.join(fx.namespace.as_str()).join(".tmp"))?;
    tmp.set_modified(SystemTime::UNIX_EPOCH)?;
    let changed = tmp.metadata()?.modified()?;
    let histories = Arc::new(AtomicUsize::new(0));
    let seen = histories.clone();
    let heads = format!("{}/{}/heads/", fx.prefix, fx.namespace);
    shared().0.add_hook(move |request, _| {
        if request.query.contains_key("versions")
            && request
                .query
                .get("prefix")
                .is_some_and(|p| p.starts_with(&heads))
        {
            seen.fetch_add(1, Ordering::Relaxed);
        }
        None
    });
    for (reply, locked, reason) in refusals() {
        let key = format!("admin-{}", fx.prefix);
        shared().0.add_hook(move |request, state| {
            if !signed_by(request, &key) {
                return None;
            }
            if request.query.contains_key("object-lock") {
                let answer = if locked {
                    Reply::new(200).body(crate::storage::s3::mock::DEFAULT_RETENTION)
                } else {
                    state.answer(request)
                };
                return Some(answer.into());
            }
            request
                .query
                .contains_key("versioning")
                .then(|| reply.clone().into())
        });
        for work in [false, true] {
            let error = if work {
                fx.live(Some(&admin)).await.err()
            } else {
                fx.prune(Some(&admin), 0).await.err()
            }
            .context("live prune accepted a refused bucket")?;
            let message = format!("{error:#}");
            assert!(
                message.contains(&fx.target) && message.contains(reason),
                "{message}"
            );
            // Even a pass that only checks for versioned receipts opens
            // private staging first. Neither live entry may start one.
            assert!(!fx.staging().try_exists()?, "{message}");
            assert_eq!(histories.load(Ordering::Relaxed), 0, "{message}");
            assert_eq!(traffic.writes.load(Ordering::Relaxed), 0, "{message}");
            assert_eq!(tmp.metadata()?.modified()?, changed, "{message}");
            assert!(catalog_files(&fx.config)? == before, "{message}");
        }
    }
    Ok(())
}

#[tokio::test]
async fn clean_prune_reports_the_bucket_without_testing_deletion() -> Result<()> {
    let fx = Fixture::new()?;
    fx.history().await?;
    fx.prune(None, 2).await?.0?;
    let admin = fx.admin()?;
    let key = format!("admin-{}", fx.prefix);
    let evidence = Arc::new(Mutex::new(Vec::new()));
    let seen = evidence.clone();
    shared().0.add_hook(move |request, _| {
        if signed_by(request, &key)
            && (request.query.contains_key("versioning")
                || request.key.ends_with(".canary")
                || !matches!(request.method.as_str(), "GET" | "HEAD"))
        {
            seen.lock().ok()?.push(request.method.clone());
        }
        None
    });
    let mut phases = Vec::new();
    run(
        &crate::engine::prune::Request {
            config: &fx.config,
            name: "t",
            admin: Some(&admin),
            policy: &Retention::default(),
            limits: RepackLimits::default(),
            deep: false,
            allow_large: None,
        },
        Arc::new(CatalogLock::try_acquire(&fx.config, "t")?),
        || anyhow::bail!("missing cached key"),
        |event| {
            if let Event::Phase(text) = event {
                phases.push(text.to_owned());
            }
            Ok(())
        },
    )
    .await?;
    assert_eq!(
        *evidence
            .lock()
            .map_err(|_| anyhow::anyhow!("request log poisoned"))?,
        ["GET"]
    );
    assert!(phases.iter().any(|phase| phase.contains(&fx.target)
        && phase.contains("versioning never set")
        && phase.contains("deletion not tested")));
    Ok(())
}
