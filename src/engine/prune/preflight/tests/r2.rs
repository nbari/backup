use super::{credentials::kept_versions, *};
use crate::storage::s3::mock::{ACCOUNT, State, cloud};

mod dispatch;
mod locks;
mod places;
mod policy;
mod sweep;

// The two capability reads name no prefix. Only these tests share cloud().
pub(super) static BUCKET: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

pub(super) fn answers(
    mut hook: impl FnMut(&Request, &mut State) -> Option<Answer> + Send + 'static,
) {
    cloud().hook(move |request, state| {
        let answer = hook(request, state).unwrap_or_else(|| {
            if request.query.contains_key("object-lock") || request.query.contains_key("versioning")
            {
                Reply::error(403, "AccessDenied").into()
            } else {
                state.answer(request).into()
            }
        });
        Some(match answer {
            Answer::Reply(reply)
                if matches!(request.method.as_str(), "PUT" | "HEAD" | "GET")
                    || (request.method == "POST" && request.query.contains_key("uploadId")) =>
            {
                reply.header("x-amz-version-id", "upload-id").into()
            }
            other => other,
        })
    });
}

async fn history(hosts: &[&str]) -> Result<Fixture> {
    answers(|_, _| None);
    let fx = Fixture::with_hosts(hosts)?;
    fx.history().await?;
    cloud().state().log.clear();
    Ok(fx)
}

#[tokio::test]
async fn admin_config_keeps_r2_proof_and_reports_admin_denials() -> Result<()> {
    let _guard = BUCKET.lock().await;
    let fx = history(&["cloud"]).await?;
    let admin = fx.config.join("admin.yml");
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&admin)?;
    writeln!(
        file,
        "hosts:\n  cloud:\n    endpoint: https://{ACCOUNT}\n    region: auto\n    \
         access_key: ADMIN\n    secret_key: private-secret"
    )?;
    answers(|request, _| deleted_name(request).map(|_| Reply::error(403, "AccessDenied").into()));
    let err = fx
        .live(Some(&admin))
        .await
        .err()
        .context("denied delete passed")?;
    assert!(
        format!("{err:#}").contains("grants in the S3 admin config"),
        "{err:#}"
    );

    // A completion can also report its failed precondition inside a 200.
    answers(|request, _| {
        (request.method == "POST" && request.query.contains_key("uploadId"))
            .then(|| Reply::error(200, "PreconditionFailed").into())
    });
    fx.live(Some(&admin)).await?;
    assert_eq!(kept_versions(&fx)?, [3]);
    Ok(())
}

#[tokio::test]
async fn clean_checks_both_reads_but_does_not_test_deletion() -> Result<()> {
    use crate::engine::prune::{Event, RepackLimits, Request, Retention, run};

    let _guard = BUCKET.lock().await;
    let fx = history(&["cloud"]).await?;
    fx.prune(None, 2).await?.0?;
    cloud().state().log.clear();
    let mut phases = Vec::new();
    run(
        &Request {
            config: &fx.config,
            name: "t",
            admin: None,
            policy: &Retention::default(),
            limits: RepackLimits::default(),
            deep: false,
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
    // Drop the shared bucket guard before an assertion can poison it.
    let log = cloud().state().log.clone();
    let evidence: Vec<_> = log
        .iter()
        .filter(|line| {
            line.ends_with("?object-lock")
                || line.ends_with("?versioning")
                || !line.starts_with("GET ") && !line.starts_with("HEAD ")
        })
        .collect();
    assert_eq!(evidence, ["GET ?object-lock", "GET ?versioning"]);
    assert!(phases.iter().any(|phase| phase.contains(&fx.target)
        && phase.contains("Nothing to reclaim; deletion not tested")));
    Ok(())
}

#[tokio::test]
async fn a_later_mfa_protected_bucket_prevents_even_an_r2_canary() -> Result<()> {
    let _guard = BUCKET.lock().await;
    let fx = history(&["cloud", "locked"]).await?;
    let protected = format!("s3://locked/bucket/{}", fx.prefix);
    let signer = format!("admin-{}", fx.prefix);
    let admin = config(
        &fx.config,
        &signer,
        &crate::storage::s3::mock::locked().endpoint(),
    )?;
    let yaml = fs::read_to_string(&admin)?.replace("  mock:", "  locked:");
    fs::write(
        &admin,
        format!(
            "{yaml}  cloud:\n    endpoint: https://{ACCOUNT}\n    region: auto\n    access_key: ADMIN\n    secret_key: private-secret\n"
        ),
    )?;
    crate::storage::s3::mock::locked().add_hook(move |r, _| {
        (signed_by(r, &signer) && r.query.contains_key("versioning")).then(||
            Reply::new(200).body("<VersioningConfiguration><Status>Enabled</Status><MfaDelete>Enabled</MfaDelete></VersioningConfiguration>").into())
    });
    let error = fx
        .live(Some(&admin))
        .await
        .err()
        .context("pruned a locked bucket")?;
    let message = format!("{error:#}");
    assert!(
        message.contains(&protected)
            && message.contains("Object Lock is enabled")
            && message.contains("MFA Delete enabled"),
        "{message}"
    );
    let log = cloud().state().log.clone();
    assert!(
        log.iter().any(|line| line == "GET ?versioning")
            && log.iter().all(|line| !line.contains(".canary")
                && (line.starts_with("GET ") || line.starts_with("HEAD "))),
        "{log:?}"
    );

    answers(|request, _| {
        request
            .query
            .contains_key("versioning")
            .then(|| Reply::new(200).body("<VersioningConfiguration/>").into())
    });
    let error = fx
        .live(Some(&admin))
        .await
        .err()
        .context("accepted an R2 mismatch")?;
    let message = format!("{error:#}");
    assert!(
        message.contains(&fx.target) && message.contains(&protected),
        "{message}"
    );
    Ok(())
}

#[tokio::test]
async fn mixed_prune_reclaims_packs_and_checks_history_only_at_the_other_bucket() -> Result<()> {
    let _guard = BUCKET.lock().await;
    let fx = history(&["cloud", "mock"]).await?;
    let versions = Arc::new(AtomicUsize::new(0));
    let seen = versions.clone();
    let prefix = fx.prefix.clone();
    shared().0.add_hook(move |request, _| {
        if request.query.contains_key("versions")
            && request
                .query
                .get("prefix")
                .is_some_and(|name| name.starts_with(&prefix))
        {
            seen.fetch_add(1, Ordering::Relaxed);
        }
        None
    });
    let (result, summary) = fx.prune(None, 2).await?;
    result?;
    let remote = summary
        .destinations
        .iter()
        .find(|at| at.label == fx.target)
        .context("R2")?;
    assert!(remote.packs > 0 && remote.bytes > 0);
    assert_eq!(
        summary
            .destinations
            .iter()
            .filter(|at| at.packs > 0 && at.bytes > 0)
            .count(),
        3,
        "{summary:?}"
    );
    assert_eq!(versions.load(Ordering::Relaxed), 1);
    let log = cloud().state().log.clone();
    assert!(!log.iter().any(|line| line.contains("versions")));
    let proof: Vec<_> = log
        .iter()
        .filter(|line| line.contains(".canary?"))
        .filter_map(|line| line.split_once(' ').map(|(method, _)| method))
        .collect();
    assert_eq!(
        proof,
        [
            "HEAD", "PUT", "PUT", "POST", "PUT", "POST", "DELETE", "HEAD", "GET"
        ]
    );
    fx.recover_kept(&fx.target, "from-cloud").await
}

fn locked(name: &str) -> Answer {
    Reply::new(200)
        .body(format!(
            "<DeleteResult><Error><Key>{name}</Key>\
             <Code>ObjectLockedByBucketPolicy</Code></Error></DeleteResult>"
        ))
        .into()
}

fn deleted_name(request: &Request) -> Option<&str> {
    if !request.query.contains_key("delete") {
        return None;
    }
    let body = std::str::from_utf8(&request.body).ok()?;
    Some(body.split_once("<Key>")?.1.split_once("</Key>")?.0)
}

#[tokio::test]
async fn a_locked_first_put_reports_a_refused_create_and_resumes_from_absence() -> Result<()> {
    let _guard = BUCKET.lock().await;
    let fx = history(&["cloud"]).await?;
    answers(|request, _| {
        (request.key.ends_with(".canary") && request.method == "PUT")
            .then(|| Reply::error(409, "ObjectLockedByBucketPolicy").into())
    });
    let err = fx
        .live(None)
        .await
        .err()
        .context("pruned past a refused create")?;
    let name = crate::storage::s3::names::Root::r2(Some(&fx.prefix), &fx.namespace)
        .name(&journaled(&fx)?.key());
    let message = format!("{err:#}");
    assert!(
        message.contains(&fx.target)
            && message.contains(&format!("R2 bucket lock: create refused for {name}"))
            && !message.contains("remains")
            && !cloud().state().objects.contains_key(&name)
            && kept_versions(&fx)? == [1, 2, 3],
        "{message}"
    );
    answers(|_, _| None);
    fx.prune(None, 2).await?.0
}

#[tokio::test]
async fn locked_challenge_or_delete_keeps_the_canary_and_all_versions() -> Result<()> {
    let _guard = BUCKET.lock().await;
    for step in ["PUT", "completion", "batch", "409"] {
        let fx = history(&["cloud"]).await?;
        answers(move |request, state| {
            let challenge = request.key.ends_with(".canary")
                && state.objects.contains_key(&request.key)
                && ((step == "PUT" && request.method == "PUT" && request.query.is_empty())
                    || (step == "completion"
                        && request.method == "POST"
                        && request.query.contains_key("uploadId")));
            if challenge {
                return Some(Reply::error(409, "ObjectLockedByBucketPolicy").into());
            }
            let name = deleted_name(request)?;
            match step {
                "batch" => Some(locked(name)),
                "409" => Some(Reply::error(409, "ObjectLockedByBucketPolicy").into()),
                _ => None,
            }
        });
        let err = fx.live(None).await.err().context("pruned past a lock")?;
        let name = crate::storage::s3::names::Root::r2(Some(&fx.prefix), &fx.namespace)
            .name(&journaled(&fx)?.key());
        let message = format!("{err:#}");
        assert!(
            message.contains(&fx.target)
                && message.contains(&format!("R2 bucket lock: {name} remains")),
            "{step}: {message}"
        );
        assert_eq!(kept_versions(&fx)?, [1, 2, 3]);
        assert!(cloud().state().objects.contains_key(&name));
        answers(|_, _| None);
        fx.prune(None, 2).await?.0?;
        assert!(!cloud().state().objects.contains_key(&name));
    }
    Ok(())
}

#[tokio::test]
async fn version_signals_and_false_absence_stop_before_retention_without_history_reads()
-> Result<()> {
    let _guard = BUCKET.lock().await;
    for step in [
        "HEAD",
        "PUT",
        "GET",
        "completion",
        "delete",
        "delete id",
        "delete marker",
        "VersionId",
        "Error VersionId",
        "DeleteMarkerVersionId",
        "still listed",
    ] {
        let fx = history(&["cloud"]).await?;
        answers(move |request, state| {
            if request.key.ends_with(".canary")
                && (request.method == step
                    || (step == "completion"
                        && request.method == "POST"
                        && request.query.contains_key("uploadId")))
            {
                return Some(
                    state
                        .answer(request)
                        .header("x-amz-delete-marker", "true")
                        .into(),
                );
            }
            let name = deleted_name(request)?;
            if step == "Error VersionId" {
                return Some(
                    Reply::new(200)
                        .body(format!(
                            "<DeleteResult><Error><Key>{name}</Key><VersionId>version</VersionId>\
                             <Code>AccessDenied</Code></Error></DeleteResult>"
                        ))
                        .into(),
                );
            }
            if matches!(step, "delete id" | "delete marker") {
                let header = if step == "delete id" {
                    "x-amz-version-id"
                } else {
                    "x-amz-delete-marker"
                };
                return Some(state.answer(request).header(header, "true").into());
            }
            if step != "still listed" {
                state.objects.remove(name);
            }
            let field = match step {
                "delete" => "<DeleteMarker>true</DeleteMarker>",
                "VersionId" => "<VersionId>version</VersionId>",
                "DeleteMarkerVersionId" => "<DeleteMarkerVersionId>marker</DeleteMarkerVersionId>",
                "still listed" => "",
                _ => return None,
            };
            Some(
                Reply::new(200)
                    .body(format!(
                        "<DeleteResult><Deleted><Key>{name}</Key>{field}</Deleted></DeleteResult>"
                    ))
                    .into(),
            )
        });
        let err = fx.live(None).await.err().context(step)?;
        if step == "Error VersionId" {
            assert_eq!(
                err.downcast_ref::<S3Error>().map(|err| err.kind),
                Some(Kind::VersionedDelete),
                "{err:#}"
            );
        }
        assert!(
            !cloud()
                .state()
                .log
                .iter()
                .any(|line| line.contains("versions"))
                && kept_versions(&fx)? == [1, 2, 3],
            "{step}"
        );
    }
    Ok(())
}

#[tokio::test]
async fn locked_pack_stays_pending_until_reproved_then_kept_history_restores() -> Result<()> {
    let _guard = BUCKET.lock().await;
    let fx = history(&["cloud"]).await?;
    answers(|request, _| {
        let key = deleted_name(request)?;
        (key.contains("/packs/") && !key.ends_with(".canary")).then(|| locked(key))
    });
    let (result, summary) = fx.prune(None, 2).await?;
    let ident = fx
        .catalog()?
        .destinations()?
        .into_iter()
        .find(|at| at.target == fx.target)
        .and_then(|at| at.ident)
        .context("R2 marker")?;
    let page = fx.catalog()?.delete_intents_name_page(ident, None, 1000)?;
    let row = page.first().context("missing pending pack")?;
    let name = format!("{}/{}/{}", fx.prefix, fx.namespace, row.name);
    let pending = format!("R2 bucket lock: {name} pending");
    result?;
    assert!(
        summary.destinations.iter().any(|at| at.label == fx.target
            && at
                .locked
                .as_ref()
                .is_some_and(|reason| reason.contains(&pending))),
        "{summary:?}"
    );
    assert!(
        row.reason
            .as_deref()
            .is_some_and(|text| text.contains(&pending))
            && !row.confirmed
            && cloud().state().objects.contains_key(&name)
    );
    assert_eq!(kept_versions(&fx)?, [2, 3]);
    answers(|_, _| None);
    fx.prune(None, 0).await?.0?;
    assert_eq!(fx.catalog()?.pending_pack_deletes(ident)?, 0);
    assert!(!cloud().state().objects.contains_key(&name));
    fx.recover_kept(&fx.target, "after-lock").await
}

#[tokio::test]
async fn recorded_retention_still_refuses_r2() -> Result<()> {
    let _guard = BUCKET.lock().await;
    let fx = history(&["cloud"]).await?;
    rusqlite::Connection::open(fx.config.join("t.db"))?.execute(
        "UPDATE Destinations SET s3_retention_mode = 'COMPLIANCE', s3_retention_days = 30
         WHERE target = ?1",
        [&fx.target],
    )?;
    let err = fx.live(None).await.err().context("ignored retention")?;
    assert!(format!("{err:#}").contains("recorded retention"));
    Ok(())
}

#[tokio::test]
async fn an_account_alias_for_another_endpoint_still_needs_lock_off() -> Result<()> {
    let _guard = BUCKET.lock().await;
    let fx = history(&["cloud", ACCOUNT]).await?;
    shared().0.add_hook(|request, _| {
        (signed_by(request, "ALIAS")
            && (request.query.contains_key("object-lock")
                || request.query.contains_key("versioning")))
        .then(|| Reply::error(403, "AccessDenied").into())
    });
    let err = fx
        .live(None)
        .await
        .err()
        .context("accepted a misleading alias")?;
    let message = format!("{err:#}");
    assert!(
        message.contains(ACCOUNT) && message.contains("access denied"),
        "{message}"
    );
    Ok(())
}
