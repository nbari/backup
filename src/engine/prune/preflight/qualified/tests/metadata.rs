use super::*;

// AWS, 2026-12-20: identical for retention and legal hold, current and by version.
const UNSET: &str = include_str!("aws-unset-lock.xml");
const CODE: &str = "NoSuchObjectLockConfiguration";

#[tokio::test]
async fn an_unrecorded_compliance_date_blocks_delete_after_the_requested_expiry() -> Result<()> {
    let mock = bucket(true).await;
    let (_root, dir, sites) = versioned_sites(&[&mock])?;
    pass(&sites, &dir, 0).await?;
    // The bucket's seven-day default instead of the requested minute.
    mock.add_hook(|r, _| {
        r.query.contains_key("retention").then(|| {
            Reply::new(200)
                .body(
                    "<Retention><Mode>COMPLIANCE</Mode>\
                     <RetainUntilDate>2027-01-22T08:00:00Z</RetainUntilDate></Retention>",
                )
                .into()
        })
    });
    let result = pass(&sites, &dir, 60).await;
    assert_eq!(
        (
            result.is_err_and(|e| format!("{e:#}").contains("unexpected canary retention")),
            counts(&mock)
        ),
        (true, (2, 1, 0))
    );
    Ok(())
}

async fn without_default() -> Mock {
    let mock = bucket(false).await;
    mock.state().lock = Some(
        "<ObjectLockConfiguration><ObjectLockEnabled>Enabled</ObjectLockEnabled>\
         </ObjectLockConfiguration>"
            .to_owned(),
    );
    mock.add_hook(|r, _| {
        (r.query.get("versionId").is_some_and(|id| id == ID)
            && (r.query.contains_key("retention") || r.query.contains_key("legal-hold")))
        .then(|| Reply::new(404).body(UNSET).into())
    });
    mock
}

#[tokio::test]
async fn aws_unset_retention_and_hold_allow_the_qualified_delete() -> Result<()> {
    let mock = without_default().await;
    let (_root, dir, sites) = versioned_sites(&[&mock])?;
    let outcome = pass(&sites, &dir, 0).await?;
    assert_eq!((outcome, counts(&mock)), (vec![Outcome::Proved], (2, 1, 1)));
    Ok(())
}

async fn refused(status: u16, body: &str) -> Result<()> {
    let mock = without_default().await;
    let (_root, dir, sites) = versioned_sites(&[&mock])?;
    let reply = Reply::new(status).body(body);
    mock.add_hook(move |r, _| {
        r.query
            .contains_key("legal-hold")
            .then(|| reply.clone().into())
    });
    let outcome = pass(&sites, &dir, 0).await;
    assert_eq!(
        (outcome.is_err(), counts(&mock)),
        (true, (2, 1, 0)),
        "{status}: {body}"
    );
    Ok(())
}

#[tokio::test]
async fn unset_code_needs_a_404() -> Result<()> {
    refused(200, UNSET).await?;
    refused(403, UNSET).await
}

#[tokio::test]
async fn bucket_lock_error_is_not_unset_object_metadata() -> Result<()> {
    refused(
        404,
        &UNSET.replace(CODE, "ObjectLockConfigurationNotFoundError"),
    )
    .await
}

#[tokio::test]
async fn missing_key_is_not_unset_metadata() -> Result<()> {
    refused(404, &UNSET.replace(CODE, "NoSuchKey")).await
}

#[tokio::test]
async fn missing_version_is_not_unset_metadata() -> Result<()> {
    refused(404, &UNSET.replace(CODE, "NoSuchVersion")).await
}

#[tokio::test]
async fn unset_metadata_refuses_extra_children() -> Result<()> {
    for name in ["Resource", "BucketName", "Other"] {
        refused(
            404,
            &UNSET.replace("</Error>", &format!("<{name}/></Error>")),
        )
        .await?;
    }
    Ok(())
}

#[tokio::test]
async fn unset_metadata_refuses_duplicate_children() -> Result<()> {
    for name in ["HostId", "RequestId", "Message", "Code"] {
        refused(
            404,
            &UNSET.replace("</Error>", &format!("<{name}/></Error>")),
        )
        .await?;
    }
    Ok(())
}

#[tokio::test]
async fn unset_metadata_refuses_malformed_xml() -> Result<()> {
    refused(404, &UNSET.replace("</Error>", "")).await?;
    refused(404, &UNSET.replace("<HostId>…", "<HostId>&unknown;")).await
}

#[tokio::test]
async fn unset_metadata_needs_an_error_root() -> Result<()> {
    refused(404, &UNSET.replace("Error", "Result")).await
}

// Where the canary must carry COMPLIANCE, an unset retention (the AWS 404) refuses.
fn unset_on(mock: &Mock, retention: bool, hold: bool) {
    mock.add_hook(move |r, _| {
        (r.query.get("versionId").is_some_and(|id| id == ID)
            && ((retention && r.query.contains_key("retention"))
                || (hold && r.query.contains_key("legal-hold"))))
        .then(|| Reply::new(404).body(UNSET).into())
    });
}

#[tokio::test]
async fn default_lock_refuses_unset_retention_and_sends_no_delete() -> Result<()> {
    for hold in [false, true] {
        let mock = bucket(true).await;
        let (_root, dir, sites) = versioned_sites(&[&mock])?;
        let first = pass(&sites, &dir, 0).await?;
        unset_on(&mock, true, hold);
        let at_expiry = pass(&sites, &dir, 60).await;
        let later = pass(&sites, &dir, 3_600).await;
        let missing = |r: Result<Vec<Outcome>>| {
            r.is_err_and(|e| format!("{e:#}").contains("missing canary COMPLIANCE retention"))
        };
        assert_eq!(
            (first, missing(at_expiry), missing(later), counts(&mock)),
            (vec![Outcome::Wait(at(60))], true, true, (2, 1, 0)),
            "hold unset too: {hold}"
        );
        assert!(matches!(
            row(&dir)?.phase,
            Phase::Bound {
                dispatched: false,
                ..
            }
        ));
    }
    Ok(())
}

#[tokio::test]
async fn default_lock_accepts_an_unset_hold_with_its_compliance_date() -> Result<()> {
    let mock = bucket(true).await;
    let (_root, dir, sites) = versioned_sites(&[&mock])?;
    pass(&sites, &dir, 0).await?;
    unset_on(&mock, false, true);
    let done = pass(&sites, &dir, 60).await?;
    assert_eq!((done, counts(&mock)), (vec![Outcome::Proved], (2, 1, 1)));
    Ok(())
}

#[tokio::test]
async fn hold_on_is_refused_with_retention_unset_or_dated() -> Result<()> {
    let on = || Reply::new(200).body("<LegalHold><Status>ON</Status></LegalHold>");
    // No default: retention unset (the AWS 404), hold ON.
    let mock = without_default().await;
    let (_root, dir, sites) = versioned_sites(&[&mock])?;
    mock.add_hook(move |r, _| r.query.contains_key("legal-hold").then(|| on().into()));
    let undated = pass(&sites, &dir, 0).await;
    let undated_later = pass(&sites, &dir, 3_600).await;
    // Default lock: dated COMPLIANCE, hold ON.
    let locked = bucket(true).await;
    let (_root2, dir2, sites2) = versioned_sites(&[&locked])?;
    pass(&sites2, &dir2, 0).await?;
    locked.add_hook(move |r, _| r.query.contains_key("legal-hold").then(|| on().into()));
    let dated = pass(&sites2, &dir2, 3_600).await;
    let held = |r: Result<Vec<Outcome>>| r.is_err_and(|e| format!("{e:#}").contains("legal hold"));
    assert_eq!(
        (
            held(undated),
            held(undated_later),
            counts(&mock),
            held(dated),
            counts(&locked)
        ),
        (true, true, (2, 1, 0), true, (2, 1, 0))
    );
    Ok(())
}

#[tokio::test]
async fn no_default_refuses_any_retention_on_the_canary() -> Result<()> {
    let mock = without_default().await;
    let (_root, dir, sites) = versioned_sites(&[&mock])?;
    mock.add_hook(|r, _| {
        r.query.contains_key("retention").then(|| {
            Reply::new(200)
                .body(
                    "<Retention><Mode>COMPLIANCE</Mode>\
                     <RetainUntilDate>2027-01-22T08:00:00Z</RetainUntilDate></Retention>",
                )
                .into()
        })
    });
    let result = pass(&sites, &dir, 0).await;
    assert_eq!(
        (
            result.is_err_and(|e| format!("{e:#}").contains("unexpected canary retention")),
            counts(&mock)
        ),
        (true, (2, 1, 0))
    );
    Ok(())
}
