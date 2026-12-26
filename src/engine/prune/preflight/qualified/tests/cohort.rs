use super::*;
use crate::storage::DestinationKind;

#[tokio::test]
async fn a_future_receipt_requires_a_new_canary() -> Result<()> {
    let mock = bucket(false).await;
    let (_root, dir, sites) = versioned_sites(&[&mock])?;
    pass(&sites, &dir, 1).await?;
    let previous = row(&dir)?;
    let outcome = pass(&sites, &dir, 0).await?;
    assert_ne!(row(&dir)?.name, previous.name);
    assert_eq!((outcome, counts(&mock)), (vec![Outcome::Proved], (4, 2, 2)));
    Ok(())
}

#[tokio::test]
async fn a_timed_first_site_does_not_stop_or_renew_the_second() -> Result<()> {
    let a = bucket(true).await;
    let b = bucket(false).await;
    let (_root, dir, sites) = versioned_sites(&[&a, &b])?;
    let first = pass(&sites, &dir, 0).await?;
    let at_wait = (counts(&a), counts(&b));
    let next = pass(&sites, &dir, 60).await?;
    let before_expiry = (counts(&a), counts(&b));
    pass(&sites, &dir, 2 * DAY).await?;
    assert_eq!(
        (first, at_wait, next, before_expiry, counts(&a), counts(&b)),
        (
            vec![Outcome::Wait(at(60)), Outcome::Proved],
            ((2, 1, 0), (2, 1, 1)),
            vec![Outcome::Proved, Outcome::Proved],
            ((2, 1, 1), (2, 1, 1)),
            (2, 1, 1),
            (4, 2, 2)
        )
    );
    Ok(())
}

#[tokio::test]
async fn first_receipt_outlasts_full_late_create_window_and_retry() -> Result<()> {
    let a = bucket(false).await;
    let b = bucket(true).await;
    let (_root, dir, sites) = versioned_sites(&[&a, &b])?;
    let mut once = true;
    b.add_hook(move |r, _| {
        if once && r.method == "PUT" && r.key.ends_with(".canary") {
            once = false;
            return Some(Answer::Disconnect);
        }
        None
    });
    let first = pass(&sites, &dir, 0).await?;
    let outstanding = counts(&b);
    let retry = pass(&sites, &dir, DAY + 1).await?;
    let done = pass(&sites, &dir, DAY + 61).await?;
    assert_eq!(
        (first, outstanding, retry, done, counts(&a), counts(&b)),
        (
            vec![Outcome::Proved, Outcome::Wait(at(DAY))],
            (1, 0, 0),
            vec![Outcome::Proved, Outcome::Wait(at(DAY + 61))],
            vec![Outcome::Proved, Outcome::Proved],
            (2, 1, 1),
            (3, 1, 1)
        )
    );
    Ok(())
}

#[tokio::test]
async fn a_changed_bucket_or_destination_set_invalidates_a_completed_proof() -> Result<()> {
    let mock = bucket(false).await;
    let (_root, dir, mut sites) = versioned_sites(&[&mock])?;
    pass(&sites, &dir, 0).await?;
    sites
        .entries
        .retain(|(dest, ..)| dest.kind == DestinationKind::S3);
    pass(&sites, &dir, 5).await?;
    let changed_set = counts(&mock);
    mock.state().lock = Some(DEFAULT_RETENTION.to_owned());
    let locked = pass(&sites, &dir, 10).await?;
    assert_eq!(
        (changed_set, locked, counts(&mock)),
        ((4, 2, 2), vec![Outcome::Wait(at(70))], (6, 3, 2))
    );
    Ok(())
}

#[tokio::test]
async fn a_bound_attempt_follows_a_changed_cohort_without_recreation() -> Result<()> {
    let mock = bucket(true).await;
    let (_root, dir, mut sites) = versioned_sites(&[&mock])?;
    pass(&sites, &dir, 0).await?;
    let old = row(&dir)?;
    let disk = sites
        .entries
        .iter()
        .position(|(dest, ..)| dest.kind != DestinationKind::S3)
        .context("missing disk")?;
    let removed = sites.entries.remove(disk);
    let waiting = pass(&sites, &dir, 30).await?;
    let updated = row(&dir)?;
    assert_ne!(updated.cohort, old.cohort);
    assert_eq!(
        (waiting, updated.name),
        (vec![Outcome::Wait(at(60))], old.name.clone())
    );

    sites.entries.insert(disk, removed);
    let done = pass(&sites, &dir, 60).await?;
    let receipt = row(&dir)?;
    assert_eq!(
        (done, receipt.name, receipt.cohort, counts(&mock)),
        (vec![Outcome::Proved], old.name, old.cohort, (2, 1, 1))
    );
    Ok(())
}

#[tokio::test]
async fn abandoned_and_incompatible_attempts_name_the_bound_version_without_deleting() -> Result<()>
{
    let mock = bucket(true).await;
    let (_root, dir, mut sites) = versioned_sites(&[&mock])?;
    pass(&sites, &dir, 0).await?;
    let old = row(&dir)?;
    mock.state().lock = None;
    let changed = pass(&sites, &dir, 60).await;
    assert!(row(&dir)?.binding == old.binding);
    sites
        .entries
        .retain(|(dest, ..)| dest.kind != DestinationKind::S3);
    let abandoned = pass(&sites, &dir, 61).await;
    let explains = |result: Result<Vec<Outcome>>, reason: &str| {
        result.is_err_and(|error| {
            let report = format!("{error:#}");
            [
                mock.endpoint().as_str(),
                old.name.as_str(),
                "Bound",
                ID,
                reason,
            ]
            .into_iter()
            .all(|value| report.contains(value))
        })
    };
    assert_eq!(
        (
            explains(changed, "Incompatible binding"),
            explains(abandoned, "No command can retire"),
            counts(&mock)
        ),
        (true, true, (2, 1, 0))
    );
    Ok(())
}

#[tokio::test]
async fn bound_history_and_hold_are_rechecked_after_expiry() -> Result<()> {
    let mock = bucket(true).await;
    let (_root, dir, sites) = versioned_sites(&[&mock])?;
    pass(&sites, &dir, 0).await?;
    mock.add_hook(|r, _| {
        r.query.contains_key("legal-hold").then(|| {
            Reply::new(200)
                .body("<LegalHold><Status>ON</Status></LegalHold>")
                .into()
        })
    });
    let held = pass(&sites, &dir, 60).await;
    mock.add_hook(|r, s| {
        if !r.query.contains_key("versions") || !r.query.get("prefix")?.ends_with(".canary") {
            return None;
        }
        let xml = String::from_utf8(versioned(r, s)?.body).ok()?;
        let name = r.query.get("prefix")?;
        Some(Reply::new(200).body(xml.replace("</ListVersionsResult>", &format!(
            "<DeleteMarker><Key>{name}</Key><VersionId>other</VersionId><IsLatest>false</IsLatest>\
             <LastModified>2026-12-01T00:00:00Z</LastModified></DeleteMarker></ListVersionsResult>"
        ))).into())
    });
    let history = pass(&sites, &dir, 61).await;
    assert_eq!(
        (
            held.is_err_and(|e| format!("{e:#}").contains("legal hold")),
            history.is_err_and(|e| format!("{e:#}").contains("delete marker")),
            counts(&mock)
        ),
        (true, true, (2, 1, 0))
    );
    Ok(())
}
