//! The explicit retention of an S3 destination: what it must agree with at its
//! bucket, the lock headers of every archival create (a single PUT and the
//! initiation of an upload in parts) with a date taken from the clock at that
//! request, and what carries none (probes under `.tmp/`, the parts and the
//! completion of an upload, an object already there).

#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use super::{
    S3Store,
    mock::{Answer, DEFAULT_RETENTION, Reply},
    protection::RetentionMode,
    tests::{bytes, pack_key},
    tests_lock::{
        LOCKED, SHORT_PART, create, is_completion, is_initiation, is_part, is_put, requests,
        unlocked, watch,
    },
};
use crate::storage::{
    BlobStore, ObjectKey,
    retention::{Retention, at},
};
use anyhow::Result;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use sha2::{Digest, Sha256};
use std::{
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::SystemTime,
};

const NO_DEFAULT: &str = "<ObjectLockConfiguration><ObjectLockEnabled>Enabled</ObjectLockEnabled></ObjectLockConfiguration>";

/// 2027-01-01T00:00:00Z.
const NEW_YEAR: u64 = 1_798_761_600;

fn days(mode: RetentionMode, days: u32) -> Retention {
    Retention::new(mode, days).unwrap()
}

async fn with_retention(
    part: u64,
    lock: &str,
    retention: Retention,
) -> Result<(super::mock::Mock, S3Store, Arc<AtomicU64>)> {
    let (mock, store) = unlocked(part).await?;
    mock.state().lock = Some(lock.to_string());
    let now = Arc::new(AtomicU64::new(NEW_YEAR));
    let seen = Arc::clone(&now);
    let store = store
        .with_write_settings(Some(retention))
        .await?
        .with_clock(Arc::new(move || {
            at(seen.load(Ordering::SeqCst), 500_000_000)
        }));
    if part == SHORT_PART {
        store.prove_create_only().await?;
    }
    Ok((mock, store, now))
}

fn lock_of(request: &super::mock::Request) -> (Option<&str>, Option<&str>) {
    (
        request
            .headers
            .get("x-amz-object-lock-mode")
            .map(String::as_str),
        request
            .headers
            .get("x-amz-object-lock-retain-until-date")
            .map(String::as_str),
    )
}

#[tokio::test]
async fn a_long_single_put_keeps_explicit_retention_and_checksums_the_whole_body() -> Result<()> {
    let (mock, store, _) =
        with_retention(SHORT_PART, NO_DEFAULT, days(RetentionMode::Compliance, 1)).await?;
    store.record_completion(&super::probe::Completion::Ignored);
    let seen = watch(&mock, |_, _| None);
    let body = bytes(10);
    create(&store, &body).await?;
    let puts = requests(&seen, is_put);
    let [put] = puts.as_slice() else {
        anyhow::bail!("expected a single PUT, got {}", puts.len());
    };
    assert_eq!(
        lock_of(put),
        (Some("COMPLIANCE"), Some("2027-01-02T00:00:01Z"))
    );
    assert_eq!(
        put.headers["x-amz-checksum-sha256"],
        STANDARD.encode(Sha256::digest(&body))
    );
    assert_eq!(
        put.headers["x-amz-content-sha256"],
        hex::encode(Sha256::digest(&body))
    );
    assert_eq!(put.body, body);
    Ok(())
}
#[tokio::test]
async fn every_archival_create_carries_the_saved_mode_and_a_date_from_its_own_request() -> Result<()>
{
    let (mock, store, now) =
        with_retention(SHORT_PART, NO_DEFAULT, days(RetentionMode::Compliance, 30)).await?;
    let seen = watch(&mock, |_, _| None);
    now.store(NEW_YEAR, Ordering::SeqCst);
    let single = bytes(3);
    create(&store, &single).await?;
    now.store(NEW_YEAR + 86_400, Ordering::SeqCst);
    let parts = bytes(10);
    create(&store, &parts).await?;

    let until = |seconds: u64| {
        Some(format!(
            "{}",
            jiff::Timestamp::from_second(i64::try_from(seconds).unwrap())
                .unwrap()
                .strftime("%Y-%m-%dT%H:%M:%SZ")
        ))
    };
    let puts = requests(&seen, |request| {
        is_put(request) && !request.key.contains(".tmp/")
    });
    assert_eq!(puts.len(), 1);
    for put in &puts {
        assert_eq!(lock_of(put).0, Some("COMPLIANCE"));
        assert_eq!(
            lock_of(put).1.map(str::to_string),
            until(NEW_YEAR + 1 + 30 * 86_400)
        );
    }
    let initiations = requests(&seen, is_initiation);
    let [initiation] = initiations.as_slice() else {
        anyhow::bail!("{} initiations", initiations.len());
    };
    assert_eq!(lock_of(initiation).0, Some("COMPLIANCE"));
    assert_eq!(
        lock_of(initiation).1.map(str::to_string),
        until(NEW_YEAR + 86_400 + 1 + 30 * 86_400)
    );
    for request in requests(&seen, |request| is_part(request) || is_completion(request)) {
        assert_eq!(lock_of(&request), (None, None));
    }
    let probes = requests(&seen, |request| request.key.contains(".tmp/"));
    for request in &probes {
        assert_eq!(
            lock_of(request),
            (None, None),
            "{} {}",
            request.method,
            request.key
        );
    }
    let held = mock.state().held.clone();
    assert_eq!(
        held[&store.name(&pack_key(&single))].0.as_deref(),
        Some("COMPLIANCE")
    );
    assert_eq!(
        held[&store.name(&pack_key(&parts))]
            .1
            .as_ref()
            .map(String::len),
        Some(20)
    );
    Ok(())
}

#[tokio::test]
async fn the_probes_of_admission_are_not_locked_explicitly() -> Result<()> {
    let (mock, store, _now) =
        with_retention(1 << 20, NO_DEFAULT, days(RetentionMode::Governance, 1)).await?;
    let seen = watch(&mock, |_, _| None);
    store.prove_create_only().await?;
    let sent = requests(&seen, |request| {
        request.method == "PUT" || request.method == "POST"
    });
    assert!(!sent.is_empty());
    for request in &sent {
        assert_eq!(
            lock_of(request),
            (None, None),
            "{} {}",
            request.method,
            request.key
        );
    }
    Ok(())
}

#[tokio::test]
async fn an_object_already_there_is_confirmed_and_its_lock_is_left_alone() -> Result<()> {
    let (mock, store, now) =
        with_retention(1 << 20, NO_DEFAULT, days(RetentionMode::Compliance, 30)).await?;
    now.store(NEW_YEAR, Ordering::SeqCst);
    let blob = bytes(5);
    create(&store, &blob).await?;
    let name = store.name(&pack_key(&blob));
    let first = mock.state().held[&name].clone();
    let seen = watch(&mock, |_, _| None);
    now.store(NEW_YEAR + 10 * 86_400, Ordering::SeqCst);
    create(&store, &blob).await?;
    assert_eq!(mock.state().held[&name], first);
    assert!(requests(&seen, |request| request.query.contains_key("retention")).is_empty());
    Ok(())
}

#[tokio::test]
async fn the_date_of_an_upload_in_parts_is_the_one_of_its_initiation() -> Result<()> {
    let (mock, store, now) =
        with_retention(SHORT_PART, NO_DEFAULT, days(RetentionMode::Compliance, 1)).await?;
    now.store(NEW_YEAR, Ordering::SeqCst);
    let later = Arc::clone(&now);
    let seen = watch(&mock, move |request, _| {
        if request.query.contains_key("partNumber") {
            later.store(NEW_YEAR + 3 * 86_400, Ordering::SeqCst);
        }
        None
    });
    let blob = bytes(10);
    create(&store, &blob).await?;
    let initiation = requests(&seen, is_initiation).remove(0);
    let held = mock.state().held[&store.name(&pack_key(&blob))].clone();
    assert_eq!(held.1.as_deref(), lock_of(&initiation).1);
    assert_eq!(held.1.as_deref(), Some("2027-01-02T00:00:01Z"));
    Ok(())
}

#[tokio::test]
async fn a_clock_before_1970_sends_nothing() -> Result<()> {
    fn early() -> SystemTime {
        std::time::UNIX_EPOCH - std::time::Duration::from_secs(5)
    }
    let (mock, store, _now) =
        with_retention(1 << 20, NO_DEFAULT, days(RetentionMode::Compliance, 1)).await?;
    let store = store.with_clock(Arc::new(early));
    let seen = watch(&mock, |_, _| None);
    assert!(create(&store, &bytes(4)).await.is_err());
    assert!(requests(&seen, |request| request.method == "PUT").is_empty());
    Ok(())
}

#[tokio::test]
async fn a_retention_has_to_agree_with_the_bucket() -> Result<()> {
    let default = |mode: &str, period: &str| {
        format!(
            "<ObjectLockConfiguration><ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule>\
             <DefaultRetention><Mode>{mode}</Mode>{period}</DefaultRetention></Rule>\
             </ObjectLockConfiguration>"
        )
    };
    let cases: [(&str, Option<String>, Retention, bool); 9] = [
        (
            "no default",
            Some(NO_DEFAULT.to_string()),
            days(RetentionMode::Governance, 1),
            true,
        ),
        (
            "equal",
            Some(DEFAULT_RETENTION.to_string()),
            days(RetentionMode::Compliance, 7),
            true,
        ),
        (
            "longer",
            Some(DEFAULT_RETENTION.to_string()),
            days(RetentionMode::Compliance, 365),
            true,
        ),
        (
            "shorter",
            Some(DEFAULT_RETENTION.to_string()),
            days(RetentionMode::Compliance, 6),
            false,
        ),
        (
            "another mode",
            Some(DEFAULT_RETENTION.to_string()),
            days(RetentionMode::Governance, 30),
            false,
        ),
        (
            "same governance",
            Some(default("GOVERNANCE", "<Days>30</Days>")),
            days(RetentionMode::Governance, 30),
            true,
        ),
        (
            "a default in years",
            Some(default("COMPLIANCE", "<Years>1</Years>")),
            days(RetentionMode::Compliance, 365),
            false,
        ),
        ("lock off", None, days(RetentionMode::Compliance, 30), false),
        (
            "lock on, mixed",
            Some(default("GOVERNANCE", "<Days>30</Days>")),
            days(RetentionMode::Compliance, 365),
            false,
        ),
    ];
    for (what, lock, retention, agreed) in cases {
        let (mock, store) = unlocked(1 << 20).await?;
        mock.state().lock = lock;
        let settled = store.with_write_settings(Some(retention)).await;
        assert_eq!(settled.is_ok(), agreed, "{what}");
    }
    Ok(())
}

#[tokio::test]
async fn a_provider_that_does_not_tell_its_lock_takes_no_retention() -> Result<()> {
    let (mock, store) = unlocked(1 << 20).await?;
    mock.hook(|request, _| {
        request
            .query
            .contains_key("object-lock")
            .then(|| Answer::from(Reply::error(501, "NotImplemented")))
    });
    assert!(
        store
            .clone()
            .with_write_settings(Some(days(RetentionMode::Compliance, 1)))
            .await
            .is_err()
    );
    assert!(store.with_write_settings(None).await.is_ok());
    Ok(())
}

#[tokio::test]
async fn a_denied_lock_read_allows_ordinary_writes_but_not_explicit_retention() -> Result<()> {
    let (mock, store) = unlocked(SHORT_PART).await?;
    let seen = watch(&mock, |request, _| {
        request
            .query
            .contains_key("object-lock")
            .then(|| Reply::error(403, "AccessDenied").into())
    });
    let error = store
        .clone()
        .with_write_settings(Some(days(RetentionMode::Compliance, 1)))
        .await
        .err()
        .ok_or_else(|| {
            anyhow::anyhow!("explicit retention needs a confirmed lock configuration")
        })?;
    let words = format!("{error:#}");
    assert!(
        words.contains("Cannot confirm the configured retention"),
        "{words}"
    );
    assert!(
        words.contains("allow s3:GetBucketObjectLockConfiguration for the routine key")
            && !words.contains("admin key"),
        "{words}"
    );
    assert!(requests(&seen, |r| matches!(r.method.as_str(), "PUT" | "POST")).is_empty());
    let ordinary = store.with_write_settings(None).await?;
    create(&ordinary, &bytes(3)).await?;
    create(&ordinary, &bytes(10)).await?;
    let writes = requests(&seen, |r| {
        is_put(r) || is_initiation(r) || is_part(r) || is_completion(r)
    });
    assert!(!writes.is_empty());
    for write in writes {
        assert_eq!(lock_of(&write), (None, None));
        assert!(!write.headers.keys().any(|name| name.contains("checksum")));
    }
    // Denial was not proof that the bucket was unlocked.
    mock.state().lock = Some(NO_DEFAULT.to_string());
    let third = bytes(5);
    assert!(create(&ordinary, &third).await.is_err());
    assert!(
        !mock
            .state()
            .objects
            .contains_key(&ordinary.name(&pack_key(&third)))
    );
    Ok(())
}

#[tokio::test]
async fn an_archival_retry_keeps_its_original_date_even_past_that_date() -> Result<()> {
    for part in [SHORT_PART, 1 << 20] {
        let (mock, store, now) =
            with_retention(part, NO_DEFAULT, days(RetentionMode::Compliance, 1)).await?;
        let seen = watch(&mock, move |request, _| {
            if !(is_put(request) || is_initiation(request)) {
                return None;
            }
            let first = now.swap(NEW_YEAR + 2 * 86_400, Ordering::SeqCst) == NEW_YEAR;
            Some(if first {
                Reply::error(500, "InternalError").into()
            } else {
                Reply::error(400, "InvalidRequest").into()
            })
        });
        assert!(create(&store, &bytes(10)).await.is_err());
        assert!(mock.state().objects.is_empty());
        let sent = requests(&seen, |request| is_put(request) || is_initiation(request));
        let [first, retry] = sent.as_slice() else {
            anyhow::bail!("{} archival requests", sent.len());
        };
        assert_eq!(
            lock_of(first),
            (Some("COMPLIANCE"), Some("2027-01-02T00:00:01Z"))
        );
        assert_eq!(lock_of(retry), lock_of(first));
    }
    Ok(())
}

#[tokio::test]
async fn a_spent_multipart_upload_gets_a_new_date_only_on_fresh_initiation() -> Result<()> {
    let (mock, store, now) =
        with_retention(SHORT_PART, NO_DEFAULT, days(RetentionMode::Compliance, 1)).await?;
    let seen = watch(&mock, move |request, _| {
        (is_completion(request) && now.swap(NEW_YEAR + 3 * 86_400, Ordering::SeqCst) == NEW_YEAR)
            .then(|| Reply::error(409, "ConditionalRequestConflict").into())
    });
    let blob = bytes(10);
    create(&store, &blob).await?;
    let sent = requests(&seen, is_initiation);
    let [first, fresh] = sent.as_slice() else {
        anyhow::bail!("{} multipart initiations", sent.len());
    };
    assert_eq!(lock_of(first).1, Some("2027-01-02T00:00:01Z"));
    assert_eq!(lock_of(fresh).1, Some("2027-01-05T00:00:01Z"));
    assert_eq!(
        mock.state().held[&store.name(&pack_key(&blob))]
            .1
            .as_deref(),
        lock_of(fresh).1
    );
    Ok(())
}

#[tokio::test]
async fn a_default_reduced_after_admission_still_gets_the_saved_policy_at_equality() -> Result<()> {
    let (mock, store, now) = with_retention(
        SHORT_PART,
        DEFAULT_RETENTION,
        days(RetentionMode::Compliance, 7),
    )
    .await?;
    now.store(NEW_YEAR, Ordering::SeqCst);
    mock.state().lock = Some(
        LOCKED
            .replace("<Days>7</Days>", "<Days>1</Days>")
            .replace("COMPLIANCE", "GOVERNANCE"),
    );
    let seen = watch(&mock, |_, _| None);
    create(&store, &bytes(3)).await?;
    create(&store, &bytes(10)).await?;
    let sent = requests(&seen, |request| {
        (is_put(request) || is_initiation(request)) && !request.key.contains(".tmp/")
    });
    assert_eq!(sent.len(), 2);
    for request in &sent {
        assert_eq!(
            lock_of(request),
            (Some("COMPLIANCE"), Some("2027-01-08T00:00:01Z"))
        );
    }
    Ok(())
}

#[tokio::test]
async fn an_unset_retention_sends_no_lock_header() -> Result<()> {
    let (mock, store) = unlocked(SHORT_PART).await?;
    mock.state().lock = Some(DEFAULT_RETENTION.to_string());
    let store = store.with_write_settings(None).await?;
    store.prove_create_only().await?;
    let seen = watch(&mock, |_, _| None);
    create(&store, &bytes(3)).await?;
    create(&store, &bytes(10)).await?;
    for request in requests(&seen, |request| {
        request.method == "PUT" || request.method == "POST"
    }) {
        assert_eq!(lock_of(&request), (None, None));
    }
    Ok(())
}

#[tokio::test]
async fn a_marker_carries_the_lock_too() -> Result<()> {
    let (mock, store, _now) =
        with_retention(1 << 20, NO_DEFAULT, days(RetentionMode::Governance, 2)).await?;
    let seen = watch(&mock, |_, _| None);
    store
        .create_bytes(&ObjectKey::Format1Marker, b"marker")
        .await?;
    let puts = requests(&seen, |request| {
        is_put(request) && !request.key.contains(".tmp/")
    });
    let [put] = puts.as_slice() else {
        anyhow::bail!("{} PUTs", puts.len());
    };
    assert_eq!(
        lock_of(put),
        (Some("GOVERNANCE"), Some("2027-01-03T00:00:01Z"))
    );
    Ok(())
}
