use super::*;
use crate::storage::{
    AlreadyThere, BlobStore, ObjectKey,
    s3::{
        Policy,
        mock::{ACCOUNT, Reply},
        tests::{pack_key, quick, store, store_with, store_with_proof},
    },
    spool::Spooled,
    test_head,
};
use anyhow::Context;

#[tokio::test]
async fn many_refusals_keep_a_bounded_resident_set() -> Result<()> {
    let (_mock, mut s3) = store().await?;
    s3.prune = Mode::at(&Url::parse(&format!("https://{ACCOUNT}/bucket"))?);
    let Mode::R2(locks) = &s3.prune else {
        anyhow::bail!("not R2")
    };
    for n in 0..4096_u32 {
        s3.record_lock(&pack_key(&n.to_le_bytes()))?;
    }
    assert_eq!(s3.locked_count(), 4096);
    assert!(s3.locked(&pack_key(&0u32.to_le_bytes()))?);
    assert!(s3.locked(&pack_key(&4095u32.to_le_bytes()))?);
    assert!(
        locks
            .archival
            .lock()
            .map_err(|_| anyhow::anyhow!("poisoned"))?
            .capacity()
            <= 1024,
        "all locks resident"
    );
    Ok(())
}

#[tokio::test]
async fn search_jurisdictions_do_not_change_prune() -> Result<()> {
    for suffix in ["eu", "fedramp", "other", "eu.extra"] {
        let (mock, mut s3) = store().await?;
        let host = ACCOUNT.replace(".r2.", &format!(".{suffix}.r2."));
        s3.prune = Mode::at(&Url::parse(&format!("https://{host}/bucket"))?);
        assert!(!s3.prunes_r2());
        mock.hook(|_, _| Some(Reply::error(501, "NotImplemented").into()));
        mock.state().log.clear();
        let result = s3
            .pack_history(&pack_key(b"gone"), None, |_| Ok(true), |_| Ok(false))
            .await;
        assert_eq!(result.is_ok(), matches!(suffix, "eu" | "fedramp"));
        assert_eq!(mock.state().log.is_empty(), result.is_ok());
    }
    Ok(())
}

#[tokio::test]
async fn search_first_page_refusal_only() -> Result<()> {
    for (status, code, proof) in [
        (501, "NotImplemented", true),
        (400, "InvalidRequest", true),
        (405, "MethodNotAllowed", true),
        (403, "AccessDenied", true),
        (200, "BadXml", true),
        (400, "RequestTimeout", false),
        (408, "RequestTimeout", false),
        (503, "SlowDown", false),
    ] {
        let (mock, s3) = store().await?;
        mock.hook(move |req, _| {
            req.query
                .contains_key("versions")
                .then(|| Reply::error(status, code).into())
        });
        mock.state().log.clear();
        let answer = s3
            .pack_history(&pack_key(b"gone"), None, |_| Ok(true), |_| Ok(false))
            .await;
        assert_eq!(answer.is_ok(), proof, "{status}: {answer:?}");
        assert_eq!(mock.state().log.len(), 1 + usize::from(proof));
    }
    Ok(())
}

#[tokio::test]
async fn a_later_refusal_never_asks_for_bucket_proof() -> Result<()> {
    let (mock, s3) = store().await?;
    let key = pack_key(b"gone");
    let name = s3.name(&key);
    mock.state().log.clear();
    mock.hook(move |req, _| {
        if !req.query.contains_key("versions") {
            return None;
        }
        if req.query.contains_key("key-marker") {
            return Some(Reply::error(501, "NotImplemented").into());
        }
        Some(
            Reply::new(200)
                .body(format!(
                    "<ListVersionsResult><Name>bucket</Name><Prefix>{name}</Prefix>\
             <KeyMarker/><VersionIdMarker/><NextKeyMarker>{name}</NextKeyMarker>\
             <NextVersionIdMarker>x</NextVersionIdMarker><MaxKeys>1000</MaxKeys>\
             <IsTruncated>true</IsTruncated><DeleteMarker><Key>{name}</Key>\
             <VersionId>x</VersionId><IsLatest>true</IsLatest>\
             <LastModified>2026-12-01T00:00:00Z</LastModified></DeleteMarker></ListVersionsResult>"
                ))
                .into(),
        )
    });
    let mut markers = 0;
    let result = s3
        .pack_history(
            &key,
            None,
            |_| Ok(true),
            |blob| {
                assert!(blob.is_none());
                markers += 1;
                Ok(false)
            },
        )
        .await;
    assert_eq!(markers, 1, "{result:?}");
    assert!(result.is_err());
    assert_eq!(mock.state().log.len(), 2);
    Ok(())
}

#[tokio::test]
async fn search_retries_a_failed_bucket_proof_for_the_next_pack() -> Result<()> {
    let (mock, s3) = store().await?;
    let mut failed = false;
    mock.hook(move |req, _| {
        if req.query.contains_key("versions") {
            return Some(Reply::error(403, "AccessDenied").into());
        }
        if req.query.contains_key("versioning") && !failed {
            failed = true;
            return Some(Reply::new(200).body("incomplete").into());
        }
        None
    });
    assert!(
        s3.pack_history(&pack_key(b"a"), None, |_| Ok(true), |_| Ok(false))
            .await
            .is_err()
    );
    assert!(
        s3.pack_history(&pack_key(b"b"), None, |_| Ok(true), |_| Ok(false))
            .await?
    );
    Ok(())
}

#[tokio::test]
async fn search_version_proof_once_per_bucket() -> Result<()> {
    let (mock, s3) = store().await?;
    mock.hook(|req, _| {
        req.query
            .contains_key("versions")
            .then(|| Reply::error(403, "AccessDenied").into())
    });
    mock.state().log.clear();
    for key in [pack_key(b"a"), pack_key(b"b")] {
        s3.pack_history(&key, None, |_| Ok(true), |_| Ok(false))
            .await?;
    }
    assert_eq!(
        mock.state()
            .log
            .iter()
            .filter(|line| line.contains("versioning"))
            .count(),
        1
    );
    Ok(())
}

#[tokio::test]
async fn search_refusal_names_version_rights() -> Result<()> {
    let (mock, s3) = store().await?;
    mock.hook(|_, _| Some(Reply::error(403, "AccessDenied").into()));
    let err = s3
        .pack_history(&pack_key(b"a"), None, |_| Ok(true), |_| Ok(false))
        .await
        .err()
        .context("accepted refusal")?;
    for right in [
        "s3:ListBucketVersions",
        "s3:GetBucketVersioning",
        "s3:GetObjectVersion",
    ] {
        assert!(format!("{err:#}").contains(right));
    }
    Ok(())
}

#[tokio::test]
async fn locked_resends_compare_bytes_on_put_and_completion_only_at_r2() -> Result<()> {
    for part in [16, 4] {
        let head = Spooled::of(b"head-bytes".to_vec());
        let (mock, mut s3) = store_with_proof(Policy { part, ..quick() }).await?;
        let key = pack_key(b"head-bytes");
        mock.hook(|request, state| state.r2_rule(request, |_| true));
        s3.create_spooled(&key, &head).await?;
        assert!(s3.create_spooled(&key, &head).await.is_err());

        s3.prune = Mode::at(&Url::parse(&format!("https://{ACCOUNT}/bucket"))?);
        s3.create_spooled(&key, &head).await?;
        mock.state()
            .objects
            .insert(s3.name(&key), b"other-head".to_vec());
        assert!(
            s3.create_spooled(&key, &head)
                .await
                .is_err_and(|err| err.is::<AlreadyThere>())
        );
    }
    Ok(())
}

#[tokio::test]
async fn only_r2_accepts_locked_challenges_and_leaves_locked_probes_for_retry() -> Result<()> {
    for direct in [false, true] {
        let (mock, mut s3) = store_with(Policy { part: 4, ..quick() }).await?;
        if direct {
            s3.prune = Mode::at(&Url::parse(&format!("https://{ACCOUNT}/bucket"))?);
        }
        mock.hook(|request, state| state.r2_rule(request, |_| true));
        let proof = s3.prove_create_only().await;
        let swept = s3.sweep_exclusive(std::time::Duration::ZERO).await;
        if !direct {
            assert!(proof.is_err() && swept.is_err());
            continue;
        }
        proof?;
        assert_eq!(swept?, 0);
        mock.hook(|_, _| None);
        assert_eq!(s3.sweep_exclusive(std::time::Duration::ZERO).await?, 2);
        mock.state().log.clear();
        let blob = Spooled::of(b"longer than a part".to_vec());
        let key = ObjectKey::CatalogManifest(blob.digest());
        s3.create_spooled(&key, &blob).await?;
        assert_eq!(
            mock.state().log.as_slice(),
            [format!("PUT {}?", s3.name(&key))]
        );
    }
    Ok(())
}

/// R2 implements no version listing. Elsewhere that answer proves nothing.
#[tokio::test]
async fn only_r2_needs_no_version_listing_behind_a_pack_name() -> Result<()> {
    for direct in [false, true] {
        let (mock, mut s3) = store().await?;
        if direct {
            s3.prune = Mode::at(&Url::parse(&format!("https://{ACCOUNT}/bucket"))?);
        }
        mock.hook(|request, _| {
            (request.query.contains_key("versions") || request.query.contains_key("versioning"))
                .then(|| Reply::error(501, "NotImplemented").into())
        });
        mock.state().log.clear();
        let asked = s3
            .pack_history(
                &pack_key(b"gone"),
                None,
                |_| Ok(true),
                |_| anyhow::bail!("no version can be shown"),
            )
            .await;
        assert_eq!(asked.is_ok(), direct);
        assert_eq!(mock.state().log.is_empty(), direct);
    }
    Ok(())
}

#[test]
fn only_the_account_origin_and_bucket_path_qualify() -> Result<()> {
    let direct =
        |url: &str| -> Result<bool> { Ok(matches!(Mode::at(&Url::parse(url)?), Mode::R2(_))) };
    assert!(direct(&format!("https://{ACCOUNT}:443/bucket"))?);
    for url in [
        format!("http://{ACCOUNT}/bucket"),
        format!("https://{ACCOUNT}:8443/bucket"),
        format!("https://{ACCOUNT}/proxy/bucket"),
        format!("https://{ACCOUNT}.example.org/bucket"),
        format!("https://extra.{ACCOUNT}/bucket"),
        format!("https://{}/bucket", ACCOUNT.replacen('0', "x", 1)),
        "https://abc.r2.cloudflarestorage.com/bucket".into(),
    ] {
        assert!(!direct(&url)?, "{url}");
    }
    Ok(())
}

#[tokio::test]
async fn both_capability_answers_must_be_exact_denials() -> Result<()> {
    let (mock, mut s3) = store().await?;
    s3.prune = Mode::at(&Url::parse(&format!("https://{ACCOUNT}/bucket"))?);
    for operation in ["object-lock", "versioning"] {
        for other in [
            Reply::error(403, "InvalidAccessKeyId"),
            Reply::error(403, "SignatureDoesNotMatch"),
            Reply::error(403, "ExpiredToken"),
            Reply::error(403, "NotImplemented"),
            Reply::error(401, "AccessDenied"),
            Reply::error(301, "AccessDenied"),
            Reply::error(200, "AccessDenied"),
            Reply::error(404, "ObjectLockConfigurationNotFoundError"),
            Reply::error(403, "AccessDenied").header("x-amz-delete-marker", "true"),
            Reply::new(200).body(
                "<VersioningConfiguration><Status>Enabled</Status></VersioningConfiguration>",
            ),
            Reply::new(403).body("<Error><Code>AccessDenied</Code>"),
            Reply::new(403)
                .body("<Error><Code>AccessDenied</Code><Status>Enabled</Status></Error>"),
            Reply::new(403)
                .body("<Error><Code>AccessDenied</Code><Code>ExpiredToken</Code></Error>"),
            Reply::new(403).body("<Error><Code>AccessDenied</Code></Error><Error/>"),
        ] {
            let reply = other.clone();
            mock.hook(move |request, _| {
                Some(
                    if request.query.contains_key(operation) {
                        reply.clone()
                    } else {
                        Reply::error(403, "AccessDenied")
                    }
                    .into(),
                )
            });
            assert!(
                s3.check_prune_bucket(None).await.is_err(),
                "{operation}: {other:?}"
            );
        }
    }
    Ok(())
}

#[tokio::test]
async fn a_mixed_batch_confirms_only_acknowledged_absent_siblings() -> Result<()> {
    let (mock, mut s3) = store().await?;
    s3.prune = Mode::at(&Url::parse(&format!("https://{ACCOUNT}/bucket"))?);
    let keys = [5, 3, 4, 1, 2]
        .into_iter()
        .map(test_head)
        .collect::<Result<Vec<_>>>()?;
    let [one, two, three] = [
        s3.name(&test_head(1)?),
        s3.name(&test_head(2)?),
        s3.name(&test_head(3)?),
    ];
    let xml = format!(
        "<DeleteResult><Error><Key>{one}</Key><Code>AccessDenied</Code></Error>\
         <Deleted><Key>{two}</Key></Deleted>\
         <Error><Key>{three}</Key><Code>ObjectLockedByBucketPolicy</Code></Error></DeleteResult>"
    );
    mock.hook(move |request, _| {
        request
            .query
            .contains_key("delete")
            .then(|| Reply::new(200).body(xml.clone()).into())
    });
    let reasons = s3.delete_batch_reasons(&keys).await?;
    let [Some(_), Some(locked), Some(_), Some(denied), None] = reasons.as_slice() else {
        anyhow::bail!("wrong mixed batch credit: {reasons:?}");
    };
    assert!(
        locked.contains(&format!("R2 bucket lock: {three} pending"))
            && denied.contains("destination key"),
        "{reasons:?}"
    );
    mock.state().objects.insert(two, vec![1]);
    s3.prune = Mode::at(&Url::parse(&format!("https://{ACCOUNT}/bucket"))?);
    let error = s3
        .delete_batch_reasons(&keys)
        .await
        .err()
        .context("credited a listed sibling")?;
    assert!(error.to_string().contains("still listed"), "{error:#}");
    Ok(())
}
