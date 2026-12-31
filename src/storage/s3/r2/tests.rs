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
