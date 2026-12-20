use super::*;
use crate::storage::{
    BlobStore, Generation, ObjectKey,
    s3::{
        mock::{ACCOUNT, Reply},
        tests::store,
    },
};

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
async fn a_mixed_batch_keeps_the_lock_distinct_and_confirms_nothing() -> Result<()> {
    let (mock, mut s3) = store().await?;
    s3.prune = Mode::at(&Url::parse(&format!("https://{ACCOUNT}/bucket"))?);
    let keys = [5, 3, 4, 1, 2]
        .into_iter()
        .map(|id| Generation::new(id).map(ObjectKey::Head))
        .collect::<Result<Vec<_>>>()?;
    let head = s3.root().heads();
    let xml = format!(
        "<DeleteResult><Error><Key>{head}1</Key><Code>AccessDenied</Code></Error>\
         <Deleted><Key>{head}2</Key></Deleted>\
         <Error><Key>{head}3</Key><Code>ObjectLockedByBucketPolicy</Code></Error></DeleteResult>"
    );
    mock.hook(move |request, _| {
        request
            .query
            .contains_key("delete")
            .then(|| Reply::new(200).body(xml.clone()).into())
    });
    let reasons = s3.delete_batch_reasons(&keys).await?;
    let [Some(_), Some(locked), Some(_), Some(denied), Some(_)] = reasons.as_slice() else {
        anyhow::bail!("credited a mixed batch: {reasons:?}");
    };
    assert!(
        locked.contains(&format!("R2 bucket lock: {head}3 pending"))
            && denied.contains("destination key"),
        "{reasons:?}"
    );
    Ok(())
}
