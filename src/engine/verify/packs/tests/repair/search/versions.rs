use super::*;

#[tokio::test]
async fn a_readable_range_survives_a_failed_whole_read() -> Result<()> {
    let prefix = format!("range-{:016x}", rand::random::<u64>());
    let (fx, hash) = missing(0, Some(&format!("s3://mock/bucket/{prefix}"))).await?;
    fs::remove_file(fx.source.join("a"))?;
    mock::shared().0.add_hook(move |req, _| {
        (req.method == "GET"
            && req.key.starts_with(&prefix)
            && req.key.ends_with(&hash.to_hex())
            && !req.headers.contains_key("range"))
        .then(|| Reply::error(403, "AccessDenied").into())
    });
    let report = rescue(&fx).await?;
    assert!(matches!(
        report.chunks_after(0)?.as_slice(),
        [(_, Finding::Found)]
    ));
    fx.assert_restore(1, CONTENT).await
}

fn version(name: &str, id: &str, latest: bool, bytes: &[u8]) -> String {
    let tag = mock::etag(bytes);
    let len = bytes.len();
    format!(
        "<Version><Key>{name}</Key><VersionId>{id}</VersionId><IsLatest>{latest}</IsLatest>\
        <LastModified>2026-12-01T00:00:00Z</LastModified><ETag>{tag}</ETag><Size>{len}</Size></Version>"
    )
}

fn page(name: &str, second: bool, more: bool, rows: &str) -> Reply {
    let (key, id) = if second { (name, "new") } else { ("", "") };
    let next = if more {
        format!(
            "<NextKeyMarker>{name}</NextKeyMarker><NextVersionIdMarker>new</NextVersionIdMarker>"
        )
    } else {
        String::new()
    };
    Reply::new(200).body(format!(
        "<ListVersionsResult><Name>bucket</Name><Prefix>{name}</Prefix>\
        <KeyMarker>{key}</KeyMarker><VersionIdMarker>{id}</VersionIdMarker>{next}\
        <MaxKeys>1000</MaxKeys><IsTruncated>{more}</IsTruncated>{rows}</ListVersionsResult>"
    ))
}

#[derive(Clone, Copy)]
enum History {
    Marker,
    Damaged,
    Denied,
    LateDenial,
    WrongId,
    WrongBytes,
}

async fn history(case: History) -> Result<()> {
    let prefix = format!("history-{:016x}", rand::random::<u64>());
    let (fx, hash) = missing(0, Some(&format!("s3://retained/bucket/{prefix}"))).await?;
    fs::remove_file(fx.source.join("a"))?;
    let bucket = mock::retained();
    let name = bucket
        .state()
        .objects
        .keys()
        .find(|k| k.starts_with(&prefix) && k.ends_with(&hash.to_hex()))
        .context("pack name")?
        .clone();
    let mut bytes = bucket.state().objects.remove(&name).context("original")?;
    if matches!(case, History::WrongBytes) {
        bytes.fill(0);
    }
    let damaged = vec![0; bytes.len()];
    if matches!(case, History::Damaged) {
        bucket.state().objects.insert(name.clone(), damaged.clone());
    }
    let old = version(&name, "old", false, &bytes);
    let older = version(&name, "older", false, &bytes);
    let extra = Arc::new(AtomicUsize::new(0));
    let reads = extra.clone();
    let latest = if matches!(case, History::Damaged) {
        version(&name, "new", true, &damaged)
    } else {
        format!(
            "<DeleteMarker><Key>{name}</Key><VersionId>new</VersionId><IsLatest>true</IsLatest>\
            <LastModified>2026-12-01T00:00:00Z</LastModified></DeleteMarker>"
        )
    };
    let deletes = Arc::new(AtomicUsize::new(0));
    let watched = deletes.clone();
    let key = name.clone();
    let newer = damaged.clone();
    bucket.add_hook(move |req, _| {
        if req.method == "DELETE" && req.key.starts_with(&prefix) {
            watched.fetch_add(1, Ordering::Relaxed);
        }
        if req.query.contains_key("versions") && req.query.get("prefix") == Some(&key) {
            let second = req.query.get("key-marker") == Some(&key)
                && req
                    .query
                    .get("version-id-marker")
                    .is_some_and(|v| v == "new");
            return Some(
                if matches!(case, History::Denied) || second && matches!(case, History::LateDenial)
                {
                    Reply::error(403, "AccessDenied")
                } else if second && matches!(case, History::Marker) {
                    page(&key, true, false, &format!("{old}{older}"))
                } else if second {
                    page(&key, true, false, &old)
                } else {
                    page(&key, false, true, &latest)
                }
                .into(),
            );
        }
        if req.key == key
            && let Some(id) = req.query.get("versionId")
        {
            if id == "older" {
                reads.fetch_add(1, Ordering::Relaxed);
            }
            let body = if id == "old" { &bytes } else { &newer };
            let returned = if matches!(case, History::WrongId) {
                "other"
            } else {
                id.as_str()
            };
            return Some(
                Reply::new(200)
                    .header("x-amz-version-id", returned)
                    .header("ETag", mock::etag(body))
                    .body(body.clone())
                    .into(),
            );
        }
        None
    });
    let report = rescue(&fx).await?;
    assert_eq!(deletes.load(Ordering::Relaxed), 0);
    assert_eq!(extra.load(Ordering::Relaxed), 0);
    expect(case, &fx, &report, hash, &name, &damaged).await
}

async fn expect(
    case: History,
    fx: &Backup,
    report: &LossSearch,
    hash: PackHash,
    name: &str,
    damaged: &Vec<u8>,
) -> Result<()> {
    let site = report.sites.first().context("bucket")?;
    let id = *fx.ids()?.first().context("bucket")?;
    match case {
        History::WrongBytes => {
            assert!(matches!(
                report.chunks_after(0)?.as_slice(),
                [(_, Finding::Gone)]
            ));
            assert_eq!((site.places, site.markers, site.versions), (1, 1, 1));
            assert_eq!(fx.copies(id)?, [] as [PackHash; 0]);
        }
        History::Marker | History::Damaged => {
            assert!(
                matches!(report.chunks_after(0)?.as_slice(), [(_, Finding::Found)]),
                "{:?}",
                site.reason
            );
            assert!(matches!(fx.copies(id)?.as_slice(), [fresh] if *fresh!=hash));
            assert_eq!(
                mock::retained().state().objects.get(name),
                matches!(case, History::Damaged).then_some(damaged)
            );
            fx.assert_restore(1, CONTENT).await?;
        }
        History::Denied | History::LateDenial | History::WrongId => {
            assert!(matches!(
                report.chunks_after(0)?.as_slice(),
                [(_, Finding::Unknown)]
            ));
            assert!(site.reason.is_some());
            assert_eq!(
                site.reason
                    .as_deref()
                    .is_some_and(|s| s.contains("This provider")),
                !matches!(case, History::WrongId)
            );
            assert_eq!(fx.copies(id)?, [] as [PackHash; 0]);
        }
    }
    Ok(())
}

#[tokio::test]
async fn second_page_behind_a_marker_or_bad_version_supplies_fresh_data() -> Result<()> {
    for case in [History::Marker, History::Damaged] {
        Box::pin(history(case)).await?;
    }
    Ok(())
}

#[tokio::test]
async fn denied_or_incomplete_history_and_unknown_version_are_not_loss() -> Result<()> {
    for case in [History::Denied, History::LateDenial, History::WrongId] {
        Box::pin(history(case)).await?;
    }
    Ok(())
}

#[tokio::test]
async fn a_marker_and_an_identified_bad_version_prove_loss() -> Result<()> {
    Box::pin(history(History::WrongBytes)).await
}

#[tokio::test]
async fn a_never_versioned_bucket_can_prove_absence_without_version_listing_rights() -> Result<()> {
    let prefix = format!("never-{:016x}", rand::random::<u64>());
    let (fx, hash) = missing(0, Some(&format!("s3://mock/bucket/{prefix}"))).await?;
    let bucket = &mock::shared().0;
    let name = bucket
        .state()
        .objects
        .keys()
        .find(|key| key.starts_with(&prefix) && key.ends_with(&hash.to_hex()))
        .context("pack")?
        .clone();
    bucket.state().objects.remove(&name).context("pack")?;
    bucket.add_hook(move |req, _| {
        (req.query.contains_key("versions") && req.query.get("prefix") == Some(&name))
            .then(|| Reply::error(403, "AccessDenied").into())
    });
    let report = rescue(&fx).await?;
    assert!(matches!(
        report.chunks_after(0)?.as_slice(),
        [(_, Finding::Gone)]
    ));
    Ok(())
}
