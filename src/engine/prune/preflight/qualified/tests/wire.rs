use super::*;
use crate::storage::{ObjectKey, s3::S3Store};

#[tokio::test]
async fn sends_follow_their_synced_dates_upload_and_dispatch_authority() -> Result<()> {
    let mock = bucket(true).await;
    let (_root, dir, sites) = versioned_sites(&[&mock])?;
    let saved = dir.clone();
    let (tx, rx) = std::sync::mpsc::channel();
    mock.add_hook(move |r,_| {
        if r.key.ends_with(".canary") && matches!(r.method.as_str(), "PUT" | "POST" | "DELETE") {
            let ok = row(&saved).is_ok_and(|record| {
                if record.name != r.key { return false; }
                let date = r.headers.get("x-amz-object-lock-retain-until-date")
                    .and_then(|s| s.parse::<jiff::Timestamp>().ok());
                let conditional = r.headers.get("if-none-match").is_some_and(|s| s == "*");
                let dated = date.is_some_and(|t| record.dates.contains(&t.as_second())
                    && t.as_second() == 1_800_000_060);
                match r.method.as_str() {
                    "PUT" if r.query.contains_key("partNumber") => {
                        matches!(record.phase,Phase::Started(id) if Some(&id) == r.query.get("uploadId"))
                    }
                    "PUT" => conditional && dated && r.body == record.bytes
                        && matches!(record.phase, Phase::Sending(Send::Create | Send::Challenge)),
                    "POST" if r.query.contains_key("uploads") => dated
                        && matches!(record.phase, Phase::Sending(Send::Initiate)),
                    "POST" => conditional && matches!(record.phase,
                        Phase::Sending(Send::Complete(id)) if Some(&id) == r.query.get("uploadId")),
                    "DELETE" if r.query.contains_key("uploadId") => matches!(record.phase,
                        Phase::Proved(id) if Some(&id) == r.query.get("uploadId")),
                    "DELETE" => matches!(record.phase,Phase::Bound { id, dispatched: true, .. }
                        if Some(&id) == r.query.get("versionId")),
                    _ => false,
                }
            });
            tx.send(ok).ok()?;
        }
        None
    });
    pass(&sites, &dir, 0).await?;
    pass(&sites, &dir, 60).await?;
    assert_eq!(rx.try_iter().collect::<Vec<_>>(), [true; 7]);
    Ok(())
}

fn first(sites: &Admitted) -> Result<([u8; 16], &S3Store)> {
    sites
        .entries
        .iter()
        .find_map(|(dest, _, store, _)| {
            let Store::S3(s3) = store else { return None };
            Some((dest.ident?, s3))
        })
        .context("missing S3 destination")
}

#[tokio::test]
async fn reopening_sweeps_only_regular_journal_temporaries() -> Result<()> {
    let mock = bucket(false).await;
    let (_root, dir, sites) = versioned_sites(&[&mock])?;
    pass(&sites, &dir, 0).await?;
    let stale = dir.join(".tmpStopped");
    let link = dir.join(".tmpLink");
    let nested = dir.join(".tmpDirectory");
    let other = dir.join("other.tmp");
    fs::write(&stale, b"partial")?;
    fs::write(&other, b"keep")?;
    std::os::unix::fs::symlink(&other, &link)?;
    fs::create_dir(&nested)?;

    pass(&sites, &dir, 1).await?;
    assert!(!stale.try_exists()?);
    assert_eq!(fs::read_link(link)?, other);
    assert_eq!(fs::read(other)?, b"keep");
    assert!(nested.is_dir());
    assert_eq!(counts(&mock), (2, 1, 1));
    Ok(())
}

#[tokio::test]
async fn a_key_only_canary_is_not_resumed_after_versioning_is_enabled() -> Result<()> {
    use crate::engine::prune::preflight::{Canary, State as CanaryState};

    let mock = bucket(false).await;
    let (_root, dir, sites) = versioned_sites(&[&mock])?;
    let (marker, s3) = first(&sites)?;
    let private = private_staging(&dir)?;
    let file = dir.join(hex::encode(marker));
    Canary {
        hash: [8; 32],
        state: CanaryState::Creating,
        r2: false,
        modified: at(0),
    }
    .save(&file, &private, true)?;
    let bytes = fs::read(&file)?;
    let name = s3.name(&ObjectKey::PruneCanary(crate::utils::hash::BlobDigest {
        hash: [8; 32],
        len: 16,
    }));
    let result = pass(&sites, &dir, 0).await;
    let error = result.err().context("resumed a key-only canary")?;
    let message = error.to_string();
    assert!(
        message.contains(&name) && message.contains("Creating"),
        "{message}"
    );
    assert_eq!(fs::read(file)?, bytes);
    assert_eq!(counts(&mock), (0, 0, 0));
    Ok(())
}

#[tokio::test]
async fn a_short_lock_denial_never_falls_back_to_the_bucket_default() -> Result<()> {
    let mock = bucket(true).await;
    let (_root, dir, sites) = versioned_sites(&[&mock])?;
    mock.add_hook(|r, _| {
        r.headers
            .contains_key("x-amz-object-lock-mode")
            .then(|| Reply::error(403, "AccessDenied").into())
    });
    let result = pass(&sites, &dir, 0).await;
    assert_eq!(
        (
            result.is_err_and(|e| format!("{e:#}").contains("60-second COMPLIANCE")),
            counts(&mock),
            row(&dir)?.late
        ),
        (true, (1, 0, 0), None)
    );
    Ok(())
}

#[tokio::test]
async fn only_a_denied_lock_carrying_request_gets_the_short_lock_hint() -> Result<()> {
    for (locked, operation, status, code, hint) in [
        (true, "PUT", 409, "ConditionalRequestConflict", false),
        (true, "PUT", 400, "InvalidRequest", false),
        (true, "PUT", 403, "SignatureDoesNotMatch", false),
        (false, "PUT", 403, "AccessDenied", false),
        (true, "uploads", 403, "AccessDenied", true),
        (true, "uploadId", 403, "AccessDenied", false),
    ] {
        let mock = bucket(locked).await;
        let (_root, dir, sites) = versioned_sites(&[&mock])?;
        mock.add_hook(move |r, _| {
            (r.key.ends_with(".canary")
                && (r.method == operation
                    || (r.method == "POST" && r.query.contains_key(operation))))
            .then(|| Reply::error(status, code).into())
        });
        let error = pass(&sites, &dir, 0)
            .await
            .err()
            .context("expected refusal")?;
        assert_eq!(
            format!("{error:#}").contains("60-second COMPLIANCE"),
            hint,
            "{operation} {status} {code}: {error:#}"
        );
    }
    Ok(())
}
