use super::*;
use crate::storage::s3::mock::retained;
use std::sync::atomic::AtomicBool;

#[tokio::test]
async fn a_canary_wait_does_not_hide_an_unfinished_attempt_at_another_marker() -> Result<()> {
    let fx = Fixture::with_hosts(&["retained", "mock"])?;
    fx.history().await?;
    let signer = format!("admin-{}", fx.prefix);
    writeln!(
        fs::OpenOptions::new().append(true).open(fx.admin()?)?,
        "  retained:\n    endpoint: {}\n    region: us-east-1\n    \
         access_key: {signer}\n    secret_key: private-secret",
        retained().endpoint()
    )?;
    // The bucket default gives the first S3 canary a 60-second wait.
    let first_signer = signer.clone();
    retained().add_hook(move |r, state| {
        if !signed_by(r, &first_signer) {
            return None;
        }
        if r.query.contains_key("versions") {
            let prefix = r.query.get("prefix")?;
            if !prefix.ends_with(".canary") {
                return Some(page(prefix, &current(state, prefix)));
            }
        }
        qualified::tests::versioned(r, state)
            .map(Answer::from)
            .or_else(|| aged(r, state))
    });
    serve(&fx, |_, _| None);
    let hold = Arc::new(AtomicBool::new(true));
    let active = Arc::clone(&hold);
    shared().0.add_hook(move |r, _| {
        (signed_by(r, &signer)
            && r.key.ends_with(".canary")
            && r.query.contains_key("legal-hold")
            && active.load(Ordering::Relaxed))
        .then(|| {
            Reply::new(200)
                .body("<LegalHold><Status>ON</Status></LegalHold>")
                .into()
        })
    });
    let (_, first) = command(&fx, 0, &["--keep-last", "2"]).await?;
    let waiting = site(&first)["canary"].as_str().context("waiting canary")?;
    let path = escaped_path(&fx.staging());
    let (code, mixed) = canary_text(&fx, 1, false).await?;
    assert!(
        site(&first)["earliest_retry"] == NOW + 60
            && code == 1
            && mixed.contains(waiting)
            && mixed.contains("legal hold")
            && mixed.contains(&path),
        "{mixed}"
    );

    // Release only the second site. Its receipt needs no manual notice.
    hold.store(false, Ordering::Relaxed);
    let (code, control) = canary_text(&fx, 2, false).await?;
    assert!(
        code == 0 && control.contains(waiting) && !control.contains(&path),
        "{control}"
    );
    Ok(())
}
