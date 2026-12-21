use super::*;

#[tokio::test]
async fn incomplete_two_host_override_sends_no_requests() -> Result<()> {
    // Isolate the shared server so the log includes even bucket-wide
    // requests (notably GET ?object-lock) without counting other tests.
    const CHILD: &str = "BACKUP_PRUNE_TWO_HOST_CHILD";
    if std::env::var_os(CHILD).is_none() {
        let output = std::process::Command::new(std::env::current_exe()?)
            .args([
                "incomplete_two_host_override_sends_no_requests",
                "--nocapture",
            ])
            .env(CHILD, "1")
            .output()?;
        assert!(
            output.status.success() && String::from_utf8_lossy(&output.stdout).contains("1 passed"),
            "{output:?}"
        );
        return Ok(());
    }

    let root = TempRoot::new()?;
    let cfg = root.path().join("cfg");
    let src = root.path().join("src");
    crate::engine::create::make_config_dir(&cfg)?;
    fs::create_dir(&src)?;
    created(CreateBackupRequest {
        name: "t".into(),
        config_dir: cfg.clone(),
        directories: vec![src],
        files: Vec::new(),
        destinations: vec![
            "s3://mock/bucket/first".into(),
            "s3://mirror/bucket/second".into(),
        ],
        retention: Vec::new(),
    })?;
    let (mock, _) = shared();
    let admin = config(&cfg, "first-only", &mock.endpoint())?;
    let lock = Arc::new(CatalogLock::try_acquire(&cfg, "t")?);
    mock.state().log.clear();
    let err = check(&cfg, "t", Some(&admin), lock, || {
        anyhow::bail!("missing cached key")
    })
    .await
    .err()
    .context("incomplete override passed")?;
    assert!(
        format!("{err:#}").contains("host mirror is not in the S3 admin config"),
        "{err:#}"
    );
    assert_eq!(mock.state().log, Vec::<String>::new());
    Ok(())
}

#[tokio::test]
async fn versioned_acknowledgment_keeps_the_journal_on_a_failed_version_read() -> Result<()> {
    failed_version_listing(403, "AccessDenied", "access denied").await
}

#[tokio::test]
async fn version_listing_404_not_implemented_is_unsupported() -> Result<()> {
    failed_version_listing(404, "NotImplemented", "does not support").await
}

async fn failed_version_listing(status: u16, code: &'static str, reason: &str) -> Result<()> {
    let (mock, s3) = mocked().await?;
    let dir = tempfile::tempdir()?;
    let staging = dir.path().join("journal");
    let ident = [7; 16];
    mock.hook(move |request, state| {
        if request.query.contains_key("delete") {
            let key = state
                .objects
                .keys()
                .find(|key| key.ends_with(".canary"))?
                .clone();
            state.objects.remove(&key);
            return Some(
                Reply::new(200)
                    .body(format!(
                        "<DeleteResult><Deleted><Key>{key}</Key><DeleteMarker>true</DeleteMarker>\
                 <DeleteMarkerVersionId>marker</DeleteMarkerVersionId></Deleted></DeleteResult>"
                    ))
                    .into(),
            );
        }
        request
            .query
            .contains_key("versions")
            .then(|| Reply::error(status, code).into())
    });
    let err = prove_delete(&Store::S3(s3), &staging, ident, None)
        .await
        .err()
        .context("unconfirmed versioned delete passed")?;
    let shown = format!("{err:#}");
    assert!(
        shown.contains("ListObjectVersions") && shown.contains(reason),
        "{shown}"
    );
    assert!(read_journal(&staging.join(hex::encode(ident)), true)?.is_some());
    Ok(())
}

#[tokio::test]
async fn prune_requires_a_nonempty_admin_secret_and_a_private_regular_file() -> Result<()> {
    let fx = Fixture::new()?;
    let valid = fx.admin()?;
    let link = fx.config.join("linked.yml");
    std::os::unix::fs::symlink(&valid, &link)?;
    let directory = fx.config.join("directory.yml");
    DirBuilder::new().mode(0o700).create(&directory)?;
    let empty = config(&fx.config, "empty", &shared().0.endpoint())?;
    fs::write(
        &empty,
        fs::read_to_string(&empty)?.replace("private-secret", "''"),
    )?;
    for (path, expected) in [
        (empty, "or are empty"),
        (link, "cannot read the S3 admin config"),
        (directory, "private regular file"),
    ] {
        let err = fx
            .live(Some(&path))
            .await
            .err()
            .context("invalid override passed")?;
        assert!(format!("{err:#}").contains(expected), "{err:#}");
    }
    Ok(())
}

#[tokio::test]
async fn admin_not_accepted_names_the_admin_config() -> Result<()> {
    let fx = Fixture::new()?;
    fx.history().await?;
    let admin = fx.admin()?;
    let key = format!("admin-{}", fx.prefix);
    shared().0.add_hook(move |request, _| {
        (request.query.contains_key("delete") && signed_by(request, &key))
            .then(|| Reply::error(403, "SignatureDoesNotMatch").into())
    });

    let err = fx
        .live(Some(&admin))
        .await
        .err()
        .context("rejected admin signature passed")?;
    let shown = format!("{err:#}");
    assert!(
        shown.contains("403 SignatureDoesNotMatch")
            && shown.contains("check the credentials in the S3 admin config")
            && !shown.contains("config.yml"),
        "{shown}"
    );
    Ok(())
}

#[tokio::test]
async fn live_override_admits_and_prunes_with_the_denied_canary_still_journaled() -> Result<()> {
    let fx = Fixture::new()?;
    fx.history().await?;
    let (mock, routine) = shared();
    let admin = fx.admin()?;
    refuse_archive_deletes(mock, fx.prefix.clone(), "unused".into());
    let err = fx.live(None).await.err().context("routine delete passed")?;
    assert!(format!("{err:#}").contains("--s3-admin-config FILE"));
    let s3 = S3Store::open(&S3Target::parse(&fx.target)?, &fx.namespace, routine)?;
    let canary = s3.name(&journaled(&fx)?.key());
    assert!(mock.state().objects.contains_key(&canary));

    // Refuse the routine key from the very first marker and tip reads,
    // including the listing that selects the tip.
    let prefix = format!("{}/", fx.prefix);
    let key = format!("admin-{}", fx.prefix);
    mock.add_hook(move |request, _| {
        let ours = request.key.starts_with(&prefix)
            || request
                .query
                .values()
                .any(|value| value.starts_with(&prefix))
            || (request.query.contains_key("delete")
                && std::str::from_utf8(&request.body).is_ok_and(|body| body.contains(&prefix)));
        (ours && !signed_by(request, &key)).then(|| Reply::error(403, "AccessDenied").into())
    });
    fx.live(Some(&admin)).await?;
    assert!(!mock.state().objects.contains_key(&canary));
    assert!(!fx.staging().exists());
    assert_eq!(kept_versions(&fx)?, [3]);
    Ok(())
}

pub(super) fn kept_versions(fx: &Fixture) -> Result<Vec<i64>> {
    let db = rusqlite::Connection::open(fx.config.join("t.db"))?;
    let mut versions =
        db.prepare("SELECT version_id FROM Versions WHERE pruned = 0 ORDER BY version_id")?;
    let kept = versions
        .query_map([], |row| row.get::<_, i64>(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(kept)
}

#[tokio::test]
async fn quiet_prune_reports_denied_repack_during_retention() -> Result<()> {
    let fx = Fixture::new()?;
    fx.history().await?;
    let admin = fx.admin()?;
    let key = format!("admin-{}", fx.prefix);
    shared().0.add_hook(move |request, _| {
        // Let the canary pass preflight, but refuse the replacement pack.
        (request.method == "PUT" && !request.key.ends_with(".canary") && signed_by(request, &key))
            .then(|| Reply::error(403, "AccessDenied").into())
    });

    let err = fx
        .live(Some(&admin))
        .await
        .err()
        .context("denied repack passed")?;
    let shown = format!("{err:?}");
    assert!(
        shown.contains("Retention pending (Writing replacement")
            && shown.contains("access denied by S3")
            && shown.contains("grants in the S3 admin config"),
        "{shown}"
    );
    assert_eq!(kept_versions(&fx)?, [1, 2, 3]);
    Ok(())
}

#[tokio::test]
async fn quiet_prune_reports_pack_delete_advice_after_retention() -> Result<()> {
    let fx = Fixture::new()?;
    fx.history().await?;
    let admin = fx.admin()?;
    let traffic = Traffic::watch(&fx);
    traffic.deny_packs.store(1, Ordering::Relaxed);

    let routine = fx.live(None).await.err().context("routine delete passed")?;
    assert_eq!(kept_versions(&fx)?, [3]);
    let retry = fx
        .live(Some(&admin))
        .await
        .err()
        .context("admin delete passed")?;
    let errors = [routine, retry].map(|err| format!("{err:?}"));
    let [routine, retry] = &errors;
    assert!(
        routine.contains("--s3-admin-config FILE")
            && retry.contains("grants in the S3 admin config")
            && !retry.contains("--s3-admin-config FILE"),
        "{errors:?}"
    );
    Ok(())
}
