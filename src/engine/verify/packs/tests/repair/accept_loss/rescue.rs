use super::*;

#[tokio::test]
async fn source_rescue_retries_the_whole_batch_on_the_next_disk() -> Result<()> {
    let fx = Backup::new()?;
    fs::write(fx.source.join("b"), b"second file")?;
    fx.run().await?;
    fx.lose_local_copies().await?;
    let tmp = namespace_dir(fx.dest()?)?.join(".tmp");
    if tmp.exists() {
        fs::rename(&tmp, fx.root().join("old-stage"))?;
    }
    fs::write(tmp, b"cannot stage a pack or a publication")?;
    let result = fx.accept(no_question).await;
    let ids = fx.ids()?;
    let second = *ids.last().context("second disk")?;
    assert_eq!(fx.copies(second)?.len(), 1, "{result:?}");
    assert_eq!(
        fx.catalog()?.missing_chunks_page(second, 0, 1)?,
        [] as [i64; 0]
    );
    assert_eq!(fx.catalog()?.write_intents(&ids)?, [] as [WriteIntent; 0]);
    assert_eq!(fx.accepted()?, 0);
    assert!(result.is_err_and(|err| format!("{err:#}").contains("publication")));
    Ok(())
}

#[tokio::test]
async fn consent_sends_no_delete_even_for_a_probe() -> Result<()> {
    let prefix = format!("nodelete-{:016x}", rand::random::<u64>());
    let fx = Backup::with_destinations(0, Some(&format!("s3://mock/bucket/{prefix}")))?;
    fx.run().await?;
    let bucket = &mock::shared().0;
    bucket
        .state()
        .objects
        .retain(|k, _| !k.starts_with(&prefix) || !k.contains("/packs/"));
    fs::remove_file(fx.source.join("a"))?;
    let deletes = Arc::new(AtomicUsize::new(0));
    let watched = deletes.clone();
    bucket.add_hook(move |req, _| {
        if req.method == "DELETE" && req.key.starts_with(&prefix) {
            watched.fetch_add(1, Ordering::Relaxed);
        }
        None
    });
    fx.accept(|n| Ok(n == 1)).await?;
    assert_eq!(deletes.load(Ordering::Relaxed), 0);
    Ok(())
}

#[tokio::test]
async fn a_quota_refusal_reports_found_data_without_consent() -> Result<()> {
    let prefix = format!("quota-{:016x}", rand::random::<u64>());
    let fx = Backup::with_destinations(0, Some(&format!("s3://mock/bucket/{prefix}")))?;
    fx.run().await?;
    let ids = fx.ids()?;
    let id = *ids.first().context("bucket")?;
    for hash in fx.copies(id)? {
        fx.catalog()?.record_pack_lost(hash, id)?;
    }
    fs::remove_file(fx.source.join("a"))?;
    mock::shared().0.add_hook(move |req, _| {
        (req.method == "PUT" && req.key.starts_with(&prefix) && req.key.contains("/packs/"))
            .then(|| Reply::error(403, "QuotaExceeded").into())
    });
    let error = fx
        .accept(no_question)
        .await
        .err()
        .context("expected storage failure")?;
    let reason = format!("{error:#}");
    assert!(
        reason.contains("Found 1") && reason.contains("saved only 0"),
        "{reason}"
    );
    assert_eq!(fx.accepted()?, 0);
    assert_eq!(fx.catalog()?.write_intents(&ids)?, [] as [WriteIntent; 0]);
    assert_eq!(fx.copies(id)?, [] as [PackHash; 0]);
    Ok(())
}

#[tokio::test]
async fn unrelated_counted_pack_is_only_sized_twice() -> Result<()> {
    let prefix = format!("sizes-{:016x}", rand::random::<u64>());
    let fx = Backup::with_destinations(0, Some(&format!("s3://mock/bucket/{prefix}")))?;
    fx.run().await?;
    let first = fx.encodings()?.first().context("first")?.0;
    fs::write(fx.source.join("b"), b"unrelated")?;
    fx.run().await?;
    let bucket = &mock::shared().0;
    bucket
        .state()
        .objects
        .retain(|k, _| !k.starts_with(&prefix) || !k.ends_with(&first.to_hex()));
    fs::remove_file(fx.source.join("a"))?;
    let counts = Arc::new([AtomicUsize::new(0), AtomicUsize::new(0)]);
    let watched = counts.clone();
    bucket.add_hook(move |req, _| {
        if req.key.starts_with(&prefix)
            && req.key.contains("/packs/")
            && !req.key.ends_with(&first.to_hex())
        {
            let [heads, gets] = &*watched;
            match req.method.as_str() {
                "GET" => {
                    gets.fetch_add(1, Ordering::Relaxed);
                }
                "HEAD" => {
                    heads.fetch_add(1, Ordering::Relaxed);
                }
                _ => (),
            }
        }
        None
    });
    fx.accept(|n| Ok(n == 2)).await?;
    assert_eq!(counts.each_ref().map(|n| n.load(Ordering::Relaxed)), [2, 0]);
    Ok(())
}

#[tokio::test]
async fn missing_mount_and_absent_paths_warn_without_stopping() -> Result<()> {
    let fx = gone().await?;
    fx.raw()?.execute(
        "INSERT OR REPLACE INTO MountPoints(version_id,path,dev,ino) VALUES(1,?1,7,0)",
        [fx.source.as_os_str().as_encoded_bytes()],
    )?;
    let report = fx.accept(|n| Ok(n == 1)).await?;
    assert!(
        report
            .lines()
            .any(|s| s.contains("not mounted") && s.contains(&escaped_path(&fx.source)))
    );
    assert!(report.contains("1 affected path") && report.contains("Mount it first"));
    assert_eq!(fx.accepted()?, 1);
    Ok(())
}

#[tokio::test]
async fn loss_after_recovery_needs_a_new_answer() -> Result<()> {
    let fx = gone().await?;
    let report = fx.accept(|n| Ok(n == 1)).await?;
    fs::write(fx.source.join("a"), CONTENT)?;
    fx.accept(no_question).await?;
    assert_eq!(fx.accepted()?, 0);
    for hash in fx.copies(*fx.ids()?.first().context("disk")?)? {
        fs::remove_file(fx.pack_path(0, hash)?)?;
    }
    fs::remove_file(fx.source.join("a"))?;
    let mut asked = false;
    fx.accept(|n| {
        asked = true;
        Ok(n == 1)
    })
    .await?;
    assert!(asked && report.contains("later versions") && report.contains("other files"));
    assert_eq!(fx.accepted()?, 1);
    Ok(())
}

#[tokio::test]
async fn another_counted_pack_disappears_during_consent() -> Result<()> {
    let fx = Backup::with_destinations(1, None)?;
    let first = seed_local_pack(&fx, &[CONTENT], 0).await?;
    let second = seed_local_pack(&fx, &[b"second"], 0).await?;
    fs::write(fx.source.join("b"), b"second")?;
    fx.run().await?;
    fs::remove_file(fx.pack_path(0, first)?)?;
    fs::remove_file(fx.source.join("a"))?;
    fs::remove_file(fx.source.join("b"))?;
    let result = fx
        .accept(|n| {
            assert_eq!(n, 1);
            fs::remove_file(fx.pack_path(0, second)?)?;
            Ok(true)
        })
        .await;
    let err = result.err().context("accepted despite new loss")?;
    assert!(format!("{err:#}").contains("changed"), "{err:#}");
    assert_eq!(fx.accepted()?, 0);
    Ok(())
}

#[tokio::test]
async fn partial_rescue_is_published_despite_unknown_sibling() -> Result<()> {
    let prefix = format!("partial-{:016x}", rand::random::<u64>());
    let fx = Backup::with_destinations(1, Some(&format!("s3://mock/bucket/{prefix}")))?;
    let other = b"not recoverable";
    fs::write(fx.source.join("b"), other)?;
    let pack = seed_local_pack(&fx, &[CONTENT, other], 0).await?;
    fx.run().await?;
    // A scan supplying the second destination may have left other local
    // packs. Only the deliberately damaged one may answer this search.
    for (hash, _) in fx.store(0)?.list_packs().await? {
        if hash != pack {
            fs::remove_file(fx.pack_path(0, hash)?)?;
        }
    }
    fs::remove_file(fx.source.join("a"))?;
    fs::remove_file(fx.source.join("b"))?;
    let path = fx.pack_path(0, pack)?;
    let mut bytes = fs::read(&path)?;
    damage_last_encoding(&mut bytes, fx.body_end(pack)?)?;
    fs::write(&path, &bytes)?;
    let catalog = fx.catalog()?;
    for id in fx.ids()? {
        for hash in fx.copies(id)? {
            catalog.record_pack_lost(hash, id)?;
        }
    }
    mock::shared().0.add_hook(move |req, _| {
        (req.key.starts_with(&prefix) && req.key.contains("/packs/") && req.method == "GET")
            .then(|| Reply::error(403, "AccessDenied").into())
    });
    let error = match fx.accept(|_| Ok(true)).await {
        Ok(output) => anyhow::bail!("should have stopped on the denied read: {output}"),
        Err(error) => error,
    };
    assert!(format!("{error:#}").contains("Not known"), "{error:#}");
    assert_eq!(fx.accepted()?, 0);
    assert_eq!(catalog.owed_publication(&fx.ids()?)?, [] as [i64; 0]);
    assert_eq!(fs::read(path)?, bytes);
    let disk = *fx.ids()?.first().context("disk")?;
    assert!(matches!(fx.copies(disk)?.as_slice(),[fresh] if *fresh!=pack));
    fx.assert_restore(1, CONTENT).await
}

#[tokio::test]
async fn changed_file_supplies_a_chunk_at_its_old_offset() -> Result<()> {
    let fx = Backup::with_destinations(1, None)?;
    fx.run().await?;
    fx.lose_local_copies().await?;
    fs::write(fx.source.join("a"), b"old bytes plus new bytes")?;
    fx.accept(no_question).await?;
    assert_eq!(fx.accepted()?, 0);
    fx.assert_restore(1, CONTENT).await
}

#[tokio::test]
async fn unreadable_source_blocks_consent() -> Result<()> {
    if rustix::process::geteuid().is_root() {
        return Ok(());
    }
    let fx = Backup::with_destinations(1, None)?;
    fx.run().await?;
    fx.lose_local_copies().await?;
    let path = fx.source.join("a");
    fs::set_permissions(&path, fs::Permissions::from_mode(0o000))?;
    let err = fx
        .accept(|_| Ok(true))
        .await
        .err()
        .context("accepted unread file")?;
    assert!(format!("{err:#}").contains(&escaped_path(&path)));
    assert!(
        format!("{err:#}").contains("move") && format!("{err:#}").contains("out of the source")
    );
    assert_eq!(fx.accepted()?, 0);
    Ok(())
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn every_raw_name_counts_once_per_version_beyond_one_page() -> Result<()> {
    use std::os::unix::ffi::OsStrExt;
    let fx = Backup::with_destinations(1, None)?;
    let path = fx.source.join(std::ffi::OsStr::from_bytes(b"line\n\xff"));
    fs::rename(fx.source.join("a"), &path)?;
    let mut names = vec![path];
    for i in 0..130 {
        let name = fx.source.join(format!("item{i}"));
        fs::write(&name, format!("data{i}"))?;
        names.push(name);
    }
    fx.run().await?;
    fx.run().await?;
    let disk = *fx.ids()?.first().context("disk")?;
    for hash in fx.copies(disk)? {
        fs::remove_file(fx.pack_path(0, hash)?)?;
    }
    for path in &names {
        fs::remove_file(path)?;
    }
    let report = fx.accept(|n| Ok(n == 262)).await?;
    assert!(report.contains("131 affected paths"));
    assert_eq!(fx.accepted()?, 131);
    for version in [1, 2] {
        for path in &names {
            let prefix = format!("Version {version}: {} (", escaped_path(path));
            assert_eq!(report.lines().filter(|l| l.starts_with(&prefix)).count(), 1);
        }
    }
    Ok(())
}
