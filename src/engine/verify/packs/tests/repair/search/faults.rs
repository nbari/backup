use super::*;

#[tokio::test]
async fn eight_bad_sectors_leave_readable_neighbors_saved_on_the_same_disk() -> Result<()> {
    let fx = Backup::with_destinations(1, None)?;
    let mut hashes = Vec::new();
    for n in 0..8 {
        let a = format!("bad {n}");
        let b = format!("good {n}");
        fs::write(fx.source.join(&a), &a)?;
        fs::write(fx.source.join(&b), &b)?;
        hashes.push(seed_local_pack(&fx, &[a.as_bytes(), b.as_bytes()], 0).await?);
    }
    fx.run().await?;
    let id = *fx.ids()?.first().context("disk")?;
    for hash in &hashes {
        fx.catalog()?.record_pack_lost(*hash, id)?;
    }
    let report = crate::storage::local::BAD_BYTE
        .scope(16, rescue(&fx))
        .await?;
    assert_eq!(report.saved, 8, "{:?}", report.save_failure);
    assert_eq!(fx.catalog()?.missing_chunks_page(id, 0, 32)?.len(), 8);
    let why = report
        .sites
        .first()
        .context("disk")?
        .reason
        .as_ref()
        .context("missing reason")?;
    assert!(
        hashes.iter().all(|hash| why.contains(&hash.to_hex())),
        "{why}"
    );
    Ok(())
}

#[tokio::test]
async fn chunks_from_a_failing_disk_are_saved_on_the_other_one() -> Result<()> {
    let fx = Backup::with_destinations(2, None)?;
    for n in 0..8 {
        let a = format!("bad {n}");
        let b = format!("good {n}");
        fs::write(fx.source.join(&a), &a)?;
        fs::write(fx.source.join(&b), &b)?;
        seed_local_pack(&fx, &[a.as_bytes(), b.as_bytes()], 0).await?;
    }
    fx.run().await?;
    let ids = fx.ids()?;
    // The second disk got these chunks in a pack of its own.
    for &id in &ids {
        for hash in fx.copies(id)? {
            fx.catalog()?.record_pack_lost(hash, id)?;
        }
    }
    let [failing, other] = ids.as_slice() else {
        anyhow::bail!("expected two disks");
    };
    let report = crate::storage::local::BAD_BYTE
        .scope(16, rescue(&fx))
        .await?;
    assert!(report.saved >= 8, "{:?}", report.save_failure);
    assert_eq!(fx.copies(*failing)?, [] as [PackHash; 0]);
    assert_eq!(fx.copies(*other)?.len(), 1);
    Ok(())
}

#[tokio::test]
async fn failed_write_restarts_the_pack_and_settles_absence() -> Result<()> {
    for disks in [2, 1] {
        let (fx, _) = missing(disks, None).await?;
        let tmp = namespace_dir(fx.dest()?)?.join(".tmp");
        if tmp.exists() {
            fs::rename(&tmp, fx.root().join("old-tmp"))?;
        }
        fs::write(tmp, b"no staging here")?;
        let report = rescue(&fx).await?;
        let ids = fx.ids()?;
        assert!(matches!(
            report.chunks_after(0)?.as_slice(),
            [(_, Finding::Found)]
        ));
        assert_eq!(fx.catalog()?.write_intents(&ids)?, [] as [WriteIntent; 0]);
        assert_eq!(report.save_failure.is_some(), disks == 1);
        assert_eq!(report.saved, u64::from(disks == 2));
        assert_eq!(
            fx.copies(*ids.first().context("first")?)?,
            [] as [PackHash; 0]
        );
        if disks == 2 {
            assert_eq!(fx.copies(*ids.last().context("second")?)?.len(), 1);
            fx.assert_restore(1, CONTENT).await?;
        }
    }
    Ok(())
}

#[tokio::test]
async fn a_full_batch_is_written_before_the_last_download() -> Result<()> {
    batch(false).await
}

#[tokio::test]
async fn no_download_after_the_only_output_refuses_a_full_batch() -> Result<()> {
    batch(true).await
}

async fn batch(refuse: bool) -> Result<()> {
    let prefix = format!("batch-{:016x}", rand::random::<u64>());
    let fx = Backup::with_destinations(0, Some(&format!("s3://mock/bucket/{prefix}")))?;
    let mut bytes = vec![0; 1024 * 1024];
    for n in 0..40 {
        StdRng::seed_from_u64(n).fill_bytes(&mut bytes);
        fs::write(fx.source.join(n.to_string()), &bytes)?;
    }
    fx.run().await?;
    // A scan may finish its first pack slightly below the staging target.
    // Put a last file in a separate pack after a full batch of live bytes.
    fs::write(fx.source.join("last"), b"final download")?;
    fx.run().await?;
    let id = *fx.ids()?.first().context("bucket")?;
    let copies = fx.copies(id)?;
    let sizes: Vec<_> = fx
        .catalog()?
        .packs_page(id, 0, 32)?
        .iter()
        .map(|p| p.len)
        .collect();
    assert!(copies.len() > 1);
    for &hash in &copies {
        fx.catalog()?.record_pack_lost(hash, id)?;
    }
    let puts = Arc::new(AtomicBool::new(false));
    let later = Arc::new(AtomicBool::new(false));
    let read = later.clone();
    mock::shared().0.add_hook(move |req, _| {
        if req.key.starts_with(&prefix) && req.key.contains("/packs/") {
            if req.method == "PUT" {
                puts.store(true, Ordering::Relaxed);
                if refuse {
                    return Some(Reply::error(403, "QuotaExceeded").into());
                }
            } else if req.method == "GET" && puts.load(Ordering::Relaxed)
                // A failed create still has to check its own fresh name.
                && copies.iter().any(|hash| req.key.ends_with(&hash.to_hex()))
            {
                read.store(true, Ordering::Relaxed);
            }
        }
        None
    });
    let report = rescue(&fx).await?;
    if refuse {
        assert!(report.save_failure.is_some());
        assert!(!later.load(Ordering::Relaxed));
        let mut after = 0;
        let mut unknown = 0;
        loop {
            let page = report.chunks_after(after)?;
            if page.is_empty() {
                break;
            }
            for (chunk, finding) in page {
                after = chunk;
                assert_ne!(finding, Finding::Gone);
                unknown += usize::from(finding == Finding::Unknown);
            }
        }
        assert!(unknown > 0);
        return Ok(());
    }
    assert!(
        later.load(Ordering::Relaxed),
        "sizes {sizes:?}, saved {}, failure {:?}, site {:?}",
        report.saved,
        report.save_failure,
        report.sites.first().and_then(|site| site.reason.as_ref())
    );
    assert!(
        report
            .chunks_after(0)?
            .iter()
            .all(|(_, f)| *f == Finding::Found)
    );
    assert_eq!(fx.catalog()?.missing_chunks_page(id, 0, 1)?, [] as [i64; 0]);
    Ok(())
}

#[tokio::test]
async fn sector_failure_only_leaves_its_own_encoding_unknown() -> Result<()> {
    for damaged in [false, true] {
        let (fx, _, path, end) = damaged_retiring().await?;
        if damaged {
            let mut bytes = fs::read(&path)?;
            damage_last_encoding(&mut bytes, end)?;
            fs::write(path, bytes)?;
        }
        let report = crate::storage::local::BAD_BYTE
            .scope(16, rescue(&fx))
            .await?;
        let rows = report.chunks_after(0)?;
        let other = if damaged {
            Finding::Gone
        } else {
            Finding::Found
        };
        assert_eq!(
            rows.iter().filter(|(_, f)| *f == other).count(),
            1,
            "{rows:?}"
        );
        assert_eq!(
            rows.iter().filter(|(_, f)| *f == Finding::Unknown).count(),
            1
        );
        assert!(
            report
                .sites
                .first()
                .and_then(|s| s.reason.as_ref())
                .is_some_and(|s| s.contains("search again"))
        );
    }
    Ok(())
}

#[tokio::test]
async fn links_and_special_files_do_not_prove_absence() -> Result<()> {
    for depth in 0..=3 {
        let (fx, hash) = missing(1, None).await?;
        let pack = fx.pack_path(0, hash)?;
        let path = pack.ancestors().nth(depth % 3).context("parent")?;
        let moved = fx.root().join("moved");
        fs::rename(path, &moved)?;
        let _socket = if depth == 3 {
            Some(
                std::os::unix::net::UnixListener::bind(fx.root().join("socket")).and_then(|s| {
                    fs::rename(fx.root().join("socket"), path)?;
                    Ok(s)
                })?,
            )
        } else {
            std::os::unix::fs::symlink(moved, path)?;
            None
        };
        let report = rescue(&fx).await?;
        assert!(matches!(
            report.chunks_after(0)?.as_slice(),
            [(_, Finding::Unknown)]
        ));
        let site = report.sites.first().context("disk")?;
        assert_eq!(site.undescribed, None);
        let why = site.reason.as_ref().context("missing reason")?;
        assert!(why.contains(&escaped_path(path)) && (depth == 3 || why.contains("link")));
    }
    Ok(())
}

#[tokio::test]
async fn found_pack_is_not_downloaded_at_second_site() -> Result<()> {
    let prefix = format!("skip-{:016x}", rand::random::<u64>());
    let (fx, _) = missing(1, Some(&format!("s3://mock/bucket/{prefix}"))).await?;
    let reads = Arc::new(AtomicUsize::new(0));
    let count = reads.clone();
    mock::shared().0.add_hook(move |req, _| {
        if req.method == "GET" && req.key.starts_with(&prefix) && req.key.contains("/packs/") {
            count.fetch_add(1, Ordering::Relaxed);
        }
        None
    });
    let report = rescue(&fx).await?;
    assert!(matches!(
        report.chunks_after(0)?.as_slice(),
        [(_, Finding::Found)]
    ));
    assert_eq!(reads.load(Ordering::Relaxed), 0);
    Ok(())
}

#[tokio::test]
async fn eight_failed_packs_stop_the_site() -> Result<()> {
    let fx = Backup::with_destinations(1, None)?;
    for n in 0..9 {
        let bytes = format!("file {n}");
        fs::write(fx.source.join(n.to_string()), &bytes)?;
        seed_local_pack(&fx, &[bytes.as_bytes()], 0).await?;
    }
    fx.run().await?;
    let id = *fx.ids()?.first().context("disk")?;
    for hash in fx.copies(id)? {
        fx.catalog()?.record_pack_lost(hash, id)?;
    }
    let report = crate::storage::local::BAD_BYTE
        .scope(16, rescue(&fx))
        .await?;
    assert_eq!(report.sites.first().context("disk")?.places, 8);
    let rows = report.chunks_after(0)?;
    assert_eq!(rows.len(), 10);
    assert!(rows.iter().all(|(_, f)| *f == Finding::Unknown));
    Ok(())
}
