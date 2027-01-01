use super::*;
use crate::engine::verify::{Finding, LossSearch, search_missing};

async fn damaged_retiring() -> Result<(Backup, PackHash, PathBuf, usize)> {
    let fx = Backup::with_destinations(1, None)?;
    let tail = b"another encoding";
    fs::write(fx.source.join("b"), tail)?;
    let old = seed_local_pack(&fx, &[CONTENT, tail], 0).await?;
    fx.run().await?;
    let path = fx.pack_path(0, old)?;
    let end = fx.body_end(old)?;
    fx.raw()?.execute(
        "UPDATE PackCopies SET state='retiring', retired_gen=recorded_gen",
        [],
    )?;
    fs::remove_file(fx.source.join("a"))?;
    fs::remove_file(fx.source.join("b"))?;
    Ok((fx, old, path, end))
}

async fn rescue(fx: &Backup) -> Result<LossSearch> {
    search_missing(
        &fx.catalog()?,
        Arc::new(CatalogLock::try_acquire(fx.root(), "t")?),
        crate::engine::recipients::parse_phrase(&fx.words)?,
    )
    .await
}

#[tokio::test]
async fn damaged_padding_does_not_hide_retiring_chunks() -> Result<()> {
    let (fx, old, path, end) = damaged_retiring().await?;
    let mut bytes = fs::read(&path)?;
    *bytes.get_mut(end).context("fixture needs padding")? ^= 1;
    fs::write(&path, &bytes)?;
    let original = fx.encodings()?;
    let result = rescue(&fx).await?;
    assert!(matches!(
        result.chunks_after(0)?.as_slice(),
        [(_, Finding::Found), (_, Finding::Found)]
    ));
    let id = *fx.ids()?.first().context("disk")?;
    assert!(matches!(fx.copies(id)?.as_slice(), [fresh] if *fresh != old));
    assert!(
        fx.encodings()?
            .iter()
            .any(|(pack, key)| *pack != old && original.iter().all(|(_, k)| k != key))
    );
    assert_eq!(fs::read(path)?, bytes);
    fx.assert_restore(1, CONTENT).await
}

#[tokio::test]
async fn damage_or_truncation_after_a_good_chunk_saves_only_that_chunk() -> Result<()> {
    for truncated in [false, true] {
        let (fx, old, path, end) = damaged_retiring().await?;
        let mut bytes = fs::read(&path)?;
        if truncated {
            bytes.truncate(end - 1);
        } else {
            damage_last_encoding(&mut bytes, end)?;
        }
        fs::write(&path, &bytes)?;
        let result = rescue(&fx).await?;
        let rows = result.chunks_after(0)?;
        assert_eq!(rows.iter().filter(|(_, f)| *f == Finding::Gone).count(), 1);
        assert_eq!(rows.iter().filter(|(_, f)| *f == Finding::Found).count(), 1);
        let id = *fx.ids()?.first().context("disk")?;
        assert!(matches!(fx.copies(id)?.as_slice(), [fresh] if *fresh != old));
        assert_eq!(fx.catalog()?.missing_chunks_page(id, 0, 10)?.len(), 1);
        assert_eq!(fs::read(path)?, bytes);
        fx.assert_restore(1, CONTENT).await?;
    }
    Ok(())
}

async fn missing(disks: usize, remote: Option<&str>) -> Result<(Backup, PackHash)> {
    let fx = Backup::with_destinations(disks, remote)?;
    fx.run().await?;
    let hash = fx.encodings()?.first().context("pack")?.0;
    for id in fx.ids()? {
        fx.catalog()?.record_pack_lost(hash, id)?;
    }
    Ok((fx, hash))
}

#[tokio::test]
async fn wrong_extent_on_one_disk_is_gone_but_unknown_objects_do_not_decide() -> Result<()> {
    let (fx, hash) = missing(1, None).await?;
    let path = fx.pack_path(0, hash)?;
    let mut bytes = fs::read(&path)?;
    damage_last_encoding(&mut bytes, fx.body_end(hash)?)?;
    fs::write(&path, &bytes)?;
    let (extra, _) = fx.sealed_pack(&[b"not described"])?;
    store_pack(&fx.store(0)?, &extra).await?;
    fs::write(namespace_dir(fx.dest()?)?.join("packs/stray"), b"unknown")?;
    let result = rescue(&fx).await?;
    assert!(matches!(
        result.chunks_after(0)?.as_slice(),
        [(_, Finding::Gone)]
    ));
    let site = result.sites.first().context("disk")?;
    assert_eq!((site.places, site.undescribed), (1, Some(2)));
    assert_eq!(fs::read(path)?, bytes);
    let report = fx.repair(Depth::Bytes).await?;
    assert_eq!((report.missing, report.repaired_by_reseal), (0, 1));
    fx.assert_restore(1, CONTENT).await
}

#[tokio::test]
async fn an_away_disk_blocks_loss() -> Result<()> {
    let (fx, hash) = missing(2, None).await?;
    fs::remove_file(fx.pack_path(0, hash)?)?;
    fs::rename(fx.dests.last().context("disk")?, fx.root().join("away"))?;
    let result = rescue(&fx).await?;
    assert_eq!(result.sites.len(), 2);
    assert!(matches!(
        result.chunks_after(0)?.as_slice(),
        [(_, Finding::Unknown)]
    ));
    Ok(())
}

#[tokio::test]
async fn a_stop_before_copy_commit_leaves_only_an_intent_for_the_fresh_pack() -> Result<()> {
    let (fx, _, path, end) = damaged_retiring().await?;
    fs::OpenOptions::new()
        .write(true)
        .open(path)?
        .set_len(end.try_into()?)?;
    fx.raw()?.execute_batch(
        "CREATE TRIGGER stop BEFORE INSERT ON PackCopies
        BEGIN SELECT RAISE(ABORT,'stopped before commit'); END;",
    )?;
    assert!(
        matches!(rescue(&fx).await,Err(err) if format!("{err:#}").contains("stopped before commit"))
    );
    let ids = fx.ids()?;
    let intents = fx.catalog()?.write_intents(&ids)?;
    let [intent] = intents.as_slice() else {
        anyhow::bail!("expected one pending pack")
    };
    assert!(fx.pack_path(0, intent.hash)?.is_file());
    assert_eq!(fx.copies(intent.dest_id)?, [] as [PackHash; 0]);
    fx.raw()?.execute_batch("DROP TRIGGER stop")?;
    assert_eq!(fx.repair(Depth::Bytes).await?.missing, 0);
    assert_eq!(fx.copies(intent.dest_id)?, [intent.hash]);
    fx.assert_restore(1, CONTENT).await
}

#[tokio::test]
async fn a_timeout_at_the_last_site_is_not_absence() -> Result<()> {
    let prefix = format!("last-{:016x}", rand::random::<u64>());
    let (fx, hash) = missing(1, Some(&format!("s3://mock/bucket/{prefix}"))).await?;
    fs::remove_file(fx.pack_path(0, hash)?)?;
    mock::shared().0.add_hook(move |req, _| {
        (req.key.starts_with(&prefix) && req.key.contains("/packs/") && req.method == "GET")
            .then(|| Reply::error(408, "RequestTimeout").into())
    });
    let result = rescue(&fx).await?;
    assert!(matches!(
        result.chunks_after(0)?.as_slice(),
        [(_, Finding::Unknown)]
    ));
    assert!(result.sites.last().context("bucket")?.reason.is_some());
    Ok(())
}

#[tokio::test]
async fn results_page_across_many_losses_without_including_counted_chunks() -> Result<()> {
    let fx = Backup::with_destinations(1, None)?;
    let chunks: Vec<_> = (0..130).map(|n| format!("distinct {n}")).collect();
    for (i, chunk) in chunks.iter().enumerate() {
        fs::write(fx.source.join(format!("member{i}")), chunk)?;
    }
    let borrowed: Vec<_> = chunks.iter().map(String::as_bytes).collect();
    let hash = seed_local_pack(&fx, &borrowed, 0).await?;
    fx.run().await?;
    let id = *fx.ids()?.first().context("disk")?;
    fx.catalog()?.record_pack_lost(hash, id)?;
    fs::remove_file(fx.pack_path(0, hash)?)?;
    let report = rescue(&fx).await?;
    let mut after = 0;
    let mut seen = 0;
    loop {
        let rows = report.chunks_after(after)?;
        if rows.is_empty() {
            break;
        }
        assert!(rows.len() < chunks.len());
        for (chunk, state) in rows {
            assert!(chunk > after);
            assert_eq!(state, Finding::Gone);
            after = chunk;
            seen += 1;
        }
    }
    assert_eq!(seen, chunks.len());
    Ok(())
}

mod faults;
mod versions;

#[tokio::test]
async fn a_matching_digest_with_an_unusable_session_is_not_a_copy() -> Result<()> {
    let (fx, _) = missing(1, None).await?;
    fx.raw()?.execute(
        "UPDATE SessionWraps SET wrapped=zeroblob(length(wrapped))",
        [],
    )?;
    let report = rescue(&fx).await?;
    assert!(matches!(
        report.chunks_after(0)?.as_slice(),
        [(_, Finding::Unknown)]
    ));
    let site = report.sites.first().context("disk")?;
    assert!(site.reason.is_some());
    assert!(
        site.reason
            .as_deref()
            .is_some_and(|why| why.contains("another active recipient"))
    );
    assert_eq!(fx.copies(site.id)?, [] as [PackHash; 0]);
    Ok(())
}

#[tokio::test]
async fn one_good_deleted_location_wins_over_an_earlier_bad_pack_and_an_away_disk() -> Result<()> {
    let (fx, hash) = missing(2, None).await?;
    let id = *fx.ids()?.first().context("disk")?;
    let other = duplicate_first_encoding(&fx, hash).await?;
    fx.catalog()?.record_pack_lost(other, id)?;
    fx.raw()?.execute(
        "INSERT INTO PackCopies(pack_id,dest_id,state,recorded_gen,retired_gen)
         SELECT pack_id,?1,'deleted',1,1 FROM Packs WHERE hash=?2",
        params![id, other.as_bytes().as_slice()],
    )?;
    fs::write(fx.pack_path(0, hash)?, b"wrong")?;
    fs::remove_file(fx.source.join("a"))?;
    fs::rename(fx.dests.last().context("disk")?, fx.root().join("away"))?;
    let report = rescue(&fx).await?;
    assert!(matches!(
        report.chunks_after(0)?.as_slice(),
        [(_, Finding::Found)]
    ));
    assert_eq!(report.sites.first().context("disk")?.places, 2);
    let places = report.places_after(0)?;
    assert!(
        matches!(places.as_slice(),[(_,ObjectKey::Pack(a,_)),(_,ObjectKey::Pack(b,_))] if *a==hash && *b==other)
    );
    assert!(matches!(fx.copies(id)?.as_slice(),[fresh] if *fresh!=hash && *fresh!=other));
    fx.assert_restore(1, CONTENT).await
}
