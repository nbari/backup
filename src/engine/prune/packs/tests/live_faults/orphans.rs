use super::*;
use crate::db::sqlite::PruneRecord;

#[tokio::test]
async fn orphan_release_propagates_listing_database_failure() -> Result<()> {
    let (backup, hash) = refilled().await?;
    let (result, _) = crate::engine::prune::fault::OPEN_LISTING
        .scope((), backup.prune(None, 1))
        .await;
    let err = result.err().context("ignored nested listing transaction")?;
    assert!(format!("{err:#}").contains("transaction"), "{err:#}");
    assert_eq!(orphan_state(&backup, hash)?, (true, 1));
    assert_eq!(
        backup.db()?.query_one(
            "SELECT state FROM PackCopies JOIN Packs USING(pack_id) WHERE hash=?1",
            [hash.as_bytes().as_slice()],
            |r| r.get::<_, String>(0)
        )?,
        "deleted"
    );
    Ok(())
}

async fn two_disks() -> Result<(Backup, PackHash)> {
    let backup = Backup::new(&[false, false])?;
    fs::write(backup.src.join("old"), DEAD)?;
    backup.run().await?;
    backup.run().await?;
    let hash = backup.db()?.query_one(
        "SELECT hash FROM Packs JOIN PackCopies USING(pack_id)
         GROUP BY pack_id HAVING count(*) = 2",
        [],
        |r| Ok(PackHash::from_bytes(r.get(0)?)),
    )?;
    Ok((backup, hash))
}

#[tokio::test]
async fn unlisted_orphan_waits_for_exact_lookup_at_other_site() -> Result<()> {
    let backup = Backup::new(&[false, true])?;
    fs::write(backup.src.join("old"), DEAD)?;
    backup.run().await?;
    backup.run().await?;
    let hash = backup.db()?.query_one("SELECT hash FROM Packs", [], |r| {
        Ok(PackHash::from_bytes(r.get(0)?))
    })?;
    expire(&backup).await?;
    let db = backup.catalog()?;
    for dest in db.destinations()? {
        db.record_pack_lost(hash, dest.id)?;
    }
    let name = backup.remote_pack(1, hash)?;
    mock::shared()
        .0
        .state()
        .objects
        .remove(&name)
        .context("bucket copy")?;
    let attempts = Arc::new(AtomicUsize::new(0));
    let denied = attempts.clone();
    mock::shared().0.add_hook(move |r, _| {
        (r.key == name && r.method == "HEAD" && denied.fetch_add(1, Relaxed) < 100)
            .then(|| Reply::error(403, "AccessDenied").into())
    });
    backup.prune(None, 1).await.0?;
    assert!(!backup.path(hash)?.exists());
    assert_eq!(preview_orphans(&backup)?, 1, "map freed on listing alone");
    assert!(attempts.swap(100, Relaxed) > 0);
    backup.prune(None, 1).await.0?;
    assert_eq!(preview_orphans(&backup)?, 0);
    Ok(())
}

#[tokio::test]
async fn unresolved_orphan_keeps_map_in_both_disk_orders() -> Result<()> {
    let mut maps = Vec::new();
    for index in 0..2 {
        let (backup, hash) = two_disks().await?;
        expire(&backup).await?;
        let db = backup.catalog()?;
        for dest in db.destinations()? {
            db.record_pack_lost(hash, dest.id)?;
        }
        let path = pack_path(Path::new(backup.targets.get(index).context("disk")?), hash)?;
        fs::write(&path, b"short")?;
        backup.prune(None, 1).await.0?;
        assert_eq!(fs::read(path)?, b"short");
        maps.push(backup.db()?.query_one(
            "SELECT count(*) FROM Packs WHERE orphaned=1 AND hash=?",
            [hash.as_bytes().as_slice()],
            |r| r.get::<_, i64>(0),
        )?);
    }
    assert_eq!(maps, [1, 1], "unresolved orphan maps");
    Ok(())
}

async fn expire(backup: &Backup) -> Result<()> {
    fs::remove_file(backup.src.join("old"))?;
    backup.run().await?;
    Ok(())
}

async fn assert_clean(backup: &Backup) -> Result<()> {
    let conn = backup.db()?;
    for table in [
        "Packs",
        "PackCopies",
        "PackEntries",
        "Encodings",
        "Keys",
        "Sessions",
        "SessionWraps",
    ] {
        let n: i64 = conn.query_one(&format!("SELECT count(*) FROM {table}"), [], |r| r.get(0))?;
        assert_eq!(n, 0, "{table}");
    }
    HOOK.scope(
        Box::new(|point| {
            anyhow::ensure!(
                point != Point::BeforeCleanup,
                "expected an already clean prune"
            );
            Ok(())
        }),
        backup.prune(None, 1),
    )
    .await
    .0
}

#[tokio::test]
async fn expired_orphan_after_removing_a_disk() -> Result<()> {
    let (backup, hash) = two_disks().await?;
    edit_disk(&backup, true)?;
    assert_eq!(orphan_state(&backup, hash)?, (true, 1));
    expire(&backup).await?;
    backup.prune(None, 1).await.0?;
    assert!(backup.path(hash)?.is_file());
    assert_clean(&backup).await
}

async fn refilled() -> Result<(Backup, PackHash)> {
    let (backup, hash) = two_disks().await?;
    fs::remove_file(backup.path(hash)?)?;
    let catalog = backup.catalog()?;
    let first = dest(&catalog)?.id;
    catalog.record_pack_lost(hash, first)?;
    backup.repair().await?;
    assert!(matches!(catalog.packs_page(first, 0, 2)?.as_slice(), [fresh] if fresh.hash != hash));
    assert_eq!(orphan_state(&backup, hash)?, (true, 1));
    expire(&backup).await?;
    Ok((backup, hash))
}

#[tokio::test]
async fn expired_orphan_after_refilling_a_lost_copy() -> Result<()> {
    let (backup, _) = refilled().await?;
    backup.prune(None, 1).await.0?;
    assert_clean(&backup).await
}

#[tokio::test]
async fn expired_orphan_retries_an_uncertain_check_after_settlement() -> Result<()> {
    let backup = Backup::new(&[false, true])?;
    fs::write(backup.src.join("old"), DEAD)?;
    backup.run().await?;
    let hash = backup.db()?.query_one("SELECT hash FROM Packs", [], |r| {
        Ok(PackHash::from_bytes(r.get(0)?))
    })?;
    edit_disk(&backup, true)?;
    let admin = backup.admin()?;
    let prefix = backup.remote_object(1, "packs/")?;
    let counts = Arc::new([AtomicUsize::new(0), AtomicUsize::new(0)]);
    let calls = counts.clone();
    mock::shared().0.add_hook(move |req, _| {
        let [lists, canaries] = &*calls;
        if req.query.get("prefix") == Some(&prefix) {
            lists.fetch_add(1, Relaxed);
        }
        if req.query.contains_key("delete") {
            let body = String::from_utf8_lossy(&req.body);
            if body.contains(&prefix) && body.contains(".canary") {
                canaries.fetch_add(1, Relaxed);
            }
        }
        None
    });
    let requests = || counts.each_ref().map(|n| n.swap(0, Relaxed));
    backup.prune_in(Some(&admin), 1, true).await.0?;
    assert_eq!(requests(), [0, 0], "a counted pack is not work");
    expire(&backup).await?;
    let name = backup.remote_pack(1, hash)?;
    let denied = Arc::new(AtomicBool::new(true));
    let deny = denied.clone();
    mock::shared().0.add_hook(move |req, state| {
        (deny.load(Relaxed)
            && req.method == "HEAD"
            && req.key == name
            && !state.objects.contains_key(&name))
        .then(|| Reply::error(403, "AccessDenied").into())
    });
    backup.prune(Some(&admin), 1).await.0?;
    assert_eq!(orphan_state(&backup, hash)?, (true, 1));
    assert_eq!(preview_orphans(&backup)?, 1);
    requests();
    backup.prune_in(Some(&admin), 1, true).await.0?;
    assert_eq!(requests(), [2, 1], "preflight and retention each list");
    assert_eq!(orphan_state(&backup, hash)?, (true, 1));
    denied.store(false, Relaxed);
    backup.prune(Some(&admin), 1).await.0?;
    assert_eq!(requests(), [1, 1], "sizes only lists once");
    reclaimed(&backup.catalog()?, hash)?;
    backup.prune_in(Some(&admin), 1, true).await.0?;
    assert_eq!(requests(), [0, 0], "the next prune is already clean");
    Ok(())
}

/// A look for what is left that fails does not fail the prune that did its
/// work, and a destination that is out is not asked for every name.
#[tokio::test]
async fn a_failed_look_for_orphans_keeps_their_maps_and_no_more() -> Result<()> {
    let backup = Backup::new(&[false, true])?;
    for index in 0..9 {
        fs::write(backup.src.join("old"), format!("expires {index}"))?;
        backup.run().await?;
    }
    edit_disk(&backup, true)?;
    let orphans = || -> Result<i64> {
        Ok(backup
            .db()?
            .query_one("SELECT count(*) FROM Packs WHERE orphaned = 1", [], |r| {
                r.get(0)
            })?)
    };
    assert_eq!(orphans()?, 9);
    expire(&backup).await?;
    // Enough kept versions for the rule to remove fewer than half.
    for _ in 0..9 {
        backup.run().await?;
    }
    let admin = backup.admin()?;
    let prefix = backup.remote_object(1, "packs/")?;
    // 1: the packs cannot be listed once one was deleted. 2: no lookup of a
    // deleted pack is answered.
    let out = Arc::new(AtomicUsize::new(1));
    let refused = Arc::new(AtomicUsize::new(0));
    mock::shared().0.add_hook({
        let (out, refused) = (out.clone(), refused.clone());
        move |req, state| {
            let packs = state
                .objects
                .keys()
                .filter(|key| key.starts_with(&prefix) && !key.contains(".canary"));
            let hit = match out.load(Relaxed) {
                1 => req.query.get("prefix") == Some(&prefix) && packs.count() == 0,
                2 => {
                    req.method == "HEAD"
                        && req.key.starts_with(&prefix)
                        && !req.key.contains(".canary")
                        && !state.objects.contains_key(&req.key)
                }
                _ => false,
            };
            hit.then(|| {
                refused.fetch_add(1, Relaxed);
                Reply::error(403, "AccessDenied").into()
            })
        }
    });
    backup.prune(Some(&admin), 10).await.0?;
    assert!(refused.swap(0, Relaxed) > 0);
    assert_eq!(orphans()?, 9);
    out.store(2, Relaxed);
    backup.prune(Some(&admin), 10).await.0?;
    // A denied HEAD gets a second HEAD to check the clock.
    assert_eq!(refused.load(Relaxed), 16);
    assert_eq!(orphans()?, 9);
    out.store(0, Relaxed);
    backup.prune(Some(&admin), 10).await.0?;
    assert_eq!(orphans()?, 0);
    Ok(())
}

#[tokio::test]
async fn expired_orphan_waits_for_the_missing_disk() -> Result<()> {
    let (backup, hash) = refilled().await?;
    let away = backup.root.path().join("away");
    fs::rename(backup.disk()?, &away)?;
    assert!(backup.prune(None, 1).await.0.is_err());
    assert_eq!(orphan_state(&backup, hash)?, (true, 1));
    fs::rename(away, backup.disk()?)?;
    backup.prune(None, 1).await.0?;
    assert_clean(&backup).await
}

async fn recovered() -> Result<(Backup, PackHash, PathBuf)> {
    let backup = Backup::new(&[true])?;
    let pack = backup.history_with_mixed_pack().await?;
    let admin = backup.admin()?;
    Box::pin(backup.stopped(Some(&admin), 2, Point::AfterHeads)).await?;
    let cfg = Box::pin(backup.recover_at(0, None)).await?;
    let backup = Backup { cfg, ..backup };
    Box::pin(backup.prune(Some(&admin), 0)).await.0?;
    Ok((backup, pack, admin))
}

fn orphan_state(backup: &Backup, hash: PackHash) -> Result<(bool, i64)> {
    Ok(backup.db()?.query_row(
        "SELECT orphaned, (SELECT count(*) FROM PackCopies WHERE pack_id = p.pack_id)
         FROM Packs AS p WHERE hash = ?1",
        [hash.as_bytes().as_slice()],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?)
}

fn preview_orphans(backup: &Backup) -> Result<u64> {
    let catalog = SqliteCatalog::open_to_read(&backup.cfg.join("t.db"))?;
    let mut count = 0;
    crate::engine::prune::preview(
        &catalog,
        &Retention {
            last: 2,
            ..Default::default()
        },
        Timestamp::UNIX_EPOCH,
        |record| {
            if let PruneRecord::OrphanCandidates(packs) = record {
                count = packs;
            }
            Ok(())
        },
    )?;
    Ok(count)
}

#[tokio::test]
async fn live_prune_leaves_a_mixed_orphan_until_repair_supplies_survivors() -> Result<()> {
    let (backup, original, admin) = Box::pin(recovered()).await?;
    let catalog = backup.catalog()?;
    let survivor = counted_survivor(&backup, original)?;
    damage(&backup, true, survivor, true)?;
    catalog.record_pack_lost(survivor, dest(&catalog)?.id)?;
    let (result, summary) = Box::pin(backup.prune(Some(&admin), 2)).await;
    assert!(result.is_err());
    let summary = summary.context("summary")?;
    assert_eq!(summary.orphans.without_survivors, 1);
    assert_eq!(summary.orphans.unidentified, 1);
    assert!(
        summary
            .retention_pending
            .context("coverage refusal")?
            .contains("lack checked pack coverage")
    );
    assert_eq!(orphan_state(&backup, original)?, (true, 0));
    assert!(pack_exists(&backup, true, original)?);
    let repaired = Box::pin(backup.repair()).await?;
    assert_eq!((repaired.missing, repaired.from_unrecorded), (0, 1));
    assert!(pack_exists(&backup, true, original)?);
    Box::pin(backup.prune(Some(&admin), 2)).await.0?;
    assert!(!pack_exists(&backup, true, original)?);
    reclaimed(&catalog, original)?;
    Box::pin(backup.assert_kept(&backup.cfg)).await
}

/// The last counted copy was lost before the catalog was published, and the
/// object is there again: the recovered catalog still knows the pack as one
/// without a copy, and prune cleans it, with its proof.
#[tokio::test]
async fn a_pack_lost_before_a_recovery_is_cleaned_after_it() -> Result<()> {
    let backup = Backup::new(&[true])?;
    let original = backup.history_with_mixed_pack().await?;
    let admin = backup.admin()?;
    Box::pin(backup.stopped(Some(&admin), 2, Point::AfterHeads)).await?;
    let catalog = backup.catalog()?;
    backup.db()?.execute(
        "UPDATE PackCopies SET state = 'verified', retired_gen = NULL
         WHERE pack_id = (SELECT pack_id FROM Packs WHERE hash = ?1)",
        [original.as_bytes().as_slice()],
    )?;
    catalog.record_pack_lost(original, dest(&catalog)?.id)?;
    assert_eq!(orphan_state(&backup, original)?, (true, 0));
    Box::pin(backup.run()).await?;

    let cfg = Box::pin(backup.recover_at(0, None)).await?;
    let backup = Backup { cfg, ..backup };
    assert_eq!(orphan_state(&backup, original)?, (true, 0));
    Box::pin(backup.prune(Some(&admin), 0)).await.0?;
    assert!(pack_exists(&backup, true, original)?);

    Box::pin(backup.prune(Some(&admin), 2)).await.0?;
    assert!(!pack_exists(&backup, true, original)?);
    reclaimed(&backup.catalog()?, original)?;
    backup
        .assert_version(&backup.cfg, 3, &[("kept", KEPT)])
        .await
}

#[tokio::test]
async fn live_prune_leaves_orphans_pinned_by_pack_intents() -> Result<()> {
    let (backup, original, admin) = Box::pin(recovered()).await?;
    let conn = backup.db()?;
    let catalog = backup.catalog()?;
    let id = dest(&catalog)?.id;
    let hash = original.as_bytes().as_slice();
    conn.execute(
        "INSERT INTO WriteIntents (pack_id, dest_id, state, attempt)
         SELECT pack_id, ?2, 'intended', 1 FROM Packs WHERE hash = ?1",
        params![hash, id],
    )?;
    let object = backup.remote_pack(0, original)?;
    mock::shared().0.add_hook(move |req, _| {
        (req.method == "GET" && req.key == object).then(|| Reply::error(403, "AccessDenied").into())
    });
    assert_eq!(preview_orphans(&backup)?, 0);
    let (result, summary) = Box::pin(backup.prune(Some(&admin), 2)).await;
    assert!(result.is_err());
    assert!(
        summary
            .context("summary")?
            .retention_pending
            .context("stopped write")?
            .contains("stopped work")
    );
    assert_eq!(orphan_state(&backup, original)?, (true, 0));
    assert!(pack_exists(&backup, true, original)?);
    conn.execute("UPDATE WriteIntents SET state = 'conflict'", [])?;
    assert_eq!(preview_orphans(&backup)?, 0);
    Box::pin(backup.prune(Some(&admin), 2)).await.0?;
    assert_eq!(orphan_state(&backup, original)?, (true, 0));
    assert!(pack_exists(&backup, true, original)?);
    conn.execute("DELETE FROM WriteIntents", [])?;
    conn.execute(
        "INSERT INTO DeleteIntents
            (ident, kind, name, receipt, hash, object_len, generation, attempt, barrier_gen, state, confirmed, delete_mode, dispatch_started)
         SELECT zeroblob(16), 'pack', 'archived', randomblob(16), hash, len, 0, 1, 1, 'settled', 1, 's3-key-only', 1
         FROM Packs WHERE hash = ?1",
        [hash],
    )?;
    assert_eq!(preview_orphans(&backup)?, 0);
    Box::pin(backup.prune(Some(&admin), 2)).await.0?;
    assert_eq!(orphan_state(&backup, original)?, (true, 0));
    assert!(pack_exists(&backup, true, original)?);
    Ok(())
}

#[tokio::test]
async fn live_prune_requires_a_complete_exact_inventory_for_orphans() -> Result<()> {
    let (backup, original, admin) = Box::pin(recovered()).await?;
    let prefix = backup.remote_object(0, "packs/")?;
    let lists = Arc::new(AtomicUsize::new(0));
    let attempts = lists.clone();
    let refuse = Arc::new(AtomicBool::new(true));
    let unavailable = refuse.clone();
    mock::shared().0.add_hook(move |req, _| {
        if req.query.get("prefix") == Some(&prefix) {
            attempts.fetch_add(1, Relaxed);
            if unavailable.load(Relaxed) {
                return Some(Reply::error(403, "AccessDenied").into());
            }
        }
        None
    });
    assert_eq!(preview_orphans(&backup)?, 1);
    assert_eq!(lists.load(Relaxed), 0);
    let (result, summary) = Box::pin(backup.prune(Some(&admin), 2)).await;
    assert!(result.is_err());
    assert!(
        summary
            .context("summary")?
            .retention_pending
            .context("inventory error")?
            .contains("Checking packs")
    );
    assert!(lists.load(Relaxed) > 0);
    assert_eq!(orphan_state(&backup, original)?, (true, 0));
    assert!(pack_exists(&backup, true, original)?);

    refuse.store(false, Relaxed);
    let name = backup.remote_pack(0, original)?;
    mock::shared()
        .0
        .state()
        .objects
        .insert(name.clone(), b"short".to_vec());
    let (result, summary) = Box::pin(backup.prune(Some(&admin), 2)).await;
    result?;
    assert_eq!(summary.context("summary")?.orphans.unidentified, 1);
    assert_eq!(orphan_state(&backup, original)?, (true, 0));
    assert!(pack_exists(&backup, true, original)?);

    mock::shared().0.state().objects.remove(&name);
    let deny = Arc::new(AtomicBool::new(true));
    let refused = deny.clone();
    let probes = Arc::new(AtomicUsize::new(0));
    let checked = probes.clone();
    mock::shared().0.add_hook(move |req, _| {
        if req.method == "HEAD" && req.key == name {
            checked.fetch_add(1, Relaxed);
            if refused.load(Relaxed) {
                return Some(Reply::error(403, "AccessDenied").into());
            }
        }
        None
    });
    let (result, summary) = Box::pin(backup.prune(Some(&admin), 2)).await;
    result?;
    assert_eq!(summary.context("summary")?.orphans.unidentified, 1);
    assert_eq!(orphan_state(&backup, original)?, (true, 0));
    // A denied HEAD gets a second HEAD to check the clock.
    assert_eq!(probes.swap(0, Relaxed), 2);
    deny.store(false, Relaxed);
    let (result, summary) = Box::pin(backup.prune(Some(&admin), 2)).await;
    result?;
    assert_eq!(summary.context("summary")?.orphans.unidentified, 0);
    reclaimed(&backup.catalog()?, original)?;
    assert_eq!(probes.load(Relaxed), 1);
    lists.store(0, Relaxed);
    let creates = watch_creates(&backup)?;
    Box::pin(backup.prune(Some(&admin), 2)).await.0?;
    assert_eq!((lists.load(Relaxed), creates.load(Relaxed)), (0, 0));
    Ok(())
}

fn watch_creates(backup: &Backup) -> Result<Arc<AtomicUsize>> {
    let prefix = backup.remote_object(0, "packs/")?;
    let count = Arc::new(AtomicUsize::new(0));
    let creates = count.clone();
    mock::shared().0.add_hook(move |req, _| {
        if req.method == "PUT" && req.key.starts_with(&prefix) {
            creates.fetch_add(1, Relaxed);
        }
        None
    });
    Ok(count)
}

#[tokio::test]
async fn live_prune_resumes_an_orphan_retirement_with_fresh_proof() -> Result<()> {
    let (backup, original, admin) = Box::pin(recovered()).await?;
    let orphan_reads = survivor_gets(&backup, 0, original)?;
    assert_eq!(preview_orphans(&backup)?, 1);
    let mark = Box::pin(backup.stopped(Some(&admin), 2, Point::AfterMark)).await?;
    assert_eq!(mark.versions, 0);
    let catalog = backup.catalog()?;
    assert_eq!(orphan_state(&backup, original)?, (false, 1));
    assert_eq!(state(&catalog, original)?.0, "retiring");
    assert_eq!(
        orphan_reads.load(Relaxed),
        1,
        "check once before retirement"
    );
    let generations: (i64, i64, i64) = backup.db()?.query_row(
        "SELECT recorded_gen, retired_gen, prune_barrier_gen FROM PackCopies
         JOIN Packs USING (pack_id) JOIN DestinationState USING (dest_id) WHERE hash = ?1",
        [original.as_bytes().as_slice()],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
    )?;
    let next = i64::try_from(catalog.catalog_generation()? + 1)?;
    assert_eq!(generations, (next, next, next));

    let creates = watch_creates(&backup)?;
    let repaired = Box::pin(backup.repair()).await?;
    assert_eq!((repaired.missing, repaired.from_unrecorded), (0, 0));
    assert_eq!(creates.load(Relaxed), 0);
    assert!(pack_exists(&backup, true, original)?);
    Box::pin(backup.assert_kept(&backup.cfg)).await?;

    let survivor = counted_survivor(&backup, original)?;
    let reads = survivor_gets(&backup, 0, survivor)?;
    Box::pin(backup.prune(Some(&admin), 0)).await.0?;
    assert!(
        reads.load(Relaxed) > 0,
        "retry skipped the counted survivor"
    );
    assert_eq!(
        orphan_reads.load(Relaxed),
        2,
        "restart needs its own target proof"
    );
    assert!(!pack_exists(&backup, true, original)?);
    reclaimed(&catalog, original)?;
    Box::pin(backup.assert_kept(&Box::pin(backup.recover_at(0, None)).await?)).await
}

#[tokio::test]
async fn live_prune_records_no_orphan_copy_when_the_version_mark_fails() -> Result<()> {
    let (backup, original, admin) = Box::pin(recovered()).await?;
    let conn = backup.db()?;
    let record = |conn: &rusqlite::Connection| -> Result<(i64, i64, i64)> {
        Ok(conn.query_row(
            "SELECT (SELECT count(*) FROM PackCopies),
                    (SELECT count(*) FROM PackCopies WHERE state = 'retiring'),
                    (SELECT coalesce(max(prune_barrier_gen), 0) FROM DestinationState)",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )?)
    };
    let before = record(&conn)?;
    conn.execute_batch(
        "CREATE TRIGGER fail_mark BEFORE INSERT ON PrunedVersions
         BEGIN SELECT RAISE(ABORT, 'mark interrupted'); END;",
    )?;
    let (result, _) = Box::pin(backup.prune(Some(&admin), 1)).await;
    assert!(result.is_err());
    assert_eq!(
        orphan_state(&backup, original)?,
        (true, 0),
        "orphan retired outside the failed mark"
    );
    assert_eq!(record(&conn)?, before, "copies or barrier changed");
    conn.execute_batch("DROP TRIGGER fail_mark")?;
    Box::pin(backup.prune(Some(&admin), 1)).await.0?;
    assert!(!pack_exists(&backup, true, original)?);
    Ok(())
}

#[tokio::test]
async fn live_prune_commits_retention_and_identified_orphan_copies_together() -> Result<()> {
    let backup = Backup::new(&[true, true])?;
    let original = backup.history_with_mixed_pack().await?;
    let admin = backup.admin()?;
    Box::pin(backup.stopped(Some(&admin), 2, Point::AfterHeads)).await?;
    let cfg = Box::pin(backup.recover_at(0, None)).await?;
    let backup = Backup { cfg, ..backup };
    // The recovered catalog has a floor only where it was read; a run
    // publishes at the other bucket too, and a prune is refused before that.
    assert_eq!(Box::pin(backup.run()).await?, 4);
    Box::pin(backup.prune(Some(&admin), 0)).await.0?;
    let catalog = backup.catalog()?;
    let first = dest(&catalog)?.id;
    assert_eq!(catalog.destinations()?.len(), 2);
    mock::shared()
        .0
        .state()
        .objects
        .remove(&backup.remote_pack(1, original)?)
        .context("second object")?;

    let conn = backup.db()?;
    conn.execute(
        "INSERT INTO PackCopies (pack_id, dest_id, state, recorded_gen, retired_gen)
         SELECT pack_id, ?2, 'deleted', 1, 1 FROM Packs WHERE hash = ?1",
        params![original.as_bytes().as_slice(), first],
    )?;
    conn.execute_batch(
        "CREATE TRIGGER stop_orphan BEFORE UPDATE OF orphaned ON Packs WHEN NEW.orphaned = 0
         BEGIN SELECT RAISE(ABORT, 'stop orphan retirement'); END;",
    )?;
    let (result, summary) = Box::pin(backup.prune(Some(&admin), 1)).await;
    assert!(result.is_err());
    assert!(
        summary
            .context("summary")?
            .retention_pending
            .context("mark failure")?
            .contains("stop orphan retirement")
    );
    assert_eq!(orphan_state(&backup, original)?, (true, 1));
    assert_eq!(state(&catalog, original)?.0, "deleted");
    backup
        .assert_version(&backup.cfg, 2, &[("kept", KEPT), ("changed", b"two")])
        .await?;

    conn.execute_batch("DROP TRIGGER stop_orphan")?;
    let marked = Box::pin(backup.stopped(Some(&admin), 1, Point::AfterMark)).await?;
    assert_eq!(marked.versions, 2);
    assert!(select(&backup.cfg, "t", None, Some(2)).is_err());
    assert_eq!(orphan_state(&backup, original)?, (false, 1));
    let (id, retired): (i64, i64) = conn.query_row(
        "SELECT dest_id, retired_gen FROM PackCopies JOIN Packs USING (pack_id)
         WHERE hash = ?1 AND state = 'retiring'",
        [original.as_bytes().as_slice()],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    assert_eq!(id, first);
    let other_retirements: i64 = conn.query_row(
        "SELECT count(*) FROM PackCopies WHERE state = 'retiring' AND retired_gen = ?1",
        [retired],
        |r| r.get(0),
    )?;
    assert!(
        other_retirements > 1,
        "expired data and the orphan share the retirement generation"
    );
    Box::pin(backup.prune(Some(&admin), 0)).await.0?;
    assert!(!pack_exists(&backup, true, original)?);
    reclaimed(&catalog, original)
}
