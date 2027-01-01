use super::*;
use crate::db::sqlite::PruneRecord;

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
    Box::pin(backup.prune(Some(&admin), 2)).await.0?;
    assert_eq!(orphan_state(&backup, original)?, (true, 0));
    Box::pin(backup.repair()).await?;
    reclaimed(&backup.catalog()?, original)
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
    assert_eq!(orphan_reads.load(Relaxed), 0);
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
    assert_eq!(orphan_reads.load(Relaxed), 0);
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
