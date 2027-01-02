//! What has to hold at the moment of a delete, not only when it was prepared.

use super::*;
use crate::{
    engine::run::pack_testing::{HOOKS, Hooks},
    storage::local::directory_syncs,
};

mod exclusions;
mod judged;
mod restart;

#[tokio::test]
async fn prior_disk_denial_requires_its_closure_before_retry() -> Result<()> {
    let backup = Backup::new(&[false])?;
    backup.history().await?;
    backup.run().await?;
    let db = backup.catalog()?;
    let disk = dest(&db)?;
    let ident = disk.ident.context("marker")?;
    let key = ObjectKey::Format1Head(testing::name(&db, 1)?.into());
    db.record_archival_deletes(disk.id, ident, &[key], 0)?;
    let rows = db.delete_intents_page(ident, "pending", true, 0, 1)?;
    db.start_delete_page(&rows)?;
    db.mark_delete_page(&rows, &[Some("permission denied".into())])?;
    let hash: String = backup.db()?.query_one(
        "DELETE FROM CatalogObjects WHERE kind='manifest' AND first_gen=1 RETURNING lower(hex(hash))",
        [],
        |row| row.get(0),
    )?;
    // An absent row can be rebuilt. Withhold the signed manifest too,
    // so neither the receipt nor a fresh read proves the closure.
    let manifest = namespace_dir(backup.disk()?)?
        .join("catalog-manifests")
        .join(hash.get(..2).context("shard")?)
        .join(hash);
    let saved = backup.cfg.join("withheld");
    fs::rename(&manifest, &saved)?;
    let before = head_files(&backup, 0)?;
    assert!(backup.prune(None, 0).await.0.is_err());
    assert_eq!(
        head_files(&backup, 0)?,
        before,
        "uncovered refusal replayed"
    );
    assert_eq!(db.pending_head_deletes(ident)?, 1);
    fs::rename(saved, manifest)?;
    backup.prune(None, 0).await.0?;
    assert_eq!(head_files(&backup, 0)?.len(), 2);
    assert_eq!(db.pending_head_deletes(ident)?, 0);
    Ok(())
}

#[tokio::test]
async fn split_head_denial_stops_second_post() -> Result<()> {
    for transport in [false, true] {
        head_denial(transport).await?;
    }
    Ok(())
}

async fn head_denial(transport: bool) -> Result<()> {
    let backup = Backup::new(&[true])?;
    backup.history().await?;
    backup.run().await?;
    let first = backup.remote_object(0, "heads/1")?;
    let second = backup.remote_object(0, "heads/2")?;
    mock::shared().0.add_hook(move |r, _| {
        (r.method == "POST" && String::from_utf8_lossy(&r.body).contains(&first))
            .then(|| if transport { Reply::error(403,"AccessDenied").into() } else {
                Reply::new(200).body(format!("<DeleteResult><Error><Key>{first}</Key><Code>AccessDenied</Code></Error></DeleteResult>")).into()
            })
    });
    let (result, _) = backup.prune(None, 0).await;
    assert!(result.is_err());
    assert!(
        mock::shared().0.state().objects.contains_key(&second),
        "second POST after refusal"
    );
    Ok(())
}

#[tokio::test]
async fn expired_reads_overlap() -> Result<()> {
    overlap_at(false).await
}

#[tokio::test]
async fn resumed_expired_reads_overlap() -> Result<()> {
    overlap_at(true).await
}

async fn overlap_at(resume: bool) -> Result<()> {
    let backup = Backup::new(&[true])?;
    let one = backup.seed(&[DEAD]).await?;
    let two = backup.seed(&[b"two"]).await?;
    backup.history().await?;
    if resume {
        backup.stopped(None, 1, Point::AfterMark).await?;
    }
    let names = [backup.remote_pack(0, one)?, backup.remote_pack(0, two)?];
    // The first answer waits for the request for the other pack, however slow
    // the machine is: reads one after the other never get there.
    let seen = Arc::new(AtomicBool::new(false));
    let overlap = seen.clone();
    let mut held = None;
    mock::shared().0.add_hook(move |r, s| {
        if r.method != "GET" || !names.contains(&r.key) || overlap.load(Relaxed) {
            return None;
        }
        let answer = s.answer(r);
        match held.take() {
            None => {
                let (send, wait) = tokio::sync::oneshot::channel();
                held = Some((r.key.clone(), send, answer));
                Some(mock::Answer::Await(wait))
            }
            Some((key, send, first)) if key != r.key => {
                overlap.store(true, Relaxed);
                let _ = send.send(first);
                Some(answer.into())
            }
            // The first read was given up and repeated: nothing overlapped.
            Some(_) => Some(Reply::error(403, "AccessDenied").into()),
        }
    });
    // A machine with few processors reads one pack at a time.
    let hooks = Hooks {
        scan_workers: Some(2),
        ..Hooks::default()
    };
    let prune = HOOKS.scope(hooks, backup.prune(None, u64::from(!resume)));
    tokio::time::timeout(std::time::Duration::from_secs(120), prune)
        .await
        .context("serial target reads")?
        .0?;
    assert!(seen.load(Relaxed), "serial target reads");
    Ok(())
}

#[tokio::test]
async fn unread_expired_pack_does_not_stop_mark() -> Result<()> {
    let backup = Backup::new(&[true])?;
    let hash = backup.seed(&[DEAD]).await?;
    backup.history().await?;
    let name = backup.remote_pack(0, hash)?;
    let bad = name.clone();
    mock::shared().0.add_hook(move |r, _| {
        (r.key == bad && r.method == "GET").then(|| Reply::error(403, "AccessDenied").into())
    });
    for last in [2, 1] {
        let (_, summary) = backup.prune(None, last).await;
        assert_eq!(
            backup.catalog()?.status()?.completed,
            last,
            "unread target blocked mark"
        );
        assert!(format!("{summary:?}").contains(&name));
        assert!(mock::shared().0.state().objects.contains_key(&name));
    }
    Ok(())
}

#[tokio::test]
async fn second_pack_needs_survivor_after_first_post() -> Result<()> {
    let backup = Backup::new(&[true])?;
    let first = backup.seed(&[KEPT, DEAD]).await?;
    let second = backup.seed(&[KEPT, DEAD]).await?;
    let survivor = backup.seed(&[KEPT]).await?;
    backup.history().await?;
    backup.retire().await?;
    let names = [
        backup.remote_pack(0, first)?,
        backup.remote_pack(0, second)?,
    ];
    let gone = backup.remote_pack(0, survivor)?;
    let sent = Arc::new(AtomicUsize::new(0));
    let count = sent.clone();
    mock::shared().0.add_hook(move |r, s| {
        if r.query.contains_key("delete")
            && names
                .iter()
                .any(|name| String::from_utf8_lossy(&r.body).contains(name))
        {
            count.fetch_add(1, Relaxed);
            s.objects.remove(&gone);
        }
        None
    });
    let (result, report) = backup.prune(None, 0).await;
    assert_eq!(
        sent.load(Relaxed),
        1,
        "second delete after survivor disappeared"
    );
    assert!(result.is_err(), "{report:?}");
    assert_ne!(
        pack_exists(&backup, true, first)?,
        pack_exists(&backup, true, second)?
    );
    Ok(())
}

#[tokio::test]
async fn marker_change_during_survivor_lookup_stops_post() -> Result<()> {
    let backup = Backup::new(&[true])?;
    let old = backup.seed(&[KEPT, DEAD]).await?;
    let survivor = backup.seed(&[KEPT]).await?;
    backup.history().await?;
    backup.retire().await?;
    let name = backup.remote_pack(0, survivor)?;
    let marker = backup.remote_object(0, "destination")?;
    let changed = Arc::new(AtomicBool::new(false));
    let hit = changed.clone();
    mock::shared().0.add_hook(move |r, s| {
        if r.method == "HEAD" && r.key == name {
            s.objects.insert(marker.clone(), b"changed".to_vec());
            hit.store(true, Relaxed);
        }
        None
    });
    let _result = backup.prune(None, 0).await;
    assert!(changed.load(Relaxed));
    assert!(pack_exists(&backup, true, old)?, "sent under changed line");
    Ok(())
}

#[tokio::test]
async fn marker_change_before_pack_read_stops_unlink() -> Result<()> {
    let mixed = Mixed::new(&[false]).await?;
    let backup = &mixed.backup;
    let root = namespace_dir(backup.disk()?)?;
    let marker = fs::read_dir(root)?
        .filter_map(Result::ok)
        .map(|e| e.path())
        .find(|p| p.is_file())
        .context("marker")?;
    let (result, _) = HOOK
        .scope(
            Box::new(move |point| {
                if point == Point::BeforePackRequest {
                    fs::write(&marker, b"changed")?;
                }
                Ok(())
            }),
            backup.prune(None, 0),
        )
        .await;
    assert!(result.is_err());
    assert!(
        backup.path(mixed.original)?.exists(),
        "unlink under stale fence"
    );
    Ok(())
}

#[tokio::test]
async fn healed_gap_can_outlive_lock() -> Result<()> {
    use crate::engine::prune::r2_testing::{BUCKET, answers};
    let _guard = BUCKET.lock().await;
    answers(|_, _| None);
    let backup = Backup::with_host(&[true], "cloud")?;
    let hash = backup.seed(&[KEPT]).await?;
    fs::write(backup.src.join("kept"), KEPT)?;
    backup.run().await?;
    let db = backup.catalog()?;
    let name = mock::cloud()
        .state()
        .objects
        .keys()
        .find(|k| k.ends_with(&hash.to_string()))
        .context("pack")?
        .clone();
    mock::cloud().state().objects.remove(&name);
    db.record_pack_lost(hash, dest(&db)?.id)?;
    backup
        .db()?
        .execute("INSERT INTO LostChunks SELECT chunk_id,1,1 FROM Chunks", [])?;
    fs::remove_file(backup.src.join("kept"))?;
    backup.run().await?;
    fs::write(backup.src.join("kept"), KEPT)?;
    backup.run().await?;
    backup.run().await?;
    assert!(!db.any_prune_loss()?);
    let held = testing::name(&db, 2)?.to_string();
    let suffix = held.clone();
    answers(move |r, s| s.r2_rule(r, |key| key.ends_with(&suffix)));
    let first = backup.prune(None, 0).await;
    assert!(
        mock::cloud()
            .state()
            .objects
            .keys()
            .any(|k| k.ends_with(&held))
    );
    answers(|_, _| None);
    let second = backup.prune(None, 0).await;
    assert!(
        !mock::cloud()
            .state()
            .objects
            .keys()
            .any(|k| k.ends_with(&held)),
        "healed gap stuck: {:?}",
        second.0
    );
    first.0?;
    second.0
}

#[tokio::test]
async fn removed_counted_disk_keeps_publication_debt() -> Result<()> {
    let backup = Backup::new(&[false, false])?;
    backup.history().await?;
    edit_disk(&backup, true)?;
    let debt = backup.db()?.query_one(
        "SELECT prune_barrier_gen FROM RemovedDestinations",
        [],
        |r| r.get::<_, i64>(0),
    )?;
    assert_eq!(debt, 4, "removed disk lost its barrier");
    Ok(())
}

#[tokio::test]
async fn vanished_survivor_after_read_keeps_retiring_pack() -> Result<()> {
    let mixed = Mixed::new(&[false]).await?;
    let backup = &mixed.backup;
    let gone = backup.path(mixed.survivor)?;
    let (result, _) = changed_while_reading(backup, id_at(backup, 0)?, move || {
        Ok(fs::remove_file(&gone)?)
    })
    .await?;
    assert!(
        backup.path(mixed.original)?.exists(),
        "retiring pack deleted after survivor vanished"
    );
    assert!(result.is_err());
    Ok(())
}

#[tokio::test]
async fn later_writer_during_cleanup_stops_other_disk() -> Result<()> {
    let mut backup = Backup::new(&[false, false])?;
    backup.history().await?;
    let old = backup.cfg.clone();
    backup.cfg = backup.recover_at(0, None).await?;
    fs::write(backup.src.join("changed"), b"four")?;
    backup.run().await?;
    backup.cfg = old;
    let mut later = Vec::new();
    for index in 0..2 {
        let name = head_files(&backup, index)?.pop().context("later head")?;
        let path = namespace_dir(disk_at(&backup, index)?)?.join(name);
        later.push((path.clone(), fs::read(&path)?));
        fs::remove_file(path)?;
    }
    let before = head_files(&backup, 1)?;
    assert_eq!(before.len(), 3);
    let (path, bytes) = later.remove(0);
    let (result, summary) = HOOK
        .scope(
            Box::new(move |p| {
                if p == Point::BeforeCleanup {
                    fs::write(&path, &bytes)?;
                }
                Ok(())
            }),
            backup.prune(None, 0),
        )
        .await;
    assert!(result.is_err(), "{summary:?}");
    assert_eq!(
        head_files(&backup, 1)?,
        before,
        "writer dispute at first disk: {summary:?}"
    );
    Ok(())
}

async fn cut_before_publication(loss: bool, resume: bool) -> Result<()> {
    let backup = Backup::new(&[false])?;
    let original = backup.history_with_mixed_pack().await?;
    let db = backup.catalog()?;
    let disk = dest(&db)?;
    if resume {
        let old = ObjectKey::Format1Head(testing::name(&db, 1)?.into());
        db.record_archival_deletes(disk.id, disk.ident.context("marker")?, &[old], 0)?;
    }
    if loss {
        fs::remove_file(backup.path(original)?)?;
        db.record_pack_lost(original, disk.id)?;
        backup.seed(&[KEPT, DEAD]).await?;
    } else {
        backup.db()?.execute_batch("CREATE TRIGGER stop_publish BEFORE INSERT ON Format1PublicationHeads BEGIN SELECT RAISE(ABORT,'stop at publication'); END;")?;
        fs::write(backup.src.join("changed"), b"four")?;
        let _stopped = backup.run().await;
        backup.db()?.execute_batch("DROP TRIGGER stop_publish")?;
        assert_eq!(db.latest_version()?, Some(4));
    }
    assert_eq!(head_files(&backup, 0)?.len(), 3);
    backup.prune(None, 0).await.0?;
    let pair = testing::witnesses(&db, disk.id)?;
    assert_eq!(pair.len(), 2);
    for head in pair {
        assert!(
            head.generation > 3,
            "stale retained generation {}",
            head.generation
        );
        let cfg = backup.recover_at(0, Some(head.generation)).await?;
        backup
            .assert_version(&cfg, 1, &[("kept", KEPT), ("dead", DEAD)])
            .await?;
        backup.assert_kept(&cfg).await?;
        if !loss {
            backup
                .assert_version(&cfg, 4, &[("kept", KEPT), ("changed", b"four")])
                .await?;
        }
    }
    Ok(())
}

#[tokio::test]
async fn lost_copy_before_publication() -> Result<()> {
    cut_before_publication(true, false).await
}
#[tokio::test]
async fn lost_copy_before_publication_resumed() -> Result<()> {
    cut_before_publication(true, true).await
}
#[tokio::test]
async fn completed_before_publication() -> Result<()> {
    cut_before_publication(false, false).await
}
#[tokio::test]
async fn completed_before_publication_resumed() -> Result<()> {
    cut_before_publication(false, true).await
}
#[tokio::test]
async fn same_length_damage_beside_replacement_needs_covering_heads() -> Result<()> {
    let backup = Backup::new(&[false])?;
    let original = backup.history_with_mixed_pack().await?;
    damage(&backup, false, original, false)?;
    backup.seed(&[KEPT, DEAD]).await?;
    backup.prune_in(None, 0, true).await.0?;
    let db = backup.catalog()?;
    for head in testing::witnesses(&db, dest(&db)?.id)? {
        assert!(
            head.generation > 3,
            "damaged sole location in generation {}",
            head.generation
        );
        let cfg = backup.recover_at(0, Some(head.generation)).await?;
        backup
            .assert_version(&cfg, 1, &[("kept", KEPT), ("dead", DEAD)])
            .await?;
    }
    Ok(())
}

#[tokio::test]
async fn replacement_before_mark_needs_two_covering_heads() -> Result<()> {
    let backup = Backup::new(&[false])?;
    let original = backup.history_with_mixed_pack().await?;
    fs::remove_file(backup.path(original)?)?;
    backup.seed(&[KEPT, DEAD]).await?;
    let db = backup.catalog()?;
    let disk = dest(&db)?;
    let (result, summary) = backup.prune(None, 0).await;
    result.with_context(|| format!("{summary:?}"))?;
    for head in testing::witnesses(&db, disk.id)? {
        assert!(
            head.generation > 3,
            "replacement unknown to generation {}",
            head.generation
        );
        let cfg = backup.recover_at(0, Some(head.generation)).await?;
        backup
            .assert_version(&cfg, 1, &[("kept", KEPT), ("dead", DEAD)])
            .await?;
    }
    Ok(())
}

#[tokio::test]
async fn daily_cleanup_needs_no_extra_publication() -> Result<()> {
    let backup = Backup::new(&[false])?;
    backup.history().await?;
    backup.prune(None, 0).await.0?;
    assert_eq!(backup.catalog()?.catalog_generation()?, 3);
    assert_eq!(head_files(&backup, 0)?.len(), 2);
    Ok(())
}

fn disk_at(backup: &Backup, index: usize) -> Result<&Path> {
    Ok(Path::new(backup.targets.get(index).context("disk")?))
}

fn id_at(backup: &Backup, index: usize) -> Result<i64> {
    Ok(backup
        .catalog()?
        .destinations()?
        .get(index)
        .context("destination")?
        .id)
}

fn has_pack(backup: &Backup, index: usize, pack: PackHash) -> Result<bool> {
    Ok(pack_path(disk_at(backup, index)?, pack)?.is_file())
}

/// Prune, and do `change` once when the survivors at `dest` are read: every
/// destination before it is prepared then, and nothing was sent.
async fn changed_while_reading(
    backup: &Backup,
    dest: i64,
    change: impl Fn() -> Result<()> + Send + Sync + 'static,
) -> Result<(Result<()>, Summary)> {
    let hits = Arc::new(AtomicUsize::new(0));
    let count = hits.clone();
    let (result, summary) = HOOK
        .scope(
            Box::new(move |at| {
                if at == Point::SurvivorRead(dest) && count.fetch_add(1, Relaxed) == 0 {
                    change()?;
                }
                Ok(())
            }),
            backup.prune(None, 0),
        )
        .await;
    assert!(hits.load(Relaxed) > 0, "{result:?} {summary:?}");
    Ok((result, summary.context("summary")?))
}

/// The older of the two retained heads goes away at a disk that is prepared
/// already: the fence before its deletes has to miss it.
#[tokio::test]
async fn a_retained_head_that_disappears_before_the_dispatch_keeps_the_pack() -> Result<()> {
    let backup = Backup::new(&[false, false])?;
    let original = backup.history_with_mixed_pack().await?;
    backup.stopped(None, 2, Point::AfterHeads).await?;
    let catalog = backup.catalog()?;
    let older = testing::witnesses(&catalog, id_at(&backup, 0)?)?
        .pop()
        .context("older head")?;
    let path = namespace_dir(disk_at(&backup, 0)?)?.join(older.name.to_string());
    let bytes = fs::read(&path)?;
    let gone = path.clone();
    let (result, summary) = changed_while_reading(&backup, id_at(&backup, 1)?, move || {
        Ok(fs::remove_file(&gone)?)
    })
    .await?;
    assert!(has_pack(&backup, 0, original)?, "{result:?} {summary:?}");
    assert!(has_pack(&backup, 1, original)?, "{result:?} {summary:?}");
    assert!(
        format!("{summary:?}").contains(&format!(
            "Retained head of generation {} is missing",
            older.name.generation.get()
        )),
        "{summary:?}"
    );
    assert_eq!(exit::status(&result.err().context("prune passed")?), 1);
    fs::write(&path, bytes)?;
    backup.prune(None, 0).await.0?;
    assert!(!has_pack(&backup, 0, original)?);
    backup.each_alone().await
}

/// The first disk deletes its pack. The fence of the second one refuses. The
/// third one counted on the credit of both, and keeps its pack.
#[tokio::test]
async fn a_refused_fence_withdraws_the_credit_from_the_disks_after_it() -> Result<()> {
    let backup = Backup::new(&[false, false, false])?;
    let original = backup.history_with_mixed_pack().await?;
    backup.stopped(None, 2, Point::AfterHeads).await?;
    let odd = namespace_dir(disk_at(&backup, 1)?)?
        .join("heads")
        .join("unreadable");
    let made = odd.clone();
    let (result, summary) = changed_while_reading(&backup, id_at(&backup, 2)?, move || {
        Ok(fs::create_dir(&made)?)
    })
    .await?;
    assert!(has_pack(&backup, 1, original)?, "{summary:?}");
    assert!(has_pack(&backup, 2, original)?, "{summary:?}");
    assert!(!has_pack(&backup, 0, original)?, "{summary:?}");
    assert_eq!(exit::status(&result.err().context("prune passed")?), 1);
    let [first, second, third] = summary.destinations.as_slice() else {
        anyhow::bail!("three summaries: {summary:?}");
    };
    assert!(first.packs > 0 && first.reasons.is_empty(), "{first:?}");
    assert!(
        second.packs == 0 && format!("{second:?}").contains("Cannot judge head directory"),
        "{second:?}"
    );
    assert!(
        third.packs == 0 && format!("{third:?}").contains(&second.label),
        "{third:?}"
    );
    fs::remove_dir(&odd)?;
    backup.prune(None, 0).await.0?;
    for index in [1, 2] {
        assert!(!has_pack(&backup, index, original)?);
    }
    backup.each_alone().await
}

/// The same when the request itself fails at the first disk.
#[tokio::test]
async fn a_failed_dispatch_stops_the_disks_after_it() -> Result<()> {
    let backup = Backup::new(&[false, false])?;
    let original = backup.history_with_mixed_pack().await?;
    backup.stopped(None, 2, Point::AfterHeads).await?;
    let hits = Arc::new(AtomicUsize::new(0));
    let count = hits.clone();
    let (result, summary) = HOOK
        .scope(
            Box::new(move |at| {
                anyhow::ensure!(
                    at != Point::BeforePackRequest || count.fetch_add(1, Relaxed) != 0,
                    "the first request failed"
                );
                Ok(())
            }),
            backup.prune(None, 0),
        )
        .await;
    assert!(result.is_err());
    assert_eq!(hits.load(Relaxed), 1, "{summary:?}");
    for index in [0, 1] {
        assert!(has_pack(&backup, index, original)?, "{index}: {summary:?}");
    }
    backup.prune(None, 0).await.0?;
    backup.each_alone().await
}

/// Take the publication `generation` off the record of the catalog, as if its
/// head came from elsewhere.
fn forget(backup: &Backup, generation: i64) -> Result<()> {
    let db = backup.db()?;
    // The record goes on from the one before it, and can be published.
    db.execute(
        "UPDATE Format1Publications SET parent=
             (SELECT parent FROM Format1Publications WHERE gen=?1)
         WHERE parent=(SELECT image_commitment FROM Format1Publications WHERE gen=?1)",
        [generation],
    )?;
    db.execute(
        "DELETE FROM Format1PublicationHeads WHERE gen=?1",
        [generation],
    )?;
    assert_eq!(
        db.execute(
            "UPDATE Format1Publications SET acknowledged=0 WHERE gen=?1",
            [generation],
        )?,
        1
    );
    Ok(())
}

/// Five heads at each of `disks` disks, where the second one is of no
/// publication on record, and a delete of the first one is in the journal.
async fn with_an_unrecorded_head(disks: usize) -> Result<Backup> {
    let backup = Backup::new(&vec![false; disks])?;
    backup.history_with_mixed_pack().await?;
    for bytes in [b"four".as_slice(), b"fifth"] {
        fs::write(backup.src.join("changed"), bytes)?;
        backup.run().await?;
    }
    forget(&backup, 2)?;
    Ok(backup)
}

/// A head outside the recorded line is found before the delete that a stopped
/// prune left in the journal goes, and before a retention rule is applied.
#[tokio::test]
async fn an_unrecorded_old_head_stops_before_the_first_delete_and_the_rule() -> Result<()> {
    for last in [0, 2] {
        let backup = with_an_unrecorded_head(1).await?;
        let catalog = backup.catalog()?;
        let disk = dest(&catalog)?;
        let ident = disk.ident.context("marker")?;
        let old = ObjectKey::Format1Head(testing::name(&catalog, 1)?.into());
        catalog.record_archival_deletes(disk.id, ident, &[old], 0)?;
        let before = head_files(&backup, 0)?;
        assert_eq!(before.len(), 5);
        let (result, summary) = backup.prune(None, last).await;
        let told = format!("{result:?} {summary:?}");
        let after = head_files(&backup, 0)?;
        assert!(
            before.iter().all(|name| after.contains(name)),
            "last {last}: {after:?} {told}"
        );
        assert!(result.is_err(), "{told}");
        assert!(
            told.contains(&testing::name(&catalog, 2)?.to_string()),
            "{told}"
        );
        let kept: i64 = backup
            .db()?
            .query_row("SELECT count(*) FROM Versions", [], |r| r.get(0))?;
        assert_eq!(kept, 5, "the rule was applied: {told}");
    }
    Ok(())
}

/// The archival objects below `namespace`.
fn archival(namespace: &Path) -> Result<std::collections::BTreeSet<PathBuf>> {
    let mut found = std::collections::BTreeSet::new();
    let mut waiting: Vec<_> = ["heads", "packs", "catalog-manifests", "catalog-pieces"]
        .iter()
        .map(|family| namespace.join(family))
        .collect();
    while let Some(directory) = waiting.pop() {
        for entry in fs::read_dir(directory)? {
            let path = entry?.path();
            if path.is_dir() {
                waiting.push(path);
            } else {
                found.insert(path);
            }
        }
    }
    Ok(found)
}

/// The unrecorded head is away at the start and comes back at any one of the
/// scans, also at the fence right before a delete. Nothing goes after that, in
/// no family: the head, the manifest, the pieces and the packs all wait.
#[tokio::test]
async fn an_unrecorded_head_that_returns_stops_every_later_delete() -> Result<()> {
    let mut families = std::collections::BTreeSet::new();
    for scan in 0.. {
        let backup = with_an_unrecorded_head(1).await?;
        let catalog = backup.catalog()?;
        let namespace = namespace_dir(backup.disk()?)?;
        let odd = testing::name(&catalog, 2)?.to_string();
        let path = namespace.join(&odd);
        let bytes = fs::read(&path)?;
        fs::remove_file(&path)?;
        // The sweep leaves a young object alone.
        for object in archival(&namespace)? {
            fs::File::open(object)?.set_modified(
                std::time::SystemTime::now()
                    - crate::engine::destination::STAGING_IDLE
                    - std::time::Duration::from_secs(60),
            )?;
        }
        let start = archival(&namespace)?;
        let there = Arc::new(std::sync::Mutex::new(None));
        let (hits, kept, base) = (AtomicUsize::new(0), there.clone(), namespace.clone());
        let (result, summary) = HOOK
            .scope(
                Box::new(move |at| {
                    if at == Point::BeforeHeadNames && hits.fetch_add(1, Relaxed) == scan {
                        fs::write(&path, &bytes)?;
                        *kept.lock().map_err(|_| anyhow::anyhow!("poisoned"))? =
                            Some(archival(&base)?);
                    }
                    Ok(())
                }),
                backup.prune(None, 2),
            )
            .await;
        let told = format!("scan {scan}: {result:?} {summary:?}");
        let there = there
            .lock()
            .map_err(|_| anyhow::anyhow!("poisoned"))?
            .take();
        let after = archival(&namespace)?;
        let Some(there) = there else {
            result?;
            break;
        };
        for gone in start.difference(&there) {
            let family = gone.strip_prefix(&namespace)?.iter().next();
            families.insert(family.context("family")?.to_owned());
        }
        let lost: Vec<_> = there.difference(&after).collect();
        assert!(lost.is_empty(), "{lost:?} {told}");
        assert!(result.is_err(), "{told}");
        // The sweep has a check of its own, which gives no name.
        assert!(
            told.contains(&odd) || told.contains("A head outside the checked closures remains"),
            "{told}"
        );
    }
    // Each of them was deleted by then in some of the rounds.
    assert_eq!(families.len(), 4, "{families:?}");
    Ok(())
}

/// The same at any one of the scans, or right before the retention rule is
/// committed: no version expires after that.
#[tokio::test]
async fn an_unrecorded_head_that_returns_before_the_rule_keeps_every_version() -> Result<()> {
    let mut wrong = Vec::new();
    for scan in std::iter::once(None).chain((0..).map(Some)) {
        let backup = with_an_unrecorded_head(1).await?;
        let odd = testing::name(&backup.catalog()?, 2)?.to_string();
        let path = namespace_dir(backup.disk()?)?.join(&odd);
        let bytes = fs::read(&path)?;
        fs::remove_file(&path)?;
        let (hits, step) = (AtomicUsize::new(0), Arc::new(AtomicUsize::new(0)));
        let reached = step.clone();
        let (result, summary) = HOOK
            .scope(
                Box::new(move |at| {
                    let now = match scan {
                        None => at == Point::BeforeMark,
                        Some(scan) => {
                            at == Point::BeforeHeadScan && hits.fetch_add(1, Relaxed) == scan
                        }
                    };
                    match reached.load(Relaxed) {
                        0 if now => {
                            fs::write(&path, &bytes)?;
                            reached.store(1, Relaxed);
                        }
                        0 if at == Point::AfterMark => reached.store(2, Relaxed),
                        _ => {}
                    }
                    Ok(())
                }),
                backup.prune(None, 2),
            )
            .await;
        let told = format!("{scan:?}: {result:?} {summary:?}");
        // The rule was applied before it: the deletes have their own test.
        if step.load(Relaxed) != 1 {
            break;
        }
        let versions: i64 = backup
            .db()?
            .query_row("SELECT count(*) FROM Versions", [], |r| r.get(0))?;
        if versions != 5 || result.is_ok() || !told.contains(&odd) {
            wrong.push((versions, told));
        }
    }
    assert!(wrong.is_empty(), "{}: {wrong:#?}", wrong.len());
    Ok(())
}

/// The first disk deleted its pack in a stopped prune and has nothing left to
/// do. The unrecorded head comes back there before the second one deletes its
/// pack: what is on record of the first disk does not count any more.
#[tokio::test]
async fn an_unrecorded_head_at_a_finished_disk_keeps_the_pack_of_the_next() -> Result<()> {
    let backup = Backup::new(&[false, false])?;
    let original = backup.history_with_mixed_pack().await?;
    for bytes in [b"four".as_slice(), b"fifth"] {
        fs::write(backup.src.join("changed"), bytes)?;
        backup.run().await?;
    }
    forget(&backup, 2)?;
    let odd = testing::name(&backup.catalog()?, 2)?.to_string();
    let path = namespace_dir(disk_at(&backup, 0)?)?.join(&odd);
    let bytes = fs::read(&path)?;
    for index in [0, 1] {
        fs::remove_file(namespace_dir(disk_at(&backup, index)?)?.join(&odd))?;
    }
    let finished = AtomicBool::new(false);
    let (stopped, _) = HOOK
        .scope(
            Box::new(move |at| {
                if at == Point::BeforeBarrierClear {
                    finished.store(true, Relaxed);
                }
                anyhow::ensure!(
                    at != Point::BeforePackRequest || !finished.load(Relaxed),
                    "stopped before the second disk"
                );
                Ok(())
            }),
            backup.prune(None, 2),
        )
        .await;
    assert!(stopped.is_err());
    let catalog = backup.catalog()?;
    for (index, pending) in [(0, false), (1, true)] {
        let at = catalog.destinations()?.into_iter().nth(index);
        let at = at.context("disk")?;
        let ident = at.ident.context("marker")?;
        assert_eq!(catalog.pack_cleanup_pending(at.id, ident)?, pending);
        assert_eq!(has_pack(&backup, index, original)?, pending);
    }
    let back = path.clone();
    let (result, summary) = HOOK
        .scope(
            Box::new(move |at| {
                if at == Point::AfterHeads {
                    fs::write(&back, &bytes)?;
                }
                Ok(())
            }),
            backup.prune(None, 0),
        )
        .await;
    let told = format!("{result:?} {summary:?}");
    assert!(has_pack(&backup, 1, original)?, "{told}");
    assert!(result.is_err() && told.contains(&odd), "{told}");
    fs::remove_file(&path)?;
    backup.prune(None, 0).await.0?;
    assert!(!has_pack(&backup, 1, original)?);
    Ok(())
}

/// After a recovery from the first disk the second one has an old head without
/// a record of its own. A stopped prune deleted it and has another delete left.
/// An unrecorded head of a third generation comes back after the fence: the
/// scan that the absent head needs finds it, and nothing is sent.
#[tokio::test]
async fn an_unrecorded_head_that_returns_during_a_reproof_stops_the_delete() -> Result<()> {
    let mut backup = Backup::new(&[false, false])?;
    backup.history_with_mixed_pack().await?;
    backup.cfg = backup.recover_at(0, None).await?;
    for bytes in [b"four".as_slice(), b"fifth"] {
        fs::write(backup.src.join("changed"), bytes)?;
        backup.run().await?;
    }
    // Only the line tells of the three from before the recovery: the links
    // between them stay.
    let forgotten = "UPDATE Format1Publications SET acknowledged=0 WHERE gen=1";
    assert_eq!(backup.db()?.execute(forgotten, [])?, 1);
    let namespace = namespace_dir(disk_at(&backup, 1)?)?;
    let heads = head_files(&backup, 1)?;
    let [odd, second, ancestor, _, _] = heads.as_slice() else {
        anyhow::bail!("five heads: {heads:?}");
    };
    let bytes = fs::read(namespace.join(odd))?;
    fs::remove_file(namespace.join(odd))?;
    // The first disk is done with its old heads.
    for old in [odd, second, ancestor] {
        fs::remove_file(namespace_dir(disk_at(&backup, 0)?)?.join(old))?;
    }
    let catalog = backup.catalog()?;
    let id = id_at(&backup, 1)?;
    let at = catalog.destinations()?.into_iter().nth(1);
    let ident = at.context("disk")?.ident.context("marker")?;
    assert_eq!(catalog.recorded_prune_head(id, 3)?, None);
    let keys = [second, ancestor]
        .into_iter()
        .map(|name| {
            let name = crate::format1::object_name::HeadName::parse(name)?;
            let wire = fs::read(namespace.join(name.to_string()))?;
            Ok((ObjectKey::Format1Head(name.into()), wire))
        })
        .collect::<Result<Vec<_>>>()?;
    catalog.record_head_deletes(id, ident, &keys, 4)?;
    catalog.start_delete_page(&catalog.delete_intents_name_page(ident, None, 100)?)?;
    fs::remove_file(namespace.join(ancestor))?;

    let back = Arc::new(AtomicUsize::new(0));
    let (count, path) = (back.clone(), namespace.join(odd));
    let (result, summary) = HOOK
        .scope(
            Box::new(move |at| {
                if at == Point::BeforeHeadReproof && count.fetch_add(1, Relaxed) == 0 {
                    fs::write(&path, &bytes)?;
                }
                Ok(())
            }),
            backup.prune(None, 0),
        )
        .await;
    let told = format!("{result:?} {summary:?}");
    assert!(back.load(Relaxed) > 0, "{told}");
    assert!(namespace.join(second).exists(), "{told}");
    assert!(result.is_err() && told.contains(odd), "{told}");
    fs::remove_file(namespace.join(odd))?;
    backup.prune(None, 0).await.0?;
    assert!(!namespace.join(second).exists());
    Ok(())
}

/// Such a head at one disk leaves the other one its old catalogs to clean.
#[tokio::test]
async fn an_unrecorded_old_head_stops_only_its_own_disk() -> Result<()> {
    let backup = with_an_unrecorded_head(2).await?;
    let odd = testing::name(&backup.catalog()?, 2)?.to_string();
    fs::remove_file(namespace_dir(disk_at(&backup, 1)?)?.join(&odd))?;
    let before = head_files(&backup, 0)?;
    let (result, summary) = backup.prune(None, 2).await;
    let told = format!("{result:?} {summary:?}");
    assert!(result.is_err() && told.contains(&odd), "{told}");
    assert_eq!(head_files(&backup, 0)?, before, "{told}");
    assert_eq!(head_files(&backup, 1)?.len(), 2, "{told}");
    Ok(())
}

/// A pack whose loss was accepted comes back only at the disk that the prune
/// refused for such a head. It is not read there, and gets no credit: the loss
/// stays accepted until a command that takes that disk in.
#[tokio::test]
async fn a_refused_disk_gives_no_lost_pack_back() -> Result<()> {
    let backup = Backup::new(&[false, false])?;
    let (pack, bytes) = with_an_accepted_loss(&backup).await?;
    let odd = testing::name(&backup.catalog()?, 2)?.to_string();
    fs::remove_file(namespace_dir(disk_at(&backup, 1)?)?.join(&odd))?;
    fs::write(pack_path(disk_at(&backup, 0)?, pack)?, &bytes)?;

    let (result, summary) = backup.prune(None, 0).await;
    let told = format!("{result:?} {summary:?}");
    assert!(result.is_err() && told.contains(&odd), "{told}");
    assert_eq!(credited(&backup, pack)?, 0, "{told}");
    assert!(backup.catalog()?.any_prune_loss()?, "{told}");
    assert_eq!(head_files(&backup, 1)?.len(), 2, "{told}");

    // A run takes the disk in, as it did before.
    backup.run().await?;
    assert_eq!(credited(&backup, pack)?, 1);
    assert!(!backup.catalog()?.any_prune_loss()?);
    Ok(())
}

/// Six versions at both disks, where the pack of the fourth one is gone and its
/// loss accepted. The second publication is off the record. The pack, and what
/// was in it.
async fn with_an_accepted_loss(backup: &Backup) -> Result<(PackHash, Vec<u8>)> {
    backup.history_with_mixed_pack().await?;
    fs::write(backup.src.join("changed"), b"four")?;
    backup.run().await?;
    let pack = counted_survivor_at(backup, PackHash::from_bytes([0; 32]), 0, b"four")?;
    let lost = fs::read(pack_path(disk_at(backup, 0)?, pack)?)?;
    for index in [0, 1] {
        fs::remove_file(pack_path(disk_at(backup, index)?, pack)?)?;
        backup
            .catalog()?
            .record_pack_lost(pack, id_at(backup, index)?)?;
    }
    backup.db()?.execute(
        "INSERT INTO LostChunks (chunk_id, accepted_at, shown_version)
         SELECT chunk_id, 1,1 FROM PackEntries JOIN Encodings USING (enc_id)
         JOIN Packs USING (pack_id) WHERE hash=?1",
        [pack.as_bytes().as_slice()],
    )?;
    // Both retained catalogs of each disk have the loss on record.
    for bytes in [b"fifth".as_slice(), b"sixth!"] {
        fs::write(backup.src.join("changed"), bytes)?;
        backup.run().await?;
    }
    assert!(backup.catalog()?.any_prune_loss()?);
    forget(backup, 2)?;
    Ok((pack, lost))
}

/// At how many destinations `pack` counts.
fn credited(backup: &Backup, pack: PackHash) -> Result<i64> {
    Ok(backup.db()?.query_row(
        "SELECT count(*) FROM PackCopies JOIN Packs USING (pack_id)
         WHERE hash=?1 AND state IN ('uploaded','verified')",
        [pack.as_bytes().as_slice()],
        |r| r.get(0),
    )?)
}

// Both disks have already published the loss twice. Start from settled
// barriers so neither disk publishes before the fault under test.
fn settled_loss(db: &SqliteCatalog) -> Result<()> {
    for at in db.destinations()? {
        db.clear_pack_barrier(at.id, at.ident.context("marker")?)?;
        assert!(db.prune_barrier_met(at.id)?);
    }
    Ok(())
}

/// The same when the disk is refused only during the cleanup, and the other one
/// asks for a publication after that. The head comes back at each scan in turn,
/// and the pack before the catalogs are swept.
#[tokio::test]
async fn a_disk_set_aside_during_the_cleanup_gives_no_lost_pack_back() -> Result<()> {
    let mut published = 0;
    for scan in 0.. {
        let backup = Backup::new(&[false, false])?;
        let (pack, bytes) = with_an_accepted_loss(&backup).await?;
        let odd = testing::name(&backup.catalog()?, 2)?.to_string();
        let path = namespace_dir(disk_at(&backup, 0)?)?.join(&odd);
        let head = fs::read(&path)?;
        for index in [0, 1] {
            fs::remove_file(namespace_dir(disk_at(&backup, index)?)?.join(&odd))?;
        }
        // The second disk has one retained catalog, and needs another one.
        settled_loss(&backup.catalog()?)?;
        let older = testing::witnesses(&backup.catalog()?, id_at(&backup, 1)?)?
            .pop()
            .context("older head")?;
        assert!(
            backup.db()?.execute(
                "UPDATE Format1PublicationHeads
                 SET state='cancelled', sent=(manifest_hash IS NOT NULL)
                 WHERE dest_id=?1 AND gen<=?2",
                rusqlite::params![id_at(&backup, 1)?, i64::try_from(older.generation)?],
            )? > 1
        );
        let (hits, step) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
        let (scans, reached) = (hits.clone(), step.clone());
        let lost = pack_path(disk_at(&backup, 0)?, pack)?;
        let (result, summary) = HOOK
            .scope(
                Box::new(move |at| {
                    let first = at == Point::BeforeHeadScan && scans.fetch_add(1, Relaxed) == scan;
                    match (at, reached.load(Relaxed)) {
                        (Point::BeforeHeadScan, 0) if first => {
                            fs::write(&path, &head)?;
                            reached.store(1, Relaxed);
                        }
                        (Point::BeforeSweep, 1) => {
                            fs::write(&lost, &bytes)?;
                            reached.store(2, Relaxed);
                        }
                        (Point::BarrierAcknowledged, 2) => reached.store(3, Relaxed),
                        _ => {}
                    }
                    Ok(())
                }),
                backup.prune(None, 0),
            )
            .await;
        let told = format!("scan {scan}: {result:?} {summary:?}");
        let step = step.load(Relaxed);
        if step == 0 {
            result?;
            break;
        }
        published += usize::from(step == 3);
        assert_eq!(credited(&backup, pack)?, 0, "{told}");
        assert!(backup.catalog()?.any_prune_loss()?, "{told}");
        // Nobody sees a head that comes back while the last scan of all reads
        // the other disk.
        if result.is_ok() {
            assert_eq!(hits.load(Relaxed), scan + 1, "{told}");
            assert!(!told.contains(&odd), "{told}");
            continue;
        }
        assert!(told.contains(&odd), "{told}");
    }
    assert!(published > 0);
    Ok(())
}

/// The same when the disk is set aside before the cleanup, for a stopped pack
/// write that cannot be read, and the cleanup begins with a publication for
/// the other one.
#[tokio::test]
async fn a_disk_with_an_unsettled_write_gives_no_lost_pack_back() -> Result<()> {
    use std::os::unix::fs::PermissionsExt as _;

    if rustix::process::geteuid().is_root() {
        eprintln!("skipped: root reads files whatever their permissions");
        return Ok(());
    }
    let backup = Backup::new(&[false, false])?;
    let (pack, bytes) = with_an_accepted_loss(&backup).await?;
    let catalog = backup.catalog()?;
    let odd = testing::name(&catalog, 2)?.to_string();
    for index in [0, 1] {
        fs::remove_file(namespace_dir(disk_at(&backup, index)?)?.join(&odd))?;
    }
    let other = counted_survivor_at(&backup, pack, 0, b"fifth")?;
    backup.db()?.execute(
        "INSERT INTO WriteIntents (pack_id, dest_id, state, attempt)
         SELECT pack_id, ?2, 'intended', 1 FROM Packs WHERE hash=?1",
        rusqlite::params![other.as_bytes().as_slice(), id_at(&backup, 0)?],
    )?;
    let closed = pack_path(disk_at(&backup, 0)?, other)?;
    fs::set_permissions(closed, fs::Permissions::from_mode(0o000))?;
    catalog.advance_prune_barrier(id_at(&backup, 1)?, catalog.catalog_generation()? + 1)?;

    let published = Arc::new(AtomicUsize::new(0));
    let (count, lost) = (published.clone(), pack_path(disk_at(&backup, 0)?, pack)?);
    let (result, summary) = HOOK
        .scope(
            Box::new(move |at| {
                match at {
                    Point::BeforeCleanup => fs::write(&lost, &bytes)?,
                    Point::BarrierAcknowledged => drop(count.fetch_add(1, Relaxed)),
                    _ => {}
                }
                Ok(())
            }),
            backup.prune(None, 0),
        )
        .await;
    let told = format!("{result:?} {summary:?}");
    assert!(published.load(Relaxed) > 0, "{told}");
    assert!(
        result.is_err() && told.contains("stopped pack write"),
        "{told}"
    );
    assert_eq!(credited(&backup, pack)?, 0, "{told}");
    assert!(backup.catalog()?.any_prune_loss()?, "{told}");
    Ok(())
}

/// An absence that cannot be put on disk leaves the intent in the journal.
#[tokio::test]
async fn an_absence_that_cannot_be_synced_keeps_its_intent() -> Result<()> {
    let backup = Backup::new(&[false])?;
    backup.history().await?;
    let catalog = backup.catalog()?;
    let disk = dest(&catalog)?;
    let ident = disk.ident.context("marker")?;
    let pieces = namespace_dir(backup.disk()?)?.join("catalog-pieces");
    // The pieces that are there have random names. One in a free directory.
    let (gone, shard) = (0..1000)
        .map(|n| {
            let gone = BlobDigest::of(format!("unlinked piece {n}").as_bytes());
            let shard = hex::encode(gone.hash).chars().take(2).collect::<String>();
            (gone, pieces.join(shard))
        })
        .find(|(_, shard)| !shard.exists())
        .context("free directory")?;
    // Something else is in the way of the directory that has to be synced.
    fs::write(&shard, b"not a directory")?;
    catalog.record_archival_deletes(disk.id, ident, &[ObjectKey::CatalogPiece(gone)], 0)?;
    let waiting = catalog.delete_intents_name_page(ident, None, 100)?;
    catalog.start_delete_page(&waiting)?;
    let (result, summary) = backup.prune(None, 0).await;
    assert!(result.is_err(), "{summary:?}");
    let pending = catalog.delete_intents_name_page(ident, None, 100)?;
    assert!(
        pending
            .iter()
            .any(|row| row.key == ObjectKey::CatalogPiece(gone)),
        "{summary:?}"
    );
    fs::remove_file(&shard)?;
    backup.prune(None, 0).await.0?;
    assert!(
        catalog
            .delete_intents_name_page(ident, None, 100)?
            .is_empty()
    );
    Ok(())
}

/// The unlink of a stopped prune was done and its directory not synced. The
/// object is absent now, and would be back after a crash: the intent is closed
/// only once the directory is on disk.
#[tokio::test]
async fn an_absent_object_is_synced_before_its_intent_is_closed() -> Result<()> {
    let backup = Backup::new(&[false])?;
    let original = backup.history_with_mixed_pack().await?;
    backup.stopped(None, 2, Point::BeforePackRequest).await?;
    let catalog = backup.catalog()?;
    let disk = dest(&catalog)?;
    let ident = disk.ident.context("marker")?;
    let namespace = namespace_dir(backup.disk()?)?;
    let pack = backup.path(original)?;
    fs::remove_file(&pack)?;

    let digest = |name: &[u8]| BlobDigest::of(name);
    // One with its shard directory and one without, in both families.
    let mut keys = Vec::new();
    let mut parents = vec![pack.parent().context("shard")?.to_path_buf()];
    for (family, key) in [
        (
            "catalog-manifests",
            ObjectKey::CatalogManifest as fn(BlobDigest) -> ObjectKey,
        ),
        ("catalog-pieces", ObjectKey::CatalogPiece),
    ] {
        let here = digest(format!("{family}, unlinked").as_bytes());
        let hex = hex::encode(here.hash);
        let shard = namespace.join(family).join(hex.get(..2).context("shard")?);
        fs::create_dir_all(&shard)?;
        parents.push(shard);
        keys.push(key(here));
    }
    // An old head below the pair is gone already after the first prune.
    let old = testing::name(&catalog, 1)?;
    parents.push(namespace.join(old.directory.to_string()));
    keys.push(ObjectKey::Format1Head(old.into()));
    assert!(!namespace.join(old.to_string()).exists());
    catalog.record_archival_deletes(disk.id, ident, &keys, 0)?;
    let waiting = catalog.delete_intents_name_page(ident, None, 100)?;
    catalog.start_delete_page(&waiting)?;
    let synced = || {
        parents
            .iter()
            .map(|path| directory_syncs(path))
            .collect::<Vec<_>>()
    };
    let before = synced();

    backup.prune(None, 0).await.0?;
    assert!(
        catalog
            .delete_intents_name_page(ident, None, 100)?
            .is_empty()
    );
    for ((path, before), after) in parents.iter().zip(before).zip(synced()) {
        assert!(after > before, "{} was not synced", path.display());
    }
    Ok(())
}

#[tokio::test]
async fn repeated_head_refusal_allows_later_rule() -> Result<()> {
    let backup = Backup::new(&[true])?;
    backup.history().await?;
    let first = backup.remote_object(0, "heads/1")?;
    let denied = first.clone();
    mock::shared().0.add_hook(move |r, _| {
        (r.method == "POST" && String::from_utf8_lossy(&r.body).contains(&denied))
            .then(|| Reply::new(200).body(format!("<DeleteResult><Error><Key>{denied}</Key><Code>AccessDenied</Code></Error></DeleteResult>")).into())
    });
    let _first = backup.prune(None, 0).await;
    let (_, report) = backup.prune(None, 1).await;
    assert_eq!(
        backup.catalog()?.status()?.completed,
        1,
        "pinned refusal blocked rule {report:?}"
    );
    assert!(mock::shared().0.state().objects.contains_key(&first));
    Ok(())
}

#[tokio::test]
async fn disk_denial_stops_the_next_unlink() -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    if rustix::process::geteuid().is_root() {
        return Ok(());
    }
    let mut backup = Backup::new(&[false])?;
    backup.history().await?;
    backup.cfg = backup.recover_at(0, None).await?;
    for n in 4_u8..=6 {
        fs::write(backup.src.join("changed"), [n])?;
        backup.run().await?;
    }
    let ns = namespace_dir(backup.disk()?)?;
    let heads = head_files(&backup, 0)?;
    let [first, _, _, next, _, _] = heads.as_slice() else {
        anyhow::bail!("expected six heads {heads:?}");
    };
    let locked = ns.join(first).parent().context("first term")?.to_owned();
    assert!(!ns.join(next).starts_with(&locked));
    let mode = fs::metadata(&locked)?.permissions();
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o500))?;
    let (result, _) = backup.prune(None, 0).await;
    fs::set_permissions(&locked, mode)?;
    assert!(result.is_err());
    assert!(
        ns.join(next).exists(),
        "unlinked sibling after disk refusal"
    );
    Ok(())
}

#[tokio::test]
async fn five_proved_packs_share_a_physical_request() -> Result<()> {
    let backup = Backup::new(&[true])?;
    let mut names = Vec::new();
    for _ in 0..5 {
        names.push(backup.remote_pack(0, backup.seed(&[DEAD]).await?)?);
    }
    backup.history().await?;
    let posts = Arc::new(AtomicUsize::new(0));
    let sent = posts.clone();
    mock::shared().0.add_hook(move |r, _| {
        if r.method == "POST"
            && names
                .iter()
                .any(|name| String::from_utf8_lossy(&r.body).contains(name))
        {
            sent.fetch_add(1, Relaxed);
        }
        None
    });
    backup.prune(None, 1).await.0?;
    assert_eq!(posts.load(Relaxed), 1, "one request per proved pack");
    Ok(())
}

#[tokio::test]
async fn repeated_http_denial_allows_later_rule() -> Result<()> {
    let backup = Backup::new(&[true])?;
    backup.history().await?;
    let first = backup.remote_object(0, "heads/1")?;
    let denied = first.clone();
    mock::shared().0.add_hook(move |r, _| {
        (r.method == "POST" && String::from_utf8_lossy(&r.body).contains(&denied))
            .then(|| Reply::error(403, "AccessDenied").into())
    });
    let _first = backup.prune(None, 0).await;
    let (result, _) = backup.prune(None, 1).await;
    assert!(result.is_err());
    assert_eq!(
        backup.catalog()?.status()?.completed,
        1,
        "HTTP refusal blocked rule"
    );
    assert!(mock::shared().0.state().objects.contains_key(&first));
    Ok(())
}
