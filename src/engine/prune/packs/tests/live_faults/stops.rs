//! What has to hold at the moment of a delete, not only when it was prepared.

use super::*;
use crate::storage::local::directory_syncs;

mod exclusions;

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
    let requests = AtomicUsize::new(0);
    let (stopped, _) = HOOK
        .scope(
            Box::new(move |at| {
                anyhow::ensure!(
                    at != Point::BeforePackRequest || requests.fetch_add(1, Relaxed) == 0,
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
