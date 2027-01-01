//! Nothing archival goes at a destination before a listing of this invocation
//! shows a counted copy, at its exact length, of every live chunk of the kept
//! versions there.

use super::*;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Spoiled {
    Gone,
    Short,
}

/// The counted pack at destination `index` that has the newest version of
/// `changed`.
fn newest_pack(backup: &Backup, index: usize) -> Result<PackHash> {
    counted_survivor_at(backup, PackHash::from_bytes([0; 32]), index, b"three")
}

fn spoil(backup: &Backup, remote: bool, index: usize, how: Spoiled) -> Result<Vec<u8>> {
    let pack = newest_pack(backup, index)?;
    if remote {
        let name = backup.remote_pack(index, pack)?;
        let mut state = mock::shared().0.state();
        let bytes = state.objects.remove(&name).context("pack")?;
        if how == Spoiled::Short {
            let short = bytes.get(..bytes.len() - 1).context("short")?.to_vec();
            state.objects.insert(name, short);
        }
        return Ok(bytes);
    }
    let path = pack_path(Path::new(backup.targets.get(index).context("disk")?), pack)?;
    let bytes = fs::read(&path)?;
    fs::remove_file(&path)?;
    if how == Spoiled::Short {
        fs::write(&path, bytes.get(..bytes.len() - 1).context("short")?)?;
    }
    Ok(bytes)
}

fn restore_pack(
    backup: &Backup,
    remote: bool,
    index: usize,
    pack: PackHash,
    bytes: &[u8],
) -> Result<()> {
    if remote {
        let name = backup.remote_pack(index, pack)?;
        mock::shared()
            .0
            .state()
            .objects
            .insert(name, bytes.to_vec());
    } else {
        let disk = Path::new(backup.targets.get(index).context("disk")?);
        fs::write(pack_path(disk, pack)?, bytes)?;
    }
    Ok(())
}

fn heads_at(backup: &Backup, remote: bool, index: usize) -> Result<Vec<String>> {
    if !remote {
        return head_files(backup, index);
    }
    let prefix = backup.remote_object(index, "heads/")?;
    Ok(mock::shared()
        .0
        .state()
        .objects
        .keys()
        .filter(|name| name.starts_with(&prefix))
        .cloned()
        .collect())
}

fn counted(backup: &Backup, index: usize, pack: PackHash) -> Result<bool> {
    let id = backup
        .catalog()?
        .destinations()?
        .get(index)
        .context("destination")?
        .id;
    Ok(backup.db()?.query_row(
        "SELECT EXISTS(SELECT 1 FROM PackCopies JOIN Packs USING(pack_id)
         WHERE hash=?1 AND dest_id=?2 AND state IN ('uploaded','verified'))",
        params![pack.as_bytes().as_slice(), id],
        |r| r.get(0),
    )?)
}

fn tells_the_path(told: &str) {
    assert!(
        told.contains("Version 3:") && told.contains("changed"),
        "{told}"
    );
}

/// Cleaning up old catalogs alone, without a rule and without any pack work.
#[tokio::test]
async fn old_catalogs_stay_until_the_kept_packs_are_listed() -> Result<()> {
    for remote in [false, true] {
        for how in [Spoiled::Gone, Spoiled::Short] {
            for deep in [false, true] {
                let case = format!("remote {remote}, {how:?}, deep {deep}");
                let backup = Backup::new(&[remote])?;
                backup.history().await?;
                let admin = remote.then(|| backup.admin()).transpose()?;
                let pack = newest_pack(&backup, 0)?;
                let bytes = spoil(&backup, remote, 0, how)?;
                let before = heads_at(&backup, remote, 0)?;
                assert_eq!(before.len(), 3, "{case}");

                let (result, summary) = backup.prune_in(admin.as_deref(), 0, deep).await;
                let told = format!("{result:?} {summary:?}");
                assert_eq!(heads_at(&backup, remote, 0)?, before, "{case}: {told}");
                assert!(result.is_err(), "{case}: {told}");
                tells_the_path(&told);
                // Only what is surely gone goes off record.
                assert_eq!(
                    counted(&backup, 0, pack)?,
                    how == Spoiled::Short,
                    "{case}: {told}"
                );

                restore_pack(&backup, remote, 0, pack, &bytes)?;
                backup.repair().await?;
                backup.prune_in(admin.as_deref(), 0, deep).await.0?;
                assert_eq!(heads_at(&backup, remote, 0)?.len(), 2, "{case}");
                backup.assert_kept(&backup.cfg).await?;
            }
        }
    }
    Ok(())
}

/// A retirement of a stopped prune, finished with the sizes alone: a kept
/// pack that the retiring one has no chunk of is missing or short.
#[tokio::test]
async fn a_resumed_pack_delete_asks_for_every_kept_pack() -> Result<()> {
    for remote in [false, true] {
        for how in [Spoiled::Gone, Spoiled::Short] {
            let case = format!("remote {remote}, {how:?}");
            let backup = Backup::new(&[remote])?;
            let original = backup.history_with_mixed_pack().await?;
            let admin = remote.then(|| backup.admin()).transpose()?;
            backup
                .stopped(admin.as_deref(), 2, Point::AfterMark)
                .await?;
            let pack = newest_pack(&backup, 0)?;
            let bytes = spoil(&backup, remote, 0, how)?;
            let before = heads_at(&backup, remote, 0)?;

            let (result, summary) = backup.prune(admin.as_deref(), 0).await;
            let told = format!("{result:?} {summary:?}");
            assert!(pack_exists(&backup, remote, original)?, "{case}: {told}");
            assert!(result.is_err(), "{case}: {told}");
            let after = heads_at(&backup, remote, 0)?;
            assert!(
                before.iter().all(|name| after.contains(name)),
                "{case}: {told}"
            );
            tells_the_path(&told);
            assert_eq!(counted(&backup, 0, pack)?, how == Spoiled::Short, "{case}");

            restore_pack(&backup, remote, 0, pack, &bytes)?;
            backup.repair().await?;
            backup.prune(admin.as_deref(), 0).await.0?;
            assert!(!pack_exists(&backup, remote, original)?, "{case}");
            backup.assert_kept(&backup.cfg).await?;
        }
    }
    Ok(())
}

/// Deletes of a stopped prune in every family of the catalog objects: sent
/// already, so the next prune would send them again.
#[tokio::test]
async fn resumed_catalog_deletes_ask_for_every_kept_pack() -> Result<()> {
    for remote in [false, true] {
        for deep in [false, true] {
            let case = format!("remote {remote}, deep {deep}");
            let backup = Backup::new(&[remote])?;
            backup.history().await?;
            let admin = remote.then(|| backup.admin()).transpose()?;
            let catalog = backup.catalog()?;
            let at = dest(&catalog)?;
            let ident = at.ident.context("marker")?;
            let keys = [
                ObjectKey::Format1Head(testing::name(&catalog, 1)?.into()),
                ObjectKey::CatalogManifest(BlobDigest::of(b"old manifest")),
                ObjectKey::CatalogPiece(BlobDigest::of(b"old piece")),
            ];
            let loose = |family: &str, body: &[u8]| {
                let hex = hex::encode(BlobDigest::of(body).hash);
                let shard = hex.get(..2).context("shard")?;
                Ok::<_, anyhow::Error>(format!("{family}/{shard}/{hex}"))
            };
            let names = [
                testing::name(&catalog, 1)?.to_string(),
                loose("catalog-manifests", b"old manifest")?,
                loose("catalog-pieces", b"old piece")?,
            ];
            let bodies = [None, Some(b"old manifest".as_slice()), Some(b"old piece")];
            for (name, body) in names.iter().zip(bodies) {
                let Some(body) = body else { continue };
                if remote {
                    let name = backup.remote_object(0, name)?;
                    mock::shared().0.state().objects.insert(name, body.to_vec());
                } else {
                    let path = namespace_dir(backup.disk()?)?.join(name);
                    fs::create_dir_all(path.parent().context("shard")?)?;
                    fs::write(&path, body)?;
                    // The sweep leaves a young object alone.
                    fs::File::open(&path)?.set_modified(
                        std::time::SystemTime::now()
                            - crate::engine::destination::STAGING_IDLE
                            - std::time::Duration::from_secs(60),
                    )?;
                }
            }
            let there = || {
                names
                    .iter()
                    .map(|name| {
                        Ok(if remote {
                            let name = backup.remote_object(0, name)?;
                            mock::shared().0.state().objects.contains_key(&name)
                        } else {
                            namespace_dir(backup.disk()?)?.join(name).exists()
                        })
                    })
                    .collect::<Result<Vec<_>>>()
            };
            catalog.record_archival_deletes(at.id, ident, &keys, 0)?;
            catalog.start_delete_page(&catalog.delete_intents_name_page(ident, None, 100)?)?;
            let pack = newest_pack(&backup, 0)?;
            let bytes = spoil(&backup, remote, 0, Spoiled::Gone)?;
            assert_eq!(there()?, [true; 3], "{case}");

            let (result, summary) = backup.prune_in(admin.as_deref(), 0, deep).await;
            let told = format!("{result:?} {summary:?}");
            assert_eq!(there()?, [true; 3], "{case}: {told}");
            assert!(result.is_err(), "{case}: {told}");
            tells_the_path(&told);

            restore_pack(&backup, remote, 0, pack, &bytes)?;
            backup.repair().await?;
            backup.prune_in(admin.as_deref(), 0, deep).await.0?;
            assert_eq!(there()?, [false; 3], "{case}");
        }
    }
    Ok(())
}

/// A missing pack at one disk keeps every pack at both, and only the old
/// catalogs of its own disk. Runs go on at both.
#[tokio::test]
async fn a_missing_pack_at_one_disk_keeps_the_packs_of_both() -> Result<()> {
    for at in [0, 1] {
        let backup = Backup::new(&[false, false])?;
        let original = backup.history_with_mixed_pack().await?;
        backup.stopped(None, 2, Point::AfterMark).await?;
        spoil(&backup, false, at, Spoiled::Gone)?;
        let before = head_files(&backup, at)?;
        let (result, summary) = backup.prune(None, 0).await;
        let told = format!("{result:?} {summary:?}");
        assert!(result.is_err(), "{told}");
        for target in &backup.targets {
            assert!(
                pack_path(Path::new(target), original)?.is_file(),
                "{at}: {told}"
            );
        }
        let after = head_files(&backup, at)?;
        assert!(before.iter().all(|name| after.contains(name)), "{told}");
        assert_eq!(head_files(&backup, 1 - at)?.len(), 2, "{told}");
        tells_the_path(&told);
        let heads = [0, 1].map(|index| head_files(&backup, index).map(|all| all.len()));
        fs::write(backup.src.join("changed"), b"four")?;
        backup.run().await?;
        for (index, before) in heads.into_iter().enumerate() {
            assert!(head_files(&backup, index)?.len() > before?);
        }
    }
    Ok(())
}

/// Counts the listings of the packs at the S3 destination `index`, and refuses
/// them while `refuse` is set.
fn pack_lists(backup: &Backup, index: usize, refuse: &Arc<AtomicBool>) -> Result<Arc<AtomicUsize>> {
    let prefix = backup.remote_object(index, "packs/")?;
    let count = Arc::new(AtomicUsize::new(0));
    let (lists, refuse) = (count.clone(), refuse.clone());
    mock::shared().0.add_hook(move |req, _| {
        if req.query.get("prefix") != Some(&prefix) {
            return None;
        }
        lists.fetch_add(1, Relaxed);
        refuse
            .load(Relaxed)
            .then(|| Reply::error(403, "AccessDenied").into())
    });
    Ok(count)
}

/// A listing that fails proves nothing: everything stays, on record too.
#[tokio::test]
async fn a_failed_listing_keeps_everything_and_takes_nothing_off_record() -> Result<()> {
    for retiring in [false, true] {
        let backup = Backup::new(&[true])?;
        let original = backup.history_with_mixed_pack().await?;
        let admin = backup.admin()?;
        if retiring {
            backup.stopped(Some(&admin), 2, Point::AfterMark).await?;
        }
        let pack = newest_pack(&backup, 0)?;
        spoil(&backup, true, 0, Spoiled::Gone)?;
        let before = heads_at(&backup, true, 0)?;
        let refuse = Arc::new(AtomicBool::new(true));
        let lists = pack_lists(&backup, 0, &refuse)?;
        let (result, summary) = backup.prune(Some(&admin), 0).await;
        let told = format!("{result:?} {summary:?}");
        assert!(result.is_err(), "{told}");
        assert!(lists.load(Relaxed) > 0, "{told}");
        let after = heads_at(&backup, true, 0)?;
        assert!(before.iter().all(|name| after.contains(name)), "{told}");
        assert!(pack_exists(&backup, true, original)?);
        assert!(counted(&backup, 0, pack)?, "{told}");
    }
    Ok(())
}

/// A founder recovered from the first disk, and ran once at both. The second
/// one has an old head outside the retained pair, which is half yet: its
/// cleanup asks for another publication, and runs again after it. A counted
/// pack is lost between the two. The listing of the first time is not taken
/// for the second.
#[tokio::test]
async fn a_repeated_cleanup_lists_the_packs_again() -> Result<()> {
    for deep in [false, true] {
        for point in [Point::BeforeSweep, Point::AfterHeads] {
            let case = format!("deep {deep}, {point:?}");
            let mut backup = Backup::new(&[false, false])?;
            fs::write(backup.src.join("kept"), KEPT)?;
            fs::write(backup.src.join("changed"), b"three")?;
            backup.run().await?;
            backup.cfg = Box::pin(backup.recover_at(0, None)).await?;
            fs::write(backup.src.join("other"), b"more")?;
            backup.run().await?;
            let before = head_files(&backup, 1)?;
            let pack = newest_pack(&backup, 1)?;
            let path = pack_path(Path::new(backup.targets.get(1).context("disk")?), pack)?;
            let bytes = fs::read(&path)?;
            let (hits, gone) = (Arc::new(AtomicUsize::new(0)), path.clone());
            let count = hits.clone();
            let (result, summary) = HOOK
                .scope(
                    Box::new(move |at| {
                        if at == point && count.fetch_add(1, Relaxed) == 0 {
                            fs::remove_file(&gone)?;
                        }
                        Ok(())
                    }),
                    backup.prune_in(None, 0, deep),
                )
                .await;
            let told = format!("{result:?} {summary:?}");
            assert!(hits.load(Relaxed) > 1, "{case}: not repeated: {told}");
            let after = head_files(&backup, 1)?;
            assert!(
                before.iter().all(|name| after.contains(name)),
                "{case}: {before:?} {after:?} {told}"
            );
            assert!(result.is_err(), "{case}: {told}");
            assert!(!counted(&backup, 1, pack)?, "{case}: {told}");

            fs::write(&path, bytes)?;
            backup.repair().await?;
            backup.prune_in(None, 0, deep).await.0?;
            assert_eq!(head_files(&backup, 1)?.len(), 2, "{case}");
        }
    }
    Ok(())
}

/// The proof adds no listing where this invocation made one, and one
/// otherwise. It never reads a pack.
#[tokio::test]
async fn one_listing_serves_the_whole_invocation() -> Result<()> {
    for (last, stop, deep, lists_before) in [
        // No rule: nothing else lists the packs.
        (0, false, false, 1),
        // A rule: the sizes the mark was checked against.
        (2, false, false, 1),
        // A stopped mark, finished with the sizes alone.
        (0, true, false, 1),
    ] {
        let backup = Backup::new(&[true])?;
        backup.history_with_mixed_pack().await?;
        let admin = backup.admin()?;
        if stop {
            backup.stopped(Some(&admin), 2, Point::AfterMark).await?;
        }
        let reads = survivor_gets(&backup, 0, newest_pack(&backup, 0)?)?;
        let lists = pack_lists(&backup, 0, &Arc::new(AtomicBool::new(false)))?;
        backup.prune_in(Some(&admin), last, deep).await.0?;
        assert_eq!(
            lists.load(Relaxed),
            lists_before,
            "last {last}, stopped {stop}"
        );
        assert_eq!(reads.load(Relaxed), 0);
    }
    Ok(())
}
