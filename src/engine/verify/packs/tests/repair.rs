use super::*;
use crate::{
    db::sqlite::WriteIntent,
    engine::pack::PackBuilder,
    storage::{
        Namespace, Store,
        s3::mock::{self, Reply},
        spool::Scratch,
        store_pack,
    },
    utils::{chunk::ChunkHash, hash::blake3_keyed_bytes},
};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

const CONTENT: &[u8] = b"old bytes";

impl Backup {
    async fn repair(&self, depth: Depth) -> Result<VerifyReport> {
        verify_to(
            self.root(),
            "t",
            Some(CatalogLock::try_acquire(self.root(), "t")?),
            Some(wkey::cached_keys(self.root(), "t")?),
            depth,
            None,
        )
        .await
    }

    fn ids(&self) -> Result<Vec<i64>> {
        Ok(self
            .catalog()?
            .destinations()?
            .into_iter()
            .map(|dest| dest.id)
            .collect())
    }

    fn store(&self, index: usize) -> Result<LocalStore> {
        Ok(LocalStore::new(namespace_dir(
            self.dests.get(index).context("missing disk")?,
        )?))
    }

    fn pack_path(&self, index: usize, hash: PackHash) -> Result<PathBuf> {
        let namespace = namespace_dir(self.dests.get(index).context("missing disk")?)?;
        let hex = hash.to_hex();
        Ok(namespace
            .join("packs")
            .join(hex.get(..2).context("missing shard")?)
            .join(hex))
    }

    fn copies(&self, at: i64) -> Result<Vec<PackHash>> {
        Ok(self
            .catalog()?
            .packs_page(at, i64::MIN, 32)?
            .into_iter()
            .map(|pack| pack.hash)
            .collect())
    }

    fn encodings(&self) -> Result<Vec<(PackHash, i64)>> {
        let keys = wkey::cached_keys(self.root(), "t")?;
        let hash = ChunkHash::of(CONTENT, &keys.naming_key);
        Ok(self
            .catalog()?
            .encoding_sources(hash, (0, 0))?
            .into_iter()
            .map(|source| (source.pack, source.key_id))
            .collect())
    }

    fn propose(&self, at: &[i64]) -> Result<(Spooled, Vec<WriteIntent>)> {
        let keys = wkey::cached_keys(self.root(), "t")?;
        let mut builder = PackBuilder::new(&Scratch::new(self.root()))?;
        builder.push(CONTENT, &keys.naming_key)?;
        let catalog = self.catalog()?;
        let (pack, proposal) = builder.finish(&catalog.public_key()?)?;
        let intents = catalog.propose_pack(&proposal, at)?;
        Ok((pack, intents))
    }

    async fn lose_local_copies(&self) -> Result<PackHash> {
        let (hash, _) = self.pack().await?;
        for index in 0..self.dests.len() {
            fs::remove_file(self.pack_path(index, hash)?)?;
        }
        Ok(hash)
    }

    fn seals(&self, version: i64) -> Result<Vec<(bool, bool)>> {
        Ok(self
            .catalog()?
            .version_seals(version)?
            .into_iter()
            .map(|seal| (seal.held_at.is_some(), seal.sealed))
            .collect())
    }

    async fn assert_restore(&self, version: i64, expected: &[u8]) -> Result<()> {
        let file = self.source.join("a");
        let selection = select(self.root(), "t", Some(file.as_os_str()), Some(version))?
            .context("no file to restore")?;
        let output = TempRoot::new()?;
        let report = restore(
            selection,
            &self.mnemonic,
            &RestoreOptions {
                temp_dir: None,
                into: output.path().to_path_buf(),
                overwrite: false,
                wider_modes: false,
            },
        )
        .await?;
        assert!(report.is_complete());
        assert_eq!(
            fs::read(output.path().join(file.strip_prefix("/")?))?,
            expected
        );
        Ok(())
    }

    fn assert_conflict(&self, report: &VerifyReport, dest: i64) -> Result<()> {
        let label = self
            .catalog()?
            .destinations()?
            .into_iter()
            .find(|row| row.id == dest)
            .context("missing destination")?
            .label();
        assert!(
            report
                .troubles
                .iter()
                .any(|trouble| { trouble.contains(&label) && trouble.contains("left as it is") }),
            "{:?}",
            report.troubles
        );
        Ok(())
    }

    async fn assert_clean(&self) -> Result<()> {
        let report = self.verify(Depth::Bytes).await?;
        assert_eq!(report.missing, 0);
        assert_eq!(report.pack_copies.missing, 0);
        assert!(report.troubles.is_empty(), "{:?}", report.troubles);
        assert!(
            report.lost_catalogs.is_empty(),
            "{:?}",
            report.lost_catalogs
        );
        Ok(())
    }
}

#[tokio::test]
async fn a_write_stopped_after_its_put_is_taken_by_the_next_command() -> Result<()> {
    for by_run in [false, true] {
        let backup = Backup::new()?;
        let version = backup.run().await?.version;
        backup.lose_local_copies().await?;
        fs::remove_file(backup.source.join("a"))?;
        if by_run {
            // A run only reconciles writes. Record the original copies lost
            // first, so the stopped write is the only pack that can restore.
            assert_eq!(backup.repair(Depth::Bytes).await?.missing, 2);
        }
        let ids = backup.ids()?;
        let (pack, intents) = backup.propose(&ids)?;
        for index in 0..ids.len() {
            store_pack(&backup.store(index)?, &pack).await?;
        }
        let expected = intents.first().context("missing intent")?.hash;
        let encodings = backup.encodings()?;
        if by_run {
            let result = backup.run().await?;
            assert_eq!(result.stored_packs, 0);
            assert!(
                result
                    .destinations
                    .iter()
                    .all(|dest| dest.held && dest.sealed)
            );
        } else {
            let report = backup.repair(Depth::Bytes).await?;
            assert!(report.troubles.is_empty());
            assert_eq!(report.repaired_by_copy + report.repaired_by_reseal, 0);
            assert_eq!(backup.seals(version)?, vec![(true, true); 2]);
        }
        assert_eq!(backup.catalog()?.write_intents(&ids)?, []);
        for id in ids {
            assert_eq!(backup.copies(id)?, vec![expected]);
        }
        assert_eq!(
            backup.encodings()?,
            encodings
                .into_iter()
                .filter(|(pack, _)| *pack == expected)
                .collect::<Vec<_>>()
        );
        backup.assert_restore(version, CONTENT).await?;
        backup.assert_clean().await?;
    }
    Ok(())
}

#[tokio::test]
async fn a_write_stopped_before_its_put_is_given_up() -> Result<()> {
    let backup = Backup::new()?;
    let version = backup.run().await?.version;
    backup.lose_local_copies().await?;
    let ids = backup.ids()?;
    let (_, intents) = backup.propose(&ids)?;
    let abandoned = intents.first().context("missing intent")?.hash;
    fs::remove_file(backup.source.join("a"))?;

    let report = backup.repair(Depth::Bytes).await?;
    assert_eq!(report.missing, 2);
    assert_eq!(backup.catalog()?.write_intents(&ids)?, []);
    assert_eq!(backup.encodings()?, []);
    assert_eq!(backup.seals(version)?, vec![(false, false); 2]);

    fs::write(backup.source.join("a"), CONTENT)?;
    let report = backup.repair(Depth::Bytes).await?;
    assert_eq!(report.repaired_by_reseal, 2);
    assert!(
        backup
            .encodings()?
            .iter()
            .all(|(hash, _)| *hash != abandoned)
    );
    assert_eq!(backup.seals(version)?, vec![(true, true); 2]);
    backup.assert_clean().await
}

#[tokio::test]
async fn another_object_where_a_write_was_intended_is_left_as_it_is() -> Result<()> {
    for same_size in [false, true] {
        let backup = Backup::new()?;
        let version = backup.run().await?.version;
        backup.lose_local_copies().await?;
        let ids = backup.ids()?;
        let first = *ids.first().context("missing destination")?;
        let (spool, intents) = backup.propose(&[first])?;
        let hash = intents.first().context("missing intent")?.hash;
        let path = backup.pack_path(0, hash)?;
        fs::create_dir_all(path.parent().context("missing shard")?)?;
        let foreign = if same_size {
            vec![0xff; usize::try_from(spool.digest().len)?]
        } else {
            b"foreign".to_vec()
        };
        fs::write(&path, &foreign)?;

        let report = backup.repair(Depth::Size).await?;
        assert_eq!(fs::read(&path)?, foreign);
        backup.assert_conflict(&report, first)?;
        let catalog = backup.catalog()?;
        assert!(matches!(catalog.write_intents(&ids)?.as_slice(), [intent] if intent.conflict));
        // The conflict does not block a fresh encoding at the same destination.
        assert_eq!(backup.seals(version)?, vec![(true, true); 2]);

        backup.assert_conflict(&backup.repair(Depth::Size).await?, first)?;
        assert_eq!(fs::read(&path)?, foreign);
        fs::remove_file(path)?;
        let report = backup.repair(Depth::Bytes).await?;
        assert!(report.troubles.is_empty());
        assert_eq!(catalog.write_intents(&ids)?, []);
        backup.assert_clean().await?;
    }
    Ok(())
}

#[tokio::test]
async fn a_pack_lost_for_good_takes_the_seal_off_its_versions() -> Result<()> {
    let backup = Backup::new()?;
    let first = backup.run().await?.version;
    let (lost, _) = backup.pack().await?;
    let unchanged = backup.run().await?.version;
    fs::write(backup.source.join("a"), b"new bytes")?;
    let changed = backup.run().await?.version;
    for index in 0..2 {
        fs::remove_file(backup.pack_path(index, lost)?)?;
    }

    let report = backup.repair(Depth::Bytes).await?;
    assert_eq!(report.missing, 2);
    assert_eq!(backup.catalog()?.losses()?, 2);
    assert_eq!(backup.seals(first)?, vec![(false, false); 2]);
    assert_eq!(backup.seals(unchanged)?, vec![(false, false); 2]);
    assert_eq!(backup.seals(changed)?, vec![(true, true); 2]);
    backup.assert_restore(changed, b"new bytes").await?;
    let keys = wkey::cached_keys(backup.root(), "t")?;
    assert_eq!(
        report.unrecoverable,
        vec![blake3_keyed_bytes(CONTENT, &keys.naming_key).to_hex()]
    );

    fs::write(backup.source.join("a"), CONTENT)?;
    let returned = backup.run().await?;
    assert_eq!(returned.stored_packs, 1);
    assert_eq!(backup.seals(returned.version)?, vec![(true, true); 2]);
    backup.assert_restore(first, CONTENT).await?;
    backup.assert_restore(unchanged, CONTENT).await?;
    backup.assert_clean().await
}

#[tokio::test]
async fn each_copy_is_on_record_before_the_next_is_written() -> Result<()> {
    let backup = Backup::new()?;
    let version = backup.run().await?.version;
    backup.lose_local_copies().await?;
    let ids = backup.ids()?;
    let [first, second] = ids.as_slice() else {
        anyhow::bail!("expected two destinations");
    };
    let (first, second) = (*first, *second);
    let catalog = backup.catalog()?;
    let checked = Arc::new(AtomicBool::new(false));
    let saw_second = checked.clone();
    let hooks = Hooks {
        before_write: Some(Arc::new(move |dest, hash| {
            if dest == second {
                assert_eq!(
                    catalog
                        .packs_page(first, i64::MIN, 2)?
                        .first()
                        .context("missing first copy")?
                        .hash,
                    hash
                );
                assert_eq!(catalog.packs_page(second, i64::MIN, 2)?.len(), 0);
                saw_second.store(true, Ordering::Relaxed);
            }
            Ok(())
        })),
        ..Hooks::default()
    };

    let report = HOOKS.scope(hooks, backup.repair(Depth::Bytes)).await?;
    assert!(checked.load(Ordering::Relaxed));
    assert_eq!(report.repaired_by_reseal, 2);
    assert_eq!(backup.seals(version)?, vec![(true, true); 2]);
    backup.assert_clean().await
}

#[tokio::test]
async fn a_damaged_pack_is_repaired_from_an_alternative_pack_at_a_holder() -> Result<()> {
    let backup = Backup::new()?;
    let version = backup.run().await?.version;
    let (damaged, path) = backup.pack().await?;
    let ids = backup.ids()?;
    let holder = *ids.last().context("missing holder")?;
    let (alternative, intents) = backup.propose(&[holder])?;
    let intent = intents.first().context("missing intent")?;
    store_pack(&backup.store(1)?, &alternative).await?;
    backup
        .catalog()?
        .record_pack_copy(intent.hash, holder, intent.attempt)?;
    fs::write(&path, b"damaged but stays in place")?;
    fs::remove_file(backup.source.join("a"))?;

    let report = backup.repair(Depth::Size).await?;
    assert_eq!(
        (report.damaged, report.repaired_by_copy, report.missing),
        (1, 1, 0)
    );
    backup.assert_conflict(&report, *ids.first().context("missing destination")?)?;
    assert_ne!(damaged, intent.hash);
    assert_eq!(fs::read(&path)?, b"damaged but stays in place");
    let first = *ids.first().context("missing destination")?;
    assert!(matches!(backup.copies(first)?.as_slice(), [copy] if *copy != damaged));
    assert_eq!(backup.seals(version)?, vec![(true, true); 2]);
    // Restore must use the repaired destination.
    fs::rename(
        backup.dests.last().context("missing holder")?,
        backup.root().join("away"),
    )?;
    backup.assert_restore(version, CONTENT).await?;
    fs::rename(
        backup.root().join("away"),
        backup.dests.last().context("missing holder")?,
    )?;
    backup.assert_clean().await
}

#[tokio::test]
async fn a_gone_pack_with_no_holder_is_resealed_and_published() -> Result<()> {
    let backup = Backup::new()?;
    let version = backup.run().await?.version;
    let old = backup.encodings()?;
    let unchanged = backup.run().await?.version;
    backup.lose_local_copies().await?;
    let catalog = backup.catalog()?;
    let before = catalog.credited_publications()?;
    assert_eq!(before.len(), 2);
    for (index, credit) in before.iter().enumerate() {
        let head = backup.store(index)?.highest(Numbered::Heads).await?;
        assert_eq!(
            head.map(crate::storage::Generation::get),
            Some(credit.generation)
        );
    }

    let report = backup.repair(Depth::Bytes).await?;
    assert_eq!((report.repaired_by_reseal, report.missing), (2, 0));
    let new = backup.encodings()?;
    assert_eq!(new.len(), 1);
    assert!(new.iter().all(|(pack, key)| {
        old.iter()
            .all(|(old_pack, old_key)| pack != old_pack && key != old_key)
    }));
    assert_eq!(backup.seals(version)?, vec![(true, true); 2]);
    assert_eq!(backup.seals(unchanged)?, vec![(true, true); 2]);
    let after = catalog.credited_publications()?;
    assert_eq!(after.len(), before.len());
    for (index, (old, new)) in before.iter().zip(&after).enumerate() {
        assert_eq!(new.dest_id, old.dest_id);
        assert!(new.generation > old.generation);
        let head = backup.store(index)?.highest(Numbered::Heads).await?;
        assert_eq!(
            head.map(crate::storage::Generation::get),
            Some(new.generation)
        );
    }
    backup.assert_restore(version, CONTENT).await?;
    backup.assert_clean().await
}

#[tokio::test]
async fn a_chunk_with_no_source_leaves_the_destination_incomplete() -> Result<()> {
    let backup = Backup::new()?;
    let version = backup.run().await?.version;
    backup.lose_local_copies().await?;
    fs::remove_file(backup.source.join("a"))?;

    let report = backup.repair(Depth::Bytes).await?;
    assert_eq!(
        (
            report.missing,
            report.repaired_by_copy,
            report.repaired_by_reseal
        ),
        (2, 0, 0)
    );
    let keys = wkey::cached_keys(backup.root(), "t")?;
    assert_eq!(
        report.unrecoverable,
        vec![blake3_keyed_bytes(CONTENT, &keys.naming_key).to_hex()]
    );
    let log = fs::read_to_string(backup.root().join("t-repair-skipped_files.log"))?;
    assert!(log.contains(&escaped_path(&backup.source.join("a"))));
    assert_eq!(backup.seals(version)?, vec![(false, false); 2]);
    Ok(())
}

#[tokio::test]
async fn a_reseal_whose_writes_all_fail_leaves_no_copy_or_holding() -> Result<()> {
    let prefix = format!("pack-reseal-refused-{:016x}/", rand::random::<u64>());
    let target = format!("s3://mock/bucket/{}", prefix.trim_end_matches('/'));
    let backup = Backup::with_destinations(0, Some(&target))?;
    let version = backup.run().await?.version;
    assert_eq!(backup.seals(version)?, vec![(true, true)]);
    let (dest, store) = remote_destination(&backup)?;
    assert_eq!(backup.copies(dest)?.len(), 1);
    let (mock, _) = mock::shared();
    mock.state()
        .objects
        .retain(|key, _| !(key.starts_with(&prefix) && key.contains("/packs/")));
    assert_eq!(store.list_packs().await?, []);
    let writes = Arc::new(AtomicUsize::new(0));
    let refused = writes.clone();
    mock.add_hook(move |request, _| {
        if request.method == "PUT"
            && request.key.starts_with(&prefix)
            && request.key.contains("/packs/")
        {
            refused.fetch_add(1, Ordering::Relaxed);
            return Some(Reply::error(403, "AccessDenied").into());
        }
        None
    });

    let report = backup.repair(Depth::Bytes).await?;
    assert!(writes.load(Ordering::Relaxed) > 0);
    assert!(
        report
            .troubles
            .iter()
            .any(|why| { why.contains(&target) && why.contains("cannot store pack") }),
        "{:?}",
        report.troubles
    );
    assert_eq!((report.repaired_by_copy, report.repaired_by_reseal), (0, 0));
    assert_eq!(store.list_packs().await?, []);
    assert_eq!(backup.copies(dest)?, []);
    assert_eq!(backup.catalog()?.missing_chunks_page(dest, 0, 2)?.len(), 1);
    assert_eq!(backup.seals(version)?, vec![(false, false)]);
    Ok(())
}

fn remote_backup() -> Result<(Backup, String)> {
    let prefix = format!("pack-repair-{:016x}", rand::random::<u64>());
    let target = format!("s3://mock/bucket/{prefix}");
    Ok((Backup::with_remote(Some(&target))?, prefix))
}

fn remote_destination(backup: &Backup) -> Result<(i64, Store)> {
    let catalog = backup.catalog()?;
    let destination = catalog
        .destinations()?
        .into_iter()
        .find(|dest| dest.kind == crate::storage::DestinationKind::S3)
        .context("missing remote destination")?;
    let namespace = Namespace::of(&catalog.public_key()?);
    let store = Store::open(destination.kind, &destination.target, &namespace)?
        .context("missing remote store")?;
    Ok((destination.id, store))
}

fn deny_pack_reads(prefix: &str, wrong_size: bool) -> Arc<AtomicBool> {
    let active = Arc::new(AtomicBool::new(true));
    let deny = active.clone();
    let prefix = format!("{prefix}/");
    mock::shared().0.add_hook(move |request, state| {
        if !deny.load(Ordering::Relaxed)
            || !request.key.starts_with(&prefix)
            || !request.key.contains("/packs/")
        {
            return None;
        }
        if wrong_size && request.method == "HEAD" {
            // A wrong size from HEAD must never count as a loss when GET fails.
            let mut answer = state.answer(request);
            if let Some((_, size)) = answer
                .headers
                .iter_mut()
                .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
            {
                *size = "1".into();
            }
            return Some(answer.into());
        }
        (request.method == "GET").then(|| Reply::error(403, "AccessDenied").into())
    });
    active
}

#[tokio::test]
async fn a_write_that_cannot_be_told_keeps_its_key() -> Result<()> {
    for put_at_second in [false, true] {
        let (backup, prefix) = remote_backup()?;
        let version = backup.run().await?.version;
        backup.lose_local_copies().await?;
        let (remote, store) = remote_destination(&backup)?;
        let second = *backup.ids()?.get(1).context("missing second disk")?;
        let at = if put_at_second {
            vec![remote, second]
        } else {
            vec![remote]
        };
        let (pack, _) = backup.propose(&at)?;
        let intents = backup.catalog()?.write_intents(&[remote])?;
        let intent = intents.first().context("missing intent")?;
        store_pack(&store, &pack).await?;
        if put_at_second {
            store_pack(&backup.store(1)?, &pack).await?;
        }
        let before = backup.encodings()?;
        let deny = deny_pack_reads(&prefix, true);

        let report = backup.repair(Depth::Size).await?;
        assert!(
            report
                .troubles
                .iter()
                .any(|trouble| trouble.contains("cannot tell what a write"))
        );
        assert_eq!(report.repaired_by_reseal, 0);
        assert_eq!(backup.catalog()?.write_intents(&at)?, intents);
        assert_eq!(backup.encodings()?, before);
        assert_eq!(backup.catalog()?.losses()?, 2);

        deny.store(false, Ordering::Relaxed);
        assert!(backup.repair(Depth::Bytes).await?.troubles.is_empty());
        assert_eq!(backup.catalog()?.write_intents(&at)?, []);
        assert!(backup.copies(remote)?.contains(&intent.hash));
        assert_eq!(backup.encodings()?, before);
        assert_eq!(backup.seals(version)?, vec![(true, true); 3]);
        backup.assert_clean().await?;
    }
    Ok(())
}

#[tokio::test]
async fn an_unreadable_destination_loses_nothing_and_gains_no_holding() -> Result<()> {
    let (backup, prefix) = remote_backup()?;
    let version = backup.run().await?.version;
    let (remote, _) = remote_destination(&backup)?;
    let old = backup.copies(remote)?;
    backup
        .raw()?
        .execute("DELETE FROM HeldVersions WHERE dest_id = ?1", [remote])?;
    fs::remove_file(backup.pack().await?.1)?;
    let deny = deny_pack_reads(&prefix, true);

    let report = backup.repair(Depth::Size).await?;
    assert!(
        report
            .troubles
            .iter()
            .any(|trouble| trouble.contains("cannot check pack"))
    );
    assert_eq!(report.repaired_by_copy, 1);
    assert_eq!(report.damaged, 0);
    assert_eq!(backup.catalog()?.losses()?, 1);
    assert_eq!(backup.copies(remote)?, old);
    assert_eq!(
        backup.seals(version)?,
        vec![(true, true), (true, true), (false, false)]
    );

    deny.store(false, Ordering::Relaxed);
    assert!(backup.repair(Depth::Bytes).await?.troubles.is_empty());
    assert_eq!(backup.seals(version)?, vec![(true, true); 3]);
    backup.assert_clean().await
}

#[tokio::test]
async fn a_recorded_pack_found_unrecorded_is_checked_and_counted() -> Result<()> {
    let backup = Backup::new()?;
    let version = backup.run().await?.version;
    let (hash, _) = backup.pack().await?;
    let ids = backup.ids()?;
    let first = *ids.first().context("missing destination")?;
    let second = *ids.last().context("missing holder")?;
    // The other destination keeps the pack on record but cannot be admitted.
    backup.catalog()?.record_pack_lost(hash, first)?;
    fs::rename(
        backup.dests.last().context("missing holder")?,
        backup.root().join("away"),
    )?;
    fs::remove_file(backup.source.join("a"))?;

    let report = backup.repair(Depth::Bytes).await?;
    assert_eq!(
        (
            report.from_unrecorded,
            report.repaired_by_copy,
            report.repaired_by_reseal
        ),
        (1, 1, 0)
    );
    assert_eq!(backup.copies(first)?, vec![hash]);
    assert_eq!(backup.copies(second)?, vec![hash]);
    assert_eq!(backup.seals(version)?.first(), Some(&(true, true)));
    backup.assert_restore(version, CONTENT).await
}

#[tokio::test]
async fn repacking_at_a_conflict_keeps_the_healthy_encoding_and_copy() -> Result<()> {
    let backup = Backup::new()?;
    let version = backup.run().await?.version;
    let (old, path) = backup.pack().await?;
    let encodings = backup.encodings()?;
    let [first, second] = <[i64; 2]>::try_from(backup.ids()?)
        .map_err(|_| anyhow::anyhow!("expected two destinations"))?;
    fs::write(&path, b"damaged")?;

    let report = backup.repair(Depth::Bytes).await?;
    backup.assert_conflict(&report, first)?;
    assert_eq!(
        (
            report.damaged,
            report.repaired_by_copy,
            report.repaired_by_reseal,
            report.missing
        ),
        (1, 1, 0, 0)
    );
    assert_eq!(fs::read(path)?, b"damaged");
    assert_eq!(backup.copies(second)?, vec![old]);
    let current = backup.encodings()?;
    assert_eq!(current.len(), 2);
    let [(_, key)] = encodings.as_slice() else {
        anyhow::bail!("expected one original encoding");
    };
    assert!(current.iter().all(|(_, current_key)| current_key == key));
    assert!(matches!(backup.copies(first)?.as_slice(), [pack] if *pack != old));
    assert_eq!(backup.seals(version)?, vec![(true, true); 2]);
    backup.assert_clean().await
}

#[tokio::test]
async fn salvage_keeps_good_encodings_after_the_damaged_pack_map_is_reclaimed() -> Result<()> {
    let backup = Backup::new()?;
    let mut content = vec![0; 1024 * 1024];
    content.extend_from_slice(b"damaged tail");
    fs::write(backup.source.join("a"), &content)?;
    let version = backup.run().await?.version;
    let (hash, _) = backup.pack().await?;
    let catalog = backup.catalog()?;
    let keys = wkey::cached_keys(backup.root(), "t")?;
    let good = ChunkHash::of(&vec![0; 1024 * 1024], &keys.naming_key);
    let bad = ChunkHash::of(b"damaged tail", &keys.naming_key);
    let original = catalog
        .encoding_sources(good, (0, 0))?
        .into_iter()
        .next()
        .context("missing good encoding")?;
    for index in 0..2 {
        let path = backup.pack_path(index, hash)?;
        let mut bytes = fs::read(&path)?;
        *bytes.last_mut().context("no pack encoding")? ^= 1;
        fs::write(path, &bytes)?;
    }
    fs::remove_file(backup.source.join("a"))?;

    let report = backup.repair(Depth::Bytes).await?;
    assert_eq!(
        (report.damaged, report.repaired_by_copy, report.missing),
        (2, 2, 2)
    );
    assert_eq!(report.repaired_by_reseal, 0);
    assert_eq!(backup.seals(version)?, vec![(false, false); 2]);
    assert!(catalog.pack_source(hash).is_err());
    let saved = catalog.encoding_sources(good, (0, 0))?;
    assert_eq!(saved.len(), 2);
    let ids = backup.ids()?;
    for (location, dest) in saved.iter().zip(ids) {
        assert_eq!(location.cursor.0, original.cursor.0);
        assert_eq!(location.key_id, original.key_id);
        assert_eq!(location.digest, original.digest);
        assert_eq!(location.holders, vec![dest]);
        assert_ne!(location.pack, hash);
    }
    assert!(catalog.encoding_sources(bad, (0, 0))?.is_empty());
    catalog.check()?;

    // Only the damaged chunk needs a source when its bytes become available.
    fs::write(backup.source.join("a"), &content)?;
    let repaired = backup.repair(Depth::Bytes).await?;
    assert_eq!(
        (
            repaired.repaired_by_copy,
            repaired.repaired_by_reseal,
            repaired.missing
        ),
        (0, 2, 0)
    );
    assert_eq!(backup.seals(version)?, vec![(true, true); 2]);
    backup.assert_restore(version, &content).await
}

#[tokio::test]
async fn the_last_counted_copy_is_lost_but_the_unrecorded_pack_survives() -> Result<()> {
    let backup = Backup::new()?;
    let version = backup.run().await?.version;
    let (hash, _) = backup.pack().await?;
    let ids = backup.ids()?;
    let first = *ids.first().context("missing first disk")?;
    let encodings = backup.encodings()?;
    backup.catalog()?.record_pack_lost(hash, first)?;
    fs::remove_file(backup.pack_path(1, hash)?)?;
    fs::remove_file(backup.source.join("a"))?;

    let report = backup.repair(Depth::Bytes).await?;
    assert_eq!(
        (
            report.from_unrecorded,
            report.repaired_by_copy,
            report.missing
        ),
        (2, 2, 0)
    );
    assert!(report.troubles.is_empty(), "{:?}", report.troubles);
    assert_eq!(backup.encodings()?, encodings);
    for id in ids {
        assert_eq!(backup.copies(id)?, vec![hash]);
    }
    assert_eq!(backup.seals(version)?, vec![(true, true); 2]);
    backup.assert_restore(version, CONTENT).await?;
    backup.assert_clean().await
}

#[tokio::test]
async fn removing_the_destination_of_the_last_counted_copy_keeps_the_pack_map() -> Result<()> {
    let backup = Backup::new()?;
    let version = backup.run().await?.version;
    let (hash, _) = backup.pack().await?;
    let first = *backup.ids()?.first().context("missing first disk")?;
    let encodings = backup.encodings()?;
    // The first disk still has the pack, without a record; the second, the
    // only counted copy, is taken out of the backup.
    backup.catalog()?.record_pack_lost(hash, first)?;
    let kept = backup.dests.first().context("missing first disk")?;
    set_destinations(backup.root(), "t", &[kept])?;
    assert_eq!(backup.encodings()?, encodings);
    fs::remove_file(backup.source.join("a"))?;

    let report = backup.repair(Depth::Bytes).await?;
    assert_eq!(report.missing, 0, "{:?}", report.troubles);
    assert!(report.troubles.is_empty(), "{:?}", report.troubles);
    assert_eq!(backup.encodings()?, encodings);
    assert_eq!(backup.copies(first)?, vec![hash]);
    backup.assert_restore(version, CONTENT).await?;
    backup.assert_clean().await
}

#[tokio::test]
async fn an_unreadable_unrecorded_copy_keeps_the_last_pack_map() -> Result<()> {
    let (backup, prefix) = remote_backup()?;
    let version = backup.run().await?.version;
    let (remote, _) = remote_destination(&backup)?;
    let hash = backup.lose_local_copies().await?;
    let before = backup.encodings()?;
    backup.catalog()?.record_pack_lost(hash, remote)?;
    fs::remove_file(backup.source.join("a"))?;
    let deny = deny_pack_reads(&prefix, true);

    let report = backup.repair(Depth::Size).await?;
    assert_eq!(report.missing, 2);
    assert!(
        report
            .troubles
            .iter()
            .any(|why| why.contains("cannot check pack"))
    );
    assert_eq!(backup.encodings()?, before);
    assert_eq!(backup.catalog()?.write_intents(&[remote])?, []);
    assert_eq!(backup.seals(version)?, vec![(false, false); 3]);

    deny.store(false, Ordering::Relaxed);
    let report = backup.repair(Depth::Bytes).await?;
    assert_eq!(
        (
            report.from_unrecorded,
            report.repaired_by_copy,
            report.missing
        ),
        (3, 3, 0)
    );
    assert_eq!(backup.encodings()?, before);
    backup.assert_restore(version, CONTENT).await?;
    backup.assert_clean().await
}

#[tokio::test]
async fn repair_repacks_at_a_conflict_even_without_a_source() -> Result<()> {
    let backup = Backup::new()?;
    let version = backup.run().await?.version;
    let (old, path) = backup.pack().await?;
    let first = *backup.ids()?.first().context("missing destination")?;
    fs::write(&path, b"damaged")?;
    fs::remove_file(backup.source.join("a"))?;

    for copied in [1, 0] {
        let report = backup.repair(Depth::Bytes).await?;
        backup.assert_conflict(&report, first)?;
        assert_eq!(
            (
                report.repaired_by_copy,
                report.repaired_by_reseal,
                report.missing
            ),
            (copied, 0, 0)
        );
        assert!(report.unrecoverable.is_empty());
        assert_eq!(fs::read(&path)?, b"damaged");
        assert_eq!(backup.seals(version)?, vec![(true, true); 2]);
    }
    assert!(matches!(backup.copies(first)?.as_slice(), [copy] if *copy != old));
    fs::remove_file(path)?;
    assert_eq!(backup.repair(Depth::Bytes).await?.repaired_by_copy, 0);
    backup.assert_restore(version, CONTENT).await?;
    backup.assert_clean().await
}

#[tokio::test]
async fn a_repair_stopped_at_its_second_write_is_taken_up_by_the_next_repair() -> Result<()> {
    let backup = Backup::new()?;
    let version = backup.run().await?.version;
    backup.lose_local_copies().await?;
    let ids = backup.ids()?;
    let second = *ids.last().context("missing second disk")?;
    let hooks = Hooks {
        before_write: Some(Arc::new(move |dest, _| {
            anyhow::ensure!(dest != second, "stop repair before the second write");
            Ok(())
        })),
        ..Hooks::default()
    };

    assert!(matches!(
        HOOKS.scope(hooks, backup.repair(Depth::Bytes)).await,
        Err(err) if format!("{err:#}").contains("stop repair before the second write")
    ));
    let catalog = backup.catalog()?;
    let intents = catalog.write_intents(&ids)?;
    let intent = intents.first().context("missing intended second write")?;
    assert_eq!(intents.len(), 1);
    assert_eq!(intent.dest_id, second);
    assert_eq!(backup.seals(version)?, vec![(false, false); 2]);
    fs::remove_file(backup.source.join("a"))?;

    let report = backup.repair(Depth::Bytes).await?;
    assert_eq!((report.repaired_by_copy, report.repaired_by_reseal), (1, 0));
    assert_eq!(catalog.write_intents(&ids)?, []);
    for id in ids {
        assert_eq!(backup.copies(id)?, vec![intent.hash]);
    }
    backup.assert_restore(version, CONTENT).await?;
    backup.assert_clean().await
}

#[tokio::test]
async fn an_unrecorded_pack_is_adopted_after_the_last_holder_fails_its_read() -> Result<()> {
    let backup = Backup::new()?;
    let version = backup.run().await?.version;
    let (hash, _) = backup.pack().await?;
    let ids = backup.ids()?;
    let first = *ids.first().context("missing first disk")?;
    let second = *ids.last().context("missing second disk")?;
    let damaged = backup.pack_path(1, hash)?;
    let mut bytes = fs::read(&damaged)?;
    *bytes.last_mut().context("empty pack")? ^= 1;
    fs::write(&damaged, &bytes)?;
    backup.catalog()?.record_pack_lost(hash, first)?;
    fs::remove_file(backup.source.join("a"))?;

    let report = backup.repair(Depth::Size).await?;
    assert_eq!(
        (report.damaged, report.from_unrecorded, report.missing),
        (1, 2, 0)
    );
    assert_eq!(backup.copies(first)?, vec![hash]);
    backup.assert_conflict(&report, second)?;
    assert_eq!(fs::read(&damaged)?, bytes);
    assert_eq!(backup.seals(version)?, vec![(true, true); 2]);
    backup.assert_restore(version, CONTENT).await?;

    fs::remove_file(damaged)?;
    assert_eq!(backup.repair(Depth::Bytes).await?.repaired_by_copy, 0);
    backup.assert_clean().await
}

#[tokio::test]
async fn a_pack_damaged_after_the_size_check_is_salvaged() -> Result<()> {
    let backup = Backup::new()?;
    let first_version = backup.run().await?.version;
    let (earlier, earlier_at_first) = backup.pack().await?;
    let second_file = backup.source.join("b");
    let other = b"other content";
    fs::write(&second_file, other)?;
    let latest_version = backup.run().await?.version;
    let catalog = backup.catalog()?;
    let [first, _] =
        <[i64; 2]>::try_from(backup.ids()?).map_err(|_| anyhow::anyhow!("expected two disks"))?;
    let newer = backup
        .copies(first)?
        .into_iter()
        .find(|hash| *hash != earlier)
        .context("missing newer pack")?;

    let keys = wkey::cached_keys(backup.root(), "t")?;
    let mut builder = PackBuilder::new(&Scratch::new(backup.root()))?;
    builder.push(CONTENT, &keys.naming_key)?;
    builder.push(other, &keys.naming_key)?;
    let (spool, proposal) = builder.finish(&catalog.public_key()?)?;
    let intents = catalog.propose_pack(&proposal, &[first])?;
    let intent = intents.first().context("missing intent")?;
    store_pack(&backup.store(0)?, &spool).await?;
    catalog.record_pack_copy(intent.hash, first, intent.attempt)?;

    // The first disk can supply the later version only through the combined
    // pack. The size check passes it and backfill finds the bad tail.
    fs::remove_file(earlier_at_first)?;
    for index in 0..2 {
        fs::remove_file(backup.pack_path(index, newer)?)?;
    }
    let late = backup.pack_path(0, intent.hash)?;
    let mut damaged = fs::read(&late)?;
    *damaged.last_mut().context("empty pack")? ^= 1;
    fs::write(late, damaged)?;
    fs::remove_file(backup.source.join("a"))?;
    fs::remove_file(second_file)?;

    let report = backup.repair(Depth::Size).await?;
    assert_eq!(
        (report.damaged, report.repaired_by_copy, report.missing),
        (1, 1, 2)
    );
    assert!(
        matches!(backup.copies(first)?.as_slice(), [copy] if *copy != earlier && *copy != intent.hash)
    );
    assert_eq!(backup.seals(first_version)?, vec![(true, true); 2]);
    assert_eq!(backup.seals(latest_version)?, vec![(false, false); 2]);
    backup.assert_restore(first_version, CONTENT).await
}

#[tokio::test]
async fn a_changed_source_supplies_only_chunks_that_match_recorded_content() -> Result<()> {
    let backup = Backup::new()?;
    let old = backup.run().await?.version;
    backup.lose_local_copies().await?;
    let path = backup.source.join("a");
    fs::write(&path, b"new bytes")?;
    let new = backup.run().await?.version;
    let first = *backup.ids()?.first().context("missing first disk")?;
    for hash in backup.copies(first)? {
        for index in 0..2 {
            let path = backup.pack_path(index, hash)?;
            if path.exists() {
                fs::remove_file(path)?;
            }
        }
    }
    fs::write(&path, CONTENT)?;

    let report = backup.repair(Depth::Bytes).await?;
    assert_eq!((report.repaired_by_reseal, report.missing), (2, 2));
    let keys = wkey::cached_keys(backup.root(), "t")?;
    assert_eq!(
        report.unrecoverable,
        vec![blake3_keyed_bytes(b"new bytes", &keys.naming_key).to_hex()]
    );
    let log = fs::read_to_string(backup.root().join("t-repair-skipped_files.log"))?;
    assert!(log.contains("Changed before resealing"));
    assert!(log.contains(&escaped_path(&path)));
    assert_eq!(backup.seals(old)?, vec![(true, true); 2]);
    assert_eq!(backup.seals(new)?, vec![(false, false); 2]);
    backup.assert_restore(old, CONTENT).await
}

#[tokio::test]
async fn an_unreadable_holder_is_tried_once_across_packs() -> Result<()> {
    let (backup, prefix) = remote_backup()?;
    backup.run().await?;
    fs::write(backup.source.join("b"), b"another pack")?;
    backup.run().await?;
    let (remote, _) = remote_destination(&backup)?;
    let copies = backup.copies(remote)?;
    assert_eq!(copies.len(), 2);
    for hash in &copies {
        for disk in 0..2 {
            fs::remove_file(backup.pack_path(disk, *hash)?)?;
        }
    }
    let deny = deny_pack_reads(&prefix, false);
    let reads = Arc::new(AtomicUsize::new(0));
    let hooks = Hooks {
        read_attempts: Some(reads.clone()),
        ..Hooks::default()
    };
    let report = HOOKS.scope(hooks, backup.repair(Depth::Size)).await?;
    assert_eq!(reads.load(Ordering::Relaxed), 1);
    assert!(
        report
            .troubles
            .iter()
            .any(|why| why.contains("read error for pack"))
    );
    assert_eq!(backup.copies(remote)?, copies);
    assert_eq!(backup.catalog()?.losses()?, 4);

    deny.store(false, Ordering::Relaxed);
    backup.assert_clean().await
}
