use super::*;
use crate::{
    db::sqlite::PackIntent,
    engine::pack::PackBuilder,
    storage::{
        Namespace, Store,
        s3::mock::{self, Reply},
        spool::Scratch,
        store_pack,
    },
    utils::chunk::ChunkHash,
};
use std::sync::atomic::{AtomicBool, Ordering};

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

    fn propose(&self, at: &[i64]) -> Result<(Spooled, Vec<PackIntent>)> {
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

    async fn assert_clean(&self) -> Result<()> {
        let report = self.verify(Depth::Bytes).await?;
        assert_eq!(report.missing, 0);
        assert_eq!(report.pack_copies.context("no counts")?.missing, 0);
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
    let backup = Backup::new()?;
    let version = backup.run().await?.version;
    backup.lose_local_copies().await?;
    let ids = backup.ids()?;
    let (pack, intents) = backup.propose(&ids)?;
    for index in 0..ids.len() {
        store_pack(&backup.store(index)?, &pack).await?;
    }
    let expected = intents.first().context("missing intent")?.hash;
    let encodings = backup.encodings()?;
    fs::remove_file(backup.source.join("a"))?;

    let report = backup.repair(Depth::Bytes).await?;
    assert!(report.troubles.is_empty());
    assert_eq!(report.repaired_by_copy + report.repaired_by_reseal, 0);
    let catalog = backup.catalog()?;
    assert_eq!(catalog.pack_intents(&ids)?, []);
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
    assert_eq!(backup.seals(version)?, vec![(true, true); 2]);
    backup.assert_restore(version, CONTENT).await?;
    backup.assert_clean().await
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
    assert_eq!(backup.catalog()?.pack_intents(&ids)?, []);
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
    let backup = Backup::new()?;
    let version = backup.run().await?.version;
    backup.lose_local_copies().await?;
    let ids = backup.ids()?;
    let first = *ids.first().context("missing destination")?;
    let (_, intents) = backup.propose(&[first])?;
    let hash = intents.first().context("missing intent")?.hash;
    let path = backup.pack_path(0, hash)?;
    fs::create_dir_all(path.parent().context("missing shard")?)?;
    fs::write(&path, b"foreign")?;

    let report = backup.repair(Depth::Bytes).await?;
    assert_eq!(fs::read(&path)?, b"foreign");
    assert!(
        report
            .troubles
            .iter()
            .any(|why| why.contains("left as it is"))
    );
    let catalog = backup.catalog()?;
    assert!(matches!(catalog.pack_intents(&ids)?.as_slice(), [intent] if intent.conflict));
    assert_eq!(backup.seals(version)?, vec![(false, false), (true, true)]);

    fs::remove_file(path)?;
    let report = backup.repair(Depth::Bytes).await?;
    assert_eq!(report.repaired_by_copy, 1);
    assert_eq!(catalog.pack_intents(&ids)?, []);
    assert_eq!(backup.seals(version)?, vec![(true, true); 2]);
    backup.assert_clean().await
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
    backup.assert_restore(changed, b"new bytes").await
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
    assert!(report.troubles.is_empty(), "{:?}", report.troubles);
    assert_ne!(damaged, intent.hash);
    assert_eq!(fs::read(&path)?, b"damaged but stays in place");
    let first = *ids.first().context("missing destination")?;
    assert_eq!(backup.copies(first)?, vec![intent.hash]);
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
    assert_eq!(backup.seals(version)?, vec![(false, false); 2]);
    Ok(())
}

fn remote_backup() -> Result<(Backup, String)> {
    let prefix = format!("pack-repair-{:016x}", rand::random::<u64>());
    let target = format!("s3://mock/bucket/{prefix}");
    Ok((Backup::with_remote(Layout::Packs, Some(&target))?, prefix))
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

fn deny_pack_reads(prefix: &str) -> Arc<AtomicBool> {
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
        if request.method == "HEAD" {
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
    let (backup, prefix) = remote_backup()?;
    let version = backup.run().await?.version;
    let (remote, store) = remote_destination(&backup)?;
    let (pack, intents) = backup.propose(&[remote])?;
    let intent = intents.first().context("missing intent")?;
    store_pack(&store, &pack).await?;
    let before = backup.encodings()?;
    let deny = deny_pack_reads(&prefix);

    let report = backup.repair(Depth::Size).await?;
    assert!(
        report
            .troubles
            .iter()
            .any(|trouble| trouble.contains("cannot tell what a write"))
    );
    assert_eq!(backup.catalog()?.pack_intents(&[remote])?, intents);
    assert_eq!(backup.encodings()?, before);
    assert_eq!(backup.catalog()?.losses()?, 0);

    deny.store(false, Ordering::Relaxed);
    assert!(backup.repair(Depth::Bytes).await?.troubles.is_empty());
    assert_eq!(backup.catalog()?.pack_intents(&[remote])?, []);
    assert!(backup.copies(remote)?.contains(&intent.hash));
    assert_eq!(backup.encodings()?, before);
    assert_eq!(backup.seals(version)?, vec![(true, true); 3]);
    backup.assert_clean().await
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
    let deny = deny_pack_reads(&prefix);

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
async fn resealing_at_a_conflict_keeps_the_healthy_encoding_and_copy() -> Result<()> {
    let backup = Backup::new()?;
    let version = backup.run().await?.version;
    let (old, path) = backup.pack().await?;
    let encodings = backup.encodings()?;
    let [first, second] = <[i64; 2]>::try_from(backup.ids()?)
        .map_err(|_| anyhow::anyhow!("expected two destinations"))?;
    fs::write(&path, b"damaged")?;

    let report = backup.repair(Depth::Bytes).await?;
    assert!(report.troubles.is_empty(), "{:?}", report.troubles);
    assert_eq!(
        (
            report.damaged,
            report.repaired_by_copy,
            report.repaired_by_reseal,
            report.missing
        ),
        (1, 0, 1, 0)
    );
    assert_eq!(fs::read(path)?, b"damaged");
    assert_eq!(backup.copies(second)?, vec![old]);
    let current = backup.encodings()?;
    assert_eq!(current.len(), 2);
    assert!(encodings.iter().all(|encoding| current.contains(encoding)));
    assert!(matches!(backup.copies(first)?.as_slice(), [pack] if *pack != old));
    assert_eq!(backup.seals(version)?, vec![(true, true); 2]);
    backup.assert_clean().await
}

#[tokio::test]
async fn a_damaged_pack_loses_all_its_chunks_without_salvaging() -> Result<()> {
    let backup = Backup::new()?;
    let mut content = vec![0; 1024 * 1024];
    content.extend_from_slice(b"different bytes");
    fs::write(backup.source.join("a"), content)?;
    let version = backup.run().await?.version;
    let (hash, _) = backup.pack().await?;
    let mut bytes = fs::read(backup.pack_path(0, hash)?)?;
    *bytes.first_mut().context("no pack salt")? ^= 1;
    for index in 0..2 {
        // Only the salt changed. Both encodings are intact, but the whole
        // object is damaged and no part is taken from it.
        fs::write(backup.pack_path(index, hash)?, &bytes)?;
    }
    fs::remove_file(backup.source.join("a"))?;

    let report = backup.repair(Depth::Bytes).await?;
    assert_eq!((report.damaged, report.missing), (2, 4));
    assert_eq!(backup.seals(version)?, vec![(false, false); 2]);
    assert_eq!(backup.encodings()?, []);
    Ok(())
}
