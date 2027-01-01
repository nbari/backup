use super::*;
use crate::{
    db::sqlite::{ManifestChunk, PackProposal, WriteIntent},
    engine::{
        pack::{PackBuilder, repack},
        write::Recorder,
    },
    storage::{
        Namespace, Store, read_pack,
        s3::mock::{self, Reply},
        spool::Scratch,
        store_pack,
    },
    utils::{
        chunk::{ChunkHash, MAX_CHUNK_LEN},
        cutter::uncut_bytes,
        hash::blake3_keyed_bytes,
    },
};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

const CONTENT: &[u8] = b"old bytes";

mod accept_loss;
mod search;

#[tokio::test]
async fn a_deleted_copy_is_resupplied_under_a_fresh_name() -> Result<()> {
    let backup = Backup::new()?;
    let version = backup.run().await?.version;
    let old = backup.pack().await?.0;
    let first = *backup.ids()?.first().context("first destination")?;
    backup.catalog()?.record_pack_lost(old, first)?;
    fs::remove_file(backup.pack_path(0, old)?)?;
    rusqlite::Connection::open(backup.root().join("t.db"))?.execute(
        "INSERT INTO PackCopies (pack_id, dest_id, state, recorded_gen, retired_gen)
         SELECT pack_id, ?1, 'deleted', 1, 1 FROM Packs WHERE hash = ?2",
        rusqlite::params![first, old.as_bytes().as_slice()],
    )?;
    fs::remove_file(backup.source.join("a"))?;
    let report = backup.repair(Depth::Bytes).await?;
    assert_eq!(report.missing, 0);
    assert!(matches!(backup.copies(first)?.as_slice(), [fresh] if *fresh != old));
    assert_eq!(backup.seals(version)?, vec![(true, true); 2]);
    backup.assert_restore(version, CONTENT).await
}

#[tokio::test]
async fn a_lost_copy_left_on_disk_is_resupplied_under_a_fresh_name() -> Result<()> {
    let backup = Backup::new()?;
    let version = backup.run().await?.version;
    let old = backup.pack().await?.0;
    let first = *backup.ids()?.first().context("first destination")?;
    backup.catalog()?.record_pack_lost(old, first)?;
    fs::remove_file(backup.source.join("a"))?;
    let report = backup.repair(Depth::Bytes).await?;
    assert_eq!(report.missing, 0);
    assert!(backup.pack_path(0, old)?.is_file());
    assert!(matches!(backup.copies(first)?.as_slice(), [fresh] if *fresh != old));
    assert_eq!(backup.seals(version)?, vec![(true, true); 2]);
    backup.assert_restore(version, CONTENT).await
}

impl Backup {
    async fn repair(&self, depth: Depth) -> Result<VerifyReport> {
        verify_to(
            self.root(),
            "t",
            Some(CatalogLock::try_acquire(self.root(), "t")?),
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
        let keys = self.keys()?;
        let hash = ChunkHash::of(CONTENT, &keys);
        Ok(self
            .catalog()?
            .encoding_sources(hash, (0, 0))?
            .into_iter()
            .map(|source| (source.pack, source.key_id))
            .collect())
    }

    fn propose(&self, at: &[i64]) -> Result<(Spooled, Vec<WriteIntent>)> {
        let (pack, proposal) = self.sealed_pack(&[CONTENT])?;
        let intents = self.catalog()?.propose_pack(&proposal, at)?;
        Ok((pack, intents))
    }

    /// A pack of `chunks` sealed under a fresh key of a new session of this
    /// backup's writer, not yet proposed.
    fn sealed_pack(&self, chunks: &[&[u8]]) -> Result<(Spooled, PackProposal)> {
        let lock = Arc::new(CatalogLock::try_acquire(self.root(), "t")?);
        let catalog = self.catalog()?;
        let sessions = catalog.format1_writer(&lock)?.session_sealer(&lock, 0)?;
        let keys = self.keys()?;
        let mut builder = PackBuilder::new(&Scratch::new(self.root()), sessions.pack_key()?)?;
        for chunk in chunks {
            builder.push(chunk, keys.chunk(chunk))?;
        }
        builder.finish()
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
            crate::engine::recipients::parse_phrase(&self.words)?,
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
            assert_eq!(backup.encodings()?, encodings);
            assert!(backup.repair(Depth::Bytes).await?.troubles.is_empty());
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
async fn five_absent_writes_leave_only_the_original_map() -> Result<()> {
    let backup = Backup::new()?;
    backup.run().await?;
    let old = backup.encodings()?;
    let original = backup.lose_local_copies().await?;
    let ids = backup.ids()?;
    let catalog = backup.catalog()?;
    for &id in &ids {
        catalog.record_pack_lost(original, id)?;
    }
    for _ in 0..5 {
        let (_, intents) = backup.propose(&ids)?;
        for intent in intents {
            catalog.resolve_pack_intent(&intent, crate::db::sqlite::IntentFound::Absent)?;
        }
    }
    assert_eq!(backup.encodings()?, old);
    Ok(())
}

#[tokio::test]
async fn a_stopped_write_loses_its_intent_and_only_its_own_map() -> Result<()> {
    let backup = Backup::new()?;
    let version = backup.run().await?.version;
    let old = backup.encodings()?;
    let (original, _) = old.first().context("missing original map")?;
    let old_path = backup.pack_path(0, *original)?;
    let old_bytes = fs::read(&old_path)?;
    backup.lose_local_copies().await?;
    let ids = backup.ids()?;
    let (_, intents) = backup.propose(&ids)?;
    let abandoned = intents.first().context("missing intent")?.hash;
    let both = backup.encodings()?;
    let [first, second] = both.as_slice() else {
        anyhow::bail!("expected the original and the proposed encoding");
    };
    assert_eq!(old.as_slice(), [*first]);
    assert_eq!(second.0, abandoned);
    assert_ne!(first.1, second.1);
    fs::remove_file(backup.source.join("a"))?;

    let report = backup.repair(Depth::Bytes).await?;
    assert_eq!(report.missing, 2);
    assert_eq!(backup.catalog()?.write_intents(&ids)?, []);
    assert_eq!(backup.encodings()?, old);
    for &dest in &ids {
        assert_eq!(backup.copies(dest)?, [] as [PackHash; 0]);
    }
    assert_eq!(backup.seals(version)?, vec![(false, false); 2]);
    fs::write(&old_path, old_bytes)?;
    backup.assert_restore(version, CONTENT).await?;
    fs::remove_file(old_path)?;

    fs::write(backup.source.join("a"), CONTENT)?;
    let report = backup.repair(Depth::Bytes).await?;
    assert_eq!(report.repaired_by_reseal, 2);
    assert!(
        backup
            .encodings()?
            .iter()
            .all(|(hash, _)| *hash != abandoned && hash != original)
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
    let keys = backup.keys()?;
    assert_eq!(
        report.unrecoverable,
        vec![blake3_keyed_bytes(CONTENT, &keys).to_hex()]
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
async fn a_copy_is_on_record_while_another_write_waits() -> Result<()> {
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
        hold_write: Some(Arc::new(move |dest, hash| {
            let (catalog, saw_second) = (catalog.clone(), saw_second.clone());
            Box::pin(async move {
                if dest == second {
                    tokio::time::timeout(std::time::Duration::from_secs(60), async {
                        while catalog
                            .packs_page(first, i64::MIN, 2)?
                            .first()
                            .is_none_or(|copy| copy.hash != hash)
                        {
                            tokio::task::yield_now().await;
                        }
                        anyhow::Ok(())
                    })
                    .await
                    .context("the first copy waited for the second write")??;
                    assert_eq!(catalog.packs_page(second, i64::MIN, 2)?.len(), 0);
                    saw_second.store(true, Ordering::Relaxed);
                }
                Ok(())
            })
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
    let before = catalog.published_floors()?;
    assert_eq!(before.len(), 2);
    assert!(before.iter().all(|floor| floor.credited));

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
    // The repair published the catalog that maps the resealed packs at both
    // destinations, and saw it acknowledged there.
    let after = catalog.published_floors()?;
    assert_eq!(after.len(), before.len());
    for (old, new) in before.iter().zip(&after) {
        assert_eq!(new.dest_id, old.dest_id);
        assert!(new.credited && new.generation > old.generation);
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
    let keys = backup.keys()?;
    assert_eq!(
        report.unrecoverable,
        vec![blake3_keyed_bytes(CONTENT, &keys).to_hex()]
    );
    let log = fs::read_to_string(backup.root().join("t-repair-skipped_files.log"))?;
    assert!(log.contains(&escaped_path(&backup.source.join("a"))));
    assert_eq!(backup.seals(version)?, vec![(false, false); 2]);
    Ok(())
}

/// A repair's skipped-files log that is there from before with mode 0644 is
/// given mode 0600 before the repair writes a path into it, and keeps what
/// was in it; a link at its name is refused and nothing is written through
/// it; a repair with nothing to log leaves no empty log behind.
#[tokio::test]
async fn an_existing_repair_log_is_made_private_or_refused() -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let mode =
        |path: &Path| -> Result<u32> { Ok(fs::metadata(path)?.permissions().mode() & 0o777) };
    let backup = Backup::new()?;
    backup.run().await?;
    let log = backup.root().join("t-repair-skipped_files.log");
    backup.repair(Depth::Bytes).await?;
    assert!(fs::symlink_metadata(&log).is_err(), "an empty log was left");

    backup.lose_local_copies().await?;
    fs::remove_file(backup.source.join("a"))?;
    fs::write(&log, "from before\n")?;
    fs::set_permissions(&log, fs::Permissions::from_mode(0o644))?;
    let elsewhere = backup.root().join("elsewhere");
    fs::write(&elsewhere, "")?;
    fs::set_permissions(&elsewhere, fs::Permissions::from_mode(0o644))?;
    backup.repair(Depth::Bytes).await?;
    assert_eq!(mode(&log)?, 0o600);
    let written = fs::read_to_string(&log)?;
    assert!(written.starts_with("from before\n"), "{written}");
    assert!(
        written.contains(&escaped_path(&backup.source.join("a"))),
        "{written}"
    );

    fs::remove_file(&log)?;
    std::os::unix::fs::symlink(&elsewhere, &log)?;
    let refused = backup
        .repair(Depth::Bytes)
        .await
        .err()
        .context("repaired through a link")?;
    assert!(format!("{refused:#}").contains("is a link"), "{refused:#}");
    assert_eq!(fs::read(&elsewhere)?, b"");
    assert_eq!(mode(&elsewhere)?, 0o644);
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
    let first = backup.encodings()?.len();
    for _ in 1..5 {
        let retry = backup.repair(Depth::Bytes).await?;
        assert!(
            retry
                .troubles
                .iter()
                .any(|why| why.contains("cannot store pack"))
        );
    }
    assert_eq!(writes.load(Ordering::Relaxed), 5);
    assert_eq!(backup.encodings()?.len(), first);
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
    let namespace = Namespace::format1(&catalog.backup_id()?);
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
        assert!(backup.catalog()?.write_intents(&at)?.contains(intent));
        let during = backup.encodings()?;
        assert!(before.iter().all(|entry| during.contains(entry)));
        assert_eq!(backup.catalog()?.losses()?, 2);

        deny.store(false, Ordering::Relaxed);
        assert!(backup.repair(Depth::Bytes).await?.troubles.is_empty());
        assert_eq!(backup.catalog()?.write_intents(&at)?, []);
        assert!(backup.copies(remote)?.contains(&intent.hash));
        let after = backup.encodings()?;
        assert!(before.iter().all(|entry| after.contains(entry)));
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
async fn a_recorded_pack_found_unrecorded_supplies_fresh_bytes() -> Result<()> {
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
    assert!(matches!(backup.copies(first)?.as_slice(), [saved] if *saved != hash));
    assert!(backup.pack_path(0, hash)?.is_file());
    assert_eq!(backup.copies(second)?, vec![hash]);
    assert_eq!(backup.seals(version)?.first(), Some(&(true, true)));
    backup.assert_restore(version, CONTENT).await
}

#[tokio::test]
async fn a_pinned_orphan_supplies_debt_without_counting_its_old_name() -> Result<()> {
    let backup = Backup::new()?;
    let version = backup.run().await?.version;
    let old = backup.pack().await?.0;
    let ids = backup.ids()?;
    let first = *ids.first().context("first destination")?;
    let second = *ids.get(1).context("second destination")?;
    backup.catalog()?.record_pack_lost(old, second)?;
    fs::write(backup.pack_path(1, old)?, b"foreign")?;
    backup.catalog()?.intend_pack_write(old, second)?;
    backup.catalog()?.record_pack_lost(old, first)?;
    fs::remove_file(backup.source.join("a"))?;

    let report = backup.repair(Depth::Bytes).await?;
    backup.assert_conflict(&report, second)?;
    for id in ids {
        assert!(matches!(backup.copies(id)?.as_slice(), [saved] if *saved != old));
    }
    assert!(
        matches!(backup.catalog()?.write_intents(&[second])?.as_slice(), [intent] if intent.conflict)
    );
    assert!(backup.pack_path(0, old)?.is_file());
    backup.assert_restore(version, CONTENT).await
}

#[tokio::test]
async fn an_unpinned_orphan_writes_only_live_debt_once() -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let backup = Backup::with_destinations(1, None)?;
    let unused = b"unreferenced bytes";
    let old = seed_local_pack(&backup, &[CONTENT, unused], 0).await?;
    let version = backup.run().await?.version;
    let dest = *backup.ids()?.first().context("destination")?;
    backup.catalog()?.record_pack_lost(old, dest)?;
    fs::remove_file(backup.source.join("a"))?;
    let objects = backup.store(0)?.list_packs().await?;

    let first = backup.repair(Depth::Bytes).await?;
    assert_eq!(first.missing, 0);
    let copies = backup.copies(dest)?;
    let [saved] = copies.as_slice() else {
        anyhow::bail!("expected one replacement");
    };
    assert_ne!(*saved, old);
    let source = backup.catalog()?.pack_source(*saved)?;
    assert_eq!(
        backup
            .catalog()?
            .pack_entries(source.id, dest, crate::db::sqlite::Supply::All)?
            .len(),
        1
    );
    assert!(backup.pack_path(0, old)?.is_file());
    let after = backup.store(0)?.list_packs().await?;
    assert_eq!(after.len(), objects.len() + 1);
    let old_path = backup.pack_path(0, old)?;
    fs::set_permissions(&old_path, fs::Permissions::from_mode(0o000))?;
    let second = backup.repair(Depth::Bytes).await?;
    assert_eq!(second.repaired_by_copy, 0);
    assert!(second.troubles.is_empty());
    assert_eq!(backup.store(0)?.list_packs().await?, after);
    fs::set_permissions(old_path, fs::Permissions::from_mode(0o600))?;
    backup.assert_restore(version, CONTENT).await
}

#[tokio::test]
async fn checked_orphan_replacement_survives_a_later_unreadable_pack() -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let backup = Backup::with_destinations(1, None)?;
    let other = b"second content";
    fs::write(backup.source.join("b"), other)?;
    let first = seed_local_pack(&backup, &[CONTENT], 0).await?;
    let second = seed_local_pack(&backup, &[other], 0).await?;
    let version = backup.run().await?.version;
    let dest = *backup.ids()?.first().context("destination")?;
    let catalog = backup.catalog()?;
    catalog.record_pack_lost(first, dest)?;
    catalog.record_pack_lost(second, dest)?;
    fs::remove_file(backup.source.join("a"))?;
    fs::remove_file(backup.source.join("b"))?;
    let blocked = backup.pack_path(0, second)?;
    fs::set_permissions(&blocked, fs::Permissions::from_mode(0o000))?;

    for expected in [1, 0] {
        let report = backup.repair(Depth::Bytes).await?;
        assert!(
            report
                .troubles
                .iter()
                .any(|why| why.contains("cannot check pack"))
        );
        assert_eq!(report.repaired_by_copy, expected);
        assert!(
            matches!(backup.copies(dest)?.as_slice(), [saved] if *saved != first && *saved != second)
        );
    }
    fs::set_permissions(blocked, fs::Permissions::from_mode(0o600))?;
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
    assert!(report.troubles.is_empty(), "{:?}", report.troubles);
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
async fn salvage_keeps_good_encodings_while_the_damaged_pack_map_remains() -> Result<()> {
    let backup = Backup::new()?;
    let keys = backup.keys()?;
    let byte = uncut_bytes(&keys).next().context("missing fixture byte")?;
    let mut content = vec![byte; MAX_CHUNK_LEN];
    let good = ChunkHash::of(&content, &keys);
    content.extend_from_slice(b"damaged tail");
    fs::write(backup.source.join("a"), &content)?;
    let version = backup.run().await?.version;
    let (hash, _) = backup.pack().await?;
    let catalog = backup.catalog()?;
    let bad = ChunkHash::of(b"damaged tail", &keys);
    let original = catalog
        .encoding_sources(good, (0, 0))?
        .into_iter()
        .next()
        .context("missing good encoding")?;
    for index in 0..2 {
        let path = backup.pack_path(index, hash)?;
        let mut bytes = fs::read(&path)?;
        damage_last_encoding(&mut bytes, backup.body_end(hash)?)?;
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
    assert!(catalog.pack_source(hash).is_ok());
    let saved: Vec<_> = catalog
        .encoding_sources(good, (0, 0))?
        .into_iter()
        .filter(|source| !source.holders.is_empty())
        .collect();
    assert_eq!(saved.len(), 2);
    let ids = backup.ids()?;
    for (location, dest) in saved.iter().zip(ids) {
        assert_eq!(location.cursor.0, original.cursor.0);
        assert_eq!(location.key_id, original.key_id);
        assert_eq!(location.digest, original.digest);
        assert_eq!(location.holders, vec![dest]);
        assert_ne!(location.pack, hash);
    }
    assert!(
        catalog
            .encoding_sources(bad, (0, 0))?
            .iter()
            .all(|source| source.holders.is_empty())
    );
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
    let after = backup.encodings()?;
    assert!(encodings.iter().all(|entry| after.contains(entry)));
    for id in ids {
        assert!(matches!(backup.copies(id)?.as_slice(), [saved] if *saved != hash));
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
    let after = backup.encodings()?;
    assert!(encodings.iter().all(|entry| after.contains(entry)));
    assert!(matches!(backup.copies(first)?.as_slice(), [saved] if *saved != hash));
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
    let after = backup.encodings()?;
    assert!(before.iter().all(|entry| after.contains(entry)));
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
        assert!(report.troubles.is_empty(), "{:?}", report.troubles);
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
    let copies = ids
        .into_iter()
        .map(|id| backup.copies(id))
        .collect::<Result<Vec<_>>>()?;
    assert!(copies.iter().all(|at| at.len() == 1));
    assert!(copies.iter().flatten().any(|saved| *saved != intent.hash));
    backup.assert_restore(version, CONTENT).await?;
    backup.assert_clean().await
}

#[tokio::test]
async fn an_unrecorded_pack_supplies_after_the_last_holder_fails_its_read() -> Result<()> {
    let backup = Backup::new()?;
    let version = backup.run().await?.version;
    let (hash, _) = backup.pack().await?;
    let ids = backup.ids()?;
    let first = *ids.first().context("missing first disk")?;
    let second = *ids.last().context("missing second disk")?;
    let damaged = backup.pack_path(1, hash)?;
    let mut bytes = fs::read(&damaged)?;
    damage_last_encoding(&mut bytes, backup.body_end(hash)?)?;
    fs::write(&damaged, &bytes)?;
    backup.catalog()?.record_pack_lost(hash, first)?;
    fs::remove_file(backup.source.join("a"))?;

    let report = backup.repair(Depth::Size).await?;
    assert_eq!(
        (report.damaged, report.from_unrecorded, report.missing),
        (1, 2, 0)
    );
    assert!(matches!(backup.copies(first)?.as_slice(), [saved] if *saved != hash));
    assert!(matches!(backup.copies(second)?.as_slice(), [saved] if *saved != hash));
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

    let (spool, proposal) = backup.sealed_pack(&[CONTENT, other])?;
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
    damage_last_encoding(&mut damaged, backup.body_end(intent.hash)?)?;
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
async fn late_loss_revisits_an_alternative_from_an_earlier_holder() -> Result<()> {
    let backup = Backup::new()?;
    let first_version = backup.run().await?.version;
    let (original, _) = backup.pack().await?;
    let second_file = backup.source.join("b");
    let other: Vec<u8> = (0..4096_u32).flat_map(u32::to_le_bytes).collect();
    fs::write(&second_file, &other)?;
    let latest_version = backup.run().await?.version;
    let [first, second] = backup
        .ids()?
        .try_into()
        .ok()
        .context("expected two disks")?;
    let newer = backup
        .copies(first)?
        .into_iter()
        .find(|hash| *hash != original)
        .context("missing newer pack")?;
    let damaged = seed_local_pack(&backup, &[&other, CONTENT], 1).await?;
    let path = backup.pack_path(1, damaged)?;
    let mut bytes = fs::read(&path)?;
    *bytes.last_mut().context("empty pack")? ^= 1;
    fs::write(path, bytes)?;

    // The first holder has no debt to supply until repair tries the
    // combined pack at the second holder and discovers the damaged tail.
    fs::remove_file(backup.pack_path(1, original)?)?;
    for disk in 0..2 {
        fs::remove_file(backup.pack_path(disk, newer)?)?;
    }
    fs::remove_file(backup.source.join("a"))?;
    fs::remove_file(second_file)?;

    let report = backup.repair(Depth::Size).await?;
    assert_eq!(
        (report.damaged, report.missing, report.repaired_by_reseal),
        (1, 0, 0)
    );
    let copies = backup.copies(second)?;
    assert!(copies.iter().any(|copy| *copy != damaged));
    assert!(!copies.contains(&damaged));
    for version in [first_version, latest_version] {
        assert_eq!(backup.seals(version)?, vec![(true, true); 2]);
    }
    fs::rename(
        backup.dests.first().context("missing first disk")?,
        backup.root().join("away-first"),
    )?;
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
    let keys = backup.keys()?;
    assert_eq!(
        report.unrecoverable,
        vec![blake3_keyed_bytes(b"new bytes", &keys).to_hex()]
    );
    let log = fs::read_to_string(backup.root().join("t-repair-skipped_files.log"))?;
    assert!(log.contains("Changed before resealing"));
    assert!(log.contains(&escaped_path(&path)));
    assert_eq!(backup.seals(old)?, vec![(true, true); 2]);
    assert_eq!(backup.seals(new)?, vec![(false, false); 2]);
    backup.assert_restore(old, CONTENT).await
}

#[tokio::test]
async fn an_unreadable_holder_is_skipped_after_whole_and_range_attempts() -> Result<()> {
    let (backup, prefix) = remote_backup()?;
    backup.run().await?;
    for number in 1_u8..5 {
        fs::write(backup.source.join(format!("file-{number}")), [number])?;
        backup.run().await?;
    }
    let (remote, _) = remote_destination(&backup)?;
    let copies = backup.copies(remote)?;
    assert_eq!(copies.len(), 5);
    for hash in &copies {
        for disk in 0..2 {
            fs::remove_file(backup.pack_path(disk, *hash)?)?;
        }
    }
    let first_request = mock::shared().0.state().log.len();
    let deny = deny_pack_reads(&prefix, false);
    let reads = Arc::new(AtomicUsize::new(0));
    let hooks = Hooks {
        read_attempts: Some(reads.clone()),
        ..Hooks::default()
    };
    let report = HOOKS.scope(hooks, backup.repair(Depth::Size)).await?;
    assert_eq!(reads.load(Ordering::Relaxed), 2);
    assert!(
        report
            .troubles
            .iter()
            .any(|why| why.contains("read error for pack"))
    );
    assert_eq!(backup.copies(remote)?, copies);
    assert_eq!(backup.catalog()?.losses()?, 10);
    let request_prefix = format!("GET {prefix}/");
    let pack_gets = mock::shared()
        .0
        .state()
        .log
        .iter()
        .skip(first_request)
        .filter(|line| line.starts_with(&request_prefix) && line.contains("/packs/"))
        .count();
    assert_eq!(pack_gets, 4);

    deny.store(false, Ordering::Relaxed);
    backup.assert_clean().await
}

fn damage_remote_packs(backup: &Backup, prefix: &str, packs: &[PackHash]) -> Result<()> {
    let (mock, _) = mock::shared();
    let mut state = mock.state();
    for hash in packs {
        let name = hash.to_hex();
        let (_, bytes) = state
            .objects
            .iter_mut()
            .find(|(key, _)| key.starts_with(prefix) && key.ends_with(&name))
            .context("missing remote pack")?;
        damage_last_encoding(bytes, backup.body_end(*hash)?)?;
    }
    Ok(())
}

#[tokio::test]
async fn confirmed_losses_survive_failed_salvage_and_unresolved_intents() -> Result<()> {
    for unresolved in [false, true] {
        let prefix = format!("blocked-salvage-{:016x}", rand::random::<u64>());
        let backup = Backup::with_destinations(0, Some(&format!("s3://mock/bucket/{prefix}")))?;
        let keys = backup.keys()?;
        let mut bytes = uncut_bytes(&keys);
        let content = |byte| vec![byte; MAX_CHUNK_LEN + 1];
        fs::write(
            backup.source.join("a"),
            content(bytes.next().context("missing first byte")?),
        )?;
        let old = backup.run().await?.version;
        fs::write(
            backup.source.join("a"),
            content(bytes.next().context("missing second byte")?),
        )?;
        let latest = backup.run().await?.version;
        let (remote, store) = remote_destination(&backup)?;
        let originals = backup.copies(remote)?;
        assert_eq!(originals.len(), 2);
        damage_remote_packs(&backup, &prefix, &originals)?;

        let pending = if unresolved {
            let (spool, intents) = backup.propose(&[remote])?;
            store_pack(&store, &spool).await?;
            Some(intents.first().context("no pending intent")?.hash.to_hex())
        } else {
            None
        };
        let (mock, _) = mock::shared();
        let writes = Arc::new(AtomicUsize::new(0));
        let attempts = writes.clone();
        let blocked = Arc::new(AtomicBool::new(true));
        let active = blocked.clone();
        mock.add_hook(move |req, _| {
            if !active.load(Ordering::Relaxed)
                || !req.key.starts_with(&prefix)
                || !req.key.contains("/packs/")
            {
                return None;
            }
            if pending.as_ref().is_some_and(|hash| req.key.ends_with(hash)) && req.method == "GET" {
                return Some(Reply::error(403, "AccessDenied").into());
            }
            if req.method == "PUT" {
                attempts.fetch_add(1, Ordering::Relaxed);
                return Some(Reply::error(403, "AccessDenied").into());
            }
            None
        });
        let report = backup.repair(Depth::Bytes).await?;
        assert_eq!(writes.load(Ordering::Relaxed), usize::from(!unresolved));
        assert_eq!(
            (
                report.pack_copies.checked,
                report.pack_copies.missing,
                report.damaged
            ),
            (2, 2, 2)
        );
        assert_eq!((report.repaired_by_copy, report.missing), (0, 4));
        assert_eq!(backup.copies(remote)?, []);
        assert_eq!(backup.seals(old)?, vec![(false, false)]);
        assert_eq!(backup.seals(latest)?, vec![(false, false)]);
        let catalog = backup.catalog()?;
        assert_eq!(catalog.losses()?, 2);
        for pack in originals {
            assert!(catalog.pack_source(pack).is_ok());
        }
        catalog.check()?;
        blocked.store(false, Ordering::Relaxed);
        fs::remove_file(backup.source.join("a"))?;
        let retried = backup.repair(Depth::Bytes).await?;
        assert_eq!((retried.from_unrecorded, retried.missing), (2, 2));
        catalog.check()?;
    }
    Ok(())
}

async fn seed_local_pack(backup: &Backup, chunks: &[&[u8]], disk: usize) -> Result<PackHash> {
    let catalog = backup.catalog()?;
    let (spool, proposal) = backup.sealed_pack(chunks)?;
    let id = *backup.ids()?.get(disk).context("missing disk")?;
    let intents = catalog.propose_pack(&proposal, &[id])?;
    let intent = intents.first().context("missing intent")?;
    store_pack(&backup.store(disk)?, &spool).await?;
    catalog.record_pack_copy(intent.hash, id, intent.attempt)?;
    Ok(intent.hash)
}

async fn duplicate_first_encoding(backup: &Backup, original: PackHash) -> Result<PackHash> {
    let catalog = backup.catalog()?;
    let source = catalog.pack_source(original)?;
    let dest = *backup.ids()?.first().context("missing disk")?;
    let store = backup.store(0)?;
    let scratch = Scratch::new(backup.root());
    let BlobCopy::Blob(spool) = read_pack(&store, original, source.len, &scratch).await? else {
        anyhow::bail!("missing original pack");
    };
    let mut entries = catalog.pack_entries(source.id, dest, crate::db::sqlite::Supply::All)?;
    entries.truncate(1);
    let (spool, proposal) = repack::resalt(scratch, spool, entries).await?;
    catalog.propose_repack(&proposal, dest)?;
    let intent = catalog
        .write_intents(&[dest])?
        .pop()
        .context("missing intent")?;
    store_pack(&store, &spool).await?;
    catalog.record_pack_copy(intent.hash, dest, intent.attempt)?;
    Ok(intent.hash)
}

#[tokio::test]
async fn size_repair_salvages_an_encoding_despite_a_counted_same_length_copy() -> Result<()> {
    let backup = Backup::with_destinations(1, None)?;
    let tail = b"cut short";
    fs::write(backup.source.join("b"), tail)?;
    let original = seed_local_pack(&backup, &[CONTENT, tail], 0).await?;
    let duplicate = duplicate_first_encoding(&backup, original).await?;
    let version = backup.run().await?.version;
    let path = backup.pack_path(0, original)?;
    let len = u64::try_from(backup.body_end(original)?)?;
    fs::OpenOptions::new()
        .write(true)
        .open(path)?
        .set_len(len - 1)?;
    let path = backup.pack_path(0, duplicate)?;
    let mut bytes = fs::read(&path)?;
    damage_last_encoding(&mut bytes, backup.body_end(duplicate)?)?;
    fs::write(path, bytes)?;
    fs::remove_file(backup.source.join("a"))?;
    fs::remove_file(backup.source.join("b"))?;

    let size = backup.repair(Depth::Size).await?;
    assert_eq!(
        (size.damaged, size.repaired_by_copy, size.missing),
        (1, 1, 1)
    );
    let dest = *backup.ids()?.first().context("missing disk")?;
    assert_eq!(backup.copies(dest)?.len(), 2);
    let deep = backup.repair(Depth::Bytes).await?;
    assert_eq!((deep.damaged, deep.missing), (1, 1));
    let [saved] = backup
        .copies(dest)?
        .try_into()
        .map_err(|_| anyhow::anyhow!("expected one copy"))?;
    assert_ne!(saved, duplicate);
    assert_ne!(saved, original);
    backup.assert_restore(version, CONTENT).await
}

#[tokio::test]
async fn an_orphan_waits_for_whole_checked_cover() -> Result<()> {
    for corrupt_cover in [true, false] {
        let backup = Backup::with_destinations(1, None)?;
        let tail = b"damaged tail";
        fs::write(backup.source.join("b"), tail)?;
        let orphan = seed_local_pack(&backup, &[CONTENT, tail], 0).await?;
        let cover = duplicate_first_encoding(&backup, orphan).await?;
        let version = backup.run().await?.version;
        let dest = *backup.ids()?.first().context("missing disk")?;
        let catalog = backup.catalog()?;
        catalog.record_pack_lost(orphan, dest)?;
        for hash in [orphan, cover]
            .into_iter()
            .take(1 + usize::from(corrupt_cover))
        {
            let path = backup.pack_path(0, hash)?;
            let mut bytes = fs::read(&path)?;
            damage_last_encoding(&mut bytes, backup.body_end(hash)?)?;
            fs::write(path, bytes)?;
        }
        fs::remove_file(backup.source.join("a"))?;
        fs::remove_file(backup.source.join("b"))?;

        let size = backup.repair(Depth::Size).await?;
        assert_eq!(
            (size.damaged, size.repaired_by_copy, size.missing),
            (0, 0, 1)
        );
        assert_eq!(backup.copies(dest)?, [cover]);
        assert!(catalog.pack_source(orphan).is_ok());

        let deep = backup.repair(Depth::Bytes).await?;
        let repaired = usize::from(corrupt_cover);
        assert_eq!(
            (deep.damaged, deep.repaired_by_copy, deep.missing),
            (repaired, repaired, 1)
        );
        let copies = backup.copies(dest)?;
        let [saved] = copies.as_slice() else {
            anyhow::bail!("expected one counted copy");
        };
        assert_eq!(*saved != cover, corrupt_cover);
        assert!(catalog.pack_source(orphan).is_ok());
        backup.assert_restore(version, CONTENT).await?;
    }
    Ok(())
}

#[tokio::test]
async fn repair_reclaims_a_truncated_orphan_without_repeating_trouble() -> Result<()> {
    let backup = Backup::with_destinations(1, None)?;
    let tail = b"cut short";
    fs::write(backup.source.join("b"), tail)?;
    let orphan = seed_local_pack(&backup, &[CONTENT, tail], 0).await?;
    let version = backup.run().await?.version;
    let dest = *backup.ids()?.first().context("missing disk")?;
    let catalog = backup.catalog()?;
    let path = backup.pack_path(0, orphan)?;
    let len = u64::try_from(backup.body_end(orphan)?)?;
    fs::OpenOptions::new()
        .write(true)
        .open(&path)?
        .set_len(len - 1)?;
    catalog.record_pack_lost(orphan, dest)?;
    fs::remove_file(backup.source.join("a"))?;
    fs::remove_file(backup.source.join("b"))?;

    for repaired in [1, 0, 0] {
        let report = backup.repair(Depth::Bytes).await?;
        assert_eq!((report.repaired_by_copy, report.missing), (repaired, 1));
        assert_eq!(report.troubles.as_slice(), [] as [String; 0]);
        assert!(catalog.pack_source(orphan).is_ok());
        assert!(path.is_file());
        assert_eq!(backup.copies(dest)?.len(), 1);
    }
    backup.assert_restore(version, CONTENT).await
}

#[tokio::test]
async fn repair_retries_a_damaged_map_with_an_offline_counted_holder() -> Result<()> {
    let backup = Backup::new()?;
    let tail = b"damaged tail";
    fs::write(backup.source.join("b"), tail)?;
    let pack = seed_local_pack(&backup, &[CONTENT, tail], 0).await?;
    let [local, offline] = backup
        .ids()?
        .try_into()
        .map_err(|_| anyhow::anyhow!("expected two disks"))?;
    let catalog = backup.catalog()?;
    let attempt = catalog.intend_pack_write(pack, offline)?;
    fs::create_dir_all(backup.pack_path(1, pack)?.parent().context("no shard")?)?;
    fs::copy(backup.pack_path(0, pack)?, backup.pack_path(1, pack)?)?;
    catalog.record_pack_copy(pack, offline, attempt)?;
    let version = backup.run().await?.version;
    let path = backup.pack_path(0, pack)?;
    let len = u64::try_from(backup.body_end(pack)?)?;
    fs::OpenOptions::new()
        .write(true)
        .open(path)?
        .set_len(len - 1)?;
    // An earlier repair confirmed the loss before it could salvage the prefix.
    catalog.record_pack_lost(pack, local)?;
    fs::rename(
        backup.dests.last().context("missing disk")?,
        backup.root().join("offline"),
    )?;
    fs::remove_file(backup.source.join("a"))?;
    fs::remove_file(backup.source.join("b"))?;

    let temporary = TempRoot::new()?;
    let stale = temporary.path().join(".backup-scratch-stale");
    fs::create_dir(&stale)?;
    let seen = Arc::new(AtomicBool::new(false));
    let hooks = Hooks {
        before_write: Some(Arc::new({
            let base = temporary.path().to_path_buf();
            let (seen, stale) = (seen.clone(), stale.clone());
            move |_, _| {
                let live = crate::engine::scratch::existing_scratch(&base, |_| {})
                    .into_iter()
                    .find(|path| *path != stale)
                    .context("no repair plan")?;
                assert!(live.join("packs.sqlite").is_file());
                seen.store(true, Ordering::Relaxed);
                Ok(())
            }
        })),
        ..Hooks::default()
    };
    let report = HOOKS
        .scope(
            hooks,
            verify_to(
                backup.root(),
                "t",
                Some(CatalogLock::try_acquire(backup.root(), "t")?),
                Depth::Size,
                Some(temporary.path()),
            ),
        )
        .await?;
    assert!(seen.load(Ordering::Relaxed));
    assert!(
        report
            .scratch_warnings
            .iter()
            .any(|warning| warning.contains(&escaped_path(&stale)))
    );
    assert_eq!(
        crate::engine::scratch::existing_scratch(temporary.path(), |_| {}),
        [stale]
    );
    assert_eq!((report.from_unrecorded, report.missing), (1, 1));
    assert_eq!(backup.copies(offline)?, [pack]);
    assert_eq!(backup.copies(local)?.len(), 1);
    backup.assert_restore(version, CONTENT).await
}

#[tokio::test]
async fn a_catalog_error_while_salvaging_fails_repair() -> Result<()> {
    let backup = Backup::with_destinations(1, None)?;
    fs::write(backup.source.join("b"), b"tail")?;
    let original = seed_local_pack(&backup, &[CONTENT, b"tail"], 0).await?;
    backup.run().await?;
    let path = backup.pack_path(0, original)?;
    let mut bytes = fs::read(&path)?;
    *bytes.last_mut().context("empty pack")? ^= 1;
    fs::write(path, bytes)?;
    backup.raw()?.execute_batch(
        "CREATE TRIGGER refuse_salvage BEFORE INSERT ON Packs
         BEGIN SELECT RAISE(ABORT, 'cannot record salvage'); END",
    )?;
    let result = backup.repair(Depth::Size).await?;
    assert_eq!(result.damaged, 0);
    let result = backup.repair(Depth::Bytes).await;
    assert!(matches!(result, Err(err) if format!("{err:#}").contains("cannot record salvage")));
    assert_eq!(backup.catalog()?.losses()?, 1);
    Ok(())
}

#[tokio::test]
async fn salvage_keeps_only_live_encodings_without_another_copy_here() -> Result<()> {
    let backup = Backup::with_destinations(1, None)?;
    fs::write(backup.source.join("b"), b"needed")?;
    fs::write(backup.source.join("d"), b"bad tail")?;
    let damaged =
        seed_local_pack(&backup, &[CONTENT, b"needed", b"unused", b"bad tail"], 0).await?;
    let covered = duplicate_first_encoding(&backup, damaged).await?;
    let version = backup.run().await?.version;
    let path = backup.pack_path(0, damaged)?;
    let mut bytes = fs::read(&path)?;
    damage_last_encoding(&mut bytes, backup.body_end(damaged)?)?;
    fs::write(path, bytes)?;
    fs::remove_file(backup.source.join("d"))?;

    let catalog = backup.catalog()?;
    let first = *backup.ids()?.first().context("missing disk")?;
    let work = PackPlan::new(&Scratch::new(backup.root()), &catalog);
    let selected = work.with(|work| {
        work.checked(covered, first)?;
        work.salvage_entries(catalog.pack_source(damaged)?.id, first, true)
    })?;
    let keys = backup.keys()?;
    assert_eq!(
        selected.iter().map(|entry| entry.chunk).collect::<Vec<_>>(),
        [
            ChunkHash::of(b"needed", &keys),
            ChunkHash::of(b"bad tail", &keys)
        ]
    );
    let report = backup.repair(Depth::Bytes).await?;
    assert_eq!(
        (report.damaged, report.repaired_by_copy, report.missing),
        (1, 1, 1)
    );
    assert_eq!(backup.seals(version)?, vec![(false, false)]);
    backup.assert_restore(version, CONTENT).await
}

#[tokio::test]
async fn repair_uses_the_whole_read_when_a_provider_ignores_range() -> Result<()> {
    let (backup, prefix) = remote_backup()?;
    let keys = backup.keys()?;
    let byte = uncut_bytes(&keys).next().context("missing fixture byte")?;
    let mut bytes = vec![byte; MAX_CHUNK_LEN];
    bytes.extend(b"tail");
    fs::write(backup.source.join("a"), &bytes)?;
    let version = backup.run().await?.version;
    let (hash, _) = backup.pack().await?;
    backup.lose_local_copies().await?;
    for disk in 0..2 {
        seed_local_pack(
            &backup,
            &[bytes.get(..MAX_CHUNK_LEN).context("missing prefix")?],
            disk,
        )
        .await?;
    }
    fs::remove_file(backup.source.join("a"))?;
    let (mock, _) = mock::shared();
    let name = hash.to_hex();
    let ranges = Arc::new(AtomicUsize::new(0));
    let whole = Arc::new(AtomicUsize::new(0));
    let (bad, confirm) = (ranges.clone(), whole.clone());
    mock.add_hook(move |req, state| {
        if req.method != "GET" || !req.key.starts_with(&prefix) || !req.key.ends_with(&name) {
            return None;
        }
        if !req.headers.contains_key("range") {
            confirm.fetch_add(1, Ordering::Relaxed);
            return None;
        }
        let mut request = req.clone();
        request.headers.remove("range");
        bad.fetch_add(1, Ordering::Relaxed);
        Some(state.answer(&request).into())
    });
    let report = backup.repair(Depth::Size).await?;
    assert_eq!(ranges.load(Ordering::Relaxed), 1);
    assert_eq!(whole.load(Ordering::Relaxed), 1);
    assert_eq!(
        (report.damaged, report.pack_copies.missing, report.missing),
        (0, 2, 0)
    );
    let (remote, _) = remote_destination(&backup)?;
    assert_eq!(backup.copies(remote)?, [hash]);
    assert_eq!(backup.seals(version)?, [(true, true); 3]);
    Ok(())
}

#[tokio::test]
async fn repair_resalts_a_partial_pack_on_a_readded_disk() -> Result<()> {
    use rand::RngExt;
    let backup = Backup::new()?;
    let large: Vec<u8> = StdRng::seed_from_u64(15).random_iter().take(1024).collect();
    let small = b"also needed";
    fs::write(backup.source.join("a"), &large)?;
    fs::write(backup.source.join("b"), small)?;
    let holder = backup.dests.first().context("missing holder")?;
    let readded = backup.dests.last().context("missing disk")?;
    let third = backup.root().join("third");
    let hash = seed_local_pack(&backup, &[&large, small], 0).await?;
    let catalog = backup.catalog()?;
    let source = catalog.pack_source(hash)?;
    let disk = *backup.ids()?.last().context("missing second disk")?;
    let scratch = Scratch::new(backup.root());
    let BlobCopy::Blob(pack) = read_pack(&backup.store(0)?, hash, source.len, &scratch).await?
    else {
        anyhow::bail!("expected original pack");
    };
    let attempt = catalog.intend_pack_write(hash, disk)?;
    store_pack(&backup.store(1)?, &pack).await?;
    catalog.record_pack_copy(hash, disk, attempt)?;
    let version = backup.run().await?.version;

    set_destinations(backup.root(), "t", &[holder])?;
    set_destinations(backup.root(), "t", &[holder, readded, &third])?;
    let covered = seed_local_pack(&backup, &[&large], 1).await?;
    let catalog = backup.catalog()?;
    let ids = backup.ids()?;
    let [_, disk, other] = ids.as_slice() else {
        anyhow::bail!("expected three disks");
    };
    let copy = catalog.pack_source(covered)?;
    let BlobCopy::Blob(spool) = read_pack(
        &backup.store(1)?,
        covered,
        copy.len,
        &Scratch::new(backup.root()),
    )
    .await?
    else {
        anyhow::bail!("expected a counted copy");
    };
    let third_store = LocalStore::new(namespace_dir(&third)?);
    let attempt = catalog.intend_pack_write(covered, *other)?;
    store_pack(&third_store, &spool).await?;
    catalog.record_pack_copy(covered, *other, attempt)?;

    fs::rename(holder, backup.root().join("offline"))?;
    fs::remove_file(backup.source.join("a"))?;
    fs::remove_file(backup.source.join("b"))?;
    let report = backup.repair(Depth::Bytes).await?;
    assert_eq!((report.from_unrecorded, report.missing), (2, 0));
    assert!(!backup.copies(*disk)?.contains(&hash));
    assert_eq!(backup.copies(*disk)?.len(), 2);
    assert!(!backup.copies(*other)?.contains(&hash));
    assert_eq!(backup.copies(*other)?.len(), 2);
    assert_eq!(backup.seals(version)?, [(true, true); 3]);
    backup.assert_restore(version, &large).await
}

#[tokio::test]
async fn repair_combines_partial_copies_from_several_packs() -> Result<()> {
    use rand::RngExt;
    let backup = Backup::with_destinations(1, None)?;
    fs::remove_file(backup.source.join("a"))?;
    let mut random = StdRng::seed_from_u64(42);
    for number in 0..6_u8 {
        let unused: Vec<u8> = (&mut random).random_iter().take(1024).collect();
        let live = [number];
        fs::write(backup.source.join(number.to_string()), live)?;
        seed_local_pack(&backup, &[&unused, &live], 0).await?;
    }
    let version = backup.run().await?.version;
    let target = backup.root().join("new");
    set_destinations(backup.root(), "t", &[backup.dest()?, &target])?;
    fs::remove_dir_all(&backup.source)?;
    let repaired = backup.repair(Depth::Bytes).await?;
    assert_eq!(
        (
            repaired.repaired_by_copy,
            repaired.repaired_by_reseal,
            repaired.missing
        ),
        (1, 0, 0)
    );
    let store = LocalStore::new(namespace_dir(&target)?);
    assert_eq!(store.list_packs().await?.len(), 1);
    assert_eq!(backup.seals(version)?, [(true, true); 2]);
    Ok(())
}

#[tokio::test]
async fn four_repairs_do_not_repeat_salvage_of_an_unrecorded_map() -> Result<()> {
    let backup = Backup::new()?;
    let tail = b"corrupt tail";
    fs::write(backup.source.join("b"), tail)?;
    let pack = seed_local_pack(&backup, &[CONTENT, tail], 0).await?;
    let [local, offline] = backup
        .ids()?
        .try_into()
        .map_err(|_| anyhow::anyhow!("expected two disks"))?;
    let catalog = backup.catalog()?;
    let attempt = catalog.intend_pack_write(pack, offline)?;
    let second = backup.pack_path(1, pack)?;
    fs::create_dir_all(second.parent().context("missing shard")?)?;
    let path = backup.pack_path(0, pack)?;
    fs::copy(&path, second)?;
    catalog.record_pack_copy(pack, offline, attempt)?;
    let version = backup.run().await?.version;
    assert_eq!(backup.copies(offline)?, [pack]);
    let mut bytes = fs::read(&path)?;
    damage_last_encoding(&mut bytes, backup.body_end(pack)?)?;
    fs::write(path, bytes)?;
    catalog.record_pack_lost(pack, local)?;
    fs::rename(
        backup.dests.last().context("missing disk")?,
        backup.root().join("offline"),
    )?;
    fs::remove_file(backup.source.join("a"))?;
    fs::remove_file(backup.source.join("b"))?;

    for (attempt, depth) in [Depth::Size, Depth::Size, Depth::Bytes, Depth::Size]
        .into_iter()
        .enumerate()
    {
        let report = backup.repair(depth).await?;
        assert_eq!(
            (
                report.repaired_by_copy,
                report.repaired_by_reseal,
                report.missing
            ),
            (usize::from(attempt == 0), 0, 1)
        );
        assert_eq!(backup.copies(local)?.len(), 1);
        assert_eq!(backup.store(0)?.list_packs().await?.len(), 2);
    }
    assert!(backup.catalog()?.pack_source(pack).is_ok());
    backup.assert_restore(version, CONTENT).await
}

async fn seed_remote_pack(backup: &Backup, chunks: &[&[u8]]) -> Result<PackHash> {
    let catalog = backup.catalog()?;
    let (dest, store) = remote_destination(backup)?;
    let (spool, proposal) = backup.sealed_pack(chunks)?;
    let intents = catalog.propose_pack(&proposal, &[dest])?;
    let intent = intents.first().context("missing intent")?;
    store_pack(&store, &spool).await?;
    catalog.record_pack_copy(intent.hash, dest, intent.attempt)?;
    Ok(intent.hash)
}

#[tokio::test]
async fn sparse_repair_reads_and_writes_only_the_owed_extent() -> Result<()> {
    use rand::RngExt;

    let prefix = format!("sparse-repair-{:016x}", rand::random::<u64>());
    let backup = Backup::with_destinations(1, Some(&format!("s3://mock/bucket/{prefix}")))?;
    let padding: Vec<u8> = StdRng::seed_from_u64(42)
        .random_iter()
        .take(1024 * 1024)
        .collect();
    let hash = seed_remote_pack(&backup, &[CONTENT, &padding]).await?;
    let version = backup.run().await?.version;
    let disk = *backup.ids()?.first().context("missing disk")?;
    for copy in backup.copies(disk)? {
        fs::remove_file(backup.pack_path(0, copy)?)?;
    }
    fs::remove_file(backup.source.join("a"))?;
    let name = hash.to_hex();
    let reads = Arc::new(std::sync::Mutex::new(Vec::new()));
    let requests = Arc::downgrade(&reads);
    mock::shared().0.add_hook(move |req, _| {
        if req.method == "GET" && req.key.starts_with(&prefix) && req.key.ends_with(&name) {
            requests
                .upgrade()?
                .lock()
                .ok()?
                .push(req.headers.get("range").cloned());
        }
        None
    });

    let report = backup.repair(Depth::Size).await?;
    assert_eq!(
        (
            report.repaired_by_copy,
            report.repaired_by_reseal,
            report.missing
        ),
        (1, 0, 0)
    );
    assert_eq!(
        *reads
            .lock()
            .map_err(|_| anyhow::anyhow!("cannot read requests"))?,
        [Some("bytes=0-262143".to_owned())]
    );
    // Its 43 bytes and the padding.
    let copies = backup.store(0)?.list_packs().await?;
    assert!(
        matches!(copies.as_slice(), [(copy, meta)] if *copy != hash && meta.size == 44),
        "{copies:?}"
    );
    assert_eq!(backup.seals(version)?, [(true, true); 2]);
    backup.assert_restore(version, CONTENT).await
}

#[tokio::test]
async fn whole_retry_does_not_duplicate_a_range_already_supplied() -> Result<()> {
    let (backup, prefix) = remote_backup()?;
    let tail = b"second encoding";
    fs::write(backup.source.join("b"), tail)?;
    let hash = seed_remote_pack(&backup, &[CONTENT, tail]).await?;
    let catalog = backup.catalog()?;
    let (remote, store) = remote_destination(&backup)?;
    let source = catalog.pack_source(hash)?;
    let scratch = Scratch::new(backup.root());
    let BlobCopy::Blob(spool) = read_pack(&store, hash, source.len, &scratch).await? else {
        anyhow::bail!("missing fixture pack");
    };
    let [first, target, _]: [i64; 3] = backup
        .ids()?
        .try_into()
        .map_err(|_| anyhow::anyhow!("expected two disks and S3"))?;
    let intent = catalog.intend_pack_write(hash, first)?;
    store_pack(&backup.store(0)?, &spool).await?;
    catalog.record_pack_copy(hash, first, intent)?;
    // Make both chunks visible to the setup run's first pack selection.
    // Repair should start with just the original pack at its two holders.
    let keys = backup.keys()?;
    for bytes in [CONTENT, tail] {
        let size = bytes.len() as u64;
        catalog.record_content(
            &blake3_keyed_bytes(bytes, &keys),
            size,
            [Ok(ManifestChunk {
                seq: 0,
                offset: 0,
                hash: ChunkHash::of(bytes, &keys),
                size,
            })],
        )?;
    }
    let version = backup.run().await?.version;
    assert_eq!(backup.copies(remote)?, [hash]);
    for copy in backup.copies(target)? {
        fs::remove_file(backup.pack_path(1, copy)?)?;
    }
    let first_path = backup.pack_path(0, hash)?;
    let mut bytes = fs::read(&first_path)?;
    *bytes.last_mut().context("missing tail")? ^= 1;
    fs::write(first_path, bytes)?;
    fs::remove_dir_all(&backup.source)?;

    let name = hash.to_hex();
    let whole_reads = Arc::new(AtomicUsize::new(0));
    let range_reads = Arc::new(AtomicUsize::new(0));
    let (whole, ranges) = (whole_reads.clone(), range_reads.clone());
    mock::shared().0.add_hook(move |req, _| {
        if req.method != "GET" || !req.key.starts_with(&prefix) || !req.key.ends_with(&name) {
            return None;
        }
        let attempts = if req.headers.contains_key("range") {
            &ranges
        } else {
            &whole
        };
        (attempts.fetch_add(1, Ordering::Relaxed) == 0)
            .then(|| Reply::error(403, "AccessDenied").into())
    });
    let report = backup.repair(Depth::Size).await?;
    assert_eq!(
        (report.damaged, report.repaired_by_reseal, report.missing),
        (1, 0, 0)
    );
    assert_eq!(whole_reads.load(Ordering::Relaxed), 2);
    // The first range fails for the target. The second supplies the disk
    // whose damaged copy was taken off record.
    assert_eq!(range_reads.load(Ordering::Relaxed), 2);
    assert_eq!(backup.copies(remote)?, [hash]);
    assert_eq!(backup.copies(target)?.len(), 1);
    assert_eq!(backup.store(1)?.list_packs().await?.len(), 1);
    assert!(
        backup
            .seals(version)?
            .get(1)
            .is_some_and(|seal| *seal == (true, true))
    );
    fs::rename(backup.dest()?, backup.root().join("offline-first"))?;
    backup.assert_restore(version, CONTENT).await
}

#[tokio::test]
async fn remote_orphan_salvages_its_good_extent_despite_a_wrong_head_size() -> Result<()> {
    let prefix = format!("salvage-whole-{:016x}", rand::random::<u64>());
    let backup = Backup::with_destinations(0, Some(&format!("s3://mock/bucket/{prefix}")))?;
    let (remote, _) = remote_destination(&backup)?;
    let tail = b"damaged tail";
    fs::write(backup.source.join("b"), tail)?;
    let hash = seed_remote_pack(&backup, &[CONTENT, tail]).await?;
    let version = backup.run().await?.version;
    let catalog = backup.catalog()?;
    catalog.record_pack_lost(hash, remote)?;
    fs::remove_file(backup.source.join("a"))?;
    fs::remove_file(backup.source.join("b"))?;

    let name = hash.to_hex();
    let (mock, _) = mock::shared();
    {
        let mut state = mock.state();
        let (_, bytes) = state
            .objects
            .iter_mut()
            .find(|(key, _)| key.starts_with(&prefix) && key.ends_with(&name))
            .context("missing remote pack")?;
        damage_last_encoding(bytes, backup.body_end(hash)?)?;
    }
    let whole_reads = Arc::new(AtomicUsize::new(0));
    let range_reads = Arc::new(AtomicUsize::new(0));
    let whole = whole_reads.clone();
    let ranges = range_reads.clone();
    mock.add_hook(move |req, state| {
        if !req.key.starts_with(&prefix) || !req.key.ends_with(&name) {
            return None;
        }
        match req.method.as_str() {
            "HEAD" => {
                let mut reply = state.answer(req);
                for (name, value) in &mut reply.headers {
                    if name.eq_ignore_ascii_case("content-length") {
                        *value = "2".to_string();
                    }
                }
                Some(reply.into())
            }
            "GET" if req.headers.contains_key("range") => {
                ranges.fetch_add(1, Ordering::Relaxed);
                Some(Reply::error(416, "InvalidRange").into())
            }
            "GET" => {
                whole.fetch_add(1, Ordering::Relaxed);
                None
            }
            _ => None,
        }
    });
    let report = backup.repair(Depth::Bytes).await?;
    assert_eq!((report.repaired_by_copy, report.missing), (1, 1));
    assert!(report.troubles.is_empty());
    assert_eq!(whole_reads.load(Ordering::Relaxed), 1);
    assert_eq!(range_reads.load(Ordering::Relaxed), 0);
    assert!(catalog.pack_source(hash).is_ok());
    backup.assert_restore(version, CONTENT).await
}

#[tokio::test]
async fn a_cut_evidence_read_keeps_the_copy_and_its_map() -> Result<()> {
    let prefix = format!("cut-evidence-{:016x}", rand::random::<u64>());
    let backup = Backup::with_destinations(0, Some(&format!("s3://mock/bucket/{prefix}")))?;
    let (remote, _) = remote_destination(&backup)?;
    let tail = b"damaged tail";
    fs::write(backup.source.join("b"), tail)?;
    let hash = seed_remote_pack(&backup, &[CONTENT, tail]).await?;
    let version = backup.run().await?.version;
    let catalog = backup.catalog()?;
    fs::remove_file(backup.source.join("a"))?;
    fs::remove_file(backup.source.join("b"))?;

    let name = hash.to_hex();
    let (mock, _) = mock::shared();
    {
        let mut state = mock.state();
        let (_, bytes) = state
            .objects
            .iter_mut()
            .find(|(key, _)| key.starts_with(&prefix) && key.ends_with(&name))
            .context("missing remote pack")?;
        damage_last_encoding(bytes, backup.body_end(hash)?)?;
        bytes.extend(b"extra bytes");
    }
    let cut = Arc::new(AtomicBool::new(true));
    let cutting = cut.clone();
    let cut_reads = Arc::new(AtomicUsize::new(0));
    let seen = cut_reads.clone();
    let mut first_whole = true;
    mock.add_hook(move |req, state| {
        if req.method != "GET" || !req.key.starts_with(&prefix) || !req.key.ends_with(&name) {
            return None;
        }
        if req.headers.contains_key("range") {
            return Some(Reply::error(416, "InvalidRange").into());
        }
        if std::mem::take(&mut first_whole) || !cutting.load(Ordering::Relaxed) {
            return None;
        }
        let reply = state.answer(req);
        let prefix_len = reply.body.len().checked_sub(1)?;
        seen.fetch_add(1, Ordering::Relaxed);
        Some(Answer::Cut(reply, prefix_len))
    });

    let report = mock::RETRY_TIME
        .scope(mock::RetryTime::new(), backup.repair(Depth::Bytes))
        .await?;
    assert_eq!((report.damaged, report.repaired_by_copy), (0, 0));
    assert!(!report.troubles.is_empty());
    assert_eq!(backup.copies(remote)?, [hash]);
    assert!(catalog.pack_source(hash).is_ok());
    assert!(
        cut_reads.swap(0, Ordering::Relaxed) > 1,
        "the counted copy's cut evidence read was not retried"
    );

    catalog.record_pack_lost(hash, remote)?;
    let report = mock::RETRY_TIME
        .scope(mock::RetryTime::new(), backup.repair(Depth::Bytes))
        .await?;
    assert_eq!((report.damaged, report.repaired_by_copy), (0, 0));
    assert!(!report.troubles.is_empty());
    assert!(catalog.pack_source(hash).is_ok());
    assert!(
        cut_reads.load(Ordering::Relaxed) > 1,
        "the lost copy's cut evidence read was not retried"
    );

    cut.store(false, Ordering::Relaxed);
    let report = backup.repair(Depth::Bytes).await?;
    assert_eq!((report.repaired_by_copy, report.missing), (1, 1));
    assert!(report.troubles.is_empty());
    assert!(catalog.pack_source(hash).is_ok());
    backup.assert_restore(version, CONTENT).await
}

#[tokio::test]
async fn length_damage_and_a_wrong_digest_are_decided_in_one_repair() -> Result<()> {
    for truncated in [false, true] {
        let backup = Backup::with_destinations(1, None)?;
        fs::write(backup.source.join("b"), b"bad extent")?;
        fs::write(backup.source.join("c"), b"last extent")?;
        let hash = seed_local_pack(&backup, &[CONTENT, b"bad extent", b"last extent"], 0).await?;
        let version = backup.run().await?.version;
        let dest = *backup.ids()?.first().context("missing disk")?;
        let catalog = backup.catalog()?;
        let pack = catalog.pack_source(hash)?;
        let entries = catalog.pack_entries(pack.id, dest, crate::db::sqlite::Supply::All)?;
        let [_, bad, _] = entries.as_slice() else {
            anyhow::bail!("expected three extents");
        };
        let path = backup.pack_path(0, hash)?;
        let mut bytes = fs::read(&path)?;
        *bytes
            .get_mut(usize::try_from(bad.offset)?)
            .context("missing extent")? ^= 1;
        if truncated {
            bytes.truncate(backup.body_end(hash)? - 1);
        } else {
            bytes.extend(b"extra bytes");
        }
        fs::write(&path, bytes)?;
        for file in ["a", "b", "c"] {
            fs::remove_file(backup.source.join(file))?;
        }

        let report = backup.repair(Depth::Size).await?;
        let missing = 1 + usize::from(truncated);
        assert_eq!(
            (report.damaged, report.repaired_by_copy, report.missing),
            (1, 1, missing)
        );
        assert!(report.troubles.is_empty());
        assert!(catalog.pack_source(hash).is_ok());
        assert_eq!(backup.copies(dest)?.len(), 1);
        let next = backup.repair(Depth::Bytes).await?;
        assert_eq!(
            (next.damaged, next.repaired_by_copy, next.missing),
            (0, 0, missing)
        );
        assert!(next.troubles.is_empty());
        backup.assert_restore(version, CONTENT).await?;
    }
    Ok(())
}

#[tokio::test]
async fn intact_s3_orphans_supply_fresh_bytes_with_weak_or_missing_get_tags() -> Result<()> {
    for tag in [Some("W/\"orphan\""), None] {
        let prefix = format!("orphan-tag-{:016x}", rand::random::<u64>());
        let backup = Backup::with_destinations(0, Some(&format!("s3://mock/bucket/{prefix}")))?;
        let (remote, _) = remote_destination(&backup)?;
        let hash = seed_remote_pack(&backup, &[CONTENT]).await?;
        let first = backup.run().await?.version;
        let unchanged = backup.run().await?.version;
        let changed_bytes = b"new version";
        fs::write(backup.source.join("a"), changed_bytes)?;
        let changed = backup.run().await?.version;
        backup.catalog()?.record_pack_lost(hash, remote)?;
        assert!(!backup.copies(remote)?.contains(&hash));
        fs::remove_file(backup.source.join("a"))?;
        let name = hash.to_hex();
        mock::shared().0.add_hook(move |req, state| {
            if req.method != "GET"
                || !req.key.starts_with(&prefix)
                || !req.key.ends_with(&name)
                || req.headers.contains_key("range")
            {
                return None;
            }
            let mut reply = state.answer(req);
            reply
                .headers
                .retain(|(name, _)| !name.eq_ignore_ascii_case("etag"));
            if let Some(tag) = tag {
                reply = reply.header("ETag", tag);
            }
            Some(reply.into())
        });

        let report = backup.repair(Depth::Bytes).await?;
        assert!(report.troubles.is_empty(), "{:?}", report.troubles);
        assert_eq!((report.damaged, report.missing), (0, 0));
        assert_eq!(backup.catalog()?.write_intents(&[remote])?, []);
        let copies = backup.copies(remote)?;
        assert_eq!(copies.len(), 2);
        assert!(!copies.contains(&hash));
        for (version, bytes) in [
            (first, CONTENT),
            (unchanged, CONTENT),
            (changed, changed_bytes),
        ] {
            assert_eq!(backup.seals(version)?, [(true, true)]);
            backup.assert_restore(version, bytes).await?;
        }
    }
    Ok(())
}

#[tokio::test]
async fn weak_or_missing_s3_evidence_tags_keep_the_only_copy_and_its_map() -> Result<()> {
    for weak in [true, false] {
        let prefix = format!("evidence-tag-{:016x}", rand::random::<u64>());
        let backup = Backup::with_destinations(0, Some(&format!("s3://mock/bucket/{prefix}")))?;
        let (remote, _) = remote_destination(&backup)?;
        let hash = seed_remote_pack(&backup, &[CONTENT]).await?;
        let version = backup.run().await?.version;
        fs::remove_file(backup.source.join("a"))?;
        let name = hash.to_hex();
        let reads = Arc::new(AtomicUsize::new(0));
        let reads_by_hook = reads.clone();
        mock::shared().0.add_hook(move |req, state| {
            if req.method != "GET" || !req.key.starts_with(&prefix) || !req.key.ends_with(&name) {
                return None;
            }
            let mut reply = state.answer(req);
            match reads_by_hook.fetch_add(1, Ordering::Relaxed) {
                // The first whole read reports damage. The evidence GET
                // supplies the same bytes but cannot identify them.
                0 | 1 => *reply.body.last_mut()? ^= 1,
                _ => return None,
            }
            if reads_by_hook.load(Ordering::Relaxed) == 2 {
                if weak {
                    let (_, tag) = reply
                        .headers
                        .iter_mut()
                        .find(|(name, _)| name.eq_ignore_ascii_case("etag"))?;
                    tag.insert_str(0, "W/");
                } else {
                    reply
                        .headers
                        .retain(|(name, _)| !name.eq_ignore_ascii_case("etag"));
                }
            }
            Some(reply.into())
        });

        let report = backup.repair(Depth::Bytes).await?;
        assert_eq!((report.damaged, report.repaired_by_copy), (0, 0));
        assert!(!report.troubles.is_empty());
        assert_eq!(reads.load(Ordering::Relaxed), 2);
        assert_eq!(backup.copies(remote)?, [hash]);
        assert!(backup.catalog()?.pack_source(hash).is_ok());
        assert_eq!(backup.seals(version)?, [(true, true)]);
        backup.assert_restore(version, CONTENT).await?;
    }
    Ok(())
}

#[tokio::test]
async fn prune_journal_is_silent_only_in_the_configuration_directory() -> Result<()> {
    let backup = Backup::new()?;
    let other = TempRoot::new()?;
    let alias = other.path().join("config");
    std::os::unix::fs::symlink(backup.root(), &alias)?;
    let name = ".backup-scratch-prune-owner_1";
    let journal = backup.root().join(name);
    let stale = other.path().join(name);
    fs::create_dir(&journal)?;
    fs::create_dir(&stale)?;
    for (base, expected) in [
        (None, false),
        (Some(alias.as_path()), false),
        (Some(other.path()), true),
    ] {
        let mut request = backup.request()?;
        request.temp_dir = base.map(Path::to_path_buf);
        let scan = run(request).await?;
        let repair = verify_to(
            backup.root(),
            "t",
            Some(CatalogLock::try_acquire(backup.root(), "t")?),
            Depth::Size,
            base,
        )
        .await?;
        let selected = crate::engine::restore::select(backup.root(), "t", None, None)?
            .context("no version")?;
        let mut restore = Vec::new();
        let message = selected.scratch_left_behind(base, |warning| restore.push(warning));
        restore.extend(message);
        for warnings in [scan.scratch_warnings, repair.scratch_warnings, restore] {
            assert!(
                if expected {
                    matches!(warnings.as_slice(), [warning] if warning.contains(&escaped_path(&stale))
                        && warning.contains("temporary directory"))
                } else {
                    warnings.is_empty()
                } && journal.is_dir()
                    && stale.is_dir(),
                "{base:?}: {warnings:?}"
            );
        }
    }
    Ok(())
}

#[tokio::test]
async fn deep_repair_of_intact_packs_needs_no_scratch_writes() -> Result<()> {
    let backup = Backup::new()?;
    let first = backup.run().await?.version;
    let unchanged = backup.run().await?.version;
    let changed_bytes = b"new bytes";
    fs::write(backup.source.join("a"), changed_bytes)?;
    let changed = backup.run().await?.version;

    // Force any attempt to spool even a small pack to write to disk.
    let scratch = Scratch::new(backup.root().join("missing")).keeping_in_memory(0);
    let catalog = backup.catalog()?;
    let lock = Arc::new(CatalogLock::try_acquire(backup.root(), "t")?);
    let recorder = Recorder::new(catalog.clone(), lock.clone());
    let (stores, refused) = usable_stores(&catalog, &catalog.destinations()?, Some(&lock))?;
    assert!(refused.is_empty());
    let mut report = VerifyReport::of(stores.len());
    repair(
        repairing(&catalog, &recorder, &lock, &scratch)?,
        Checks {
            details: false,
            depth: Depth::Bytes,
            progress: None,
        },
        &stores,
        &[],
        &mut report,
        &mut HashSet::new(),
        &backup.root().join("skipped"),
    )
    .await?;
    assert_eq!(counts(&report), (4, 0, 0, 0));
    assert!(report.troubles.is_empty());
    assert_eq!(report.scratch_warnings, [] as [String; 0]);
    for (version, bytes) in [
        (first, CONTENT),
        (unchanged, CONTENT),
        (changed, changed_bytes),
    ] {
        assert_eq!(backup.seals(version)?, [(true, true); 2]);
        backup.assert_restore(version, bytes).await?;
    }
    Ok(())
}

#[tokio::test]
async fn an_evidence_sink_failure_aborts_repair_and_keeps_the_copy() -> Result<()> {
    let backup = Backup::with_destinations(1, None)?;
    let version = backup.run().await?.version;
    let (hash, _) = backup.pack().await?;
    let dest = *backup.ids()?.first().context("missing disk")?;
    let path = backup.pack_path(0, hash)?;
    let original = fs::read(&path)?;
    fs::write(&path, b"short")?;
    fs::remove_file(backup.source.join("a"))?;

    let scratch = Scratch::new(backup.root().join("missing")).keeping_in_memory(0);
    let catalog = backup.catalog()?;
    let lock = Arc::new(CatalogLock::try_acquire(backup.root(), "t")?);
    let recorder = Recorder::new(catalog.clone(), lock.clone());
    let (stores, refused) = usable_stores(&catalog, &catalog.destinations()?, Some(&lock))?;
    assert!(refused.is_empty());
    let result = repair(
        repairing(&catalog, &recorder, &lock, &scratch)?,
        Checks {
            details: false,
            depth: Depth::Size,
            progress: None,
        },
        &stores,
        &[],
        &mut VerifyReport::of(stores.len()),
        &mut HashSet::new(),
        &backup.root().join("skipped"),
    )
    .await;
    assert!(result.is_err_and(|err| err.is::<crate::storage::SinkFailed>()));
    assert_eq!(backup.copies(dest)?, [hash]);
    assert!(catalog.pack_source(hash).is_ok());
    assert_eq!(backup.seals(version)?, [(true, true)]);
    fs::write(path, original)?;
    backup.assert_restore(version, CONTENT).await
}

#[tokio::test]
async fn intact_evidence_from_the_only_holder_supplies_outstanding_ranges() -> Result<()> {
    let prefix = format!("intact-evidence-{:016x}", rand::random::<u64>());
    let backup = Backup::with_destinations(1, Some(&format!("s3://mock/bucket/{prefix}")))?;
    let (remote, _) = remote_destination(&backup)?;
    // Only the first chunk is referenced. The disk needs less than half the pack.
    let mut padding = [0; 256];
    StdRng::seed_from_u64(9).fill_bytes(&mut padding);
    let hash = seed_remote_pack(&backup, &[CONTENT, &padding]).await?;
    let first = backup.run().await?.version;
    let unchanged = backup.run().await?.version;
    let disk = *backup.ids()?.first().context("missing disk")?;
    let catalog = backup.catalog()?;
    for copy in backup.copies(disk)? {
        fs::remove_file(backup.pack_path(0, copy)?)?;
    }
    fs::remove_file(backup.source.join("a"))?;

    let name = hash.to_hex();
    let whole_reads = Arc::new(AtomicUsize::new(0));
    let range_reads = Arc::new(AtomicUsize::new(0));
    let whole = whole_reads.clone();
    let ranges = range_reads.clone();
    mock::shared().0.add_hook(move |req, state| {
        if req.method != "GET" || !req.key.starts_with(&prefix) || !req.key.ends_with(&name) {
            return None;
        }
        if req.headers.contains_key("range") {
            ranges.fetch_add(1, Ordering::Relaxed);
            return Some(Reply::error(416, "InvalidRange").into());
        }
        match whole.fetch_add(1, Ordering::Relaxed) {
            // The whole fallback sees damaged bytes. Put the intact bytes
            // back when the evidence GET starts, before answering it.
            0 | 1 => *state.objects.get_mut(&req.key)?.last_mut()? ^= 1,
            _ => return Some(Reply::error(403, "AccessDenied").into()),
        }
        None
    });

    let report = backup.repair(Depth::Size).await?;
    assert_eq!(
        (
            report.repaired_by_copy,
            report.repaired_by_reseal,
            report.missing
        ),
        (1, 0, 0)
    );
    assert_eq!(whole_reads.load(Ordering::Relaxed), 2);
    assert_eq!(range_reads.load(Ordering::Relaxed), 2);
    assert_eq!(backup.copies(remote)?, [hash]);
    assert!(catalog.pack_source(hash).is_ok());
    assert_eq!(backup.copies(disk)?.len(), 1);
    for version in [first, unchanged] {
        assert_eq!(backup.seals(version)?, [(true, true); 2]);
        backup.assert_restore(version, CONTENT).await?;
    }
    Ok(())
}

#[tokio::test]
async fn a_verified_whole_retry_keeps_the_holder_available_for_later_packs() -> Result<()> {
    let (backup, prefix) = remote_backup()?;
    let first = seed_remote_pack(&backup, &[CONTENT]).await?;
    let more = b"only the same holder has this later pack";
    let _later = seed_remote_pack(&backup, &[more]).await?;
    fs::write(backup.source.join("b"), more)?;
    let version = backup.run().await?.version;
    for (disk, id) in backup.ids()?.into_iter().take(2).enumerate() {
        let copies = backup.copies(id)?;
        assert_eq!(copies.len(), 2);
        for hash in copies {
            fs::remove_file(backup.pack_path(disk, hash)?)?;
        }
    }
    fs::remove_file(backup.source.join("a"))?;
    fs::remove_file(backup.source.join("b"))?;

    let name = first.to_hex();
    let (mock, _) = mock::shared();
    let mut deny_first = true;
    mock.add_hook(move |req, state| {
        if req.method != "GET" || !req.key.starts_with(&prefix) || !req.key.ends_with(&name) {
            return None;
        }
        let mut request = req.clone();
        if request.headers.remove("range").is_some() {
            return Some(state.answer(&request).into());
        }
        if std::mem::take(&mut deny_first) {
            return Some(Reply::error(403, "AccessDenied").into());
        }
        None
    });

    let report = backup.repair(Depth::Size).await?;
    assert_eq!(
        (report.damaged, report.repaired_by_copy, report.missing),
        (0, 4, 0)
    );
    assert!(
        report
            .troubles
            .as_slice()
            .iter()
            .any(|line| line.contains("range read failed"))
    );
    for (id, _) in backup.ids()?.into_iter().zip(&backup.dests) {
        assert_ne!(backup.copies(id)?, []);
    }
    assert_eq!(backup.seals(version)?, [(true, true); 3]);
    backup.assert_restore(version, CONTENT).await
}

#[tokio::test]
async fn repair_uses_retiring_copy_after_counted_copy_is_lost() -> Result<()> {
    let fx = Backup::new()?;
    fx.run().await?;
    let ids = fx.ids()?;
    let hash = fx.pack().await?.0;
    let first = *ids.first().context("first destination")?;
    let second = *ids.get(1).context("second destination")?;
    let db = rusqlite::Connection::open(fx.root().join("t.db"))?;
    db.execute(
        "UPDATE PackCopies SET state = 'retiring', retired_gen = recorded_gen WHERE dest_id = ?1",
        [first],
    )?;
    fs::remove_file(fx.pack_path(1, hash)?)?;
    let report = fx.repair(Depth::Bytes).await?;
    assert!(report.repaired_by_copy > 0);
    assert_ne!(fx.copies(second)?.len(), 0);
    assert!(fx.pack_path(0, hash)?.is_file());
    fx.assert_restore(1, CONTENT).await?;
    Ok(())
}

#[tokio::test]
async fn an_orphaned_retiring_map_without_debt_stays_off_record() -> Result<()> {
    use crate::storage::BlobStore;
    use std::os::unix::fs::PermissionsExt;
    let fx = Backup::with_destinations(1, None)?;
    fx.run().await?;
    let old = fx.pack().await?.0;
    let dest = *fx.ids()?.first().context("destination")?;
    let (replacement, intents) = fx.propose(&[dest])?;
    let intent = intents.first().context("replacement intent")?;
    store_pack(&fx.store(0)?, &replacement).await?;
    fx.catalog()?
        .record_pack_copy(intent.hash, dest, intent.attempt)?;
    let db = rusqlite::Connection::open(fx.root().join("t.db"))?;
    db.execute(
        "UPDATE Packs SET orphaned = 1 WHERE hash = ?1",
        [old.as_bytes().as_slice()],
    )?;
    db.execute(
        "DELETE FROM PackCopies WHERE pack_id = (SELECT pack_id FROM Packs WHERE hash = ?1)",
        [old.as_bytes().as_slice()],
    )?;
    let old_path = fx.pack_path(0, old)?;
    let mut permissions = fs::metadata(&old_path)?.permissions();
    permissions.set_mode(0o000);
    fs::set_permissions(&old_path, permissions)?;
    let objects = fx.store(0)?.list_packs().await?;
    for _ in 0..2 {
        let report = fx.repair(Depth::Bytes).await?;
        assert_eq!(report.troubles.len(), 0, "orphan bytes were read");
        assert_eq!(report.repaired_by_copy, 0);
        assert_eq!(fx.copies(dest)?, [intent.hash]);
        assert_eq!(fx.store(0)?.list_packs().await?, objects);
    }
    let mut permissions = fs::metadata(&old_path)?.permissions();
    permissions.set_mode(0o600);
    fs::set_permissions(&old_path, permissions)?;
    Ok(())
}

#[tokio::test]
async fn recovery_then_two_repairs_do_not_recount_a_retired_map() -> Result<()> {
    use crate::{engine::recover::Recovery, storage::BlobStore};
    use zeroize::Zeroizing;
    let fx = Backup::with_destinations(1, None)?;
    fx.run().await?;
    let old = fx.pack().await?.0;
    let dest = *fx.ids()?.first().context("destination")?;
    let (replacement, intents) = fx.propose(&[dest])?;
    let intent = intents.first().context("replacement intent")?;
    store_pack(&fx.store(0)?, &replacement).await?;
    fx.catalog()?
        .record_pack_copy(intent.hash, dest, intent.attempt)?;
    rusqlite::Connection::open(fx.root().join("t.db"))?.execute(
        "UPDATE PackCopies SET state = 'retiring', retired_gen = recorded_gen
         WHERE pack_id = (SELECT pack_id FROM Packs WHERE hash = ?1)",
        [old.as_bytes().as_slice()],
    )?;
    fx.run().await?;
    let recovered = fx.root().join("recovered");
    crate::engine::create::make_config_dir(&recovered)?;
    Recovery::begin(&recovered, "t")?
        .recover(
            &escaped_path(fx.dests.first().context("destination path")?),
            None,
            || Ok(Zeroizing::new(fx.words.clone())),
            crate::engine::recover::CONFIRMED,
        )
        .await?;
    let objects = fx.store(0)?.list_packs().await?;
    for _ in 0..2 {
        let report = verify_to(
            &recovered,
            "t",
            Some(CatalogLock::try_acquire(&recovered, "t")?),
            Depth::Bytes,
            None,
        )
        .await?;
        assert_eq!(report.repaired_by_copy, 0);
        assert_eq!(fx.store(0)?.list_packs().await?, objects);
        let catalog = crate::db::sqlite::SqliteCatalog::open_to_read(&recovered.join("t.db"))?;
        assert_eq!(
            catalog
                .packs_page(dest, i64::MIN, 8)?
                .into_iter()
                .map(|pack| pack.hash)
                .collect::<Vec<_>>(),
            [intent.hash]
        );
    }
    Ok(())
}

#[tokio::test]
async fn recovered_retiring_map_supplies_debt_under_a_fresh_key() -> Result<()> {
    use crate::engine::recover::Recovery;
    use zeroize::Zeroizing;
    let fx = Backup::with_destinations(1, None)?;
    let version = fx.run().await?.version;
    let old = fx.pack().await?.0;
    let dest = *fx.ids()?.first().context("destination")?;
    let (replacement, intents) = fx.propose(&[dest])?;
    let intent = intents.first().context("replacement intent")?;
    store_pack(&fx.store(0)?, &replacement).await?;
    fx.catalog()?
        .record_pack_copy(intent.hash, dest, intent.attempt)?;
    rusqlite::Connection::open(fx.root().join("t.db"))?.execute(
        "UPDATE PackCopies SET state = 'retiring', retired_gen = recorded_gen
         WHERE pack_id = (SELECT pack_id FROM Packs WHERE hash = ?1)",
        [old.as_bytes().as_slice()],
    )?;
    fx.run().await?;
    fs::remove_file(fx.pack_path(0, intent.hash)?)?;
    fs::remove_file(fx.source.join("a"))?;
    let recovered = fx.root().join("recovered-debt");
    crate::engine::create::make_config_dir(&recovered)?;
    Recovery::begin(&recovered, "t")?
        .recover(
            &escaped_path(fx.dests.first().context("destination path")?),
            None,
            || Ok(Zeroizing::new(fx.words.clone())),
            crate::engine::recover::CONFIRMED,
        )
        .await?;

    let report = verify_to(
        &recovered,
        "t",
        Some(CatalogLock::try_acquire(&recovered, "t")?),
        Depth::Bytes,
        None,
    )
    .await?;
    assert_eq!(report.missing, 0);
    let catalog = crate::db::sqlite::SqliteCatalog::open_to_read(&recovered.join("t.db"))?;
    let copies = catalog.packs_page(dest, i64::MIN, 8)?;
    assert!(matches!(copies.as_slice(), [saved] if saved.hash != old && saved.hash != intent.hash));
    assert!(fx.pack_path(0, old)?.is_file());
    assert!(matches!(catalog.version_seals(version)?.as_slice(), [seal]
        if seal.dest_id == dest && seal.held_at.is_some() && seal.sealed));
    fs::remove_file(fx.pack_path(0, old)?)?;
    let file = fx.source.join("a");
    let selected = select(&recovered, "t", Some(file.as_os_str()), Some(version))?
        .context("recovered file")?;
    let output = TempRoot::new()?;
    let restored = restore(
        selected,
        crate::engine::recipients::parse_phrase(&fx.words)?,
        &RestoreOptions {
            temp_dir: None,
            into: output.path().to_path_buf(),
            overwrite: false,
            wider_modes: false,
        },
    )
    .await?;
    assert!(restored.is_complete());
    assert_eq!(
        fs::read(output.path().join(file.strip_prefix("/")?))?,
        CONTENT
    );
    Ok(())
}

#[tokio::test]
async fn a_local_retiring_copy_supplies_its_own_debt() -> Result<()> {
    let fx = Backup::with_destinations(1, None)?;
    let old = seed_local_pack(&fx, &[b"dead bytes", CONTENT], 0).await?;
    fx.run().await?;
    let dest = *fx.ids()?.first().context("destination")?;
    let (replacement, intents) = fx.propose(&[dest])?;
    let intent = intents.first().context("replacement intent")?;
    store_pack(&fx.store(0)?, &replacement).await?;
    fx.catalog()?
        .record_pack_copy(intent.hash, dest, intent.attempt)?;
    let db = rusqlite::Connection::open(fx.root().join("t.db"))?;
    db.execute(
        "UPDATE PackCopies SET state = 'retiring', retired_gen = recorded_gen
        WHERE pack_id = (SELECT pack_id FROM Packs WHERE hash = ?1)",
        [old.as_bytes().as_slice()],
    )?;
    fs::remove_file(fx.pack_path(0, intent.hash)?)?;
    fs::remove_file(fx.source.join("a"))?;
    let report = fx.repair(Depth::Bytes).await?;
    assert_eq!(report.missing, 0);
    assert!(report.repaired_by_copy > 0);
    assert!(!fx.copies(dest)?.contains(&old));
    let repaired = fx.copies(dest)?;
    let [saved] = repaired.as_slice() else {
        anyhow::bail!("expected one replacement");
    };
    let map = fx.catalog()?.pack_source(*saved)?;
    assert_eq!(
        fx.catalog()?
            .pack_entries(map.id, dest, crate::db::sqlite::Supply::All)?
            .len(),
        1
    );
    fx.assert_restore(1, CONTENT).await
}

async fn second_retiring_holder_after_first_fails(damaged: bool) -> Result<()> {
    let fx = Backup::with_destinations(2, None)?;
    fx.run().await?;
    let old = fx.pack().await?.0;
    let ids = fx.ids()?;
    let (replacement, intents) = fx.propose(&ids)?;
    for (index, intent) in intents.iter().enumerate() {
        store_pack(&fx.store(index)?, &replacement).await?;
        fx.catalog()?
            .record_pack_copy(intent.hash, intent.dest_id, intent.attempt)?;
        fs::remove_file(fx.pack_path(index, intent.hash)?)?;
    }
    rusqlite::Connection::open(fx.root().join("t.db"))?.execute(
        "UPDATE PackCopies SET state = 'retiring', retired_gen = recorded_gen
         WHERE pack_id = (SELECT pack_id FROM Packs WHERE hash = ?1)",
        [old.as_bytes().as_slice()],
    )?;
    let first = fx.pack_path(0, old)?;
    if damaged {
        let len = usize::try_from(fs::metadata(&first)?.len())?;
        fs::write(first, vec![0; len])?;
    } else {
        fs::remove_file(first)?;
    }
    fs::remove_file(fx.source.join("a"))?;
    let report = fx.repair(Depth::Bytes).await?;
    assert_eq!(report.missing, 0);
    fx.assert_restore(1, CONTENT).await
}

#[tokio::test]
async fn a_gone_first_retiring_holder_does_not_hide_the_second() -> Result<()> {
    Box::pin(second_retiring_holder_after_first_fails(false)).await
}

#[tokio::test]
async fn a_damaged_first_retiring_holder_does_not_hide_the_second() -> Result<()> {
    Box::pin(second_retiring_holder_after_first_fails(true)).await
}

#[tokio::test]
async fn overlapping_retiring_packs_stop_after_one_batch_covers_the_debt() -> Result<()> {
    let (fx, prefix) = remote_backup()?;
    fx.run().await?;
    let (id, store) = remote_destination(&fx)?;
    let mut packs = Vec::new();
    for _ in 0..8 {
        let (spool, intents) = fx.propose(&[id])?;
        let intent = intents.first().context("replacement intent")?;
        store_pack(&store, &spool).await?;
        fx.catalog()?
            .record_pack_copy(intent.hash, intent.dest_id, intent.attempt)?;
        packs.push(intent.hash);
    }
    let db = rusqlite::Connection::open(fx.root().join("t.db"))?;
    db.execute(
        "DELETE FROM PackCopies WHERE pack_id = (SELECT min(pack_id) FROM Packs)",
        [],
    )?;
    db.execute(
        "UPDATE PackCopies SET state = 'retiring', retired_gen = recorded_gen",
        [],
    )?;
    fs::remove_file(fx.source.join("a"))?;
    let before = mock::shared().0.state().log.len();
    let report = fx.repair(Depth::Bytes).await?;
    assert_eq!(report.missing, 0);
    let reads = mock::shared()
        .0
        .state()
        .log
        .iter()
        .skip(before)
        .filter(|line| {
            line.starts_with(&format!("GET {prefix}/"))
                && packs.iter().any(|hash| line.contains(&hash.to_hex()))
        })
        .count();
    assert_eq!(reads, 1, "only the first retiring pack was needed");
    fx.assert_restore(1, CONTENT).await
}

#[tokio::test]
async fn a_counted_whole_copy_supplies_a_target_with_a_retiring_row() -> Result<()> {
    let fx = Backup::with_destinations(3, None)?;
    fx.run().await?;
    let old = fx.pack().await?.0;
    let ids = fx.ids()?;
    let first = *ids.first().context("first destination")?;
    let (replacement, intents) = fx.propose(&[first])?;
    let intent = intents.first().context("replacement intent")?;
    store_pack(&fx.store(0)?, &replacement).await?;
    fx.catalog()?
        .record_pack_copy(intent.hash, intent.dest_id, intent.attempt)?;
    rusqlite::Connection::open(fx.root().join("t.db"))?.execute(
        "UPDATE PackCopies SET state = 'retiring', retired_gen = recorded_gen
         WHERE dest_id = ?1 AND pack_id = (SELECT pack_id FROM Packs WHERE hash = ?2)",
        rusqlite::params![first, old.as_bytes().as_slice()],
    )?;
    fs::remove_file(fx.pack_path(0, intent.hash)?)?;
    fs::remove_file(fx.pack_path(1, old)?)?;
    fs::remove_file(fx.source.join("a"))?;
    let report = fx.repair(Depth::Bytes).await?;
    assert_eq!(report.missing, 0);
    assert!(!fx.copies(first)?.contains(&old));
    fx.assert_restore(1, CONTENT).await
}

#[tokio::test]
async fn counted_peers_supply_two_retiring_only_debtors() -> Result<()> {
    let fx = Backup::with_destinations(5, None)?;
    fx.run().await?;
    let old = fx.pack().await?.0;
    let ids = fx.ids()?;
    let debtors = ids.get(..2).context("debtors")?;
    for (index, &id) in debtors.iter().enumerate() {
        let (replacement, intents) = fx.propose(&[id])?;
        let intent = intents.first().context("replacement intent")?;
        store_pack(&fx.store(index)?, &replacement).await?;
        fx.catalog()?
            .record_pack_copy(intent.hash, intent.dest_id, intent.attempt)?;
        fs::remove_file(fx.pack_path(index, intent.hash)?)?;
        fs::remove_file(fx.pack_path(index, old)?)?;
    }
    let db = rusqlite::Connection::open(fx.root().join("t.db"))?;
    let first = debtors.first().context("first debtor")?;
    let second = debtors.get(1).context("second debtor")?;
    db.execute(
        "UPDATE PackCopies SET state = 'retiring', retired_gen = recorded_gen
         WHERE dest_id IN (?1, ?2) AND pack_id = (SELECT pack_id FROM Packs WHERE hash = ?3)",
        rusqlite::params![first, second, old.as_bytes().as_slice()],
    )?;
    fs::remove_file(fx.source.join("a"))?;
    let report = fx.repair(Depth::Bytes).await?;
    assert_eq!(report.missing, 0);
    for (index, &id) in debtors.iter().enumerate() {
        let copies = fx.copies(id)?;
        assert_eq!(copies.len(), 1);
        let copy = *copies.first().context("new counted copy")?;
        assert_ne!(copy, old);
        assert!(fx.pack_path(index, copy)?.exists());
        assert!(!fx.pack_path(index, old)?.exists());
        let state: String = db.query_row(
            "SELECT state FROM PackCopies WHERE dest_id = ?1 AND pack_id = (SELECT pack_id FROM Packs WHERE hash = ?2)",
            rusqlite::params![id, old.as_bytes().as_slice()],
            |row| row.get(0),
        )?;
        assert_eq!(state, "retiring");
    }
    fx.assert_restore(1, CONTENT).await
}

#[tokio::test]
async fn off_record_pack_supplies_a_retiring_only_debtor() -> Result<()> {
    let prefix = format!("retiring-off-record-{:016x}", rand::random::<u64>());
    let target = format!("s3://mock/bucket/{prefix}");
    let fx = Backup::with_destinations(1, Some(&target))?;
    fx.run().await?;
    let old = fx.pack().await?.0;
    let ids = fx.ids()?;
    let local = *ids.first().context("local destination")?;
    let (remote, _) = remote_destination(&fx)?;
    let (replacement, intents) = fx.propose(&[local])?;
    let intent = intents.first().context("replacement intent")?;
    store_pack(&fx.store(0)?, &replacement).await?;
    fx.catalog()?
        .record_pack_copy(intent.hash, local, intent.attempt)?;
    let db = fx.raw()?;
    db.execute(
        "UPDATE PackCopies SET state = 'retiring', retired_gen = recorded_gen
         WHERE dest_id = ?1 AND pack_id = (SELECT pack_id FROM Packs WHERE hash = ?2)",
        rusqlite::params![local, old.as_bytes().as_slice()],
    )?;
    db.execute(
        "DELETE FROM PackCopies WHERE dest_id = ?1 AND pack_id = (SELECT pack_id FROM Packs WHERE hash = ?2)",
        rusqlite::params![remote, old.as_bytes().as_slice()],
    )?;
    db.execute(
        "DELETE FROM PackCopies WHERE dest_id = ?1 AND pack_id = (SELECT pack_id FROM Packs WHERE hash = ?2)",
        rusqlite::params![local, intent.hash.as_bytes().as_slice()],
    )?;
    fs::remove_file(fx.pack_path(0, old)?)?;
    fs::remove_file(fx.pack_path(0, intent.hash)?)?;
    fs::remove_file(fx.source.join("a"))?;
    assert_eq!(
        fx.catalog()?
            .repair_packs_page(0, &[local], None, None)?
            .into_iter()
            .map(|pack| pack.hash)
            .collect::<Vec<_>>(),
        vec![old]
    );
    let report = fx.repair(Depth::Bytes).await?;
    assert_eq!(report.missing, 0);
    assert!(fx.seals(1)?.first().context("local seal")?.1);
    fx.assert_restore(1, CONTENT).await
}

#[tokio::test]
async fn a_holder_with_an_uncertain_read_is_no_retiring_reader_until_the_next_repair() -> Result<()>
{
    let (fx, prefix) = remote_backup()?;
    fx.run().await?;
    let old = fx.pack().await?.0;
    fs::write(fx.source.join("b"), b"another counted pack")?;
    fx.run().await?;
    let (remote, store) = remote_destination(&fx)?;
    let other = fx
        .copies(remote)?
        .into_iter()
        .find(|hash| *hash != old)
        .context("other pack")?;
    let (replacement, intents) = fx.propose(&[remote])?;
    let intent = intents.first().context("replacement intent")?;
    store_pack(&store, &replacement).await?;
    fx.catalog()?
        .record_pack_copy(intent.hash, remote, intent.attempt)?;
    fx.raw()?.execute(
        "UPDATE PackCopies SET state = 'retiring', retired_gen = recorded_gen
         WHERE dest_id = ?1 AND pack_id = (SELECT pack_id FROM Packs WHERE hash = ?2)",
        rusqlite::params![remote, old.as_bytes().as_slice()],
    )?;
    for disk in 0..2 {
        fs::remove_file(fx.pack_path(disk, old)?)?;
    }
    fs::remove_file(fx.source.join("a"))?;
    mock::shared()
        .0
        .state()
        .objects
        .retain(|key, _| !key.ends_with(&intent.hash.to_hex()));
    let name = other.to_hex();
    let retiring = old.to_hex();
    let denied = Arc::new(AtomicBool::new(true));
    let reads = Arc::new(AtomicUsize::new(0));
    let (deny, seen) = (denied.clone(), reads.clone());
    mock::shared().0.add_hook(move |request, _| {
        if !request.key.starts_with(&prefix) {
            return None;
        }
        if request.key.ends_with(&retiring) {
            seen.fetch_add(1, Ordering::SeqCst);
        }
        (deny.load(Ordering::SeqCst) && request.method == "GET" && request.key.ends_with(&name))
            .then(|| Reply::error(403, "AccessDenied").into())
    });
    // While a read there is uncertain, the destination is no reader, of a
    // retiring copy either: the error is reported and the debt stays.
    let report = fx.repair(Depth::Bytes).await?;
    assert!(
        report
            .troubles
            .iter()
            .any(|why| why.contains("access denied")),
        "{:?}",
        report.troubles
    );
    assert_eq!(reads.load(Ordering::SeqCst), 0);
    assert_eq!(report.missing, 2);
    // The next repair, with the read answered, takes the retiring copy.
    denied.store(false, Ordering::SeqCst);
    let report = fx.repair(Depth::Bytes).await?;
    assert!(reads.load(Ordering::SeqCst) > 0);
    for disk in 0..2 {
        let id = *fx.ids()?.get(disk).context("local id")?;
        assert!(
            fx.copies(id)?
                .iter()
                .any(|hash| *hash != old && *hash != other)
        );
    }
    assert_eq!(report.missing, 0);
    Ok(())
}

#[tokio::test]
async fn counted_alternative_finishes_before_a_retiring_reader_is_tried() -> Result<()> {
    let (fx, prefix) = remote_backup()?;
    fx.run().await?;
    let old = fx.pack().await?.0;
    let (remote, store) = remote_destination(&fx)?;
    let (replacement, intents) = fx.propose(&[remote])?;
    let intent = intents.first().context("replacement intent")?;
    store_pack(&store, &replacement).await?;
    fx.catalog()?
        .record_pack_copy(intent.hash, remote, intent.attempt)?;
    let db = rusqlite::Connection::open(fx.root().join("t.db"))?;
    db.execute(
        "UPDATE PackCopies SET state = 'retiring', retired_gen = recorded_gen
        WHERE dest_id = ?1 AND pack_id = (SELECT pack_id FROM Packs WHERE hash = ?2)",
        rusqlite::params![remote, old.as_bytes().as_slice()],
    )?;
    let path = fx.pack_path(0, old)?;
    let len = fs::metadata(&path)?.len();
    fs::write(path, vec![0; usize::try_from(len)?])?;
    fs::remove_file(fx.pack_path(1, old)?)?;
    fs::remove_file(fx.source.join("a"))?;
    let before = mock::shared().0.state().log.len();
    let report = fx.repair(Depth::Size).await?;
    assert_eq!(report.missing, 0);
    let requests = mock::shared()
        .0
        .state()
        .log
        .iter()
        .skip(before)
        .filter(|line| line.starts_with(&format!("GET {prefix}/")) && line.contains("/packs/"))
        .cloned()
        .collect::<Vec<_>>();
    assert!(
        requests
            .iter()
            .any(|line| line.contains(&intent.hash.to_hex())),
        "{requests:?}"
    );
    assert!(
        requests.iter().all(|line| !line.contains(&old.to_hex())),
        "{requests:?}"
    );
    Ok(())
}

#[tokio::test]
async fn repair_reseals_an_indirect_value_from_a_file_or_directory() -> Result<()> {
    use crate::engine::run::pack_testing::{HOOKS, Hooks};
    use crate::utils::attributes::{SYSTEM, encoding::test_snapshot};

    let name: &[u8] = if SYSTEM == 3 { b"large" } else { b"user.large" };
    for directory in [false, true] {
        let backup = Backup::new()?;
        let path = backup.source.join("a");
        if directory {
            fs::remove_file(&path)?;
            fs::create_dir(&path)?;
        } else {
            fs::write(&path, b"")?;
        }
        let value = vec![b'v'; 100 * 1024];
        let mut changed = value.clone();
        *changed.last_mut().context("attribute byte")? ^= 1;
        let hook = |bytes: &[u8]| {
            let mut snapshot = test_snapshot(name, bytes);
            if directory {
                snapshot.default = crate::utils::attributes::ABSENT;
            }
            let path = path.clone();
            Hooks {
                attribute_capture: Some(Arc::new(move |candidate| {
                    (candidate == path).then(|| snapshot.clone())
                })),
                ..Hooks::default()
            }
        };
        let version = HOOKS.scope(hook(&value), backup.run()).await?.version;
        let lost = backup.lose_local_copies().await?;
        let mismatched = HOOKS
            .scope(hook(&changed), backup.repair(Depth::Bytes))
            .await?;
        assert_eq!(mismatched.repaired_by_reseal, 0);
        let repaired = HOOKS
            .scope(hook(&value), backup.repair(Depth::Bytes))
            .await?;
        assert!(
            repaired.repaired_by_reseal > 0,
            "missing: {}",
            repaired.missing
        );
        for dest in backup.ids()? {
            assert!(matches!(backup.copies(dest)?.as_slice(), [fresh] if *fresh != lost));
        }
        assert_eq!(backup.seals(version)?, vec![(true, true); 2]);
    }
    Ok(())
}

/// What a repair works with, for the backup of `catalog` under `lock`: the
/// writer's keys and a new session.
fn repairing<'a>(
    catalog: &'a SqliteCatalog,
    recorder: &'a Recorder,
    lock: &Arc<CatalogLock>,
    scratch: &'a Scratch,
) -> Result<Repair<'a>> {
    let writer = catalog.format1_writer(lock)?;
    Ok(Repair {
        catalog,
        recorder,
        sealing: Sealing {
            keys: SealKeys::new(writer.credential()?.backup_keys())?,
            scratch: scratch.clone(),
        },
        sessions: writer.session_sealer(lock, 0)?,
        scratch,
    })
}
