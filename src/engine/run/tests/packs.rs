use super::*;
use crate::{
    engine::{
        create::{CreateBackupRequest, new_with_layout},
        pack::PackBuilder,
        testing::{namespace_dir, set_destinations},
    },
    storage::{
        BlobStore, ObjectKey, PackHash, check_pack, local::LocalStore, read_range, store_pack,
    },
    utils::{
        chunk::{ChunkHash, PackKey, PackKeyWrap},
        crypto::BackupKeys,
    },
};
use rusqlite::{Connection, params};

struct PackBackup {
    root: TempRoot,
    sources: Vec<PathBuf>,
    destinations: Vec<PathBuf>,
    keys: BackupKeys,
    naming: NamingKey,
}

impl PackBackup {
    fn new(dests: usize) -> Result<Self> {
        let root = TempRoot::new()?;
        let paths = TestPaths::new(root.path());
        let sources = paths.sources();
        for source in &sources {
            fs::create_dir(source)?;
        }
        let destinations = (0..dests)
            .map(|i| root.path().join(format!("destination-{i}")))
            .collect::<Vec<_>>();
        let created = new_with_layout(
            CreateBackupRequest {
                name: "pack".into(),
                config_dir: root.path().to_path_buf(),
                directories: sources.clone(),
                files: Vec::new(),
                destinations: destinations.iter().map(|path| escaped_path(path)).collect(),
            },
            Layout::Packs,
        )?;
        let phrase = Mnemonic::parse_in_normalized(Language::English, &created.recovery_phrase)?;
        let keys = backup_keys(&phrase)?;
        let naming = Arc::new(keys.naming_key.clone());
        Ok(Self {
            root,
            sources,
            destinations,
            keys,
            naming,
        })
    }

    fn request(&self, progress: Option<ProgressCallback>) -> Result<RunBackupRequest> {
        let root = self.root.path();
        Ok(RunBackupRequest {
            name: "pack".into(),
            config_dir: root.to_path_buf(),
            ignore_rules: IgnoreRules::backupignore_only(),
            dry_run: false,
            rehash: false,
            unchecked: Unchecked::NONE,
            accept_unmounted: Vec::new(),
            temp_dir: None,
            progress,
            naming_key: self.naming.clone(),
            catalog_key: wkey::cached_keys(root, "pack")?.catalog_key,
            lock: CatalogLock::try_acquire(root, "pack")?,
        })
    }

    async fn run(&self) -> Result<RunBackupResult> {
        run(self.request(None)?).await
    }

    fn catalog(&self) -> Result<SqliteCatalog> {
        SqliteCatalog::open(&self.root.path().join("pack.db"))
    }

    fn raw(&self) -> Result<Connection> {
        Ok(Connection::open(self.root.path().join("pack.db"))?)
    }

    fn source(&self) -> Result<&Path> {
        Ok(self.sources.first().context("missing source")?)
    }

    fn store(&self, index: usize) -> Result<LocalStore> {
        Ok(LocalStore::new(namespace_dir(
            self.destinations
                .get(index)
                .context("missing destination")?,
        )?))
    }

    fn add_destination(&self) -> Result<PathBuf> {
        let second = self.root.path().join("new-destination");
        let mut all = self
            .destinations
            .iter()
            .map(PathBuf::as_path)
            .collect::<Vec<_>>();
        all.push(&second);
        set_destinations(self.root.path(), "pack", &all)?;
        Ok(second)
    }
}

fn count(raw: &Connection, table: &str) -> Result<i64> {
    Ok(
        raw.query_row(&format!("SELECT count(*) FROM {table}"), [], |row| {
            row.get(0)
        })?,
    )
}

#[tokio::test]
async fn first_pack_run_deduplicates_contents_and_chunks_and_skips_unchanged_files() -> Result<()> {
    let backup = PackBackup::new(1)?;
    let mut first = vec![b'a'; 1024 * 1024];
    first.extend(b"first tail");
    let mut second = vec![b'a'; 1024 * 1024];
    second.extend(b"second tail");
    let source = backup.source()?;
    fs::write(source.join("a"), &first)?;
    fs::write(source.join("a-copy"), &first)?;
    fs::write(source.join("b"), &second)?;
    fs::write(source.join("empty"), b"")?;

    let first = backup.run().await?;
    assert!(first.stored_packs > 0);
    assert_eq!(first.stored_blobs, 0);
    assert!(
        first
            .destinations
            .iter()
            .all(|dest| dest.held && dest.sealed)
    );
    let raw = backup.raw()?;
    for (table, count) in [
        ("Files", 3),
        ("ContentChunks", 4),
        ("Chunks", 3),
        ("Encodings", 3),
        ("BlobCopies", 0),
        ("PackIntents", 0),
    ] {
        assert_eq!(
            raw.query_row(&format!("SELECT count(*) FROM {table}"), [], |row| row
                .get::<_, i64>(0))?,
            count
        );
    }
    let store = backup.store(0)?;
    let packs = store.list_packs().await?;
    assert_eq!(packs.len(), first.stored_packs);
    // Publication and holding advance for an unchanged version without any pack write.
    let again = backup.run().await?;
    assert_eq!((again.version, again.stored_packs), (2, 0));
    assert!(
        again
            .destinations
            .iter()
            .all(|dest| dest.held && dest.sealed && dest.stored == 0)
    );
    assert_eq!(store.list_packs().await?, packs);
    assert_eq!(
        contents(backup.catalog()?.restore_entries(1)?),
        contents(backup.catalog()?.restore_entries(2)?)
    );
    Ok(())
}

#[tokio::test]
async fn a_new_target_gets_recorded_packs_once_without_reopening_the_source() -> Result<()> {
    let backup = PackBackup::new(1)?;
    let mut bytes = vec![b'x'; 1024 * 1024];
    bytes.extend(b"tail");
    let path = backup.source()?.join("shared");
    fs::write(&path, bytes)?;
    let first = backup.run().await?;
    assert_eq!(first.stored_packs, 1);
    let second = backup.add_destination()?;
    let original_path = path.clone();
    let progress: ProgressCallback = Arc::new(move |event| {
        if matches!(event, RunProgress::StorePhaseStarted(_)) {
            assert!(fs::remove_file(&path).is_ok());
        }
    });
    let next = run(backup.request(Some(progress))?).await?;
    assert_eq!(next.skipped_entries, 0);
    assert_eq!(next.stored_packs, 1);
    assert!(
        next.destinations
            .iter()
            .all(|dest| dest.held && dest.sealed)
    );
    assert_eq!(
        next.destinations
            .iter()
            .map(|dest| dest.stored)
            .collect::<Vec<_>>(),
        vec![0, 1]
    );
    let existing = backup.store(0)?.list_packs().await?;
    let backfilled = LocalStore::new(namespace_dir(&second)?)
        .list_packs()
        .await?;
    let hashes = |packs: Vec<_>| packs.into_iter().map(|(hash, _)| hash).collect::<Vec<_>>();
    assert_eq!(hashes(existing), hashes(backfilled));
    assert_eq!(
        backup
            .catalog()?
            .restore_entries(next.version)?
            .first()
            .context("missing restored entry")?
            .path,
        original_path
    );
    assert!(
        !backup
            .catalog()?
            .version_seals(first.version)?
            .last()
            .context("missing new destination")?
            .sealed
    );
    Ok(())
}

#[tokio::test]
async fn a_new_content_backfills_its_shared_chunk_before_sealing_its_new_chunk() -> Result<()> {
    let backup = PackBackup::new(1)?;
    let source = backup.source()?;
    let mut initial = vec![b'x'; 1024 * 1024];
    let mut changed = initial.clone();
    initial.extend(b"old tail");
    changed.extend(b"new tail");
    let old = source.join("old");
    fs::write(&old, initial)?;
    backup.run().await?;
    let second = backup.add_destination()?;
    // The old content is no longer in the scan, so the shared chunk can
    // select its pack only when the new content is read to seal it.
    fs::remove_file(old)?;
    fs::write(source.join("new"), changed)?;

    let result = backup.run().await?;
    assert_eq!(result.stored_packs, 2);
    assert_eq!(count(&backup.raw()?, "Encodings")?, 3);
    assert!(
        result
            .destinations
            .iter()
            .all(|dest| dest.held && dest.sealed)
    );
    let store = LocalStore::new(namespace_dir(&second)?);
    assert_eq!(store.list_packs().await?.len(), 2);
    Ok(())
}

#[tokio::test]
async fn a_pack_catalog_without_destinations_records_manifests_for_later_backfill() -> Result<()> {
    let backup = PackBackup::new(0)?;
    fs::write(backup.source()?.join("file"), b"source bytes")?;
    let first = backup.run().await?;
    assert_eq!(first.stored_packs, 0);
    assert_eq!(count(&backup.raw()?, "ContentChunks")?, 1);
    assert_eq!(count(&backup.raw()?, "Encodings")?, 0);

    backup.add_destination()?;
    let next = backup.run().await?;
    assert_eq!(next.stored_packs, 1);
    assert!(
        next.destinations
            .iter()
            .all(|dest| dest.held && dest.sealed)
    );
    Ok(())
}

#[tokio::test]
async fn a_failed_pack_target_leaves_the_other_held_and_sealed() -> Result<()> {
    let backup = PackBackup::new(2)?;
    fs::write(backup.source()?.join("file"), b"contents")?;
    let bad = backup
        .destinations
        .first()
        .context("missing first destination")?;
    fs::write(
        namespace_dir(bad)?.join("packs"),
        b"prevent making a pack shard",
    )?;
    let result = backup.run().await?;
    let [failed, supplied] = result.destinations.as_slice() else {
        anyhow::bail!("expected two destinations");
    };
    assert!(matches!(failed.outcome, DestinationOutcome::Failed(_)));
    assert_eq!(failed.stored, 0);
    assert!(!failed.held && !failed.sealed);
    assert_eq!(supplied.outcome, DestinationOutcome::Supplied);
    assert!(supplied.held && supplied.sealed);
    assert_eq!((supplied.stored, result.stored_packs), (1, 1));
    assert_eq!(result.destination_count, 1);
    assert_eq!(backup.store(1)?.list_packs().await?.len(), 1);
    Ok(())
}

#[tokio::test]
async fn the_next_run_takes_up_stops_after_proposal_and_after_put() -> Result<()> {
    for put in [false, true] {
        let backup = PackBackup::new(1)?;
        let bytes = b"source data";
        fs::write(backup.source()?.join("file"), bytes)?;
        let catalog = backup.catalog()?;
        let dest = catalog
            .destinations()?
            .first()
            .context("missing destination")?
            .id;
        let scratch = Scratch::new(backup.root.path());
        let mut builder = PackBuilder::new(&scratch)?;
        builder.push(bytes, &backup.naming)?;
        let (pack, proposal) = builder.finish(&backup.keys.public_key)?;
        catalog.propose_pack(&proposal, &[dest])?;
        let store = backup.store(0)?;
        if put {
            store_pack(&store, &pack).await?;
        }
        let result = backup.run().await?;
        assert_eq!(result.stored_packs, usize::from(!put));
        assert!(
            result
                .destinations
                .iter()
                .all(|dest| dest.held && dest.sealed)
        );
        assert_eq!(catalog.pack_intents(&[dest])?, []);
        let packs = store.list_packs().await?;
        assert_eq!(packs.len(), 1);
        assert_eq!(
            packs.first().context("missing pack")?.0 == proposal.hash,
            put
        );
        assert_eq!(count(&backup.raw()?, "Packs")?, 1);
        assert_eq!(count(&backup.raw()?, "Encodings")?, 1);
        assert_eq!(count(&backup.raw()?, "KeyWraps")?, 1);
    }
    Ok(())
}

#[tokio::test]
async fn a_damaged_source_pack_is_resealed_from_source_for_the_new_target() -> Result<()> {
    let backup = PackBackup::new(1)?;
    fs::write(backup.source()?.join("file"), b"source bytes")?;
    backup.run().await?;
    let first = backup.store(0)?.list_packs().await?;
    let (hash, meta) = first.first().context("missing source pack")?;
    let name = hash.to_hex();
    let namespace = namespace_dir(backup.destinations.first().context("missing destination")?)?;
    let pack = namespace
        .join("packs")
        .join(name.get(..2).context("missing pack shard")?)
        .join(name);
    fs::write(pack, vec![0; usize::try_from(meta.size)?])?;
    let second = backup.add_destination()?;

    let result = backup.run().await?;
    assert_eq!(result.stored_packs, 1);
    let store = LocalStore::new(namespace_dir(&second)?);
    assert!(
        store
            .head(&ObjectKey::Pack(*hash, meta.size))
            .await?
            .is_none()
    );
    let copied = store.list_packs().await?;
    let (new_hash, new_meta) = copied.first().context("missing resealed pack")?;
    assert!(matches!(
        check_pack(&store, *new_hash, new_meta.size).await?,
        BlobCopy::Blob(())
    ));
    Ok(())
}

#[tokio::test]
async fn a_carried_content_without_a_copy_leaves_the_target_incomplete() -> Result<()> {
    let backup = PackBackup::new(1)?;
    let mount = backup.source()?.join("mnt");
    fs::create_dir(&mount)?;
    let path = mount.join("carried");
    fs::write(&path, b"on the mount")?;
    let first = backup.run().await?;
    let catalog = backup.catalog()?;
    let dest = catalog
        .destinations()?
        .first()
        .context("missing destination")?
        .id;
    let packs = backup.store(0)?.list_packs().await?;
    let hash = packs.first().context("missing pack")?.0;
    catalog.record_pack_lost(hash, dest)?;
    // Simulate an unmounted source volume. The old object still on disk at
    // the destination cannot supply a chunk without its recorded copy.
    backup.raw()?.execute(
        "INSERT INTO MountPoints (version_id, path, dev, ino) VALUES (?1, ?2, 7, 0)",
        params![first.version, mount.as_os_str().as_encoded_bytes()],
    )?;
    fs::remove_file(&path)?;

    let next = backup.run().await?;
    let destination = next.destinations.first().context("missing report")?;
    assert!(!destination.held && !destination.sealed);
    assert!(
        matches!(&destination.outcome, DestinationOutcome::Failed(why) if why.contains("missing chunks"))
    );
    assert_eq!(next.stored_packs, 0);
    assert_eq!(
        catalog
            .restore_entries(next.version)?
            .first()
            .context("missing carried file")?
            .path,
        path
    );
    Ok(())
}

#[tokio::test]
async fn a_source_changed_after_scan_is_not_recorded_as_the_scanned_content() -> Result<()> {
    let backup = PackBackup::new(1)?;
    let path = backup.source()?.join("file");
    fs::write(&path, b"scanned")?;
    let progress: ProgressCallback = Arc::new(move |event| {
        if matches!(event, RunProgress::StorePhaseStarted(_)) {
            assert!(fs::write(&path, b"changed after scan").is_ok());
        }
    });
    let result = run(backup.request(Some(progress))?).await?;
    let catalog = backup.catalog()?;
    assert_eq!(result.skipped_entries, 1);
    assert_eq!(catalog.count_rows("Files")?, 0);
    assert_eq!(catalog.restore_entries(result.version)?, []);
    Ok(())
}

#[tokio::test]
async fn ten_pack_versions_match_snapshots_and_open_from_each_held_destination() -> Result<()> {
    let backup = PackBackup::new(2)?;
    let root = backup.root.path();
    let paths = TestPaths::new(root);
    let mut expected = BTreeMap::new();
    let mut versions = Vec::new();
    record_initial_versions(
        root,
        "pack",
        &paths,
        &mut expected,
        &mut versions,
        &backup.naming,
    )
    .await?;
    record_changed_versions(
        root,
        "pack",
        &paths,
        &mut expected,
        &mut versions,
        &backup.naming,
    )
    .await?;
    record_deleted_versions(
        root,
        "pack",
        &paths,
        &mut expected,
        &mut versions,
        &backup.naming,
    )
    .await?;
    let catalog = backup.catalog()?;
    let raw = backup.raw()?;
    assert_eq!(catalog.count_rows("Files")?, 6);
    assert_eq!(count(&backup.raw()?, "ContentChunks")?, 6);
    assert_eq!(catalog.count_file_entries()?, 10);
    assert_eq!(catalog.count_active_file_names()?, 3);
    assert_recovery_material_is_not_stored(&catalog)?;

    for expected in &versions {
        assert_restore_entries(&catalog, root, expected)?;
        let seals = catalog.version_seals(expected.version)?;
        assert_eq!(seals.len(), 2);
        for seal in seals {
            assert!(seal.held_at.is_some() && seal.sealed);
            let store = LocalStore::new(namespace_dir(Path::new(&seal.target))?);
            for (_, id) in &expected.entries {
                assert_open_manifest(&backup.keys, &raw, *id, seal.dest_id, &store).await?;
            }
        }
    }
    for (index, dest) in catalog.destinations()?.iter().enumerate() {
        assert_pack_copies(&raw, dest.id, &backup.store(index)?).await?;
    }
    Ok(())
}

async fn assert_pack_copies(raw: &Connection, dest: i64, store: &LocalStore) -> Result<()> {
    let mut query = raw.prepare(
        "SELECT p.hash, p.len FROM Packs AS p JOIN PackCopies AS pc USING (pack_id)
         WHERE pc.dest_id = ?1 AND pc.state = 'uploaded'",
    )?;
    let copies = query
        .query_map([dest], |row| {
            Ok((
                PackHash::from_bytes(row.get(0)?),
                u64::from(row.get::<_, u32>(1)?),
            ))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    assert_ne!(copies, []);
    assert_eq!(store.list_packs().await?.len(), copies.len());
    for (hash, len) in copies {
        assert!(matches!(
            check_pack(store, hash, len).await?,
            BlobCopy::Blob(())
        ));
    }
    Ok(())
}

async fn assert_open_manifest(
    keys: &BackupKeys,
    raw: &Connection,
    id: ContentId,
    dest: i64,
    store: &LocalStore,
) -> Result<()> {
    let count: i64 = raw.query_row("SELECT chunks FROM Files WHERE hash = ?1", [id], |row| {
        row.get(0)
    })?;
    let mut query = raw.prepare(
        "SELECT c.seq, c.offset, h.hash, h.size, p.hash, p.len, pe.offset, e.enc_len,
                e.enc_hash, e.seq, k.ident, kw.wrapped, kw.ephemeral_public_key
         FROM Files AS f JOIN ContentChunks AS c ON c.content_id = f.file_id
         JOIN Chunks AS h USING (chunk_id) JOIN Encodings AS e USING (chunk_id)
         JOIN PackEntries AS pe USING (enc_id) JOIN Packs AS p USING (pack_id)
         JOIN PackCopies AS pc USING (pack_id) JOIN Keys AS k USING (key_id)
         JOIN KeyWraps AS kw USING (key_id)
         WHERE f.hash = ?1 AND pc.dest_id = ?2 AND pc.state = 'uploaded'
         ORDER BY c.seq, p.pack_id",
    )?;
    let mut rows = query.query(params![id, dest])?;
    let mut hasher = blake3::Hasher::new_keyed(&keys.naming_key);
    let mut next = 0;
    let mut plain_offset = 0;
    while let Some(row) = rows.next()? {
        let seq = row.get::<_, i64>(0)?;
        if seq < next {
            continue;
        }
        assert_eq!(seq, next);
        assert_eq!(row.get::<_, i64>(1)?, plain_offset);
        let size = row.get::<_, u32>(3)?;
        let offset = u64::try_from(row.get::<_, i64>(6)?)?;
        let length = u64::from(row.get::<_, u32>(7)?);
        let encoding = read_range(
            store,
            PackHash::from_bytes(row.get(4)?),
            u64::from(row.get::<_, u32>(5)?),
            offset..offset + length,
        )
        .await?;
        let wrap = PackKeyWrap {
            key_id: row.get(10)?,
            wrapped: row.get(11)?,
            ephemeral_public_key: row.get(12)?,
        };
        let opened = PackKey::unwrap(&wrap, &keys.private_key)?.open(
            u64::try_from(row.get::<_, i64>(9)?)?,
            &keys.naming_key,
            ChunkHash::from_bytes(row.get(2)?),
            size as usize,
            &encoding,
        )?;
        assert_eq!(opened.digest.hash, row.get::<_, [u8; 32]>(8)?);
        assert_eq!(opened.digest.len, length);
        hasher.update(&opened.plaintext);
        plain_offset += i64::from(size);
        next += 1;
    }
    assert_eq!(next, count);
    assert_eq!(ContentId::from_bytes(*hasher.finalize().as_bytes()), id);
    Ok(())
}
