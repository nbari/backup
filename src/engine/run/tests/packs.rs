mod live_files;

use super::super::packs::testing::{HOOKS, Hooks};
use super::*;
use crate::db::sqlite::{EncodingSource, Idents, ManifestChunk, Supply};
use crate::{
    engine::{
        create::{CreateBackupRequest, created},
        pack::repack,
        recover::Recovery,
        restore::{RestoreOptions, RestoreReport, restore, select},
        testing::{namespace_dir, seal_pack, set_destinations},
    },
    storage::{
        BlobCopy, BlobStore, ObjectKey, ObjectMeta, PackHash, check_pack, local::LocalStore,
        read_pack, read_range, spool::Scratch, store_pack,
    },
    utils::{
        chunk::{ChunkHash, MAX_CHUNK_LEN},
        cutter::{Cutter, FastCdc, gear_table, uncut_bytes},
    },
};
use rusqlite::{Connection, params};
use std::{
    os::unix::fs::{FileExt, MetadataExt, PermissionsExt},
    sync::atomic::AtomicUsize,
    time::Duration,
};

struct PackBackup {
    root: TempRoot,
    sources: Vec<PathBuf>,
    destinations: Vec<PathBuf>,
    keys: crate::engine::recipients::Unlocked,
    naming: Arc<SealKeys>,
    phrase: Zeroizing<String>,
}

impl PackBackup {
    async fn run_reporting(&self) -> Result<(Result<()>, RunBackupResult)> {
        let mut report = None;
        let result = run_reported(
            self.request(None)?,
            &mut Vec::new(),
            None,
            None,
            (true, false),
            None,
            &mut report,
        )
        .await;
        Ok((result, report.context("missing run report")?))
    }

    fn new(dests: usize) -> Result<Self> {
        Self::with_remote(dests, None)
    }

    fn with_remote(dests: usize, remote: Option<&str>) -> Result<Self> {
        let root = TempRoot::new()?;
        let paths = TestPaths::new(root.path());
        let sources = paths.sources();
        for source in &sources {
            fs::create_dir(source)?;
        }
        let destinations = (0..dests)
            .map(|i| root.path().join(format!("destination-{i}")))
            .collect::<Vec<_>>();
        let created = created(CreateBackupRequest {
            retention: Vec::new(),
            name: "pack".into(),
            config_dir: root.path().to_path_buf(),
            directories: sources.clone(),
            files: Vec::new(),
            destinations: destinations
                .iter()
                .map(|path| escaped_path(path))
                .chain(remote.map(str::to_owned))
                .collect(),
        })?;
        let catalog = SqliteCatalog::open(&root.path().join("pack.db"))?;
        let keys =
            crate::engine::recipients::unlock(&catalog, words(&created.recovery_phrase)?, "pack")?;
        let naming = SealKeys::new(keys.backup_keys())?;
        Ok(Self {
            root,
            sources,
            destinations,
            keys,
            naming,
            phrase: Zeroizing::new(created.recovery_phrase),
        })
    }

    fn with_fixed_key() -> Result<Self> {
        use crate::format1::{
            text::KeyFile,
            tree::{FounderRoot, Generation, Term, TermSalt},
        };

        let root = TempRoot::new()?;
        let sources = TestPaths::new(root.path()).sources();
        for source in &sources {
            fs::create_dir(source)?;
        }
        let phrase = format!("{}art", "abandon ".repeat(23));
        let founder = FounderRoot::from_words(words(&phrase)?)?;
        let writer = founder.issue_writer(
            Term::new(1)?,
            TermSalt::parse(&[17; 32])?,
            Generation::new(1)?,
        )?;
        let db_path = root.path().join("pack.db");
        let catalog = SqliteCatalog::initialize(&db_path)?;
        catalog.save_definition(&writer, &sources, &[], &[], &Idents::new(), &[])?;
        KeyFile::new(writer, None)?.save(&catalog.format1_key_path())?;
        let keys = crate::engine::recipients::unlock(&catalog, words(&phrase)?, "pack")?;
        let destination = root.path().join("destination-0");
        set_destinations(root.path(), "pack", &[&destination])?;
        Ok(Self {
            root,
            sources,
            destinations: vec![destination],
            naming: SealKeys::new(keys.backup_keys())?,
            keys,
            phrase: Zeroizing::new(phrase),
        })
    }

    fn request(&self, progress: Option<ProgressCallback>) -> Result<RunBackupRequest> {
        let root = self.root.path();
        Ok(RunBackupRequest {
            label: None,
            name: "pack".into(),
            config_dir: root.to_path_buf(),
            ignore_rules: IgnoreRules::backupignore_only(),
            dry_run: false,
            rehash: false,
            unchecked: Unchecked::NONE,
            accept_unmounted: Vec::new(),
            carry_unmounted: None,
            allow_absent: false,
            temp_dir: None,
            progress,
            lock: CatalogLock::try_acquire(root, "pack")?,
        })
    }

    async fn run(&self) -> Result<RunBackupResult> {
        run(self.request(None)?).await
    }

    async fn restored(&self, version: i64, path: &Path) -> Result<Vec<u8>> {
        let output = TempRoot::new()?;
        self.restore_into(version, output.path()).await?;
        Ok(fs::read(output.path().join(path.strip_prefix("/")?))?)
    }

    async fn restore_into(&self, version: i64, output: &Path) -> Result<RestoreReport> {
        let selection =
            select(self.root.path(), "pack", None, Some(version))?.context("missing version")?;
        let phrase = words(&self.phrase)?;
        let report = restore(
            selection,
            phrase,
            &RestoreOptions {
                temp_dir: None,
                into: output.to_path_buf(),
                overwrite: false,
                wider_modes: false,
            },
        )
        .await?;
        assert_eq!(report.restored, report.selected);
        Ok(report)
    }

    fn catalog(&self) -> Result<SqliteCatalog> {
        SqliteCatalog::open(&self.root.path().join("pack.db"))
    }

    fn status(&self) -> Result<crate::engine::status::Report> {
        crate::engine::status::status(
            self.root.path(),
            "pack",
            jiff::Timestamp::now().as_second(),
            None,
            None,
        )
    }

    fn raw(&self) -> Result<Connection> {
        Ok(Connection::open(self.root.path().join("pack.db"))?)
    }

    fn uncut_prefix(&self) -> Result<Vec<u8>> {
        let byte = uncut_bytes(&self.naming)
            .next()
            .context("missing fixture byte")?;
        Ok(vec![byte; MAX_CHUNK_LEN])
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

fn version_chunks(catalog: &SqliteCatalog, version: i64) -> Result<Vec<ManifestChunk>> {
    let files = catalog.restore_entries(version)?;
    let [file] = files.as_slice() else {
        anyhow::bail!("expected one versioned file");
    };
    let manifest = catalog.content_manifest(&file.hash)?;
    let mut rows = Vec::new();
    while (rows.len() as u64) < manifest.chunks {
        let page = catalog.manifest_page(&manifest, rows.len() as u64)?;
        anyhow::ensure!(!page.is_empty(), "incomplete fixture manifest");
        rows.extend(page);
    }
    Ok(rows)
}

#[tokio::test]
async fn inserting_bytes_reuses_existing_chunks_and_both_versions_restore() -> Result<()> {
    // Keep the gear table fixed so the edit affects exactly one chunk.
    let backup = PackBackup::with_fixed_key()?;
    let path = backup.source()?.join("shifted");
    let mut original = vec![0; 48 << 20];
    blake3::Hasher::new()
        .update(b"insert in the middle")
        .finalize_xof()
        .fill(&mut original);
    fs::write(&path, &original)?;

    let first = backup.run().await?;
    assert_eq!(first.read_files, 1);
    let raw = backup.raw()?;
    let chunks = count(&raw, "Chunks")?;
    let encodings = count(&raw, "Encodings")?;
    assert!(chunks > 30);
    assert_eq!(chunks, encodings);

    let (prefix, suffix) = original.split_at(original.len() / 2);
    let inserted = b"inserted without overwriting";
    let mut edited = Vec::with_capacity(original.len() + inserted.len());
    edited.extend_from_slice(prefix);
    edited.extend_from_slice(inserted);
    edited.extend_from_slice(suffix);
    fs::write(&path, &edited)?;
    let second = backup.run().await?;
    assert_eq!(second.read_files, 1);
    assert_eq!(second.version, first.version + 1);
    for run in [&first, &second] {
        assert!(run.destinations.iter().all(|dest| dest.held && dest.sealed));
    }
    let new_chunks = count(&raw, "Chunks")? - chunks;
    let new_encodings = count(&raw, "Encodings")? - encodings;
    println!(
        "Middle insertion added {new_chunks} chunks and {new_encodings} encodings to {chunks} original chunks"
    );
    assert!((1..=6).contains(&new_chunks) && new_chunks == new_encodings);

    let catalog = backup.catalog()?;
    let before = version_chunks(&catalog, first.version)?;
    let after = version_chunks(&catalog, second.version)?;
    let insertion = prefix.len() as u64;
    let shift = inserted.len() as u64;
    let extent = |row: &ManifestChunk| (row.offset, row.size, row.hash);
    let leading = before
        .iter()
        .take_while(|row| row.offset + row.size <= insertion)
        .map(extent)
        .collect::<Vec<_>>();
    let trailing = before
        .iter()
        .filter(|row| row.offset >= insertion)
        .map(|row| (row.offset + shift, row.size, row.hash))
        .collect::<Vec<_>>();
    assert!(!leading.is_empty() && !trailing.is_empty());
    assert_eq!(
        after
            .iter()
            .take_while(|row| row.offset + row.size <= insertion)
            .map(extent)
            .collect::<Vec<_>>(),
        leading
    );
    assert_eq!(
        after
            .iter()
            .filter(|row| row.offset >= insertion + shift)
            .map(extent)
            .collect::<Vec<_>>(),
        trailing
    );

    assert!(backup.restored(first.version, &path).await? == original);
    assert!(backup.restored(second.version, &path).await? == edited);
    let unchanged = backup.run().await?;
    assert_eq!(unchanged.stored_packs, 0);
    assert_eq!(count(&raw, "Encodings")?, encodings + new_encodings);
    Ok(())
}

#[tokio::test]
async fn packing_many_small_files_uses_far_fewer_destination_objects() -> Result<()> {
    use rand::{RngExt, SeedableRng, rngs::StdRng};

    const DIRECTORIES: usize = 100;
    const PER_DIRECTORY: usize = 100;
    let backup = PackBackup::new(1)?;
    let source = backup.source()?;
    let mut random = StdRng::seed_from_u64(43);
    let mut bytes = vec![0; 20 << 10];
    for directory in 0..DIRECTORIES {
        let path = source.join(directory.to_string());
        fs::create_dir(&path)?;
        for file in 0..PER_DIRECTORY {
            let size = random.random_range(1024..=bytes.len());
            let contents = bytes.get_mut(..size).context("invalid fixture size")?;
            random.fill(contents);
            fs::write(path.join(file.to_string()), contents)?;
        }
    }

    let run = backup.run().await?;
    let files = DIRECTORIES * PER_DIRECTORY;
    assert_eq!(run.scanned_files, files);
    assert!(run.destinations.iter().all(|dest| dest.held && dest.sealed));
    assert_eq!(usize::try_from(count(&backup.raw()?, "Chunks")?)?, files);

    let destination = backup.destinations.first().context("missing destination")?;
    let mut objects = 0;
    for entry in ignore::WalkBuilder::new(destination)
        .standard_filters(false)
        .build()
    {
        if entry?.file_type().is_some_and(|kind| kind.is_file()) {
            objects += 1;
        }
    }
    println!(
        "Small-file tree stored {objects} destination objects for {files} files ({files} whole-file blobs)"
    );
    assert!(objects > run.stored_packs && objects < files / 100);
    Ok(())
}

#[tokio::test]
async fn first_pack_run_deduplicates_contents_and_chunks_and_skips_unchanged_files() -> Result<()> {
    let backup = PackBackup::new(1)?;
    let mut first = backup.uncut_prefix()?;
    let mut second = first.clone();
    first.extend(b"first tail");
    second.extend(b"second tail");
    let source = backup.source()?;
    fs::write(source.join("a"), &first)?;
    fs::write(source.join("a-copy"), &first)?;
    fs::write(source.join("b"), &second)?;
    fs::write(source.join("empty"), b"")?;

    let first = backup.run().await?;
    assert!(first.stored_packs > 0);
    assert!(
        first
            .destinations
            .iter()
            .all(|dest| dest.held && dest.sealed)
    );
    let raw = backup.raw()?;
    for (table, count) in [
        ("Contents", 3),
        ("ContentChunks", 4),
        ("Chunks", 3),
        ("Encodings", 3),
        ("WriteIntents", 0),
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
async fn store_progress_counts_unchanged_content_groups_across_pages() -> Result<()> {
    let backup = PackBackup::new(1)?;
    let source = backup.source()?;
    for i in 0..257_u32 {
        fs::write(source.join(i.to_string()), i.to_le_bytes())?;
    }
    let first = backup.run().await?;
    fs::write(source.join("0"), b"changed contents")?;
    let progress = Arc::new(Mutex::new(None));
    let capture: ProgressCallback = {
        let progress = progress.clone();
        Arc::new(move |event| {
            let mut progress = progress.lock().unwrap_or_else(PoisonError::into_inner);
            match event {
                RunProgress::StorePhaseStarted(total) => *progress = Some((0, total)),
                RunProgress::ContentGroupsExamined(groups) => {
                    if let Some((position, _)) = &mut *progress {
                        *position += groups;
                    }
                }
                RunProgress::FileFinished => {
                    if let Some((position, _)) = &mut *progress {
                        *position += 1;
                    }
                }
                _ => {}
            }
        })
    };
    let second = run(backup.request(Some(capture))?).await?;
    assert_eq!(
        (first.version, second.version, second.stored_packs),
        (1, 2, 1)
    );
    assert_eq!(
        *progress.lock().unwrap_or_else(PoisonError::into_inner),
        Some((257, 257))
    );
    // The terminal's meter knows the groups without that callback.
    fs::write(source.join("0"), b"changed again")?;
    let meter = Arc::new(crate::engine::progress::Progress::with_scan_workers(1));
    let mut probes = Vec::new();
    super::super::run_with_probes(
        backup.request(None)?,
        &mut probes,
        None,
        Some(&meter),
        false,
    )
    .await?;
    let starts = meter.starts.lock().unwrap_or_else(PoisonError::into_inner);
    assert!(
        starts.contains(&(super::super::Phase::Contents, Some(257))),
        "{starts:?}"
    );
    Ok(())
}

fn assert_resalted_packs(original: &[(PackHash, ObjectMeta)], copies: &[(PackHash, ObjectMeta)]) {
    let lengths = |packs: &[(PackHash, ObjectMeta)]| {
        let mut lengths: Vec<_> = packs.iter().map(|(_, meta)| meta.size).collect();
        lengths.sort_unstable();
        lengths
    };
    assert_eq!(lengths(original), lengths(copies));
    assert!(
        copies
            .iter()
            .all(|(copy, _)| original.iter().all(|(hash, _)| copy != hash))
    );
}

#[tokio::test]
async fn a_new_target_gets_recorded_packs_once_without_reopening_the_source() -> Result<()> {
    let backup = PackBackup::new(1)?;
    let mut bytes = backup.uncut_prefix()?;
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
    assert_eq!(existing.len(), 1);
    assert_resalted_packs(&existing, &backfilled);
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
        backup
            .catalog()?
            .version_seals(first.version)?
            .last()
            .context("missing new destination")?
            .sealed
    );
    Ok(())
}

struct PartialBackfill {
    backup: PackBackup,
    target: LocalStore,
    target_id: i64,
    file: PathBuf,
    bytes: Vec<u8>,
    original: EncodingSource,
    original_path: PathBuf,
    chunk: ChunkHash,
}

impl PartialBackfill {
    async fn new() -> Result<Self> {
        let backup = PackBackup::new(1)?;
        let file = backup.source()?.join("two chunks");
        let mut bytes = backup.uncut_prefix()?;
        bytes.extend_from_slice(b"unique tail");
        fs::write(&file, &bytes)?;
        tokio::time::sleep(crate::utils::stat::RACY_MARGIN).await;
        backup.run().await?;

        let target_path = backup.add_destination()?;
        let target = LocalStore::new(namespace_dir(&target_path)?);
        let catalog = backup.catalog()?;
        let target_id = catalog.destinations()?.last().context("missing target")?.id;
        let chunk = ChunkHash::of(b"unique tail", &backup.naming);
        let original = catalog
            .encoding_sources(chunk, (0, 0))?
            .into_iter()
            .next()
            .context("missing original encoding")?;
        let original_path = pack_path(
            backup.destinations.first().context("missing holder")?,
            original.pack,
        )?;
        let fixture = Self {
            backup,
            target,
            target_id,
            file,
            bytes,
            original,
            original_path,
            chunk,
        };
        let (spool, proposal) = fixture.repack_entry(false).await?;
        catalog.propose_repack(&proposal, target_id)?;
        let intents = catalog.write_intents(&[target_id])?;
        let intent = intents.first().context("missing initial intent")?;
        store_pack(&fixture.target, &spool).await?;
        catalog.record_pack_copy(proposal.hash, target_id, intent.attempt)?;
        Ok(fixture)
    }

    async fn repack_entry(&self, tail: bool) -> Result<repack::Repacked> {
        let catalog = self.backup.catalog()?;
        let scratch = Scratch::new(self.backup.root.path());
        let source = catalog.pack_source(self.original.pack)?;
        let entries = catalog.pack_entries(source.id, self.target_id, Supply::All)?;
        let selected = entries
            .into_iter()
            .filter(|entry| (entry.chunk == self.chunk) == tail)
            .collect();
        let BlobCopy::Blob(spool) =
            read_pack(&self.backup.store(0)?, source.hash, source.len, &scratch).await?
        else {
            anyhow::bail!("cannot read original pack");
        };
        repack::resalt(scratch, spool, selected).await
    }

    fn damage_at(&self, offset: u64) -> Result<()> {
        let file = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&self.original_path)?;
        let mut byte = [0];
        file.read_exact_at(&mut byte, offset)?;
        let [old] = byte;
        file.write_all_at(&[old ^ 1], offset)?;
        Ok(())
    }
}

#[tokio::test]
async fn backfill_reuses_only_the_missing_encoding_and_restore_can_use_its_new_pack() -> Result<()>
{
    let fixture = PartialBackfill::new().await?;
    // The other encoding is already held at the target. Corrupting it at
    // the holder must not stop backfill of the requested tail.
    let entries = fixture.backup.catalog()?.pack_entries(
        fixture.original.cursor.1,
        fixture.target_id,
        Supply::All,
    )?;
    fixture.damage_at(entries.first().context("missing first entry")?.offset)?;
    let result = fixture.backup.run().await?;
    assert_eq!(result.stored_packs, 1);
    assert!(
        result
            .destinations
            .iter()
            .all(|dest| dest.held && dest.sealed)
    );
    let catalog = fixture.backup.catalog()?;
    let locations = catalog.encoding_sources(fixture.chunk, (0, 0))?;
    let [original, copied] = locations.as_slice() else {
        anyhow::bail!("expected two locations for the tail");
    };
    assert_eq!(original.cursor.0, copied.cursor.0);
    assert_eq!(original.key_id, copied.key_id);
    assert_eq!(original.digest, copied.digest);
    assert_eq!(copied.holders, vec![fixture.target_id]);
    assert_ne!(original.pack, copied.pack);
    crate::format1::pack::PackExtent::new(copied.offset + copied.digest.len, copied.pack_len)?
        .check_encodings(std::iter::once(
            copied.offset..copied.offset + copied.digest.len,
        ))?;
    assert_eq!(count(&fixture.backup.raw()?, "Encodings")?, 2);
    assert_eq!(count(&fixture.backup.raw()?, "SessionWraps")?, 1);
    catalog.check()?;
    fs::remove_file(&fixture.original_path)?;
    assert_eq!(
        fixture
            .backup
            .restored(result.version, &fixture.file)
            .await?,
        fixture.bytes
    );
    Ok(())
}

#[tokio::test]
async fn a_bad_encoding_range_is_refused_and_the_run_preserves_the_holders_copy() -> Result<()> {
    let fixture = PartialBackfill::new().await?;
    fixture.damage_at(fixture.original.offset)?;
    let request = fixture
        .backup
        .request(Some(remove_at_store_start(vec![fixture.file])))?;
    let result = run(request).await?;
    assert_eq!(result.stored_packs, 0);
    let [holder, target] = result.destinations.as_slice() else {
        anyhow::bail!("expected two destinations");
    };
    assert!(
        matches!(&holder.outcome, DestinationOutcome::Failed(why) if why.contains("is damaged"))
    );
    assert!(!target.held && !target.sealed);
    let catalog = fixture.backup.catalog()?;
    assert_eq!(catalog.losses()?, 0);
    let locations = catalog.encoding_sources(fixture.chunk, (0, 0))?;
    assert!(
        matches!(locations.as_slice(), [original] if original.holders == fixture.original.holders)
    );
    assert_eq!(fixture.target.list_packs().await?.len(), 1);
    Ok(())
}

#[tokio::test]
async fn a_repack_put_before_a_stop_is_counted_by_the_next_run() -> Result<()> {
    let fixture = PartialBackfill::new().await?;
    let (spool, proposal) = fixture.repack_entry(true).await?;
    let catalog = fixture.backup.catalog()?;
    catalog.propose_repack(&proposal, fixture.target_id)?;
    store_pack(&fixture.target, &spool).await?;
    // The process stopped after creating the pack and before recording its copy.
    assert!(
        catalog
            .pack_entries(
                fixture.original.cursor.1,
                fixture.target_id,
                Supply::Repair(None)
            )?
            .iter()
            .any(|entry| entry.chunk == fixture.chunk)
    );
    fs::remove_file(&fixture.original_path)?;
    let opens = Arc::new(AtomicUsize::default());
    let hooks = Hooks {
        source_opened: Some(Arc::new({
            let opens = opens.clone();
            move |_| {
                opens.fetch_add(1, Ordering::Relaxed);
                Ok(())
            }
        })),
        ..Hooks::default()
    };
    let result = HOOKS.scope(hooks, fixture.backup.run()).await?;
    assert_eq!(opens.load(Ordering::Relaxed), 0);
    assert_eq!(result.stored_packs, 0);
    assert!(
        result
            .destinations
            .last()
            .is_some_and(|dest| dest.held && dest.sealed)
    );
    assert_eq!(catalog.write_intents(&[fixture.target_id])?, []);
    assert!(
        catalog
            .encoding_sources(fixture.chunk, (0, 0))?
            .iter()
            .any(|location| location.pack == proposal.hash
                && location.holders == vec![fixture.target_id])
    );
    assert_eq!(
        fixture
            .backup
            .restored(result.version, &fixture.file)
            .await?,
        fixture.bytes
    );
    Ok(())
}

fn remove_at_store_start(paths: Vec<PathBuf>) -> ProgressCallback {
    Arc::new(move |event| {
        if matches!(event, RunProgress::StorePhaseStarted(_)) {
            for path in &paths {
                assert!(fs::remove_file(path).is_ok());
            }
        }
    })
}

#[tokio::test]
async fn a_target_with_an_unrelated_pack_finishes_from_a_holder_alone() -> Result<()> {
    for restart in [false, true] {
        let backup = PackBackup::new(1)?;
        let source = backup.source()?;
        let paths = vec![source.join("one"), source.join("two")];
        for path in &paths {
            fs::write(path, path.as_os_str().as_encoded_bytes())?;
            assert_eq!(backup.run().await?.stored_packs, 1);
        }
        let target = backup.add_destination()?;
        let store = LocalStore::new(namespace_dir(&target)?);
        let catalog = backup.catalog()?;
        if restart {
            let writes = AtomicUsize::new(0);
            let hook = Hooks {
                before_write: Some(Arc::new(move |_, _| {
                    anyhow::ensure!(
                        writes.fetch_add(1, Ordering::Relaxed) == 0,
                        "stop after first copy"
                    );
                    Ok(())
                })),
                ..Hooks::default()
            };
            let request = backup.request(Some(remove_at_store_start(paths.clone())))?;
            assert!(matches!(
                HOOKS.scope(hook, run(request)).await,
                Err(err) if err.to_string().contains("stop after first copy")
            ));
            assert_eq!(store.list_packs().await?.len(), 1);
            assert_eq!(catalog.latest_version()?, Some(2));
            for path in &paths {
                fs::write(path, path.as_os_str().as_encoded_bytes())?;
            }
        }

        let request = backup.request(Some(remove_at_store_start(paths.clone())))?;
        let result = run(request).await?;
        assert_eq!(result.skipped_entries, 0);
        assert_eq!(result.stored_packs, if restart { 1 } else { 2 });
        assert_resalted_packs(
            &backup.store(0)?.list_packs().await?,
            &store.list_packs().await?,
        );
        assert!(paths.iter().all(|path| !path.exists()));
        let entries = catalog.restore_entries(result.version)?;
        assert_eq!(entries.len(), 2);
        let destination = catalog
            .version_seals(result.version)?
            .pop()
            .context("missing target seal")?;
        assert!(destination.held_at.is_some() && destination.sealed);
        for version in 1..=2 {
            let seals = catalog.version_seals(version)?;
            assert_eq!(seals.len(), 2);
            assert!(seals.iter().all(|s| s.held_at.is_some() && s.sealed));
        }
        for entry in entries {
            assert_open_manifest(
                &backup.keys,
                &backup.raw()?,
                entry.hash,
                destination.dest_id,
                &store,
            )
            .await?;
        }
    }
    Ok(())
}

fn pack_path(destination: &Path, hash: PackHash) -> Result<PathBuf> {
    let name = hash.to_hex();
    Ok(namespace_dir(destination)?
        .join("packs")
        .join(name.get(..2).context("missing pack shard")?)
        .join(name))
}

#[tokio::test]
async fn a_failed_pack_read_keeps_its_holder_unheld_and_reports_the_pack() -> Result<()> {
    for outcome in ["damaged", "gone", "unread"] {
        if outcome == "unread" && rustix::process::geteuid().is_root() {
            continue;
        }
        let backup = PackBackup::new(2)?;
        let file = backup.source()?.join("file");
        fs::write(&file, b"only the other holder can supply this")?;
        let first = backup.run().await?;
        let packs = backup.store(0)?.list_packs().await?;
        let (hash, meta) = packs.first().context("missing pack")?;
        let path = pack_path(
            backup.destinations.first().context("missing holder")?,
            *hash,
        )?;
        let expected = match outcome {
            "damaged" => {
                fs::write(&path, vec![0; usize::try_from(meta.size)?])?;
                format!("pack {hash} is damaged. Run verify --repair --deep")
            }
            "gone" => {
                fs::remove_file(&path)?;
                format!("pack {hash} is gone. Run verify --repair")
            }
            _ => {
                fs::set_permissions(&path, fs::Permissions::from_mode(0o000))?;
                format!("read error for pack {hash}:")
            }
        };
        let target = backup.add_destination()?;
        let result = run(backup.request(Some(remove_at_store_start(vec![file])))?).await;
        if outcome == "unread" {
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
        }
        let result = result?;
        let [bad, good, new] = result.destinations.as_slice() else {
            anyhow::bail!("expected three destination reports");
        };
        if outcome == "unread" {
            assert!(matches!(&bad.outcome, DestinationOutcome::Failed(why)
                if why.starts_with(&expected) && !why.contains("verify --repair")));
        } else {
            assert_eq!(bad.outcome, DestinationOutcome::Failed(expected));
        }
        assert_eq!((bad.held, bad.sealed, bad.stored), (false, false, 0));
        assert_eq!(good.outcome, DestinationOutcome::Supplied);
        assert_eq!((good.held, good.sealed, good.stored), (true, true, 0));
        assert_eq!(new.outcome, DestinationOutcome::Supplied);
        assert_eq!((new.held, new.sealed, new.stored), (true, true, 1));
        assert_eq!(result.skipped_entries, 0);
        assert_eq!(count(&backup.raw()?, "PackCopies")?, 3);
        let recorded = backup.catalog()?.version_seals(first.version)?;
        assert!(recorded.first().context("missing prior seal")?.sealed);
        assert_resalted_packs(
            &packs,
            &LocalStore::new(namespace_dir(&target)?)
                .list_packs()
                .await?,
        );
    }
    Ok(())
}

fn unmount_source(backup: &PackBackup, mount: &Path, version: i64) -> Result<()> {
    backup.raw()?.execute(
        "INSERT INTO MountPoints (version_id, path, dev, ino) VALUES (?1, ?2, 7, 0)",
        params![version, mount.as_os_str().as_encoded_bytes()],
    )?;
    fs::remove_dir_all(mount)?;
    Ok(())
}

#[tokio::test]
async fn recovery_gets_the_latest_catalog_from_a_holder_that_lost_an_old_pack() -> Result<()> {
    let backup = PackBackup::new(2)?;
    let [first, other] = backup.destinations.as_slice() else {
        anyhow::bail!("expected two original destinations");
    };
    let source = backup.source()?;
    let mount = source.join("mount");
    fs::create_dir(&mount)?;
    fs::write(mount.join("old"), b"older contents")?;
    backup.run().await?;
    let v2 = backup.run().await?;
    assert_eq!((v2.version, v2.stored_packs), (2, 0));
    let catalog = backup.catalog()?;
    let old = catalog.restore_entries(v2.version)?;
    let packs = backup.store(0)?.list_packs().await?;
    let (old_pack, _) = packs.first().context("missing old pack")?;
    fs::remove_file(pack_path(first, *old_pack)?)?;

    // The new pack is stored before backfill of the carried file begins.
    unmount_source(&backup, &mount, v2.version)?;
    let new = source.join("new");
    let data = b"new contents for version three";
    fs::write(&new, data)?;
    let added = backup.add_destination()?;
    let v3 = backup.run().await?;
    assert_eq!(v3.version, 3);
    let [unheld, healthy, recipient] = v3.destinations.as_slice() else {
        anyhow::bail!("expected three destination reports");
    };
    assert_eq!(
        (unheld.held, unheld.sealed, unheld.stored),
        (false, false, 1)
    );
    assert_eq!(
        unheld.outcome,
        DestinationOutcome::Failed(format!("pack {old_pack} is gone. Run verify --repair"))
    );
    assert!(healthy.held && healthy.sealed && recipient.held && recipient.sealed);
    assert!(
        catalog
            .version_seals(v2.version)?
            .first()
            .context("missing v2 seal")?
            .sealed
    );

    fs::remove_dir_all(other)?;
    fs::remove_dir_all(added)?;
    let config = backup.root.path().join("recovered");
    crate::engine::create::make_config_dir(&config)?;
    let recovered = Recovery::begin(&config, "pack")?
        .recover(
            &escaped_path(first),
            None,
            || Ok(backup.phrase.clone()),
            crate::engine::recover::CONFIRMED,
        )
        .await?;
    assert_eq!(recovered.version, 3);
    let recovered_catalog = SqliteCatalog::open_to_read(&recovered.db_path)?;
    assert_eq!(recovered_catalog.restore_entries(v2.version)?, old);
    let entries = recovered_catalog.restore_entries(v3.version)?;
    assert!(old.iter().all(|entry| {
        let mut carried = entry.clone();
        carried.state = 2;
        entries.contains(&carried)
    }));
    assert_eq!(entries.len(), old.len() + 1);
    let hash = entries
        .iter()
        .find(|entry| entry.path == new)
        .context("missing new entry")?
        .hash;
    assert_eq!(hash, blake3_keyed_bytes(data, &backup.naming));
    let dest = recovered_catalog
        .destinations()?
        .first()
        .context("missing recovered destination")?
        .id;
    assert_open_manifest(
        &backup.keys,
        &Connection::open(&recovered.db_path)?,
        hash,
        dest,
        &backup.store(0)?,
    )
    .await
}

#[tokio::test]
async fn complementary_holders_supply_carried_files_after_one_pack_read_fails() -> Result<()> {
    let backup = PackBackup::new(2)?;
    let [first, second] = backup.destinations.as_slice() else {
        anyhow::bail!("expected two holders");
    };
    let mount = backup.source()?.join("mount");
    fs::create_dir(&mount)?;
    fs::write(mount.join("x"), b"only B has X")?;
    backup.run().await?;
    let packs = backup.store(0)?.list_packs().await?;
    let (x, _) = packs.first().context("missing X pack")?;
    fs::write(mount.join("y"), b"only A has Y")?;
    let v2 = backup.run().await?;
    let original = backup.store(0)?.list_packs().await?;
    let (y, _) = original
        .iter()
        .find(|(hash, _)| hash != x)
        .context("missing Y pack")?;
    fs::remove_file(pack_path(first, *x)?)?;
    fs::remove_file(pack_path(second, *y)?)?;
    unmount_source(&backup, &mount, v2.version)?;
    let added = backup.add_destination()?;

    let result = backup.run().await?;
    assert_eq!((result.version, result.stored_packs), (3, 2));
    let [bad, _, recipient] = result.destinations.as_slice() else {
        anyhow::bail!("expected three destination reports");
    };
    assert_eq!(
        bad.outcome,
        DestinationOutcome::Failed(format!("pack {x} is gone. Run verify --repair"))
    );
    assert!(!bad.held && !bad.sealed);
    assert_eq!(
        (recipient.stored, recipient.held, recipient.sealed),
        (2, true, true)
    );
    let store = LocalStore::new(namespace_dir(&added)?);
    assert_resalted_packs(&original, &store.list_packs().await?);
    let catalog = backup.catalog()?;
    let entries = catalog.restore_entries(result.version)?;
    let mut carried = catalog.restore_entries(v2.version)?;
    for entry in &mut carried {
        entry.state = 2;
    }
    assert_eq!(entries, carried);
    let dest = catalog
        .destinations()?
        .last()
        .context("missing recipient")?
        .id;
    for entry in entries {
        assert_open_manifest(&backup.keys, &backup.raw()?, entry.hash, dest, &store).await?;
    }
    Ok(())
}

#[tokio::test]
async fn backfill_pages_distinct_chunks_and_skips_a_rejected_pack_read() -> Result<()> {
    use std::io::Write;

    const CHUNKS: usize = 129;
    let backup = PackBackup::new(1)?;
    let path = backup.source()?.join("many repeated chunks");
    let mut file = fs::File::create(&path)?;
    let block = backup.uncut_prefix()?;
    if block.first() == Some(&0) {
        file.set_len((CHUNKS * MAX_CHUNK_LEN) as u64)?;
    } else {
        for _ in 0..CHUNKS {
            file.write_all(&block)?;
        }
    }
    drop(file);
    tokio::time::sleep(crate::utils::stat::RACY_MARGIN + std::time::Duration::from_millis(50))
        .await;
    backup.run().await?;
    assert_eq!(
        usize::try_from(count(&backup.raw()?, "ContentChunks")?)?,
        CHUNKS
    );
    assert_eq!(count(&backup.raw()?, "Chunks")?, 1);
    let packs = backup.store(0)?.list_packs().await?;
    let hash = packs.first().context("missing pack")?.0;
    fs::remove_file(pack_path(
        backup.destinations.first().context("missing holder")?,
        hash,
    )?)?;
    backup.add_destination()?;
    let plans = Arc::new(AtomicUsize::new(0));
    let attempts = Arc::new(AtomicUsize::new(0));
    let hooks = Hooks {
        pack_plans: Some(plans.clone()),
        read_attempts: Some(attempts.clone()),
        ..Hooks::default()
    };
    let request = backup.request(Some(remove_at_store_start(vec![path])))?;
    let result = HOOKS.scope(hooks, run(request)).await?;
    assert_eq!(result.stored_packs, 0);
    // Both the scanned and carried passes can select this pack, even though
    // the file repeats the same chunk. The pack is planned and read once.
    assert_eq!(plans.load(Ordering::Relaxed), 1);
    assert_eq!(attempts.load(Ordering::Relaxed), 1);
    Ok(())
}

#[tokio::test]
async fn backfill_from_a_later_holder_supplies_an_earlier_versions_tail() -> Result<()> {
    let backup = PackBackup::new(2)?;
    let [a, b] = backup.destinations.as_slice() else {
        anyhow::bail!("expected two disks");
    };
    let file = backup.source()?.join("file");
    let prefix = backup.uncut_prefix()?;
    let mut original = prefix.clone();
    original.extend_from_slice(b"tail of the first version only");
    fs::write(&file, &original)?;
    let first = backup.run().await?;
    assert_eq!((first.version, first.stored_packs), (1, 1));
    let original_pack = first_pack_path(&backup).await?;

    fs::write(&file, &prefix)?;
    tokio::time::sleep(crate::utils::stat::RACY_MARGIN).await;
    let changed = backup.run().await?;
    assert_eq!(
        (changed.version, changed.read_files, changed.stored_packs),
        (2, 1, 0)
    );
    damage_pack_tail(&original_pack)?;
    let target = backup.add_destination()?;

    let filled = backup.run().await?;
    assert_eq!((filled.read_files, filled.stored_packs), (0, 1));
    let catalog = backup.catalog()?;
    let copied = LocalStore::new(namespace_dir(&target)?)
        .list_packs()
        .await?;
    let [(hash, _)] = copied.as_slice() else {
        anyhow::bail!("expected one backfill pack");
    };
    let pack = catalog.pack_source(*hash)?;
    assert_eq!(catalog.pack_entries(pack.id, 0, Supply::All)?.len(), 2);

    let later = backup.run().await?;
    assert_eq!((later.read_files, later.stored_packs), (0, 0));
    let seals = catalog.version_seals(first.version)?;
    let seal = seals.last().context("missing backfill destination")?;
    assert!(seal.held_at.is_some() && seal.sealed);

    fs::rename(a, backup.root.path().join("away-a"))?;
    fs::rename(b, backup.root.path().join("away-b"))?;
    assert_eq!(backup.restored(first.version, &file).await?, original);
    assert_eq!(backup.restored(changed.version, &file).await?, prefix);
    Ok(())
}

async fn backfill_earlier_tail_from_a_different_pack(first_disk_away: bool) -> Result<()> {
    let backup = PackBackup::new(2)?;
    let [a, b] = backup.destinations.as_slice() else {
        anyhow::bail!("expected two disks");
    };
    let first_missing = if first_disk_away { a } else { b };
    let away = backup.root.path().join("away");
    let file = backup.source()?.join("file");
    let prefix = backup.uncut_prefix()?;
    let mut original = prefix.clone();
    original.extend_from_slice(b"tail of the first version only");
    fs::write(&file, &original)?;
    fs::rename(first_missing, &away)?;
    tokio::time::sleep(crate::utils::stat::RACY_MARGIN).await;
    let first = backup.run().await?;
    fs::rename(&away, first_missing)?;
    let second = backup.run().await?;
    assert_eq!((second.read_files, second.stored_packs), (0, 1));
    assert_ne!(
        backup.store(0)?.list_packs().await?,
        backup.store(1)?.list_packs().await?
    );
    let damaged = first_pack_path(&backup).await?;

    fs::write(&file, &prefix)?;
    tokio::time::sleep(crate::utils::stat::RACY_MARGIN).await;
    let changed = backup.run().await?;
    assert_eq!((changed.read_files, changed.stored_packs), (1, 0));
    damage_pack_tail(&damaged)?;
    backup.add_destination()?;
    let filled = backup.run().await?;
    assert_eq!(filled.read_files, 0);

    let raw = backup.raw()?;
    let chunks_at_new_disk = || -> Result<i64> {
        Ok(raw.query_row(
            "SELECT count(DISTINCT e.chunk_id)
             FROM PackCopies AS pc JOIN PackEntries USING (pack_id) JOIN Encodings AS e USING (enc_id)
             WHERE pc.dest_id = (SELECT max(dest_id) FROM Destinations)
               AND pc.state IN ('uploaded', 'verified')",
            [],
            |row| row.get(0),
        )?)
    };
    assert_eq!(count(&raw, "Chunks")?, 2);
    assert_eq!(chunks_at_new_disk()?, 2);
    let later = backup.run().await?;
    assert_eq!((later.read_files, later.stored_packs), (0, 0));
    assert_eq!(chunks_at_new_disk()?, 2);
    let catalog = backup.catalog()?;
    for version in [first.version, second.version, changed.version] {
        let seals = catalog.version_seals(version)?;
        let seal = seals.last().context("missing backfill destination")?;
        assert!(seal.held_at.is_some() && seal.sealed, "version {version}");
    }

    fs::rename(a, backup.root.path().join("away-a"))?;
    fs::rename(b, backup.root.path().join("away-b"))?;
    assert_eq!(backup.restored(first.version, &file).await?, original);
    assert_eq!(backup.restored(changed.version, &file).await?, prefix);
    Ok(())
}

#[tokio::test]
async fn backfill_finds_an_earlier_versions_tail_in_a_lower_numbered_pack() -> Result<()> {
    Box::pin(backfill_earlier_tail_from_a_different_pack(true)).await
}

#[tokio::test]
async fn backfill_finds_an_earlier_versions_tail_in_a_higher_numbered_pack() -> Result<()> {
    Box::pin(backfill_earlier_tail_from_a_different_pack(false)).await
}

async fn first_pack_path(backup: &PackBackup) -> Result<PathBuf> {
    let packs = backup.store(0)?.list_packs().await?;
    let [(hash, _)] = packs.as_slice() else {
        anyhow::bail!("expected one original pack");
    };
    pack_path(backup.destinations.first().context("missing disk")?, *hash)
}

fn damage_pack_tail(path: &Path) -> Result<()> {
    let mut bytes = fs::read(path)?;
    *bytes.last_mut().context("missing pack tail")? ^= 1;
    fs::write(path, bytes)?;
    Ok(())
}

async fn backfill_tries_the_later_whole_copy(unreadable: bool) -> Result<()> {
    let backup = PackBackup::new(2)?;
    let file = backup.source()?.join("file");
    let mut bytes = backup.uncut_prefix()?;
    bytes.extend_from_slice(b"tail of the current version");
    fs::write(&file, bytes)?;
    tokio::time::sleep(crate::utils::stat::RACY_MARGIN).await;
    let first = backup.run().await?;
    assert_eq!(first.stored_packs, 1);
    let pack = first_pack_path(&backup).await?;
    if unreadable {
        fs::set_permissions(&pack, fs::Permissions::from_mode(0o000))?;
        if fs::File::open(&pack).is_ok() {
            return Ok(());
        }
    } else {
        damage_pack_tail(&pack)?;
    }
    backup.add_destination()?;

    let reads = Arc::new(AtomicUsize::new(0));
    let hooks = Hooks {
        read_attempts: Some(reads.clone()),
        ..Hooks::default()
    };
    let result = HOOKS.scope(hooks, backup.run()).await?;
    assert_eq!((result.read_files, result.stored_packs), (0, 1));
    assert_eq!(reads.load(Ordering::Relaxed), 2);
    Ok(())
}

#[tokio::test]
async fn backfill_tries_the_later_whole_copy_before_ranges_on_a_damaged_holder() -> Result<()> {
    backfill_tries_the_later_whole_copy(false).await
}

#[tokio::test]
async fn backfill_tries_the_later_whole_copy_before_ranges_on_an_unreadable_holder() -> Result<()> {
    backfill_tries_the_later_whole_copy(true).await
}

#[tokio::test]
async fn a_new_content_backfills_its_shared_chunk_before_sealing_its_new_chunk() -> Result<()> {
    let backup = PackBackup::new(1)?;
    let source = backup.source()?;
    let mut initial = backup.uncut_prefix()?;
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
async fn a_stopped_metadata_only_run_leaves_manifests_for_retry() -> Result<()> {
    let backup = PackBackup::new(0)?;
    fs::write(backup.source()?.join("file"), b"source bytes")?;
    let error = run_metadata_only(backup.request(None)?)
        .await
        .err()
        .context("recorded a metadata-only version with unstored bytes")?;
    assert!(
        error.to_string().contains("no stored pack location"),
        "{error:#}"
    );
    assert_eq!(backup.catalog()?.latest_version()?, None);
    assert_eq!(count(&backup.raw()?, "ContentChunks")?, 0);
    assert_eq!(count(&backup.raw()?, "ContentMap")?, 1);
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
async fn a_rewritten_file_stays_torn_until_read_stably() -> Result<()> {
    use std::io::Write;

    let backup = PackBackup::new(1)?;
    let path = backup.source()?.join("file");
    fs::write(&path, b"a")?;
    let reads = Arc::new(AtomicUsize::new(0));
    let hook = Hooks {
        source_read: Some(Arc::new({
            let reads = reads.clone();
            move |path| {
                let generation = reads.fetch_add(1, Ordering::Relaxed);
                let first = if generation % 2 == 0 { b'x' } else { b'z' };
                fs::OpenOptions::new()
                    .write(true)
                    .open(path)?
                    .write_all_at(&[first], 0)?;
                fs::OpenOptions::new()
                    .append(true)
                    .open(path)?
                    .write_all(b"b")?;
                Ok(())
            }
        })),
        ..Hooks::default()
    };
    let first = HOOKS.scope(hook.clone(), backup.run()).await?;
    assert_eq!(reads.load(Ordering::Relaxed), 3);
    assert_eq!(
        (first.read_files, first.torn_files, first.skipped_entries),
        (1, 1, 0)
    );
    assert_eq!(first.torn_paths.as_slice(), std::slice::from_ref(&path));
    assert!(fs::read_to_string(&first.skipped_files_log)?.contains(&escaped_path(&path)));
    assert_eq!(backup.restored(first.version, &path).await?, b"a");
    assert_eq!(count(&backup.raw()?, "Contents")?, 1);
    assert_eq!(count(&backup.raw()?, "Encodings")?, 3);

    let catalog = backup.catalog()?;
    let entries = catalog.view_entries(first.version, None)?;
    let Some(entry) = entries.first() else {
        anyhow::bail!("missing file");
    };
    assert!(entry.torn);
    assert_eq!(
        catalog
            .view_entry_at_version(entry.id, first.version)?
            .as_ref(),
        Some(entry)
    );
    let tree = crate::engine::view::build_tree(&entries);
    assert!(
        crate::engine::view::render_lines(&tree, 0)
            .iter()
            .any(|line| line.contains("file [changed while being read]"))
    );
    let selection = crate::engine::restore::select(
        backup.root.path(),
        "pack",
        Some(path.as_os_str()),
        Some(first.version),
    )?
    .context("missing restore selection")?;
    assert_eq!(
        selection.torn_paths().as_slice(),
        std::slice::from_ref(&path)
    );

    let torn = backup.status()?;
    assert!(!torn.ok());
    let json: serde_json::Value = serde_json::from_str(&torn.json()?)?;
    assert_eq!(
        json.get("torn_paths"),
        Some(&serde_json::json!({
            "count": 1, "paths": [{"path": escaped_path(&path)}], "truncated": false
        }))
    );

    let second = backup.run().await?;
    assert_eq!((second.read_files, second.torn_files), (1, 0));
    assert!(backup.status()?.ok());
    assert_eq!(backup.restored(second.version, &path).await?, b"xbbb");
    assert_eq!(backup.restored(first.version, &path).await?, b"a");
    assert!(
        catalog
            .view_entry_at_version(entry.id, first.version)?
            .is_some_and(|entry| entry.torn)
    );

    let mut request = backup.request(None)?;
    request.rehash = true;
    let third = HOOKS.scope(hook, run(request)).await?;
    assert_eq!(third.torn_files, 1);
    assert!(!backup.status()?.ok());
    fs::remove_file(&path)?;
    backup.run().await?;
    assert!(backup.status()?.ok());
    Ok(())
}

#[tokio::test]
async fn a_scan_replaces_an_incomplete_expired_manifest_and_refuses_a_live_one() -> Result<()> {
    let backup = PackBackup::new(1)?;
    let mut bytes = backup.uncut_prefix()?;
    bytes.extend_from_slice(b"tail");
    let path = backup.source()?.join("file");
    fs::write(&path, &bytes)?;
    let id = blake3_keyed_bytes(&bytes, &backup.naming);
    let catalog = backup.catalog()?;
    let split = bytes.len() - b"tail".len();
    record_two_chunks(&catalog, id, &bytes, split, &backup.naming)?;
    let raw = backup.raw()?;
    let omit_slot = |content| -> Result<()> {
        assert_eq!(
            raw.execute(
                "DELETE FROM ContentChunks WHERE content_id = ?1 AND seq = 1",
                [content]
            )?,
            1
        );
        Ok(())
    };
    let expired = catalog.content_number(&id)?;
    omit_slot(expired)?;
    let first = backup.run().await?;
    let live = catalog.content_number(&id)?;
    assert!(live > expired);
    assert_eq!(backup.restored(first.version, &path).await?, bytes);

    omit_slot(live)?;
    let mut request = backup.request(None)?;
    request.rehash = true;
    let error = run(request)
        .await
        .err()
        .context("Reused an incomplete live manifest")?;
    assert_eq!(
        error.to_string(),
        format!("The manifest on record for content {id} differs from its bytes")
    );
    assert_eq!(count(&raw, "Versions")?, 1);
    assert_eq!(count(&raw, "HeldVersions")?, 1);
    Ok(())
}

#[tokio::test]
async fn rehash_refuses_different_recorded_cuts_with_or_without_a_destination() -> Result<()> {
    let backup = PackBackup::new(0)?;
    let mut bytes = backup.uncut_prefix()?;
    bytes.extend_from_slice(b"tail");
    fs::write(backup.source()?.join("file"), &bytes)?;
    let id = blake3_keyed_bytes(&bytes, &backup.naming);
    // Move one byte from the first chunk to the second without changing the file.
    let split = bytes.len() - b"tail".len() - 1;
    record_two_chunks(&backup.catalog()?, id, &bytes, split, &backup.naming)?;

    for destinations in [0, 1] {
        if destinations == 1 {
            backup.add_destination()?;
        }
        let mut request = backup.request(None)?;
        request.rehash = true;
        let result = if destinations == 0 {
            run_metadata_only(request).await
        } else {
            run(request).await
        };
        assert_manifest_mismatch(&backup, id, result)?;
    }
    Ok(())
}

fn record_two_chunks(
    catalog: &SqliteCatalog,
    id: ContentId,
    bytes: &[u8],
    split: usize,
    naming: &SealKeys,
) -> Result<()> {
    let (left, right) = bytes
        .split_at_checked(split)
        .context("missing fixture cut")?;
    catalog.record_content(
        &id,
        bytes.len() as u64,
        [(0, 0, left), (1, split as u64, right)].map(|(seq, offset, chunk)| {
            Ok(ManifestChunk {
                seq,
                offset,
                hash: ChunkHash::of(chunk, naming),
                size: chunk.len() as u64,
            })
        }),
    )?;
    Ok(())
}

fn assert_manifest_mismatch(
    backup: &PackBackup,
    id: ContentId,
    result: Result<RunBackupResult>,
) -> Result<()> {
    let err = result.err().context("Expected the scan to fail")?;
    assert_eq!(
        err.to_string(),
        format!("The manifest on record for content {id} differs from its bytes")
    );
    let raw = backup.raw()?;
    assert_eq!(count(&raw, "Versions")?, 0);
    assert_eq!(count(&raw, "HeldVersions")?, 0);
    Ok(())
}

#[tokio::test]
async fn rehash_supplies_a_recorded_manifest_without_copies() -> Result<()> {
    let backup = PackBackup::new(0)?;
    let path = backup.source()?.join("file");
    let mut bytes = backup.uncut_prefix()?;
    bytes.extend_from_slice(b"tail");
    fs::write(&path, &bytes)?;
    let id = blake3_keyed_bytes(&bytes, &backup.naming);
    let catalog = backup.catalog()?;
    let error = run_metadata_only(backup.request(None)?)
        .await
        .err()
        .context("recorded a metadata-only version with unstored bytes")?;
    assert!(
        error.to_string().contains("no stored pack location"),
        "{error:#}"
    );
    assert_eq!(backup.catalog()?.latest_version()?, None);
    assert_eq!(count(&backup.raw()?, "Encodings")?, 0);
    assert_eq!(catalog.content_manifest(&id)?.chunks, 2);

    backup.add_destination()?;
    let mut request = backup.request(None)?;
    request.rehash = true;
    request.progress = Some(remove_at_store_start(vec![path.clone()]));
    let next = run(request).await?;
    let [destination] = next.destinations.as_slice() else {
        anyhow::bail!("expected one destination");
    };
    assert!(destination.held && destination.sealed);
    assert_eq!((next.read_files, next.stored_packs), (1, 1));
    assert_eq!(count(&backup.raw()?, "Encodings")?, 2);
    assert_eq!(backup.restored(next.version, &path).await?, bytes);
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
async fn a_foreign_object_conflicts_on_backfill_and_on_a_new_pack() -> Result<()> {
    for backfill in [true, false] {
        let backup = PackBackup::new(if backfill { 1 } else { 2 })?;
        fs::write(backup.source()?.join("file"), b"contents")?;
        let target = if backfill {
            backup.run().await?;
            backup.add_destination()?
        } else {
            backup
                .destinations
                .last()
                .context("missing target")?
                .clone()
        };
        let catalog = backup.catalog()?;
        let dest = catalog
            .destinations()?
            .last()
            .context("missing target id")?
            .id;
        let object = target.clone();
        let collided = AtomicUsize::default();
        let hook = Hooks {
            before_write: Some(Arc::new(move |id, hash| {
                if id == dest && collided.fetch_add(1, Ordering::Relaxed) == 0 {
                    let path = pack_path(&object, hash)?;
                    fs::create_dir_all(path.parent().context("missing shard")?)?;
                    fs::write(path, b"foreign object")?;
                }
                Ok(())
            })),
            ..Hooks::default()
        };
        let result = HOOKS.scope(hook, backup.run()).await?;
        let [good, repacked] = result.destinations.as_slice() else {
            anyhow::bail!("expected two targets");
        };
        assert_eq!(good.outcome, DestinationOutcome::Supplied);
        assert!(good.held && good.sealed);
        assert_eq!(repacked.outcome, DestinationOutcome::Supplied);
        assert_eq!(
            (repacked.held, repacked.sealed, repacked.stored),
            (true, true, 1)
        );
        let intents = catalog.write_intents(&[dest])?;
        let [intent] = intents.as_slice() else {
            anyhow::bail!("expected one pack intent");
        };
        assert!(intent.conflict);
        assert!(result.warnings.iter().any(|warning| {
            warning.contains(&intent.hash.to_hex()) && warning.contains("left as it is")
        }));
        assert_eq!(
            fs::read(pack_path(&target, intent.hash)?)?,
            b"foreign object"
        );

        let next = backup.run().await?;
        assert!(
            next.destinations
                .iter()
                .all(|dest| dest.held && dest.sealed)
        );
        assert_eq!(
            fs::read(pack_path(&target, intent.hash)?)?,
            b"foreign object"
        );
        assert_eq!(count(&backup.raw()?, "PackCopies")?, 2);
        assert_eq!(count(&backup.raw()?, "Encodings")?, 1);
        assert_eq!(count(&backup.raw()?, "SessionWraps")?, 1);
    }
    Ok(())
}

#[tokio::test]
async fn a_backfill_conflict_leaves_the_next_recipient_held_and_sealed() -> Result<()> {
    let backup = PackBackup::new(1)?;
    let holder = backup.destinations.first().context("missing holder")?;
    let file = backup.source()?.join("file");
    fs::write(&file, b"contents to copy")?;
    tokio::time::sleep(crate::utils::stat::RACY_MARGIN).await;
    let first = backup.run().await?;
    let conflict = backup.root.path().join("conflict");
    let recipient = backup.root.path().join("recipient");
    set_destinations(backup.root.path(), "pack", &[holder, &conflict, &recipient])?;
    let catalog = backup.catalog()?;
    let dest = catalog
        .destinations()?
        .into_iter()
        .find(|dest| dest.target == escaped_path(&conflict))
        .context("missing conflicting destination")?
        .id;
    let target = conflict.clone();
    let opens = Arc::new(AtomicUsize::default());
    let collided = AtomicUsize::default();
    let hooks = Hooks {
        before_write: Some(Arc::new(move |id, hash| {
            if id == dest && collided.fetch_add(1, Ordering::Relaxed) == 0 {
                let path = pack_path(&target, hash)?;
                fs::create_dir_all(path.parent().context("missing shard")?)?;
                fs::write(path, b"foreign object")?;
            }
            Ok(())
        })),
        source_opened: Some(Arc::new({
            let opens = opens.clone();
            move |_| {
                opens.fetch_add(1, Ordering::Relaxed);
                Ok(())
            }
        })),
        ..Hooks::default()
    };
    let second = HOOKS
        .scope(
            hooks,
            run(backup.request(Some(remove_at_store_start(vec![file])))?),
        )
        .await?;
    assert_eq!(opens.load(Ordering::Relaxed), 0);
    let [_, repacked, good] = second.destinations.as_slice() else {
        anyhow::bail!("expected three destination reports");
    };
    assert_eq!(
        (repacked.stored, repacked.held, repacked.sealed),
        (1, true, true)
    );
    assert_eq!(count(&backup.raw()?, "Encodings")?, 1);
    assert_eq!((good.stored, good.held, good.sealed), (1, true, true));
    let intents = catalog.write_intents(&[dest])?;
    let [intent] = intents.as_slice() else {
        anyhow::bail!("Expected one conflicted intent");
    };
    assert!(intent.conflict);
    assert_eq!(
        fs::read(pack_path(&conflict, intent.hash)?)?,
        b"foreign object"
    );
    let store = LocalStore::new(namespace_dir(&recipient)?);
    assert!(matches!(store.list_packs().await?.as_slice(), [(hash, _)] if *hash == intent.hash));
    let entries = catalog.restore_entries(second.version)?;
    assert_eq!(entries, catalog.restore_entries(first.version)?);
    let hash = entries.first().context("missing restored entry")?.hash;
    let dest = catalog
        .destinations()?
        .last()
        .context("missing recipient")?
        .id;
    assert_open_manifest(&backup.keys, &backup.raw()?, hash, dest, &store).await
}

#[tokio::test]
async fn a_real_run_stopped_after_proposing_a_pack_is_taken_up_by_the_next_run() -> Result<()> {
    let backup = PackBackup::new(1)?;
    fs::write(backup.source()?.join("file"), b"contents")?;
    let hook = Hooks {
        before_write: Some(Arc::new(|_, _| anyhow::bail!("stop after proposal"))),
        ..Hooks::default()
    };
    assert!(matches!(
        HOOKS.scope(hook, backup.run()).await,
        Err(err) if err.to_string() == "stop after proposal"
    ));
    let catalog = backup.catalog()?;
    let dest = catalog
        .destinations()?
        .first()
        .context("missing target")?
        .id;
    let intents = catalog.write_intents(&[dest])?;
    assert_eq!(intents.len(), 1);
    assert_eq!(catalog.latest_version()?, None);
    assert_eq!(backup.store(0)?.list_packs().await?, []);

    let result = backup.run().await?;
    assert_eq!(result.stored_packs, 1);
    assert!(
        result
            .destinations
            .iter()
            .all(|dest| dest.held && dest.sealed)
    );
    assert_eq!(catalog.write_intents(&[dest])?, []);
    assert_eq!(count(&backup.raw()?, "Packs")?, 1);
    assert_eq!(count(&backup.raw()?, "Encodings")?, 1);
    Ok(())
}

#[tokio::test]
async fn a_conflict_found_at_reconcile_leaves_other_writes_holding_and_publication() -> Result<()> {
    let backup = PackBackup::new(1)?;
    let source = backup.source()?;
    fs::write(source.join("kept"), b"already held")?;
    backup.run().await?;
    fs::write(source.join("pending"), b"never counted")?;
    let target = backup
        .destinations
        .first()
        .context("missing target")?
        .clone();
    let hook = Hooks {
        before_write: Some(Arc::new(move |_, hash| {
            let path = pack_path(&target, hash)?;
            fs::create_dir_all(path.parent().context("missing shard")?)?;
            fs::write(path, b"foreign object")?;
            anyhow::bail!("stop before writing")
        })),
        ..Hooks::default()
    };
    assert!(HOOKS.scope(hook, backup.run()).await.is_err());
    fs::remove_file(source.join("pending"))?;
    fs::write(source.join("new"), b"supplied after reconcile")?;

    let result = backup.run().await?;
    let dest = result
        .destinations
        .first()
        .context("missing destination report")?;
    assert!(
        matches!(&dest.outcome, DestinationOutcome::Failed(why) if why.contains("is left as it is"))
    );
    assert_eq!((dest.held, dest.sealed, dest.stored), (true, true, 1));
    assert_eq!(backup.catalog()?.restore_entries(result.version)?.len(), 2);
    Ok(())
}

#[tokio::test]
async fn a_full_spool_reports_its_directory_and_leaves_no_version() -> Result<()> {
    let backup = PackBackup::new(1)?;
    fs::write(backup.source()?.join("file"), b"bytes to seal into a pack")?;
    let temporary = backup.root.path().join("scratch");
    fs::create_dir(&temporary)?;
    let mut request = backup.request(None)?;
    request.temp_dir = Some(temporary.clone());
    let hooks = Hooks {
        scratch: Some(Scratch::full_writes(&temporary)),
        ..Hooks::default()
    };
    let Err(err) = HOOKS.scope(hooks, run(request)).await else {
        anyhow::bail!("a full spool did not stop the run");
    };
    let shown = format!("{err:#}");
    let directory = escaped_path(&temporary);
    assert!(
        shown.contains(&format!("temporary directory {directory}")),
        "{shown}"
    );
    assert!(shown.contains("not a destination"), "{shown}");
    assert!(shown.contains("disk or quota"), "{shown}");
    assert!(shown.contains("No new version was recorded"), "{shown}");
    assert_eq!(backup.catalog()?.latest_version()?, None);
    Ok(())
}

#[tokio::test]
async fn a_catalog_error_during_sealing_fails_a_run_that_has_lost_chunks() -> Result<()> {
    let backup = PackBackup::new(1)?;
    let mut bytes = backup.uncut_prefix()?;
    bytes.extend(b"second chunk");
    fs::write(backup.source()?.join("file"), bytes)?;
    let db = backup.root.path().join("pack.db");
    let chunks = AtomicUsize::new(0);
    let hook = Hooks {
        before_seal_lookup: Some(Arc::new(move || {
            if chunks.fetch_add(1, Ordering::Relaxed) == 1 {
                // The first chunk is already in the builder when the second
                // catalog lookup fails. Dropping that builder reports a loss.
                Connection::open(&db)?
                    .execute_batch("ALTER TABLE PackCopies RENAME TO BrokenCopies")?;
            }
            Ok(())
        })),
        ..Hooks::default()
    };
    assert!(matches!(
        HOOKS.scope(hook, backup.run()).await,
        Err(err) if format!("{err:#}").contains("no such table: PackCopies")
    ));
    assert_eq!(backup.catalog()?.latest_version()?, None);
    assert_eq!(
        fs::read(backup.root.path().join("pack-skipped_files.log"))?,
        b""
    );
    Ok(())
}

#[tokio::test]
async fn a_writer_error_wakes_the_builder_waiting_on_the_full_queue() -> Result<()> {
    let backup = PackBackup::new(1)?;
    let mut bytes = Vec::new();
    for byte in uncut_bytes(&backup.naming).take(4) {
        bytes.resize(bytes.len() + MAX_CHUNK_LEN, byte);
    }
    fs::write(backup.source()?.join("file"), bytes)?;
    backup.raw()?.execute_batch(
        "CREATE TRIGGER fail_proposal BEFORE INSERT ON Packs
         BEGIN SELECT RAISE(ABORT, 'pack writer failed'); END",
    )?;
    let hook = Hooks {
        queue_full: Some(Arc::new(tokio::sync::Notify::new())),
        ..Hooks::default()
    };
    let result = tokio::time::timeout(
        std::time::Duration::from_secs(15),
        HOOKS.scope(hook, backup.run()),
    )
    .await?;
    assert!(matches!(result, Err(err) if format!("{err:#}").contains("pack writer failed")));
    assert_eq!(backup.catalog()?.latest_version()?, None);
    assert_eq!(count(&backup.raw()?, "PackCopies")?, 0);
    Ok(())
}

#[tokio::test]
async fn a_stop_mid_scan_leaves_no_version_and_the_next_run_takes_up_its_pack() -> Result<()> {
    for put in [false, true] {
        let backup = PackBackup::new(1)?;
        let path = backup.source()?.join("file");
        fs::write(&path, b"previous version")?;
        let previous = backup.run().await?;
        let mut bytes = Vec::new();
        for byte in uncut_bytes(&backup.naming).take(5) {
            bytes.resize(bytes.len() + MAX_CHUNK_LEN, byte);
        }
        fs::write(&path, &bytes)?;
        // The first pack reaches the writer while the file is still being
        // read. Stop before the put, or after the put but before its commit.
        let raw = backup.raw()?;
        if put {
            raw.execute_batch(
                "CREATE TRIGGER stop_mid_scan BEFORE INSERT ON PackCopies
                 BEGIN SELECT RAISE(ABORT, 'stop mid-scan'); END",
            )?;
        }
        let hook = Hooks {
            before_write: (!put).then(|| Arc::new(|_, _| anyhow::bail!("stop mid-scan")) as _),
            queue_full: Some(Arc::new(tokio::sync::Notify::new())),
            ..Hooks::default()
        };
        let stopped = tokio::time::timeout(
            std::time::Duration::from_secs(15),
            HOOKS.scope(hook, backup.run()),
        )
        .await?;
        assert!(matches!(stopped, Err(err) if format!("{err:#}").contains("stop mid-scan")));
        assert_eq!((count(&raw, "Versions")?, count(&raw, "Contents")?), (1, 1));
        let catalog = backup.catalog()?;
        let dest = catalog
            .destinations()?
            .first()
            .context("missing destination")?
            .id;
        let intent = catalog
            .write_intents(&[dest])?
            .pop()
            .context("missing write intent")?;
        let store = backup.store(0)?;
        assert_eq!(
            store
                .list_packs()
                .await?
                .iter()
                .any(|(hash, _)| *hash == intent.hash),
            put
        );
        raw.execute_batch("DROP TRIGGER IF EXISTS stop_mid_scan")?;

        // This checks pack adoption on a stable read. A recent change would
        // give the scanner a reason to open the file again.
        tokio::time::sleep(crate::utils::stat::RACY_MARGIN + std::time::Duration::from_millis(50))
            .await;
        let (hook, opens) = count_opens();
        let result = HOOKS.scope(hook, backup.run()).await?;
        assert_eq!(
            (
                result.version,
                result.read_files,
                opens.load(Ordering::Relaxed)
            ),
            (2, 1, 1)
        );
        assert_eq!(catalog.write_intents(&[dest])?, []);
        assert_eq!(
            store
                .list_packs()
                .await?
                .iter()
                .any(|(hash, _)| *hash == intent.hash),
            put
        );
        assert_eq!(
            backup.restored(previous.version, &path).await?,
            b"previous version"
        );
        assert_eq!(backup.restored(result.version, &path).await?, bytes);
    }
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
        let (pack, proposal) = seal_pack(&catalog, &scratch, &[bytes])?;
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
        assert_eq!(catalog.write_intents(&[dest])?, []);
        let packs = store.list_packs().await?;
        assert_eq!(packs.len(), 1);
        assert_eq!(
            packs.first().context("missing pack")?.0 == proposal.hash,
            put
        );
        assert_eq!(count(&backup.raw()?, "Packs")?, 1);
        assert_eq!(count(&backup.raw()?, "Encodings")?, 1);
        assert_eq!(count(&backup.raw()?, "SessionWraps")?, 1);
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
async fn a_carried_subtree_spanning_pages_is_backfilled_and_restorable() -> Result<()> {
    let backup = PackBackup::new(1)?;
    let mount = backup.source()?.join("mnt");
    fs::create_dir(&mount)?;
    for i in 0..260_u32 {
        fs::write(mount.join(i.to_string()), i.to_le_bytes())?;
    }
    for i in 0..130 {
        fs::write(mount.join(format!("alias-{i}")), 0_u32.to_le_bytes())?;
    }
    let first = backup.run().await?;
    let catalog = backup.catalog()?;
    let mut original = catalog.restore_entries(first.version)?;
    assert_eq!(original.len(), 390);
    assert_eq!(count(&backup.raw()?, "Contents")?, 260);
    backup.raw()?.execute(
        "INSERT INTO MountPoints (version_id, path, dev, ino) VALUES (?1, ?2, 7, 0)",
        params![first.version, mount.as_os_str().as_encoded_bytes()],
    )?;
    fs::remove_dir_all(&mount)?;
    fs::create_dir(&mount)?;
    let target = backup.add_destination()?;

    let result = backup.run().await?;
    for entry in &mut original {
        entry.state = 2;
    }
    assert_eq!(catalog.restore_entries(result.version)?, original);
    assert!(
        result
            .destinations
            .iter()
            .all(|dest| dest.held && dest.sealed)
    );
    let dest = catalog
        .version_seals(result.version)?
        .pop()
        .context("missing target seal")?;
    let store = LocalStore::new(namespace_dir(&target)?);
    let raw = backup.raw()?;
    for entry in original.iter().step_by(100) {
        assert_open_manifest(&backup.keys, &raw, entry.hash, dest.dest_id, &store).await?;
    }
    Ok(())
}

fn count_opens() -> (Hooks, Arc<AtomicUsize>) {
    let opens = Arc::new(AtomicUsize::new(0));
    let hook = Hooks {
        source_opened: Some(Arc::new({
            let opens = opens.clone();
            move |_| {
                opens.fetch_add(1, Ordering::Relaxed);
                Ok(())
            }
        })),
        ..Hooks::default()
    };
    (hook, opens)
}

#[tokio::test]
async fn new_changed_and_rehashed_files_open_once_and_stable_files_stay_closed() -> Result<()> {
    let backup = PackBackup::new(1)?;
    let path = backup.source()?.join("file");
    let other = backup.source()?.join("other");
    fs::write(&path, b"scanned")?;
    fs::write(&other, b"another file")?;
    let (hook, opens) = count_opens();
    tokio::time::sleep(crate::utils::stat::RACY_MARGIN + std::time::Duration::from_millis(50))
        .await;
    let change = path.clone();
    let progress: ProgressCallback = Arc::new(move |event| {
        if matches!(event, RunProgress::StorePhaseStarted(_)) {
            assert!(fs::write(&change, b"changed after scan").is_ok());
        }
    });

    let first = HOOKS
        .scope(hook.clone(), run(backup.request(Some(progress))?))
        .await?;
    assert_eq!((first.read_files, opens.swap(0, Ordering::Relaxed)), (2, 2));
    assert_eq!(backup.restored(first.version, &path).await?, b"scanned");

    tokio::time::sleep(crate::utils::stat::RACY_MARGIN + std::time::Duration::from_millis(50))
        .await;
    let changed = HOOKS.scope(hook.clone(), backup.run()).await?;
    assert_eq!(
        (changed.read_files, opens.swap(0, Ordering::Relaxed)),
        (1, 1)
    );
    assert_eq!(
        backup.restored(changed.version, &path).await?,
        b"changed after scan"
    );

    let unchanged = HOOKS.scope(hook.clone(), backup.run()).await?;
    assert_eq!(
        (unchanged.read_files, opens.swap(0, Ordering::Relaxed)),
        (0, 0)
    );

    let mut request = backup.request(None)?;
    request.rehash = true;
    let encodings = count(&backup.raw()?, "Encodings")?;
    let rehashed = HOOKS.scope(hook, run(request)).await?;
    assert_eq!((rehashed.read_files, opens.load(Ordering::Relaxed)), (2, 2));
    assert_eq!(rehashed.stored_packs, 0);
    assert_eq!(count(&backup.raw()?, "Encodings")?, encodings);
    assert_eq!(
        backup.restored(rehashed.version, &other).await?,
        b"another file"
    );
    Ok(())
}

#[tokio::test]
async fn twenty_midread_writes_are_proven_in_one_round() -> Result<()> {
    use std::sync::Mutex;

    let backup = PackBackup::new(1)?;
    let source = backup.source()?;
    let original = b"old!old!";
    let replacement = b"new!new!";
    for i in 0..20 {
        fs::write(source.join(format!("file-{i:02}")), original)?;
    }
    let reads = Arc::new(Mutex::new(std::collections::HashSet::new()));
    let rounds = Arc::new(Mutex::new(Vec::new()));
    let first = HOOKS
        .scope(
            Hooks {
                scan_workers: Some(8),
                source_midread: Some(Arc::new(move |path| {
                    if reads
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .insert(path.to_path_buf())
                    {
                        fs::write(path, replacement)?;
                    }
                    Ok(())
                })),
                retry_round: Some(Arc::new({
                    let rounds = rounds.clone();
                    move |count, wait, _| {
                        rounds
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .push((count, wait));
                    }
                })),
                ..Hooks::default()
            },
            backup.run(),
        )
        .await?;
    let rounds = rounds
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();
    let [(20, wait)] = rounds.as_slice() else {
        anyhow::bail!("expected one round for all 20 files, got {rounds:?}");
    };
    assert!(*wait <= crate::utils::stat::RACY_MARGIN);
    assert_eq!(
        (first.read_files, first.torn_files, first.skipped_entries),
        (20, 0, 0)
    );
    for entry in backup.catalog()?.restore_entries(first.version)? {
        assert_eq!(
            backup.restored(first.version, &entry.path).await?,
            replacement
        );
    }
    // The streamed mixed reading can have a recorded manifest and chunks.
    // Only the stable reading is referenced by the version.
    assert_eq!(count(&backup.raw()?, "Contents")?, 2);
    assert_eq!(count(&backup.raw()?, "Encodings")?, 2);
    Ok(())
}

#[tokio::test]
async fn five_hundred_fresh_files_in_separate_directories_are_proven_in_one_round() -> Result<()> {
    let backup = PackBackup::new(1)?;
    let source = backup.source()?;
    let rounds = Arc::new(AtomicUsize::new(0));
    let retry_files = Arc::new(AtomicUsize::new(0));
    let version = HOOKS
        .scope(
            Hooks {
                // Set the timestamps as each first read begins so this stays
                // deterministic on slow test hosts.
                same_source_tick: Some(Arc::new({
                    let rounds = rounds.clone();
                    move |_| rounds.load(Ordering::Relaxed) == 0
                })),
                retry_round: Some(Arc::new({
                    let rounds = rounds.clone();
                    let retry_files = retry_files.clone();
                    move |count, _, _| {
                        rounds.fetch_add(1, Ordering::Relaxed);
                        retry_files.fetch_add(count, Ordering::Relaxed);
                    }
                })),
                ..Hooks::default()
            },
            async {
                for i in 0..500 {
                    let directory = source.join(format!("dir-{i:03}"));
                    fs::create_dir(&directory)?;
                    fs::write(directory.join("file"), b"fresh")?;
                }
                backup.run().await
            },
        )
        .await?;
    assert_eq!((version.read_files, version.torn_files), (500, 0));
    assert_eq!(rounds.load(Ordering::Relaxed), 1);
    assert_eq!(retry_files.load(Ordering::Relaxed), 500);
    let racy: i64 =
        backup
            .raw()?
            .query_row("SELECT count(*) FROM StatCache WHERE racy", [], |row| {
                row.get(0)
            })?;
    assert_eq!(racy, 0);
    assert_eq!(backup.run().await?.read_files, 0);
    Ok(())
}

#[tokio::test]
async fn retry_byte_budget_goes_to_torn_files_before_recent_files() -> Result<()> {
    let backup = PackBackup::new(1)?;
    let source = backup.source()?;
    let racy = source.join("a-recent");
    let torn = source.join("z-changed");
    let left_torn = source.join("zz-changed-but-too-large-for-budget");
    fs::write(&racy, b"recent")?;
    fs::File::open(&racy)?.set_modified(std::time::SystemTime::now() + Duration::from_hours(1))?;
    fs::write(&torn, b"old!")?;
    fs::write(&left_torn, b"left---")?;
    let rounds = Arc::new(AtomicUsize::new(0));
    let result = HOOKS
        .scope(
            Hooks {
                // Four bytes and an EOF probe. The recent file is seen first but neither
                // it nor the second torn file fit after the first torn file is chosen.
                retry_bytes: Some(5),
                scan_workers: Some(1),
                retry_round: Some(Arc::new({
                    let rounds = rounds.clone();
                    move |_, _, _| {
                        rounds.fetch_add(1, Ordering::Relaxed);
                    }
                })),
                source_read: Some(Arc::new({
                    let racy = racy.clone();
                    let torn = torn.clone();
                    let rounds = rounds.clone();
                    move |path| {
                        if path == torn && rounds.load(Ordering::Relaxed) == 0 {
                            fs::write(path, b"new!")?;
                        } else if path != racy && path != torn {
                            fs::write(path, b"right--")?;
                        }
                        Ok(())
                    }
                })),
                ..Hooks::default()
            },
            backup.run(),
        )
        .await?;
    assert_eq!((result.read_files, result.torn_files), (3, 1));
    assert_eq!(
        result.torn_paths.as_slice(),
        std::slice::from_ref(&left_torn)
    );
    assert_eq!(rounds.load(Ordering::Relaxed), 1);
    assert_eq!(backup.restored(result.version, &torn).await?, b"new!");
    assert_eq!(
        backup.restored(result.version, &left_torn).await?,
        b"left---"
    );
    let racy_rows: i64 =
        backup
            .raw()?
            .query_row("SELECT count(*) FROM StatCache WHERE racy", [], |row| {
                row.get(0)
            })?;
    assert_eq!(racy_rows, 2);
    assert_eq!(backup.run().await?.read_files, 2);
    Ok(())
}

#[tokio::test]
async fn a_thousand_link_sets_are_read_once_and_restored_as_links() -> Result<()> {
    let backup = PackBackup::new(1)?;
    let source = backup.source()?;
    for i in 0..1_000 {
        let directory = source.join(format!("dir-{i:04}"));
        fs::create_dir(&directory)?;
        fs::write(directory.join("a"), i.to_string())?;
        fs::hard_link(directory.join("a"), directory.join("b"))?;
    }
    tokio::time::sleep(crate::utils::stat::RACY_MARGIN + Duration::from_millis(50)).await;
    let (hook, opens) = count_opens();
    let report = HOOKS.scope(hook, backup.run()).await?;
    assert_eq!((report.read_files, report.torn_files), (1_000, 0));
    assert_eq!(opens.load(Ordering::Relaxed), 1_000);
    assert!(
        report
            .warnings
            .iter()
            .all(|warning| !warning.contains("Hard-link names")),
        "{:?}",
        report.warnings
    );
    let output = TempRoot::new()?;
    backup.restore_into(report.version, output.path()).await?;
    let restored = output.path().join(source.strip_prefix("/")?);
    for i in 0..1_000 {
        let directory = restored.join(format!("dir-{i:04}"));
        let a = directory.join("a");
        let b = directory.join("b");
        assert_eq!(fs::read(&a)?, i.to_string().as_bytes());
        assert_eq!(fs::metadata(&a)?.ino(), fs::metadata(&b)?.ino());
        assert_eq!(fs::metadata(&a)?.nlink(), 2);
    }
    Ok(())
}

#[tokio::test]
async fn a_reused_inode_keeps_the_previous_files_reading() -> Result<()> {
    const ATTEMPTS: usize = 10_000;
    let backup = PackBackup::new(1)?;
    let source = backup.source()?;
    let old = source.join("old");
    let alias = source.join("alias");
    let outside = backup.root.path().join("not-in-scan");
    fs::write(&old, b"old!")?;
    fs::hard_link(&old, &alias)?;
    tokio::time::sleep(crate::utils::stat::RACY_MARGIN + Duration::from_millis(50)).await;
    let clock = std::time::SystemTime::now();
    let original = fs::metadata(&old)?;
    // Queue both names for a reread using real timestamps even on a slow host.
    fs::File::open(&old)?.set_modified(std::time::SystemTime::now() + Duration::from_hours(1))?;
    let reused = Arc::new(AtomicBool::new(false));
    let mut request = backup.request(None)?;
    request.rehash = true;
    let report = HOOKS
        .scope(
            Hooks {
                after_first_scan: Some(Arc::new({
                    let reused = reused.clone();
                    let (old, alias) = (old.clone(), alias.clone());
                    let ino = original.ino();
                    let mtime = original.modified()?;
                    move || {
                        fs::remove_file(&old)?;
                        fs::remove_file(&alias)?;
                        for attempt in 1..=ATTEMPTS {
                            fs::write(&alias, b"new!")?;
                            if fs::metadata(&alias)?.ino() == ino {
                                reused.store(true, Ordering::Relaxed);
                                break;
                            }
                            if attempt < ATTEMPTS {
                                fs::remove_file(&alias)?;
                            }
                        }
                        fs::hard_link(&alias, &outside)?;
                        fs::File::open(&alias)?.set_modified(mtime)?;
                        Ok(())
                    }
                })),
                ..Hooks::default()
            },
            run(request),
        )
        .await?;
    let reused = reused.load(Ordering::Relaxed);
    if reused {
        let replacement = fs::metadata(&alias)?;
        assert_eq!(original.ino(), replacement.ino());
        assert_ne!(
            (original.ctime(), original.ctime_nsec()),
            (replacement.ctime(), replacement.ctime_nsec())
        );
        let mut reading = ScannedFile::of(&old, ContentId::named("old"));
        reading.observed = Observed::of(&original);
        reading.racy = reading.observed.is_racy(clock);
        let now = Observed::of(&replacement);
        assert!(reading.observed.attributes.same_access(now.attributes));
        assert_eq!(
            (
                reading.observed.attributes.mtime_sec,
                reading.observed.attributes.mtime_nsec
            ),
            (now.attributes.mtime_sec, now.attributes.mtime_nsec),
        );
        assert!(
            now.signature
                .matches_but(&reading.observed.signature, Unchecked::CTIME)
        );
        let mut linked = LinkedReads::default();
        linked.remember(&reading, None);
        assert_eq!(linked.content_of(&now), None);
        assert_eq!(
            linked.content_of(&reading.observed),
            Some((reading.hash, reading.observed.attributes.flags, None))
        );
    } else {
        eprintln!(
            "Inode reuse skipped: the filesystem did not reuse the inode after {ATTEMPTS} attempts"
        );
    }
    assert_eq!(report.torn_files, 0);
    assert_eq!(
        report
            .warnings
            .iter()
            .filter(|warning| warning.starts_with("Hard-link names"))
            .count(),
        usize::from(reused)
    );
    let output = TempRoot::new()?;
    backup.restore_into(report.version, output.path()).await?;
    let restored = output.path().join(source.strip_prefix("/")?);
    assert_eq!(fs::read(restored.join("old"))?, b"old!");
    assert_eq!(fs::read(restored.join("alias"))?, b"new!");
    Ok(())
}

#[tokio::test]
async fn hard_link_names_take_the_same_proven_reading() -> Result<()> {
    let backup = PackBackup::new(1)?;
    let source = backup.source()?;
    let first = source.join("a");
    let second = source.join("b");
    let third = source.join("c");
    fs::write(&first, b"old!")?;
    fs::hard_link(&first, &second)?;
    fs::hard_link(&first, &third)?;
    tokio::time::sleep(crate::utils::stat::RACY_MARGIN).await;
    let opens = Arc::new(AtomicUsize::new(0));
    let mut request = backup.request(None)?;
    request.rehash = true;
    let version = HOOKS
        .scope(
            Hooks {
                scan_workers: Some(1),
                source_midread: Some(Arc::new(move |path| {
                    if opens.fetch_add(1, Ordering::Relaxed) == 1 {
                        fs::write(path, b"new!")?;
                    }
                    Ok(())
                })),
                ..Hooks::default()
            },
            run(request),
        )
        .await?;
    assert_eq!((version.read_files, version.torn_files), (3, 0));
    let entries = backup.catalog()?.restore_entries(version.version)?;
    let [a, b, c] = entries.as_slice() else {
        anyhow::bail!("missing links: {entries:?}");
    };
    assert!(a.link_group.is_some());
    assert_eq!(a.link_group, b.link_group);
    assert_eq!(a.link_group, c.link_group);
    assert_eq!(backup.restored(version.version, &first).await?, b"new!");
    assert_eq!(backup.restored(version.version, &second).await?, b"new!");
    assert_eq!(backup.restored(version.version, &third).await?, b"new!");
    Ok(())
}

#[tokio::test]
async fn a_same_tick_write_during_read_is_retried() -> Result<()> {
    let backup = PackBackup::new(1)?;
    let path = backup.source()?.join("file");
    fs::write(&path, b"old!old!")?;
    let reads = Arc::new(AtomicUsize::new(0));
    let result = HOOKS
        .scope(
            Hooks {
                source_opened: Some(Arc::new({
                    let reads = reads.clone();
                    move |_| {
                        reads.fetch_add(1, Ordering::Relaxed);
                        Ok(())
                    }
                })),
                same_source_tick: Some(Arc::new({
                    let reads = reads.clone();
                    move |_| reads.load(Ordering::Relaxed) == 1
                })),
                // Read "old!", rewrite in place within the simulated tick,
                // then read "new!" without a detectable signature change.
                source_midread: Some(Arc::new({
                    let reads = reads.clone();
                    move |path| {
                        if reads.load(Ordering::Relaxed) == 1 {
                            fs::write(path, b"new!new!")?;
                        }
                        Ok(())
                    }
                })),
                ..Hooks::default()
            },
            backup.run(),
        )
        .await?;
    assert_eq!((result.torn_files, reads.load(Ordering::Relaxed)), (0, 2));
    assert_eq!(backup.restored(result.version, &path).await?, b"new!new!");
    Ok(())
}

#[tokio::test]
async fn many_retryable_readers_finish_without_source_scratch() -> Result<()> {
    let backup = PackBackup::new(1)?;
    let source = backup.source()?;
    let absent = backup.root.path().join("no-spool-directory");
    let bytes = vec![b'x'; 17 << 20];
    for n in 0..12 {
        fs::write(source.join(format!("file-{n}")), &bytes)?;
    }
    let result = tokio::time::timeout(
        std::time::Duration::from_secs(45),
        HOOKS.scope(
            Hooks {
                scan_workers: Some(12),
                // The small encrypted pack fits in memory. An attempt at
                // making a plaintext spool would fail to open a file here.
                scratch: Some(Scratch::new(&absent)),
                ..Hooks::default()
            },
            backup.run(),
        ),
    )
    .await??;
    assert_eq!(
        (result.read_files, result.torn_files, result.skipped_entries),
        (12, 0, 0)
    );
    assert_eq!(
        backup
            .restored(result.version, &source.join("file-0"))
            .await?,
        bytes
    );
    assert!(!absent.exists());
    Ok(())
}

#[tokio::test]
async fn a_streaming_file_that_grows_past_the_retry_limit_keeps_all_its_read_bytes() -> Result<()> {
    use std::io::Write;

    const FIRST_SIZE: usize = 2 << 20;
    let backup = PackBackup::new(1)?;
    let path = backup.source()?.join("grows");
    let mut bytes = vec![b'a'; 33 << 20];
    bytes.get_mut(17..).context("tail")?.fill(b'b');
    fs::write(
        &path,
        bytes.get(..FIRST_SIZE).context("first reading prefix")?,
    )?;
    let bytes = Arc::new(bytes);
    let opens = Arc::new(AtomicUsize::new(0));
    let result = HOOKS
        .scope(
            Hooks {
                source_opened: Some(Arc::new({
                    let opens = opens.clone();
                    move |_| {
                        opens.fetch_add(1, Ordering::Relaxed);
                        Ok(())
                    }
                })),
                source_midread: Some(Arc::new({
                    let bytes = bytes.clone();
                    move |path| {
                        let appended = bytes
                            .get(FIRST_SIZE..)
                            .ok_or_else(|| std::io::Error::other("missing appended bytes"))?;
                        fs::OpenOptions::new()
                            .append(true)
                            .open(path)?
                            .write_all(appended)
                    }
                })),
                ..Hooks::default()
            },
            backup.run(),
        )
        .await?;
    assert_eq!((result.torn_files, opens.load(Ordering::Relaxed)), (0, 1));
    assert_eq!(backup.restored(result.version, &path).await?, *bytes);
    Ok(())
}

async fn recent_file_at_second_look(case: &str) -> Result<()> {
    use std::os::unix::fs::symlink;

    let backup = PackBackup::new(1)?;
    let path = backup.source()?.join("file");
    fs::write(&path, b"first reading")?;
    let other = backup.root.path().join("editor-file");
    fs::write(&other, b"saved by rename")?;
    let key_cache = backup.root.path().join("pack.writer");
    if case == "unreadable" && rustix::process::geteuid().is_root() {
        return Ok(());
    }
    let expected: &[u8] = if case == "rename" {
        b"saved by rename"
    } else {
        b"first reading"
    };
    let case = case.to_owned();
    let result = HOOKS
        .scope(
            Hooks {
                after_first_scan: Some(Arc::new({
                    let path = path.clone();
                    let case = case.clone();
                    move || {
                        if case == "rename" {
                            fs::rename(&other, &path)?;
                        } else if case == "unreadable" {
                            fs::set_permissions(&path, fs::Permissions::from_mode(0o0))?;
                        } else {
                            fs::remove_file(&path)?;
                            match case.as_str() {
                                "link" => symlink(&other, &path)?,
                                "directory" => fs::create_dir(&path)?,
                                "key-cache" => fs::hard_link(&key_cache, &path)?,
                                "gone" => (),
                                _ => anyhow::bail!("unknown case"),
                            }
                        }
                        Ok(())
                    }
                })),
                same_source_tick: Some(Arc::new({
                    let first = Arc::new(AtomicUsize::new(0));
                    move |_| first.fetch_add(1, Ordering::Relaxed) == 0
                })),
                ..Hooks::default()
            },
            backup.run(),
        )
        .await?;
    assert_eq!(result.torn_files, 0, "{case}");
    assert_eq!(
        backup.restored(result.version, &path).await?,
        expected,
        "{case}"
    );
    let health = crate::engine::status::status(
        backup.root.path(),
        "pack",
        jiff::Timestamp::now().as_second(),
        None,
        None,
    )?;
    assert!(health.ok(), "{case}");
    Ok(())
}

#[tokio::test]
async fn recent_file_gone_keeps_clean_first_reading() -> Result<()> {
    Box::pin(recent_file_at_second_look("gone")).await
}

#[tokio::test]
async fn recent_file_renamed_over_takes_the_new_reading() -> Result<()> {
    Box::pin(recent_file_at_second_look("rename")).await
}

#[tokio::test]
async fn recent_file_replaced_by_link_keeps_clean_first_reading() -> Result<()> {
    Box::pin(recent_file_at_second_look("link")).await
}

#[tokio::test]
async fn recent_file_replaced_by_directory_keeps_clean_first_reading() -> Result<()> {
    Box::pin(recent_file_at_second_look("directory")).await
}

#[tokio::test]
async fn recent_file_now_unreadable_keeps_clean_first_reading() -> Result<()> {
    Box::pin(recent_file_at_second_look("unreadable")).await
}

#[tokio::test]
async fn recent_file_replaced_by_key_cache_keeps_clean_first_reading() -> Result<()> {
    Box::pin(recent_file_at_second_look("key-cache")).await
}

async fn changed_exclusion_tag_keeps_its_fallback(replace: bool) -> Result<()> {
    let backup = PackBackup::new(1)?;
    let source = backup.source()?;
    let tag = source.join("CACHEDIR.TAG");
    let signature = b"Signature: 8a477f597d28d172789f06886806bc55";
    fs::write(&tag, signature)?;
    let excluded = source.join("excluded");
    fs::write(&excluded, b"excluded bytes")?;
    let mut request = backup.request(None)?;
    request.ignore_rules.exclude_caches = true;
    let report = HOOKS
        .scope(
            Hooks {
                same_source_tick: Some(Arc::new(|_| true)),
                after_first_scan: Some(Arc::new({
                    let tag = tag.clone();
                    let replacement = backup.root.path().join("replacement-tag");
                    move || {
                        if replace {
                            // Even another valid tag cannot replace the file used by the walk.
                            let mut valid_tag = signature.to_vec();
                            valid_tag.extend_from_slice(b"\nnew tag");
                            fs::write(&replacement, valid_tag)?;
                            fs::rename(&replacement, &tag)?;
                        } else {
                            fs::write(&tag, b"no longer a cache tag")?;
                        }
                        Ok(())
                    }
                })),
                ..Hooks::default()
            },
            run(request),
        )
        .await?;
    assert_eq!((report.torn_files, report.excluded_caches), (1, 1));
    assert_eq!(backup.restored(report.version, &tag).await?, signature);
    let entries = backup.catalog()?.restore_entries(report.version)?;
    assert!(entries.iter().all(|entry| entry.path != excluded));
    Ok(())
}

#[tokio::test]
async fn exclusion_tag_changed_after_the_walk_keeps_its_torn_fallback() -> Result<()> {
    Box::pin(changed_exclusion_tag_keeps_its_fallback(false)).await
}

#[tokio::test]
async fn an_exclusion_tag_replaced_by_a_valid_tag_keeps_its_torn_fallback() -> Result<()> {
    Box::pin(changed_exclusion_tag_keeps_its_fallback(true)).await
}

#[tokio::test]
async fn ctime_ahead_of_the_clock_keeps_a_clean_fallback() -> Result<()> {
    let backup = PackBackup::new(1)?;
    let path = backup.source()?.join("file");
    fs::write(&path, b"future ctime")?;
    let result = HOOKS
        .scope(
            Hooks {
                same_source_tick: Some(Arc::new(|_| true)),
                retry_clock: Some(std::time::SystemTime::now() - Duration::from_hours(1)),
                ..Hooks::default()
            },
            backup.run(),
        )
        .await?;
    assert_eq!(result.torn_files, 0);
    let racy: bool = backup
        .raw()?
        .query_row("SELECT racy FROM StatCache", [], |row| row.get(0))?;
    assert!(racy);
    assert_eq!(
        backup.restored(result.version, &path).await?,
        b"future ctime"
    );
    Ok(())
}

#[tokio::test]
async fn an_unavailable_retry_keeps_the_first_read_and_its_torn_state() -> Result<()> {
    use std::os::unix::fs::{PermissionsExt, symlink};

    for case in ["gone", "symlink", "directory", "unreadable", "parent-link"] {
        let backup = PackBackup::new(1)?;
        let path = backup.source()?.join("sub/file");
        fs::create_dir_all(path.parent().context("parent")?)?;
        fs::write(&path, b"source bytes")?;
        let renamed = backup.root.path().join("renamed");
        let other = backup.root.path().join("other");
        fs::write(&other, b"foreign")?;
        let opens = Arc::new(AtomicUsize::new(0));
        let result = HOOKS
            .scope(
                Hooks {
                    same_source_tick: Some(Arc::new(|_| true)),
                    source_read: Some(Arc::new(move |path| {
                        match case {
                            "gone" => fs::remove_file(path)?,
                            "symlink" => {
                                fs::remove_file(path)?;
                                symlink(&other, path)?;
                            }
                            "directory" => {
                                fs::remove_file(path)?;
                                fs::create_dir(path)?;
                            }
                            "unreadable" => {
                                fs::OpenOptions::new().write(true).open(path)?.set_len(1)?;
                                fs::set_permissions(path, fs::Permissions::from_mode(0o0))?;
                            }
                            "parent-link" => {
                                let parent = path.parent().context("parent")?;
                                fs::rename(parent, &renamed)?;
                                symlink(&renamed, parent)?;
                            }
                            _ => anyhow::bail!("unknown case"),
                        }
                        Ok(())
                    })),
                    source_opened: Some(Arc::new({
                        let opens = opens.clone();
                        move |_| {
                            opens.fetch_add(1, Ordering::Relaxed);
                            Ok(())
                        }
                    })),
                    ..Hooks::default()
                },
                backup.run(),
            )
            .await?;
        if case == "unreadable" && fs::File::open(&path).is_ok() {
            continue; // Root can read mode 000.
        }
        assert_eq!(
            (result.torn_files, result.skipped_entries),
            (usize::from(case != "parent-link"), 0),
            "{case}"
        );
        assert_eq!(opens.load(Ordering::Relaxed), 1, "{case}");
        assert_eq!(
            backup.restored(result.version, &path).await?,
            b"source bytes",
            "{case}"
        );
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn a_retry_refuses_a_file_reached_on_a_new_mount() -> Result<()> {
    use std::process::Command;

    const INSIDE: &str = "BACKUP_TEST_RETRY_MOUNT_NAMESPACE";
    if std::env::var_os(INSIDE).is_none() {
        let args = ["--map-root-user", "--mount", "--propagation", "private"];
        if !Command::new("unshare")
            .args(args)
            .arg("true")
            .output()
            .is_ok_and(|probe| probe.status.success())
        {
            eprintln!("skipped: private mount namespaces are unavailable");
            return Ok(());
        }
        let test = format!(
            "{}::a_retry_refuses_a_file_reached_on_a_new_mount",
            module_path!()
        );
        let test = test.strip_prefix("backup::").unwrap_or(&test);
        let output = Command::new("unshare")
            .args(args)
            .arg(std::env::current_exe()?)
            .args(["--exact", test, "--nocapture"])
            .env(INSIDE, "1")
            .output()?;
        let report = String::from_utf8_lossy(&output.stdout);
        anyhow::ensure!(
            output.status.success() && report.contains("1 passed"),
            "{report}{}",
            String::from_utf8_lossy(&output.stderr)
        );
        return Ok(());
    }

    for parent in [false, true] {
        let backup = PackBackup::new(1)?;
        let source = backup.source()?;
        let path = source.join("file");
        let mounted = if parent {
            source.to_path_buf()
        } else {
            path.clone()
        };
        fs::write(&path, b"original")?;
        let opens = Arc::new(AtomicUsize::new(0));
        let outcome = HOOKS
            .scope(
                Hooks {
                    same_source_tick: Some(Arc::new(|_| true)),
                    source_read: Some(Arc::new({
                        let mounted = mounted.clone();
                        let opens = opens.clone();
                        move |_| {
                            if opens.load(Ordering::Relaxed) == 1 {
                                let output = Command::new("mount")
                                    .arg("--bind")
                                    .arg(&mounted)
                                    .arg(&mounted)
                                    .output()?;
                                anyhow::ensure!(
                                    output.status.success(),
                                    "{}",
                                    String::from_utf8_lossy(&output.stderr)
                                );
                            }
                            Ok(())
                        }
                    })),
                    source_opened: Some(Arc::new({
                        let opens = opens.clone();
                        move |_| {
                            opens.fetch_add(1, Ordering::Relaxed);
                            Ok(())
                        }
                    })),
                    ..Hooks::default()
                },
                backup.run(),
            )
            .await;
        let unmounted = Command::new("umount").arg(&mounted).output()?;
        let result = outcome?;
        anyhow::ensure!(
            unmounted.status.success(),
            "{}",
            String::from_utf8_lossy(&unmounted.stderr)
        );
        assert_eq!((result.torn_files, opens.load(Ordering::Relaxed)), (0, 1));
        assert_eq!(backup.restored(result.version, &path).await?, b"original");
    }
    Ok(())
}

#[tokio::test]
async fn a_torn_file_over_the_retry_budget_still_streams_once() -> Result<()> {
    use std::io::Write;

    let backup = PackBackup::new(1)?;
    let path = backup.source()?.join("large");
    let mut expected = vec![b's'; 33 * 1024 * 1024];
    expected.get_mut((17 << 20)..).context("tail")?.fill(b't');
    let size = expected.len() as u64;
    fs::write(&path, &expected)?;
    let reads = Arc::new(AtomicUsize::new(0));
    let result = HOOKS
        .scope(
            Hooks {
                source_read: Some(Arc::new({
                    let reads = reads.clone();
                    move |path| {
                        reads.fetch_add(1, Ordering::Relaxed);
                        let mut changed = fs::File::options().write(true).open(path)?;
                        changed.write_all(b"changed after packing")?;
                        changed.set_len(size + 1)?;
                        Ok(())
                    }
                })),
                ..Hooks::default()
            },
            backup.run(),
        )
        .await?;
    assert_eq!((result.torn_files, reads.load(Ordering::Relaxed)), (1, 1));
    let entries = backup.catalog()?.restore_entries(result.version)?;
    assert_eq!(
        entries.first().map(|entry| (entry.torn, entry.size)),
        Some((true, size))
    );
    assert_eq!(backup.restored(result.version, &path).await?, expected);
    Ok(())
}

#[tokio::test]
async fn a_future_mtime_is_proven_against_ctime() -> Result<()> {
    let backup = PackBackup::new(1)?;
    let path = backup.source()?.join("file");
    fs::write(&path, b"with a future mtime")?;
    fs::File::open(&path)?.set_modified(std::time::UNIX_EPOCH + Duration::from_hours(525_960))?;
    let (hook, opens) = count_opens();
    for expected in [(1, 0, 2), (0, 0, 0)] {
        let result = HOOKS.scope(hook.clone(), backup.run()).await?;
        assert_eq!(
            (
                result.read_files,
                result.torn_files,
                opens.swap(0, Ordering::Relaxed)
            ),
            expected
        );
        let racy = backup
            .raw()?
            .query_row("SELECT racy FROM StatCache", [], |row| {
                row.get::<_, bool>(0)
            })?;
        assert!(!racy);
        assert_eq!(
            backup.restored(result.version, &path).await?,
            b"with a future mtime"
        );
    }
    Ok(())
}

#[tokio::test]
async fn a_destination_refused_before_the_scan_stays_incomplete() -> Result<()> {
    let backup = PackBackup::new(1)?;
    let path = backup.source()?.join("file");
    fs::write(&path, b"new content")?;
    let dest = backup
        .destinations
        .first()
        .context("missing destination")?
        .clone();
    let away = backup.root.path().join("away");
    fs::rename(&dest, &away)?;
    let renamed = std::sync::atomic::AtomicBool::new(false);
    let hook = Hooks {
        source_opened: Some(Arc::new(move |_| {
            if !renamed.swap(true, Ordering::Relaxed) {
                fs::rename(&away, &dest)?;
            }
            Ok(())
        })),
        ..Hooks::default()
    };
    let (result, report) = HOOKS.scope(hook, backup.run_reporting()).await?;
    let error = result.err().context("recorded unstored content")?;
    assert!(
        error.to_string().contains("no stored pack location"),
        "{error:#}"
    );
    let [destination] = report.destinations.as_slice() else {
        anyhow::bail!("expected one destination report");
    };
    assert!(matches!(destination.outcome, DestinationOutcome::Failed(_)));
    assert!(!destination.held && !destination.sealed);
    assert_eq!((report.read_files, report.stored_packs), (1, 0));
    assert_eq!(backup.catalog()?.latest_version()?, None);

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
    assert_eq!(catalog.count_rows("Contents")?, 6);
    assert_eq!(count(&raw, "ContentChunks")?, 0);
    assert_eq!(count(&raw, "ContentMap")?, 6);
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
    keys: &crate::engine::recipients::Unlocked,
    raw: &Connection,
    id: ContentId,
    dest: i64,
    store: &LocalStore,
) -> Result<()> {
    let count: i64 = raw.query_row(
        "SELECT chunks FROM Contents JOIN ContentIdentities USING (content_id) WHERE identity = ?1",
        [id],
        |row| row.get(0),
    )?;
    let mut query = raw.prepare(
        "SELECT c.seq, c.offset, h.hash, h.size, p.hash, p.len, pe.offset, e.enc_len,
                e.enc_hash, e.seq, k.key_id, e.codec
         FROM ContentIdentities AS f JOIN ContentMap AS c ON c.content_id = f.content_id
         JOIN Chunks AS h USING (chunk_id) JOIN Encodings AS e USING (chunk_id)
         JOIN PackEntries AS pe USING (enc_id) JOIN Packs AS p USING (pack_id)
         JOIN PackCopies AS pc USING (pack_id) JOIN Keys AS k USING (key_id)
         WHERE f.identity = ?1 AND pc.dest_id = ?2 AND pc.state = 'uploaded'
         ORDER BY c.seq, p.pack_id",
    )?;
    let mut rows = query.query(params![id, dest])?;
    let db = raw.path().context("working catalog has no path")?;
    let catalog = SqliteCatalog::open_to_read(Path::new(db))?;
    let naming = SealKeys::new(keys.backup_keys())?;
    let chunk_key = keys.backup_keys().chunk_id_key()?;
    let mut hasher = naming.hasher(id);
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
        let key = catalog.key_opening(row.get(10)?, keys.recipient)?;
        let session = keys
            .backup_keys()
            .open_session(&keys.root, &key.session, &key.wrap)?;
        let opened = crate::format1::chunk::Encoding {
            id: blake3::Hash::from_bytes(row.get(2)?),
            sequence: u64::try_from(row.get::<_, i64>(9)?)?,
            codec: row.get::<_, u8>(11)?.try_into()?,
            plain_len: usize::try_from(size)?,
            sealed_len: usize::try_from(length)?,
            hash: blake3::Hash::from_bytes(row.get(8)?),
        }
        .open(&encoding, &session.pack_key(&key.key)?, &chunk_key)?;
        if let Some(hasher) = &mut hasher {
            hasher.update(&opened);
        }
        plain_offset += i64::from(size);
        next += 1;
    }
    assert_eq!(next, count);
    assert!(hasher.map_or(id == ContentId::Empty, |hash| hash.matches(id)));
    Ok(())
}

async fn seed_pack(backup: &PackBackup, chunks: &[Vec<u8>]) -> Result<PackHash> {
    seed_pack_on(backup, chunks, 1).await
}

async fn seed_pack_on(backup: &PackBackup, chunks: &[Vec<u8>], copies: usize) -> Result<PackHash> {
    let catalog = backup.catalog()?;
    let contents: Vec<_> = chunks.iter().map(Vec::as_slice).collect();
    let (spool, proposal) = seal_pack(&catalog, &Scratch::new(backup.root.path()), &contents)?;
    let holders: Vec<_> = catalog
        .destinations()?
        .into_iter()
        .take(copies)
        .map(|dest| dest.id)
        .collect();
    let intents = catalog.propose_pack(&proposal, &holders)?;
    for (index, intent) in intents.iter().enumerate() {
        store_pack(&backup.store(index)?, &spool).await?;
        catalog.record_pack_copy(intent.hash, intent.dest_id, intent.attempt)?;
    }
    Ok(intents.first().context("missing intent")?.hash)
}

#[tokio::test]
async fn an_unmanifested_pack_is_planned_once_across_holders() -> Result<()> {
    let backup = PackBackup::new(3)?;
    let mut chunks: Vec<_> = (1..=6_u8).map(|byte| vec![byte, byte]).collect();
    chunks.push((0..16_384_u32).flat_map(u32::to_le_bytes).collect());
    seed_pack_on(&backup, &chunks, 3).await?;
    assert_eq!(count(&backup.raw()?, "Contents")?, 0);
    let file = backup.source()?.join("0");
    for (index, chunk) in chunks.iter().take(6).enumerate() {
        fs::write(backup.source()?.join(index.to_string()), chunk)?;
    }
    let target = backup.add_destination()?;
    let plans = Arc::new(AtomicUsize::new(0));
    let reads = Arc::new(AtomicUsize::new(0));
    let hooks = Hooks {
        pack_plans: Some(plans.clone()),
        read_attempts: Some(reads.clone()),
        ..Hooks::default()
    };
    let filled = HOOKS.scope(hooks, backup.run()).await?;
    assert_eq!(
        (plans.load(Ordering::Relaxed), reads.load(Ordering::Relaxed)),
        (1, 1)
    );
    assert_eq!(
        LocalStore::new(namespace_dir(&target)?)
            .list_packs()
            .await?
            .len(),
        2
    );
    let seals = backup.catalog()?.version_seals(filled.version)?;
    let seal = seals.last().context("missing backfill destination")?;
    assert!(seal.held_at.is_some() && seal.sealed);
    for (index, dest) in backup.destinations.iter().enumerate() {
        fs::rename(dest, backup.root.path().join(format!("away-{index}")))?;
    }
    assert_eq!(backup.restored(filled.version, &file).await?, [1, 1]);
    Ok(())
}

#[tokio::test]
async fn store_backfills_twenty_small_files_in_eight_whole_packs() -> Result<()> {
    let backup = PackBackup::new(1)?;
    for pack in 0..8_u8 {
        let mut chunks = (0..if pack < 4 { 3 } else { 2 })
            .map(|slot| vec![pack, slot])
            .collect::<Vec<_>>();
        for (slot, bytes) in chunks.iter().enumerate() {
            fs::write(backup.source()?.join(format!("{pack}-{slot}")), bytes)?;
        }
        if pack == 0 {
            // Most of this pack is needed, although one encoding is unused.
            chunks.push(vec![100]);
        }
        seed_pack(&backup, &chunks).await?;
    }
    tokio::time::sleep(crate::utils::stat::RACY_MARGIN).await;
    let first = backup.run().await?;
    assert_eq!((first.scanned_files, first.stored_packs), (20, 0));
    let target = backup.add_destination()?;
    let backfilled = backup.run().await?;
    assert_eq!((backfilled.read_files, backfilled.stored_packs), (0, 8));
    let packs = LocalStore::new(namespace_dir(&target)?)
        .list_packs()
        .await?;
    assert_eq!(packs.len(), 8);
    assert_resalted_packs(&backup.store(0)?.list_packs().await?, &packs);
    let catalog = backup.catalog()?;
    for version in [first.version, backfilled.version] {
        assert!(
            catalog
                .version_seals(version)?
                .iter()
                .all(|seal| seal.sealed)
        );
    }
    Ok(())
}

#[tokio::test]
async fn scanning_a_reread_of_twelve_chunks_copies_the_pack_once() -> Result<()> {
    let backup = PackBackup::new(1)?;
    let path = backup.source()?.join("large");
    let mut bytes = Vec::with_capacity(12 * MAX_CHUNK_LEN);
    for byte in uncut_bytes(&backup.naming).take(12) {
        bytes.resize(bytes.len() + MAX_CHUNK_LEN, byte);
    }
    fs::write(&path, &bytes)?;
    let initial = backup.run().await?;
    assert_eq!(initial.stored_packs, 1);
    assert_eq!(count(&backup.raw()?, "ContentChunks")?, 12);
    let target = backup.add_destination()?;
    let mut request = backup.request(None)?;
    request.rehash = true;
    let result = run(request).await?;
    assert_eq!((result.read_files, result.stored_packs), (1, 1));
    assert_eq!(count(&backup.raw()?, "Encodings")?, 12);
    assert_resalted_packs(
        &backup.store(0)?.list_packs().await?,
        &LocalStore::new(namespace_dir(&target)?)
            .list_packs()
            .await?,
    );
    let holder = backup.destinations.first().context("missing holder")?;
    set_destinations(backup.root.path(), "pack", &[&target])?;
    fs::remove_dir_all(holder)?;
    assert_eq!(backup.restored(result.version, &path).await?, bytes);
    Ok(())
}

#[tokio::test]
async fn run_keeps_its_lazy_pack_plan_in_the_selected_temporary_directory() -> Result<()> {
    use crate::engine::scratch::{SCRATCH_PREFIX, existing_scratch};

    let backup = PackBackup::new(1)?;
    let source = backup.source()?;
    let bytes = b"backfill from the first destination";
    let file = source.join("file");
    fs::write(&file, bytes)?;
    let temp = source.join("temporary");
    fs::create_dir(&temp)?;
    let stale = temp.join(format!("{SCRATCH_PREFIX}stale"));
    fs::create_dir(&stale)?;
    fs::write(stale.join("leftover"), b"leave it")?;
    let bare = temp.join(SCRATCH_PREFIX);
    fs::write(&bare, b"scan this")?;

    for backfill in [false, true] {
        if backfill {
            backup.add_destination()?;
        }
        let mut request = backup.request(None)?;
        request.temp_dir = Some(temp.clone());
        let seen = Arc::new(AtomicBool::new(false));
        let hook = Hooks {
            before_write: Some(Arc::new({
                let (temp, seen) = (temp.clone(), seen.clone());
                move |_, _| {
                    let live = existing_scratch(&temp, |_| {})
                        .into_iter()
                        .find(|path| path.join("packs.sqlite").is_file());
                    assert_eq!(live.is_some(), backfill);
                    seen.store(true, Ordering::Relaxed);
                    Ok(())
                }
            })),
            ..Hooks::default()
        };
        let result = HOOKS.scope(hook, run(request)).await?;
        assert!(seen.load(Ordering::Relaxed));
        assert!(
            result
                .scratch_warnings
                .iter()
                .any(|warning| warning.contains(&escaped_path(&stale)))
        );
        assert_eq!(result.scanned_files, 2);
        assert_eq!(
            existing_scratch(&temp, |_| {}).as_slice(),
            std::slice::from_ref(&stale)
        );
        assert_eq!(fs::read(stale.join("leftover"))?, b"leave it");
        assert_eq!(backup.restored(result.version, &bare).await?, b"scan this");
    }
    Ok(())
}

#[tokio::test]
async fn backfill_plans_all_chunks_from_a_manifest_without_a_version() -> Result<()> {
    let backup = PackBackup::new(1)?;
    let mut bytes = vec![0; 6 << 20];
    blake3::Hasher::new()
        .update(b"interrupted scan")
        .finalize_xof()
        .fill(&mut bytes);
    let gear = gear_table(&backup.naming);
    let mut cutter = FastCdc::new(&gear);
    let mut reader = bytes.as_slice();
    let mut chunks = Vec::new();
    let mut manifest = Vec::new();
    let mut offset = 0;
    while let Some(chunk) = cutter.next_chunk(&mut reader)? {
        manifest.push(Ok(ManifestChunk {
            seq: manifest.len() as u64,
            offset,
            hash: ChunkHash::of(chunk, &backup.naming),
            size: chunk.len() as u64,
        }));
        chunks.push(chunk.to_vec());
        offset += chunk.len() as u64;
    }
    let original = seed_pack(&backup, &chunks).await?;
    let path = backup.source()?.join("interrupted");
    fs::write(&path, &bytes)?;
    let catalog = backup.catalog()?;
    let hash = blake3_keyed_bytes(&bytes, &backup.naming);
    catalog.record_content(&hash, bytes.len() as u64, manifest)?;
    assert_eq!(catalog.latest_version()?, None);

    let target = backup.add_destination()?;
    let result = run(backup.request(Some(remove_at_store_start(vec![path.clone()])))?).await?;
    assert_eq!((result.read_files, result.stored_packs), (1, 1));
    assert!(
        result
            .destinations
            .iter()
            .all(|dest| dest.held && dest.sealed)
    );
    let recorded = catalog.content_manifest(&hash)?;
    assert_eq!(recorded.chunks, chunks.len() as u64);
    assert_eq!(
        count(&backup.raw()?, "Encodings")?,
        i64::try_from(recorded.chunks)?
    );
    let copies = LocalStore::new(namespace_dir(&target)?)
        .list_packs()
        .await?;
    assert!(matches!(copies.as_slice(), [(hash, _)] if *hash != original));
    assert_resalted_packs(&backup.store(0)?.list_packs().await?, &copies);
    set_destinations(backup.root.path(), "pack", &[&target])?;
    assert_eq!(backup.restored(result.version, &path).await?, bytes);
    Ok(())
}

#[tokio::test]
async fn backfill_retries_the_intact_three_quarters_of_a_damaged_pack() -> Result<()> {
    let backup = PackBackup::new(1)?;
    let chunks: Vec<_> = (0..4_u8).map(|i| vec![i; 32]).collect();
    let holder = backup.destinations.first().context("missing holder")?;
    let original = seed_pack(&backup, &chunks).await?;
    let mut files = Vec::new();
    for (i, bytes) in chunks.iter().take(3).enumerate() {
        let path = backup.source()?.join(i.to_string());
        fs::write(&path, bytes)?;
        files.push(path);
    }
    tokio::time::sleep(crate::utils::stat::RACY_MARGIN).await;
    let first = backup.run().await?;
    let target = backup.add_destination()?;
    let pack = pack_path(holder, original)?;
    let mut bytes = fs::read(&pack)?;
    *bytes.last_mut().context("empty pack")? ^= 1;
    fs::write(pack, bytes)?;

    let result = run(backup.request(Some(remove_at_store_start(files.clone())))?).await?;
    let [holder, backfilled] = result.destinations.as_slice() else {
        anyhow::bail!("expected two destinations");
    };
    assert!(
        matches!(&holder.outcome, DestinationOutcome::Failed(why) if why.contains("is damaged"))
    );
    assert!(backfilled.held && backfilled.sealed);
    assert_eq!((result.read_files, result.stored_packs), (0, 1));
    assert_eq!(count(&backup.raw()?, "Encodings")?, 4);
    assert_eq!(backup.catalog()?.losses()?, 0);
    set_destinations(backup.root.path(), "pack", &[&target])?;
    let output = TempRoot::new()?;
    backup.restore_into(first.version, output.path()).await?;
    for (path, bytes) in files.iter().zip(chunks) {
        assert_eq!(
            fs::read(output.path().join(path.strip_prefix("/")?))?,
            bytes
        );
    }
    Ok(())
}

#[tokio::test]
async fn whole_and_partial_targets_share_a_read() -> Result<()> {
    let backup = PackBackup::new(1)?;
    let chunks: Vec<_> = (0..4_u8).map(|i| vec![i; 32]).collect();
    let original = seed_pack(&backup, &chunks).await?;
    for (i, bytes) in chunks.iter().enumerate() {
        fs::write(backup.source()?.join(i.to_string()), bytes)?;
    }
    tokio::time::sleep(crate::utils::stat::RACY_MARGIN).await;
    backup.run().await?;
    let holder = backup.destinations.first().context("missing holder")?;
    let whole = backup.root.path().join("whole");
    let partial = backup.root.path().join("partial");
    set_destinations(backup.root.path(), "pack", &[holder, &whole, &partial])?;
    let catalog = backup.catalog()?;
    let dest = catalog
        .destinations()?
        .iter()
        .find(|dest| dest.target == escaped_path(&partial))
        .context("missing partial target")?
        .id;
    let original_map = catalog.pack_source(original)?;
    let store = LocalStore::new(namespace_dir(&partial)?);
    let scratch = Scratch::new(backup.root.path());
    let BlobCopy::Blob(spool) =
        read_pack(&backup.store(0)?, original, original_map.len, &scratch).await?
    else {
        anyhow::bail!("missing original pack");
    };
    let mut entries = catalog.pack_entries(original_map.id, dest, Supply::All)?;
    entries.truncate(3);
    let (spool, proposal) = repack::resalt(scratch, spool, entries).await?;
    catalog.propose_repack(&proposal, dest)?;
    let intent = catalog
        .write_intents(&[dest])?
        .pop()
        .context("missing intent")?;
    store_pack(&store, &spool).await?;
    catalog.record_pack_copy(proposal.hash, dest, intent.attempt)?;

    let reads = Arc::new(AtomicUsize::new(0));
    let hooks = Hooks {
        read_attempts: Some(reads.clone()),
        ..Hooks::default()
    };
    let result = HOOKS.scope(hooks, backup.run()).await?;
    assert_eq!((result.read_files, result.stored_packs), (0, 2));
    assert_eq!(reads.load(Ordering::Relaxed), 1);
    assert_eq!(store.list_packs().await?.len(), 2);
    let copied = LocalStore::new(namespace_dir(&whole)?).list_packs().await?;
    assert!(
        matches!(copied.as_slice(), [(hash, len)] if *hash != original && len.size == original_map.len)
    );
    assert!(
        result
            .destinations
            .iter()
            .all(|dest| dest.held && dest.sealed)
    );
    Ok(())
}

#[tokio::test]
async fn partial_backfills_share_fetches_and_combine_encodings_from_many_packs() -> Result<()> {
    use rand::{RngExt, SeedableRng, rngs::StdRng};
    let backup = PackBackup::new(1)?;
    let mut random = StdRng::seed_from_u64(15);
    for pack in 0..8_u8 {
        let filler = (&mut random).random_iter().take(1024).collect();
        let small = vec![pack];
        seed_pack(&backup, &[filler, small.clone()]).await?;
        fs::write(backup.source()?.join(pack.to_string()), small)?;
    }
    tokio::time::sleep(crate::utils::stat::RACY_MARGIN).await;
    let initial = backup.run().await?;
    assert_eq!(initial.stored_packs, 0);
    let holder = backup.destinations.first().context("missing holder")?;
    let first = backup.root.path().join("first");
    let second = backup.root.path().join("second");
    set_destinations(backup.root.path(), "pack", &[holder, &first, &second])?;
    let reads = Arc::new(AtomicUsize::new(0));
    let hooks = Hooks {
        read_attempts: Some(reads.clone()),
        ..Hooks::default()
    };
    let result = HOOKS.scope(hooks, backup.run()).await?;
    assert_eq!(result.read_files, 0);
    assert_eq!(reads.load(Ordering::Relaxed), 8);
    for path in [&first, &second] {
        let packs = LocalStore::new(namespace_dir(path)?).list_packs().await?;
        let [(hash, _)] = packs.as_slice() else {
            anyhow::bail!("expected one batch at each destination");
        };
        let catalog = backup.catalog()?;
        let pack = catalog.pack_source(*hash)?;
        assert_eq!(catalog.pack_entries(pack.id, 0, Supply::All)?.len(), 8);
    }
    set_destinations(backup.root.path(), "pack", &[&first])?;
    fs::remove_dir_all(holder)?;
    fs::remove_dir_all(second)?;
    let output = TempRoot::new()?;
    backup.restore_into(result.version, output.path()).await?;
    for byte in 0..8_u8 {
        let path = backup.source()?.join(byte.to_string());
        assert_eq!(
            fs::read(output.path().join(path.strip_prefix("/")?))?,
            [byte]
        );
    }

    let changed = backup.source()?.join("0");
    fs::write(&changed, b"changed")?;
    let latest = backup.run().await?;
    assert_eq!(backup.restored(initial.version, &changed).await?, [0]);
    assert_eq!(backup.restored(latest.version, &changed).await?, b"changed");
    Ok(())
}

#[tokio::test]
async fn backfill_keeps_an_intact_encoding_beside_a_corrupt_unversioned_manifest() -> Result<()> {
    let backup = PackBackup::new(1)?;
    let a = vec![1; 64];
    let b = vec![2; 64];
    let file = backup.source()?.join("carried");
    fs::write(&file, &a)?;
    let hash = seed_pack(&backup, &[a.clone(), b.clone()]).await?;
    let catalog = backup.catalog()?;
    let abandoned = crate::utils::hash::blake3_keyed_bytes(&b, &backup.naming);
    catalog.record_content(
        &abandoned,
        b.len() as u64,
        [Ok(ManifestChunk {
            seq: 0,
            offset: 0,
            hash: ChunkHash::of(&b, &backup.naming),
            size: b.len() as u64,
        })],
    )?;
    tokio::time::sleep(crate::utils::stat::RACY_MARGIN).await;
    let first = backup.run().await?;
    let target = backup.add_destination()?;
    let holder = backup.destinations.first().context("missing disk")?;
    let path = pack_path(holder, hash)?;
    // The last encoding, not the padding behind it.
    let last = catalog
        .pack_entries(catalog.pack_source(hash)?.id, 0, Supply::All)?
        .pop()
        .context("missing entry")?;
    assert_eq!(last.chunk, ChunkHash::of(&b, &backup.naming));
    let mut pack = fs::read(&path)?;
    *pack
        .get_mut(usize::try_from(last.offset + last.digest.len - 1)?)
        .context("missing encoding")? ^= 1;
    fs::write(path, pack)?;

    let result = run(backup.request(Some(remove_at_store_start(vec![file.clone()])))?).await?;
    assert_eq!((result.read_files, result.stored_packs), (0, 1));
    let store = LocalStore::new(namespace_dir(&target)?);
    let [(saved, _)] = store
        .list_packs()
        .await?
        .try_into()
        .map_err(|_| anyhow::anyhow!("expected one repack"))?;
    let entries = catalog.pack_entries(catalog.pack_source(saved)?.id, 0, Supply::All)?;
    assert!(
        matches!(entries.as_slice(), [entry] if entry.chunk == ChunkHash::of(&a, &backup.naming))
    );
    set_destinations(backup.root.path(), "pack", &[&target])?;
    assert_eq!(backup.restored(first.version, &file).await?, a);
    assert_eq!(backup.restored(result.version, &file).await?, a);
    Ok(())
}

#[tokio::test]
async fn eight_partial_packs_share_a_batch_under_budget_pressure() -> Result<()> {
    use rand::{RngExt, SeedableRng, rngs::StdRng};

    let backup = PackBackup::new(1)?;
    let mut random = StdRng::seed_from_u64(16);
    for byte in 0..8_u8 {
        let filler = (&mut random).random_iter().take(1024).collect();
        let small = vec![byte];
        seed_pack(&backup, &[filler, small.clone()]).await?;
        fs::write(backup.source()?.join(byte.to_string()), small)?;
    }
    tokio::time::sleep(crate::utils::stat::RACY_MARGIN).await;
    let first = backup.run().await?;
    let target = backup.add_destination()?;
    let scratch = Scratch::with_pack_budget(backup.root.path(), 256 << 20);
    let busy = scratch.pack_spool(240 << 20)?;
    assert_eq!(scratch.pack_memory_left(), 16 << 20);
    let hooks = Hooks {
        scratch: Some(scratch),
        ..Hooks::default()
    };

    let result = HOOKS.scope(hooks, backup.run()).await?;
    drop(busy);
    assert_eq!((result.read_files, result.stored_packs), (0, 1));
    let store = LocalStore::new(namespace_dir(&target)?);
    let [(saved, _)] = store
        .list_packs()
        .await?
        .try_into()
        .map_err(|_| anyhow::anyhow!("expected one repack"))?;
    let catalog = backup.catalog()?;
    assert_eq!(
        catalog
            .pack_entries(catalog.pack_source(saved)?.id, 0, Supply::All)?
            .len(),
        8
    );
    set_destinations(backup.root.path(), "pack", &[&target])?;
    let path = backup.source()?.join("0");
    assert_eq!(backup.restored(first.version, &path).await?, [0]);
    Ok(())
}

mod merge;

#[tokio::test]
async fn scan_records_multiple_batches_and_restores_each_version() -> Result<()> {
    let backup = PackBackup::new(1)?;
    let source = backup.source()?;
    for index in 0..=(2 * SCAN_BATCH) {
        fs::write(source.join(format!("file-{index:04}")), b"original")?;
    }
    let changed = source.join("file-0000");
    let deleted = source.join("file-0001");
    tokio::time::sleep(crate::utils::stat::RACY_MARGIN).await;

    let first = backup.run().await?;
    let unchanged = backup.run().await?;
    assert_eq!(
        (first.version, unchanged.version, unchanged.read_files),
        (1, 2, 0)
    );
    assert_eq!(unchanged.scanned_files, 2 * SCAN_BATCH + 1);
    fs::write(&changed, b"replacement")?;
    fs::remove_file(&deleted)?;
    let edited = backup.run().await?;
    assert_eq!(
        (edited.version, edited.read_files, edited.scanned_files),
        (3, 1, 2 * SCAN_BATCH)
    );
    assert!(
        edited
            .destinations
            .iter()
            .all(|dest| dest.held && dest.sealed)
    );

    for (version, expected) in [
        (1, b"original".as_slice()),
        (2, b"original"),
        (3, b"replacement"),
    ] {
        let output = TempRoot::new()?;
        backup.restore_into(version, output.path()).await?;
        assert_eq!(
            fs::read(output.path().join(changed.strip_prefix("/")?))?,
            expected
        );
        assert_eq!(
            output.path().join(deleted.strip_prefix("/")?).exists(),
            version < 3
        );
    }
    Ok(())
}

fn add_disk(backup: &PackBackup, name: &str) -> Result<()> {
    use crate::engine::edit::{EditBackupRequest, edit};

    edit(EditBackupRequest {
        retention: Vec::new(),
        name: "pack".into(),
        config_dir: backup.root.path().to_path_buf(),
        add_directories: Vec::new(),
        add_files: Vec::new(),
        add_destinations: vec![escaped_path(&backup.root.path().join(name))],
        remove_directories: Vec::new(),
        remove_files: Vec::new(),
        remove_destinations: Vec::new(),
        remove_destination_ids: Vec::new(),
        size_limits: Vec::new(),
        version_edits: Vec::new(),
        ask_phrase: None,
    })?;
    Ok(())
}

async fn repair_new_disk(backup: &PackBackup, version: i64) -> Result<()> {
    use crate::engine::verify::{Depth, verify_to};

    add_disk(backup, "repair-disk")?;
    let root = backup.root.path();
    let report = verify_to(
        root,
        "pack",
        Some(CatalogLock::try_acquire(root, "pack")?),
        Depth::Size,
        None,
    )
    .await?;
    assert_eq!(
        (report.missing, report.repaired_by_copy),
        (0, 1),
        "{:?}",
        report.troubles
    );
    let seals = backup.catalog()?.version_seals(version)?;
    assert_eq!(seals.len(), 6);
    assert!(
        seals
            .iter()
            .all(|seal| seal.held_at.is_some() && seal.sealed)
    );
    Ok(())
}

/// A bucket that can be read and not written to is refused by a run. A lost
/// pack that is back there gets credit only from a run that takes it in.
#[tokio::test]
async fn a_bucket_that_a_run_refused_gives_no_lost_pack_back() -> Result<()> {
    use crate::storage::s3::mock::{self, Reply};
    use std::sync::atomic::AtomicBool;

    let prefix = format!("refused-{:016x}", rand::random::<u64>());
    let backup = PackBackup::with_remote(1, Some(&format!("s3://mock/bucket/{prefix}")))?;
    let old = backup.source()?.join("old");
    fs::write(&old, b"only in the first version")?;
    backup.run().await?;
    let pack = backup
        .store(0)?
        .list_packs()
        .await?
        .first()
        .map(|(hash, _)| *hash)
        .context("pack")?;
    let catalog = backup.catalog()?;
    for destination in catalog.destinations()? {
        catalog.record_pack_lost(pack, destination.id)?;
    }
    backup.raw()?.execute(
        "INSERT INTO LostChunks (chunk_id, accepted_at, shown_version) SELECT chunk_id, 1,1 FROM Chunks",
        [],
    )?;
    fs::remove_file(crate::engine::testing::pack_path(
        backup.destinations.first().context("disk")?,
        pack,
    )?)?;
    fs::remove_file(&old)?;

    let refusing = Arc::new(AtomicBool::new(true));
    let refused = Arc::new(AtomicUsize::new(0));
    mock::shared().0.add_hook({
        let (refusing, refused) = (refusing.clone(), refused.clone());
        move |request, _| {
            (request.method == "PUT"
                && request.key.starts_with(&prefix)
                && refusing.load(Ordering::Relaxed))
            .then(|| {
                refused.fetch_add(1, Ordering::Relaxed);
                Reply::error(403, "AccessDenied").into()
            })
        }
    });
    let credited = || -> Result<i64> {
        Ok(backup.raw()?.query_one(
            "SELECT count(*) FROM PackCopies JOIN Packs USING (pack_id)
             WHERE hash = ?1 AND state IN ('uploaded', 'verified')",
            [pack.as_bytes().as_slice()],
            |row| row.get(0),
        )?)
    };
    fs::write(backup.source()?.join("new"), b"second")?;
    let told = format!("{:?}", backup.run().await.err());
    assert!(refused.load(Ordering::Relaxed) > 0, "{told}");
    assert_eq!(credited()?, 0, "{told}");
    assert!(catalog.any_prune_loss()?, "{told}");

    refusing.store(false, Ordering::Relaxed);
    fs::write(backup.source()?.join("new"), b"third one")?;
    backup.run().await?;
    assert!(credited()? > 0);
    assert!(!catalog.any_prune_loss()?);
    Ok(())
}

#[tokio::test]
async fn resalted_disk_packs_supply_restore_backfill_and_repair_before_s3() -> Result<()> {
    use crate::storage::s3::mock::{self, Reply};
    use rand::RngExt;
    use std::sync::atomic::AtomicBool;

    let prefix = format!("resalted-{:016x}", rand::random::<u64>());
    let backup = PackBackup::with_remote(2, Some(&format!("s3://mock/bucket/{prefix}")))?;
    let [a, b] = backup.destinations.as_slice() else {
        anyhow::bail!("expected two disks");
    };
    let away_a = backup.root.path().join("away-a");
    let away_b = backup.root.path().join("away-b");
    let path = backup.source()?.join("file");
    let bytes: Vec<u8> = rand::rng().random_iter().take(6 * 1024 * 1024).collect();
    fs::write(&path, &bytes)?;
    fs::rename(a, &away_a)?;
    fs::rename(b, &away_b)?;
    tokio::time::sleep(crate::utils::stat::RACY_MARGIN + Duration::from_millis(50)).await;
    let first = backup.run().await?;
    assert_eq!((first.version, first.stored_packs), (1, 1));
    let catalog = backup.catalog()?;
    let seals = catalog.version_seals(first.version)?;
    assert_eq!(
        seals.iter().map(|seal| seal.sealed).collect::<Vec<_>>(),
        [false, false, true]
    );

    fs::rename(away_a, a)?;
    fs::rename(away_b, b)?;
    let second = backup.run().await?;
    assert_eq!(
        (second.version, second.read_files, second.stored_packs),
        (2, 0, 1)
    );
    assert!(
        catalog
            .version_seals(second.version)?
            .iter()
            .all(|seal| seal.sealed)
    );
    let packs = backup.store(0)?.list_packs().await?;
    assert_eq!(packs.len(), 1);
    assert_eq!(packs, backup.store(1)?.list_packs().await?);
    assert_eq!(count(&backup.raw()?, "Packs")?, 2);

    let state = Arc::new((AtomicUsize::new(0), AtomicBool::new(false)));
    let watched = Arc::downgrade(&state);
    mock::shared().0.add_hook(move |request, _| {
        if request.method == "GET"
            && request.key.starts_with(&prefix)
            && request.key.contains("/packs/")
        {
            let state = watched.upgrade()?;
            state.0.fetch_add(1, Ordering::Relaxed);
            if state.1.load(Ordering::Relaxed) {
                return Some(Reply::error(403, "AccessDenied").into());
            }
        }
        None
    });
    assert_eq!(backup.restored(first.version, &path).await?, bytes);
    assert_eq!(state.0.load(Ordering::Relaxed), 0);

    add_disk(&backup, "fourth")?;
    let fourth = backup.run().await?;
    assert_eq!(
        (fourth.version, fourth.read_files, fourth.stored_packs),
        (3, 0, 1)
    );
    assert_eq!(state.0.load(Ordering::Relaxed), 0);

    state.1.store(true, Ordering::Relaxed);
    add_disk(&backup, "fifth")?;
    let fifth = backup.run().await?;
    assert_eq!(
        (fifth.version, fifth.read_files, fifth.stored_packs),
        (4, 0, 1)
    );
    let seals = catalog.version_seals(fifth.version)?;
    assert_eq!(seals.len(), 5);
    assert!(
        seals
            .iter()
            .all(|seal| seal.held_at.is_some() && seal.sealed)
    );
    assert_eq!(state.0.load(Ordering::Relaxed), 0);

    repair_new_disk(&backup, fifth.version).await?;
    assert_eq!(state.0.load(Ordering::Relaxed), 0);

    fs::write(&path, b"updated file contents")?;
    let changed = backup.run().await?;
    assert_eq!(changed.version, 5);
    assert_eq!(
        backup.restored(changed.version, &path).await?,
        b"updated file contents"
    );
    assert_eq!(backup.restored(fifth.version, &path).await?, bytes);
    assert_eq!(state.0.load(Ordering::Relaxed), 0);
    Ok(())
}

#[tokio::test]
async fn a_readded_disk_restores_from_its_counted_replacement_before_the_old_pack() -> Result<()> {
    let backup = PackBackup::new(2)?;
    let [a, b] = backup.destinations.as_slice() else {
        anyhow::bail!("expected two disks");
    };
    let path = backup.source()?.join("file");
    let bytes = b"bytes retained by the old pack and its replacement";
    fs::write(&path, bytes)?;
    tokio::time::sleep(crate::utils::stat::RACY_MARGIN + Duration::from_millis(50)).await;
    let first = backup.run().await?;
    let original = backup.store(1)?.list_packs().await?;
    assert_eq!(original.len(), 1);

    set_destinations(backup.root.path(), "pack", &[a])?;
    set_destinations(backup.root.path(), "pack", &[a, b])?;
    let second = backup.run().await?;
    assert_eq!(second.version, first.version + 1);
    assert_eq!(second.read_files, 0);
    let packs = backup.store(1)?.list_packs().await?;
    assert_eq!(packs.len(), 2);
    assert!(packs.iter().any(|pack| original.contains(pack)));

    fs::rename(a, backup.root.path().join("away-a"))?;
    let output = TempRoot::new()?;
    let report = backup.restore_into(second.version, output.path()).await?;
    assert_eq!(report.restored, 1);
    assert_eq!(report.unrecorded, 0);
    assert_eq!(
        fs::read(output.path().join(path.strip_prefix("/")?))?,
        bytes
    );
    Ok(())
}

#[tokio::test]
async fn a_full_destination_leaves_earlier_versions_and_packs_in_place() -> Result<()> {
    use crate::engine::capacity::{Pressure, TEST_PROBE};
    use rustix::io::Errno;

    let backup = PackBackup::new(1)?;
    let source = backup.source()?.join("file");
    fs::write(&source, b"earlier version")?;
    let first = backup.run().await?;
    let store = backup.store(0)?;
    let before = store.list_packs().await?;
    let target = backup.destinations.first().context("destination")?.clone();
    let probe = crate::engine::status::status(
        backup.root.path(),
        "pack",
        jiff::Timestamp::now().as_second(),
        None,
        None,
    )?;
    assert_eq!(probe.catalog.oldest_restorable, Some(first.version));
    let (_, measure) = probe.capacity.first_key_value().context("capacity")?;
    assert_eq!(measure.growth_bytes, None);
    assert!(measure.available_bytes.is_some());

    for (content, errno) in [(b"new data A", Errno::NOSPC), (b"new data B", Errno::DQUOT)] {
        fs::write(&source, content)?;
        let path = target.clone();
        let hooks = Hooks {
            before_write: Some(Arc::new(move |_, hash| {
                crate::storage::local::fail_space_write_at(pack_path(&path, hash)?, errno);
                Ok(())
            })),
            ..Hooks::default()
        };
        let (result, report) = TEST_PROBE
            .scope(
                Arc::new(move |_| Some(full_disk_space(1))),
                HOOKS.scope(hooks, backup.run_reporting()),
            )
            .await?;
        let error = result
            .err()
            .context("recorded data that could not be stored")?;
        assert!(
            error.to_string().contains("no stored pack location"),
            "{error:#}"
        );
        assert!(
            error
                .to_string()
                .contains("Earlier versions already stored here were left in place"),
            "{error:#}"
        );
        assert_eq!(backup.catalog()?.latest_version()?, Some(first.version));
        let at = report.destinations.first().context("destination report")?;
        let DestinationOutcome::Failed(why) = &at.outcome else {
            anyhow::bail!("full disk reported {:?}", at.outcome);
        };
        assert!(
            why.contains("Earlier versions already stored here were left in place"),
            "{why}"
        );
        let capacity = at.capacity.as_ref().context("missing capacity")?;
        let shortage = capacity.shortage.context("missing shortage")?;
        assert_eq!(shortage.quota, errno == Errno::DQUOT);
        assert_eq!(
            shortage.missing_bytes,
            (!shortage.quota).then_some(shortage.object_bytes - 1)
        );
        assert_eq!(capacity.pressure, Pressure::Low);
        assert_eq!(capacity.estimated_runs_left, None);
        check_status_after_full_write(&backup, capacity, shortage).await?;
        assert!(!at.sealed);
        assert_eq!(store.list_packs().await?, before);
        assert!(
            backup
                .catalog()?
                .version_seals(first.version)?
                .iter()
                .all(|seal| seal.sealed)
        );
    }
    Ok(())
}

fn full_disk_space(available: u64) -> crate::storage::space::DiskSpace {
    crate::storage::space::DiskSpace {
        device: 1,
        total: available + 9,
        used: 9,
        available,
    }
}

async fn check_status_after_full_write(
    backup: &PackBackup,
    capacity: &crate::engine::capacity::Capacity,
    shortage: crate::storage::local::Shortage,
) -> Result<()> {
    use crate::engine::capacity::{Pressure, TEST_PROBE};

    let status_at_space = |available| {
        TEST_PROBE.scope(Arc::new(move |_| Some(full_disk_space(available))), async {
            crate::engine::status::status(
                backup.root.path(),
                "pack",
                jiff::Timestamp::now().as_second(),
                None,
                None,
            )
        })
    };
    let status = status_at_space(1).await?;
    let (_, measure) = status.capacity.first_key_value().context("capacity")?;
    assert_eq!(measure.shortage, Some(shortage));
    assert_eq!(measure.pressure, Pressure::Low);
    if shortage.quota {
        assert_eq!(capacity.available_bytes, None);
    } else {
        let status = status_at_space(shortage.object_bytes).await?;
        let (_, measure) = status.capacity.first_key_value().context("capacity")?;
        assert_eq!(measure.shortage, None);
        assert_eq!(measure.pressure, Pressure::Ok);
    }
    Ok(())
}

#[tokio::test]
async fn a_returning_disk_gets_the_indirect_value_of_a_cached_empty_file() -> Result<()> {
    returning_disk_with_indirect_value(false).await
}

#[tokio::test]
async fn a_returning_disk_gets_the_indirect_value_of_a_carried_file() -> Result<()> {
    if rustix::process::geteuid().is_root() {
        return Ok(());
    }
    returning_disk_with_indirect_value(true).await
}

async fn returning_disk_with_indirect_value(carry: bool) -> Result<()> {
    use crate::utils::attributes::{SYSTEM, encoding::test_snapshot};

    let backup = PackBackup::new(2)?;
    let file = backup.source()?.join("only-attributes");
    fs::write(&file, b"")?;
    let value = vec![9; 70 * 1024];
    let name: &[u8] = if SYSTEM == 3 { b"large" } else { b"user.large" };
    let snapshot = test_snapshot(name, &value);
    let attribute_file = file.clone();
    let hooks = Hooks {
        trust_attributes: true,
        attribute_capture: Some(Arc::new(move |path| {
            (path == attribute_file).then(|| snapshot.clone())
        })),
        ..Hooks::default()
    };
    let [_, returning] = backup.destinations.as_slice() else {
        anyhow::bail!("expected two disks");
    };
    let away = backup.root.path().join("away");
    fs::rename(returning, &away)?;
    tokio::time::sleep(crate::utils::stat::RACY_MARGIN + Duration::from_millis(50)).await;
    let first = HOOKS.scope(hooks.clone(), backup.run()).await?;
    assert_eq!(first.stored_packs, 1);
    assert_eq!(
        backup
            .raw()?
            .query_one("SELECT attrs_seen FROM StatCache", [], |row| row
                .get::<_, i64>(0))?,
        1
    );

    fs::rename(&away, returning)?;
    if carry {
        fs::set_permissions(&file, fs::Permissions::from_mode(0o000))?;
    }
    let returned = HOOKS.scope(hooks, backup.run()).await?;
    assert_eq!(returned.read_files, 0);
    assert_eq!(returned.unread.as_slice().contains(&file), carry);
    assert_eq!(backup.store(1)?.list_packs().await?.len(), 1);
    let seals = backup.catalog()?.version_seals(returned.version)?;
    assert!(seals.iter().all(|seal| seal.sealed));
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_directory_attribute_waits_for_the_only_pack_worker() -> Result<()> {
    use crate::utils::attributes::{SYSTEM, encoding::test_snapshot};
    use std::sync::{Mutex, PoisonError, mpsc};

    let backup = PackBackup::new(1)?;
    let [later, first] = backup.sources.as_slice() else {
        anyhow::bail!("expected two sources");
    };
    fs::write(first.join("file"), b"first job")?;
    let later = later.clone();
    let name: &[u8] = if SYSTEM == 3 { b"large" } else { b"user.large" };
    let snapshot = test_snapshot(name, &vec![1; 70 * 1024]);
    let entered = Arc::new(tokio::sync::Notify::new());
    let seen = Arc::new(tokio::sync::Notify::new());
    let (release, held) = mpsc::channel();
    let held = Mutex::new(Some(held));
    let hooks = Hooks {
        scan_workers: Some(1),
        before_seal_lookup: Some(Arc::new({
            let entered = entered.clone();
            move || {
                let pending = held.lock().unwrap_or_else(PoisonError::into_inner).take();
                if let Some(held) = pending {
                    entered.notify_one();
                    held.recv_timeout(Duration::from_secs(25))?;
                }
                Ok(())
            }
        })),
        before_directory_attributes: Some(Arc::new({
            let later = later.clone();
            let seen = seen.clone();
            move |path| {
                let wait = path == later;
                let entered = entered.clone();
                let seen = seen.clone();
                Box::pin(async move {
                    if wait {
                        entered.notified().await;
                        seen.notify_one();
                    }
                })
            }
        })),
        attribute_capture: Some(Arc::new(move |path| {
            (path == later).then(|| snapshot.clone())
        })),
        ..Hooks::default()
    };
    let request = backup.request(None)?;
    let task = tokio::spawn(HOOKS.scope(hooks, run(request)));
    tokio::time::timeout(Duration::from_secs(20), seen.notified()).await?;
    // The directory has reached staging while the file still owns the worker.
    tokio::time::sleep(Duration::from_millis(200)).await;
    release.send(())?;
    let result = task.await??;
    assert_eq!(result.read_files, 1);
    assert_eq!(
        backup
            .raw()?
            .query_one("SELECT count(*) FROM AttributeContents", [], |row| row
                .get::<_, i64>(0))?,
        1
    );
    Ok(())
}

#[tokio::test]
async fn a_changed_file_is_first_recognized_as_a_writer_file_on_reread() -> Result<()> {
    let backup = PackBackup::new(1)?;
    let path = backup.source()?.join("changed-source");
    fs::write(&path, b"ordinary source contents to read first")?;
    fs::File::open(&path)?.set_modified(std::time::SystemTime::now() + Duration::from_hours(1))?;
    let opens = Arc::new(AtomicUsize::new(0));
    let mut request = backup.request(None)?;
    request.rehash = true;
    let report = HOOKS
        .scope(
            Hooks {
                after_first_scan: Some(Arc::new({
                    let path = path.clone();
                    move || {
                        fs::write(
                            &path,
                            format!(
                                "{} secret writer bytes",
                                crate::format1::text::WRITER_PREFIX
                            ),
                        )?;
                        Ok(())
                    }
                })),
                source_opened: Some(Arc::new({
                    let (path, opens) = (path.clone(), Arc::clone(&opens));
                    move |opened| {
                        if opened == path {
                            opens.fetch_add(1, Ordering::Relaxed);
                        }
                        Ok(())
                    }
                })),
                ..Hooks::default()
            },
            run(request),
        )
        .await?;
    assert_eq!(opens.load(Ordering::Relaxed), 2);
    let log = fs::read_to_string(backup.root.path().join("pack-skipped_files.log"))?;
    assert!(log.contains(&format!(
        "Writer file left out: {}",
        crate::utils::format::escaped_path(&path)
    )));
    let catalog = backup.catalog()?;
    assert!(
        !catalog
            .restore_entries(report.version)?
            .iter()
            .any(|entry| entry.path == path)
    );
    Ok(())
}
