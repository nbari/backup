use super::*;
use crate::engine::testing::TempRoot;
use crate::{
    db::sqlite::{Recorded, ScanRecord, ScannedFile, SqliteCatalog},
    engine::pack::pool::PackPool,
    storage::spool::Scratch,
    utils::{
        chunk::PackKey,
        cutter::{gear_table, uncut_bytes},
        hash::blake3_keyed_bytes,
    },
};
use rusqlite::Connection;
use std::{fs, sync::Arc};
use x25519_dalek::{PublicKey, StaticSecret};

const CHUNK_LEN: usize = MAX_CHUNK_LEN;

#[test]
fn a_stop_between_chunks_ends_the_read_without_a_manifest() -> Result<()> {
    let dir = TempRoot::new()?;
    let (sealing, recipients) = sealing(dir.path(), &StaticSecret::from([42; 32]));
    let (pool, mut packs) = PackPool::new(sealing.scratch.clone(), recipients, 1, 1);
    let mut worker = pool.checkout().context("No pack worker available")?;
    let mut file = io::Cursor::new(vec![7; 2 * CHUNK_LEN]);
    let stop = AtomicBool::default();
    let result = sealing.chunk_opened(
        &mut file,
        &gear_table(&sealing.naming_key),
        |hash, bytes| {
            worker.seal(hash, bytes, &sealing.naming_key, |_| {
                stop.store(true, Ordering::Relaxed);
                Ok(true)
            })
        },
        &stop,
    )?;
    assert!(matches!(result, Err(err) if err.kind() == io::ErrorKind::Interrupted));
    assert_eq!(file.position(), CHUNK_LEN as u64 + 1);
    worker.finish()?;
    let pack = packs.try_recv()?;
    assert_eq!(pack.proposal.entries.len(), 1);
    pack.claims.release();
    Ok(())
}

/// What a test seals with, and the recipients its packs are wrapped to:
/// the holder of `key`.
fn sealing(dir: &Path, key: &StaticSecret) -> (Sealing, Arc<[PublicKey]>) {
    (
        Sealing {
            naming_key: Arc::new(Zeroizing::new([7; 32])),
            scratch: Scratch::new(dir),
        },
        Arc::from([PublicKey::from(key)]),
    )
}

#[test]
fn resealing_a_changed_file_supplies_only_matching_chunks_at_its_old_cuts() -> Result<()> {
    let dir = TempRoot::new()?;
    let (sealing, recipients) = sealing(dir.path(), &StaticSecret::from([42; 32]));
    let path = dir.path().join("source");
    let byte = uncut_bytes(&sealing.naming_key)
        .next()
        .context("No fixture byte")?;
    let mut scanned = vec![byte; CHUNK_LEN];
    scanned.push(b'?');
    fs::write(&path, &scanned)?;
    let id = blake3_keyed_bytes(&scanned, &sealing.naming_key);
    let catalog = SqliteCatalog::initialize(&dir.path().join("catalog"))?;
    let (pool, mut packs) = PackPool::new(sealing.scratch.clone(), recipients, 1, 1);
    let mut worker = pool.checkout().context("No pack worker available")?;
    let (_, manifest) = sealing.chunk_opened(
        scanned.as_slice(),
        &gear_table(&sealing.naming_key),
        |_, _| Ok(()),
        &AtomicBool::default(),
    )??;
    catalog.record_content(&id, scanned.len() as u64, manifest)?;
    let mut rewrite = Some(fs::OpenOptions::new().write(true).open(&path)?);
    let mut changed = Ok(());
    let outcome = sealing.reseal(
        &path,
        &id,
        &catalog,
        |_| {
            if let Some(mut file) = rewrite.take() {
                use std::io::{Seek, SeekFrom};
                changed = file
                    .seek(SeekFrom::Start(CHUNK_LEN as u64))
                    .and_then(|_| file.write_all(b"!"));
            }
            Ok(true)
        },
        &mut worker,
        || Ok(()),
    )?;
    changed?;
    assert!(matches!(outcome, Resealed::Changed));
    worker.finish()?;
    let pack = packs.try_recv()?;
    assert_eq!(pack.proposal.entries.len(), 1);
    assert_eq!(
        pack.proposal.entries.first().map(|entry| entry.size),
        Some(CHUNK_LEN as u64)
    );
    pack.claims.release();
    Ok(())
}

#[test]
fn a_sealed_manifest_round_trips_through_the_catalog() -> Result<()> {
    let dir = TempRoot::new()?;
    let secret = StaticSecret::from([42; 32]);
    let (sealing, recipients) = sealing(dir.path(), &secret);
    let path = dir.path().join("source");
    let mut bytes = vec![1; 2 * CHUNK_LEN];
    bytes.extend_from_slice(b"tail");
    fs::write(&path, &bytes)?;
    let id = blake3_keyed_bytes(&bytes, &sealing.naming_key);
    let db_path = dir.path().join("catalog.db");
    let catalog = SqliteCatalog::initialize(&db_path)?;
    let (pool, mut packs) = PackPool::new(sealing.scratch.clone(), recipients, 1, 1);
    let mut worker = pool.checkout().context("No pack worker available")?;
    let (found, manifest) = sealing.chunk_opened(
        fs::File::open(&path)?,
        &gear_table(&sealing.naming_key),
        |hash, bytes| worker.seal(hash, bytes, &sealing.naming_key, |_| Ok(true)),
        &AtomicBool::default(),
    )??;
    assert_eq!(found, id);
    let size = manifest.size();
    assert_eq!(size, bytes.len() as u64);
    assert_eq!(catalog.record_content(&id, size, manifest)?, Recorded::New);
    assert!(matches!(
        sealing.reseal(&path, &id, &catalog, |_| Ok(true), &mut worker, || Ok(()))?,
        Resealed::Matched
    ));
    worker.finish()?;
    let pack = packs.try_recv()?;
    let proposal = &pack.proposal;
    assert_eq!(proposal.entries.len(), 2);
    assert!(packs.try_recv().is_err());

    let conn = Connection::open(&db_path)?;
    let stored: (i64, i64) = conn.query_row(
        "SELECT size, chunks FROM Contents JOIN ContentIdentities USING (content_id) WHERE identity = ?1",
        [id],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    assert_eq!(stored, (i64::try_from(size)?, 3));
    let mut stmt = conn.prepare(
        "SELECT seq, offset, Chunks.hash, Chunks.size
         FROM ContentChunks JOIN Chunks USING (chunk_id) ORDER BY seq",
    )?;
    let rows = stmt.query_map([], |row| {
        Ok((
            row.get::<_, i64>(0)?,
            row.get::<_, i64>(1)?,
            row.get::<_, Vec<u8>>(2)?,
            row.get::<_, i64>(3)?,
        ))
    })?;
    let mut packed = Vec::new();
    pack.spool.write_to(&mut packed)?;
    let key = PackKey::unwrap(
        &proposal.wraps.first().context("Missing pack wrap")?.wrap,
        &secret,
    )?;
    let mut restored = Vec::new();
    for (index, row) in rows.enumerate() {
        let (seq, offset, hash, size) = row?;
        let hash = ChunkHash::from_bytes(hash.as_slice().try_into()?);
        assert_eq!(seq, i64::try_from(index)?);
        assert_eq!(offset, i64::try_from(restored.len())?);
        let entry = proposal
            .entries
            .iter()
            .find(|entry| entry.chunk == hash)
            .context("Missing encoding")?;
        let start = usize::try_from(entry.offset)?;
        let end = usize::try_from(entry.offset + entry.digest.len)?;
        let encoding = packed.get(start..end).context("Missing encoding bytes")?;
        let chunk = key.open(
            entry.seq,
            &sealing.naming_key,
            hash,
            usize::try_from(size)?,
            encoding,
        )?;
        restored.extend_from_slice(&chunk.plaintext);
    }
    assert_eq!(restored, bytes);
    pack.claims.release();
    Ok(())
}

#[test]
fn a_manifest_spills_past_its_memory_bound() -> Result<()> {
    let dir = TempRoot::new()?;
    let (mut sealing, recipients) = sealing(dir.path(), &StaticSecret::from([42; 32]));
    sealing.scratch = sealing.scratch.keeping_in_memory(ROW_LEN);
    let path = dir.path().join("source");
    let mut bytes = vec![3; CHUNK_LEN];
    bytes.push(42);
    fs::write(&path, &bytes)?;
    let id = blake3_keyed_bytes(&bytes, &sealing.naming_key);
    let (pool, _packs) = PackPool::new(sealing.scratch.clone(), recipients, 1, 1);
    let mut worker = pool.checkout().context("No pack worker available")?;
    let (found, manifest) = sealing.chunk_opened(
        fs::File::open(&path)?,
        &gear_table(&sealing.naming_key),
        |hash, bytes| worker.seal(hash, bytes, &sealing.naming_key, |_| Ok(false)),
        &AtomicBool::default(),
    )??;
    assert_eq!(found, id);
    assert!(manifest.rows.in_memory().is_none());
    assert_eq!(manifest.size(), bytes.len() as u64);
    let rows = manifest.collect::<Result<Vec<_>>>()?;
    assert_eq!(rows.len(), 2);
    assert_eq!(
        rows.last().map(|row| (row.offset, row.size)),
        Some((CHUNK_LEN as u64, 1))
    );
    worker.finish()?;
    Ok(())
}

#[tokio::test]
async fn a_checked_out_worker_keeps_one_pack_across_files() -> Result<()> {
    let dir = TempRoot::new()?;
    let (sealing, recipients) = sealing(dir.path(), &StaticSecret::from([42; 32]));
    let (pool, mut packs) = PackPool::new(sealing.scratch.clone(), recipients, 1, 1);
    let mut hashes = Vec::new();

    for (name, bytes) in [("first", b"one"), ("second", b"two")] {
        let path = dir.path().join(name);
        fs::write(&path, bytes)?;
        let id = blake3_keyed_bytes(bytes, &sealing.naming_key);
        hashes.push(ChunkHash::of(bytes, &sealing.naming_key));
        let sealing = sealing.clone();
        let shared = Arc::clone(&pool);
        tokio::task::spawn_blocking(move || -> Result<()> {
            let mut worker = shared.checkout().context("No pack worker available")?;
            assert!(shared.checkout().is_none());
            let (found, manifest) = sealing.chunk_opened(
                fs::File::open(&path)?,
                &gear_table(&sealing.naming_key),
                |hash, bytes| worker.seal(hash, bytes, &sealing.naming_key, |_| Ok(true)),
                &AtomicBool::default(),
            )??;
            assert_eq!(found, id);
            assert_eq!(manifest.size(), 3);
            worker.check_in();
            Ok(())
        })
        .await??;
        assert!(packs.try_recv().is_err());
    }

    let worker = pool.checkout().context("No pack worker to finish")?;
    tokio::task::spawn_blocking(move || worker.finish()).await??;
    let pack = packs.try_recv()?;
    let entries: Vec<_> = pack
        .proposal
        .entries
        .iter()
        .map(|entry| (entry.seq, entry.chunk))
        .collect();
    assert_eq!(entries, (0..).zip(hashes).collect::<Vec<_>>());
    pack.claims.release();
    assert!(!pool.lost());
    assert!(packs.try_recv().is_err());
    Ok(())
}

#[test]
fn a_manifest_can_skip_every_encoding() -> Result<()> {
    let dir = TempRoot::new()?;
    let (sealing, recipients) = sealing(dir.path(), &StaticSecret::from([42; 32]));
    let path = dir.path().join("source");
    let (pool, mut packs) = PackPool::new(sealing.scratch.clone(), recipients, 1, 1);
    let mut worker = pool.checkout().context("No pack worker available")?;
    for bytes in [vec![], vec![1; CHUNK_LEN + 7]] {
        fs::write(&path, &bytes)?;
        let id = blake3_keyed_bytes(&bytes, &sealing.naming_key);
        let mut asked = 0;
        let (found, manifest) = sealing.chunk_opened(
            fs::File::open(&path)?,
            &gear_table(&sealing.naming_key),
            |hash, bytes| {
                worker.seal(hash, bytes, &sealing.naming_key, |_| {
                    asked += 1;
                    Ok(false)
                })
            },
            &AtomicBool::default(),
        )??;
        assert_eq!(found, id);
        assert_eq!(manifest.size(), bytes.len() as u64);
        let rows = manifest.collect::<Result<Vec<_>>>()?;
        assert_eq!(rows.len(), bytes.len().div_ceil(CHUNK_LEN));
        assert_eq!(asked, rows.len());
        for (seq, (row, chunk)) in rows.iter().zip(bytes.chunks(CHUNK_LEN)).enumerate() {
            assert_eq!(
                *row,
                ManifestChunk {
                    seq: seq as u64,
                    offset: (seq * CHUNK_LEN) as u64,
                    hash: ChunkHash::of(chunk, &sealing.naming_key),
                    size: chunk.len() as u64,
                }
            );
        }
    }
    fs::remove_file(&path)?;
    let empty = blake3_keyed_bytes(b"", &sealing.naming_key);
    let catalog = SqliteCatalog::initialize(&dir.path().join("catalog"))?;
    assert!(matches!(
        sealing.reseal(&path, &empty, &catalog, |_| Ok(false), &mut worker, || Ok(()))?,
        Resealed::Unread(err) if err.kind() == io::ErrorKind::NotFound
    ));
    worker.finish()?;
    assert!(packs.try_recv().is_err());
    Ok(())
}

#[test]
fn a_manifest_comparison_checks_rows_beyond_a_full_page() -> Result<()> {
    let dir = TempRoot::new()?;
    let path = dir.path().join("catalog");
    let catalog = SqliteCatalog::initialize(&path)?;
    let id = ContentId::from_bytes([1; 32]);
    let hash = ChunkHash::of(b"x", &[7; 32]);
    let size = u64::from(MANIFEST_PAGE_ROWS);
    let manifest = || {
        let mut rows = Vec::new();
        for _ in 0..size {
            rows.extend_from_slice(hash.as_bytes());
            rows.extend_from_slice(&1_u64.to_le_bytes());
        }
        Manifest {
            rows: Spooled::of(rows),
            size,
            position: 0,
            offset: 0,
        }
    };
    catalog.record_content(&id, size, manifest())?;
    assert!(manifest().matches_recorded(&catalog, &id)?);

    let raw = Connection::open(path)?;
    assert_eq!(
        raw.execute(
            "INSERT INTO ContentChunks (content_id, seq, chunk_id, offset)
             SELECT content_id, ?1, chunk_id, ?1 FROM ContentChunks WHERE seq = 0",
            [i64::from(MANIFEST_PAGE_ROWS)],
        )?,
        1
    );
    assert!(!manifest().matches_recorded(&catalog, &id)?);
    Ok(())
}

#[test]
fn versions_restore_the_content_sealed_for_each_scan() -> Result<()> {
    let dir = TempRoot::new()?;
    let (sealing, recipients) = sealing(dir.path(), &StaticSecret::from([42; 32]));
    let path = dir.path().join("source");
    let catalog = SqliteCatalog::initialize(&dir.path().join("catalog"))?;
    let (pool, mut packs) = PackPool::new(sealing.scratch.clone(), recipients, 1, 1);
    let mut worker = pool.checkout().context("No pack worker available")?;
    let mut versions = Vec::new();

    for (bytes, expected) in [
        (b"one", Recorded::New),
        (b"one", Recorded::AlreadyOnRecord),
        (b"two", Recorded::New),
    ] {
        fs::write(&path, bytes)?;
        let id = blake3_keyed_bytes(bytes, &sealing.naming_key);
        let (found, manifest) = sealing.chunk_opened(
            fs::File::open(&path)?,
            &gear_table(&sealing.naming_key),
            |hash, bytes| worker.seal(hash, bytes, &sealing.naming_key, |_| Ok(true)),
            &AtomicBool::default(),
        )??;
        assert_eq!(found, id);
        assert_eq!(
            catalog.record_content(&id, manifest.size(), manifest)?,
            expected
        );
        let version = catalog.create_version()?;
        catalog.record_scan(
            &ScanRecord {
                version,
                scanned_files: &[ScannedFile::of(path.clone(), id)],
                others: &[],
                unread: &[],
                mounts: &[],
                let_go: &[],
                read_again: &[],
                admitted: None,
            },
            None,
        )?;
        versions.push((version, id));
    }

    assert_eq!(catalog.count_file_entries()?, 2);
    for (version, id) in versions {
        let entries = catalog.restore_entries(version)?;
        assert_eq!(entries.len(), 1);
        assert_eq!(
            entries.first().map(|e| (&e.path, e.hash)),
            Some((&path, id))
        );
    }
    worker.finish()?;
    let pack = packs.try_recv()?;
    assert_eq!(pack.proposal.entries.len(), 2);
    pack.claims.release();
    Ok(())
}

#[test]
fn resealing_leaves_a_writer_file_out_before_using_any_matching_chunk() -> Result<()> {
    let dir = TempRoot::new()?;
    let (sealing, recipients) = sealing(dir.path(), &StaticSecret::from([42; 32]));
    let path = dir.path().join("changed-source");
    let mut scanned = vec![b'x'; 2 * CHUNK_LEN];
    let id = blake3_keyed_bytes(&scanned, &sealing.naming_key);
    let catalog = SqliteCatalog::initialize(&dir.path().join("catalog"))?;
    let (_, manifest) = sealing.chunk_opened(
        scanned.as_slice(),
        &gear_table(&sealing.naming_key),
        |_, _| Ok(()),
        &AtomicBool::default(),
    )??;
    catalog.record_content(&id, scanned.len() as u64, manifest)?;

    let prefix = crate::format1::text::WRITER_PREFIX.as_bytes();
    scanned
        .get_mut(..prefix.len())
        .context("Missing prefix")?
        .copy_from_slice(prefix);
    fs::write(&path, &scanned)?;
    let (pool, mut packs) = PackPool::new(sealing.scratch.clone(), recipients, 1, 1);
    let mut worker = pool.checkout().context("No pack worker available")?;
    let mut asked = 0;
    assert!(matches!(
        sealing.reseal(
            &path,
            &id,
            &catalog,
            |_| {
                asked += 1;
                Ok(true)
            },
            &mut worker,
            || Ok(())
        )?,
        Resealed::Changed
    ));
    assert_eq!(asked, 0);
    worker.finish()?;
    assert!(packs.try_recv().is_err());
    Ok(())
}
