use super::*;
use crate::{
    db::sqlite::{
        READ_ONLY,
        tests::{id, restored, scan},
    },
    engine::create::{CreateBackupRequest, new_with_layout},
    utils::hash::blake3_keyed_bytes,
};

fn catalog(layout: Layout) -> Result<(tempfile::TempDir, SqliteCatalog)> {
    let dir = tempfile::tempdir()?;
    let catalog = SqliteCatalog::initialize_with_layout(&dir.path().join("t.db"), layout)?;
    Ok((dir, catalog))
}

fn chunk(seq: u64, offset: u64, size: u64, bytes: &[u8]) -> ManifestChunk {
    ManifestChunk {
        seq,
        offset,
        size,
        hash: ChunkHash::of(bytes, &[1; 32]),
    }
}

fn counts(conn: &Connection) -> Result<(i64, i64, i64)> {
    Ok(conn.query_row(
        "SELECT (SELECT count(*) FROM Files), (SELECT count(*) FROM Chunks),
                (SELECT count(*) FROM ContentChunks)",
        [],
        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
    )?)
}

#[test]
fn malformed_manifests_leave_no_rows() -> Result<()> {
    let (_dir, catalog) = catalog(Layout::Packs)?;
    let conn = Connection::open_with_flags(catalog.db_path(), READ_ONLY)?;
    let hash = id("bad");
    let first = chunk(0, 0, 3, b"abc");
    let second = chunk(1, 3, 2, b"de");
    for (last, size, error) in [
        (chunk(1, 4, 2, b"de"), 6, "offset"),
        (chunk(1, 2, 2, b"de"), 4, "offset"),
        (second, 6, "covers"),
        (second, 4, "exceeds"),
        (chunk(0, 3, 2, b"de"), 5, "sequence"),
        (chunk(2, 3, 2, b"de"), 5, "sequence"),
        (
            chunk(1, 3, u64::try_from(MAX_CHUNK_LEN)? + 1, b"de"),
            5,
            "Invalid size",
        ),
        (chunk(1, 3, 0, b""), 3, "Invalid size"),
        (chunk(1, 3, 2, b"abc"), 5, "Chunk size differs"),
    ] {
        let err = catalog
            .record_content(&hash, size, [Ok(first), Ok(last)])
            .err()
            .context("Accepted a malformed manifest")?;
        assert!(err.to_string().contains(error), "{err:#}");
        assert_eq!(counts(&conn)?, (0, 0, 0));
    }
    assert!(
        catalog
            .record_content(&hash, 5, [Ok(first), Err(anyhow!("Cannot read manifest"))])
            .is_err()
    );
    assert_eq!(counts(&conn)?, (0, 0, 0));
    Ok(())
}

#[test]
fn empty_content_has_its_keyed_hash_and_no_chunks() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let created = new_with_layout(
        CreateBackupRequest {
            name: "pack".to_owned(),
            config_dir: dir.path().to_path_buf(),
            directories: Vec::new(),
            files: Vec::new(),
            destinations: Vec::new(),
        },
        Layout::Packs,
    )?;
    let catalog = SqliteCatalog::open(&created.db_path)?;
    let conn = catalog.pool.get()?;
    assert_eq!(catalog.layout()?, Layout::Packs);

    let empty = blake3_keyed_bytes(b"", &[1; 32]);
    assert!(
        catalog
            .record_content(&empty, 0, [Ok(chunk(0, 0, 1, b"x"))])
            .is_err()
    );
    assert!(catalog.record_content(&empty, 1, []).is_err());
    catalog.record_content(&empty, 0, [])?;
    catalog.record_content(&empty, 0, [])?;
    let stored: (ContentId, i64, i64, bool, bool) = conn.query_row(
        "SELECT hash, size, chunks, encrypted_key IS NULL, ephemeral_public_key IS NULL FROM Files",
        [],
        |row| {
            Ok((
                row.get(0)?,
                row.get(1)?,
                row.get(2)?,
                row.get(3)?,
                row.get(4)?,
            ))
        },
    )?;
    assert_eq!(stored, (empty, 0, 0, true, true));
    assert_eq!(counts(&conn)?, (1, 0, 0));
    Ok(())
}

#[test]
fn a_content_and_its_chunk_can_have_the_same_hash() -> Result<()> {
    let (_dir, catalog) = catalog(Layout::Packs)?;
    let bytes = b"abc";
    let hash = blake3_keyed_bytes(bytes, &[1; 32]);
    catalog.record_content(&hash, 3, [Ok(chunk(0, 0, 3, bytes))])?;
    let conn = catalog.pool.get()?;
    let both: (ContentId, ContentId, i64, i64) = conn.query_row(
        "SELECT Files.hash, Chunks.hash, ContentChunks.seq, ContentChunks.offset
         FROM ContentChunks JOIN Files ON content_id = file_id JOIN Chunks USING (chunk_id)",
        [],
        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
    )?;
    assert_eq!(both, (hash, hash, 0, 0));
    assert_eq!(counts(&conn)?, (1, 1, 1));
    Ok(())
}

#[test]
fn recording_again_keeps_the_first_manifest() -> Result<()> {
    let (_dir, catalog) = catalog(Layout::Packs)?;
    let hash = blake3_keyed_bytes(b"aaaa", &[1; 32]);
    let conn = catalog.pool.get()?;
    let first = [chunk(0, 0, 2, b"aa"), chunk(1, 2, 2, b"aa")];
    let other = [chunk(0, 0, 4, b"aaaa")];
    // A chunk may already be in the catalog from a pack map or another content.
    let chunk_id = record_chunk(&conn, chunk(0, 0, 2, b"aa").hash, 2)?;
    assert_eq!(
        catalog.record_content(&hash, 4, first.map(Ok))?,
        Recorded::New
    );
    assert_eq!(
        catalog.record_content(&hash, 4, other.map(Ok))?,
        Recorded::AlreadyOnRecord
    );
    let unread = std::iter::once_with(|| Err(anyhow!("Already recorded streams stay unread")));
    assert_eq!(
        catalog.record_content(&hash, 4, unread)?,
        Recorded::AlreadyOnRecord
    );
    assert!(
        catalog
            .record_content(&hash, 3, [Ok(chunk(0, 0, 3, b"aaa"))])
            .is_err()
    );
    assert_eq!(counts(&conn)?, (1, 1, 2));
    let mut stmt = conn.prepare("SELECT seq, offset, chunk_id FROM ContentChunks ORDER BY seq")?;
    let rows = stmt
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))?
        .collect::<rusqlite::Result<Vec<(i64, i64, i64)>>>()?;
    assert_eq!(rows, [(0, 0, chunk_id), (1, 2, chunk_id)]);
    Ok(())
}

#[test]
fn a_large_manifest_is_streamed_in_one_transaction() -> Result<()> {
    const COUNT: u64 = 10_240;
    const MIB: u64 = 1 << 20;

    let (_dir, catalog) = catalog(Layout::Packs)?;
    let reader = Connection::open_with_flags(catalog.db_path(), READ_ONLY)?;
    // Generate each row when requested. A reader sees no partial manifest
    // even when the last row is about to be supplied.
    let manifest = || {
        (0..COUNT).map(|seq| {
            if seq == COUNT - 1 {
                assert_eq!(counts(&reader)?, (0, 0, 0));
            }
            Ok(chunk(seq, seq * MIB, MIB, &seq.to_le_bytes()))
        })
    };
    let hash = id("10 GiB");
    assert!(
        catalog
            .record_content(&hash, COUNT * MIB + 1, manifest())
            .is_err()
    );
    assert_eq!(counts(&reader)?, (0, 0, 0));
    catalog.record_content(&hash, COUNT * MIB, manifest())?;
    let count = i64::try_from(COUNT)?;
    assert_eq!(counts(&reader)?, (1, count, count));
    let stored: (i64, i64, i64) = reader.query_row(
        "SELECT size, chunks, (SELECT max(offset) FROM ContentChunks) FROM Files WHERE hash = ?1",
        [hash],
        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
    )?;
    assert_eq!(
        stored,
        (
            i64::try_from(COUNT * MIB)?,
            count,
            i64::try_from((COUNT - 1) * MIB)?
        )
    );
    let manifest = catalog.content_manifest(&hash)?;
    assert_eq!((manifest.size, manifest.chunks), (COUNT * MIB, COUNT));
    let mut next = 0;
    while next < COUNT {
        let page = catalog.manifest_page(&manifest, next)?;
        assert!(!page.is_empty() && page.len() <= 128);
        for entry in page {
            assert_eq!(entry, chunk(next, next * MIB, MIB, &next.to_le_bytes()));
            next += 1;
        }
    }
    assert_eq!(next, COUNT);
    assert_eq!(catalog.manifest_page(&manifest, next)?, []);
    Ok(())
}

#[test]
fn blob_versions_keep_keys_and_restore_their_entries() -> Result<()> {
    let (_dir, catalog) = catalog(Layout::Blobs)?;
    let path: &[u8] = b"/dir/file";
    assert_eq!(catalog.layout()?, Layout::Blobs);
    assert!(catalog.record_content(&id("empty"), 0, []).is_err());

    let first = scan(&catalog, &[(path, "old")])?;
    let same = scan(&catalog, &[(path, "old")])?;
    assert_eq!(catalog.count_file_entries()?, 1);
    let changed = scan(&catalog, &[(path, "new")])?;
    assert_eq!(catalog.count_file_entries()?, 2);
    for (version, label) in [(first, "old"), (same, "old"), (changed, "new")] {
        assert_eq!(restored(&catalog, version)?, [(path.to_vec(), id(label))]);
        assert!(catalog.wrapped_content_key(&id(label))?.is_some());
    }
    let conn = catalog.pool.get()?;
    let with_chunks: i64 = conn.query_row(
        "SELECT count(*) FROM Files WHERE chunks IS NOT NULL",
        [],
        |row| row.get(0),
    )?;
    assert_eq!(with_chunks, 0);
    assert_eq!(counts(&conn)?, (2, 0, 0));
    Ok(())
}

#[test]
fn blob_operations_refuse_pack_contents() -> Result<()> {
    use crate::db::sqlite::{
        Refused, insert_file,
        tests::{idents_of, sealed_key},
    };

    let (_dir, catalog) = catalog(Layout::Packs)?;
    let targets = ["/a".to_string()];
    catalog.save_destinations(&targets, &idents_of(&targets))?;
    let destinations = catalog.destinations()?;
    let [dest] = destinations.as_slice() else {
        return Err(anyhow!("Expected one destination"));
    };
    let hash = id("chunked");
    let sealed = sealed_key(&[1], &[2; 32]);
    catalog.record_content(&hash, 0, [])?;
    assert!(!catalog.is_stored(&hash)?);
    assert!(catalog.wrapped_content_key(&hash)?.is_none());
    assert!(catalog.blob_digest(&hash)?.is_none());
    for error in [
        catalog.propose(&hash, &sealed).err(),
        catalog.intend_write(&hash, dest.id, sealed.digest).err(),
    ] {
        assert!(error.is_some_and(|error| {
            error
                .downcast_ref::<Refused>()
                .is_some_and(|refused| refused.0.contains("is chunked"))
        }));
    }
    let conn = catalog.pool.get()?;
    assert!(insert_file(&conn, &id("blob"), sealed.wrapped, sealed.eph, None).is_err());
    assert_eq!(counts(&conn)?, (1, 0, 0));
    let writes: i64 = conn.query_row(
        "SELECT (SELECT count(*) FROM Proposals) + (SELECT count(*) FROM WriteIntents)",
        [],
        |row| row.get(0),
    )?;
    assert_eq!(writes, 0);
    Ok(())
}
