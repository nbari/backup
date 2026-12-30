use super::*;
use crate::{
    db::sqlite::{
        READ_ONLY,
        tests::{id, restored, scan},
    },
    engine::create::{CreateBackupRequest, created},
    utils::hash::{ContentHash, blake3_keyed_bytes},
};

fn catalog() -> Result<(tempfile::TempDir, SqliteCatalog)> {
    let dir = tempfile::tempdir()?;
    let catalog = SqliteCatalog::initialize(&dir.path().join("t.db"))?;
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
        "SELECT (SELECT count(*) FROM Contents), (SELECT count(*) FROM Chunks),
                (SELECT count(*) FROM ContentChunks)",
        [],
        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
    )?)
}

#[test]
fn an_incomplete_manifest_is_allowed_only_while_expired_and_is_replaced_on_reuse() -> Result<()> {
    let (_dir, catalog) = catalog()?;
    catalog.save_public_key(&super::super::tests::public_key())?;
    let hash = ContentId::from_bytes([1; 32]);
    let manifest = || [Ok(chunk(0, 0, 3, b"abc")), Ok(chunk(1, 3, 2, b"de"))];
    catalog.record_content(&hash, 5, manifest())?;
    let expired = catalog.content_number(&hash)?;
    let conn = catalog.pool.get()?;
    conn.execute_batch(
        "INSERT INTO Versions (version_id, started_at, scanned_at, completed_at, created_gen, needs_gen, system)
         VALUES (1, 1, 1, 1, 1, 1, 'linux'), (2, 2, 2, 2, 2, 2, 'linux');
         INSERT INTO Paths (path) VALUES (x'2f');
         INSERT INTO Entries (path_id, name, kind, content_id, size, first_version,
                              mode, uid, gid, mtime_sec, mtime_nsec)
         VALUES (1, x'66', 'file', 1, 5, 1, 0, 0, 0, 0, 0);
         INSERT INTO Ends VALUES (1, 1);
         DELETE FROM ContentChunks WHERE content_id = 1 AND seq = 1;",
    )?;
    let error = catalog
        .check()
        .err()
        .context("Accepted a live incomplete manifest")?;
    assert!(
        format!("{error:#}").contains("wrong number of extents"),
        "{error:#}"
    );
    conn.execute("DELETE FROM Versions WHERE version_id = 1", [])?;
    catalog.check()?;
    assert_eq!(catalog.record_content(&hash, 5, manifest())?, Recorded::New);
    assert!(catalog.content_number(&hash)? > expired);
    assert_eq!(counts(&conn)?, (1, 2, 2));
    assert_eq!(
        conn.query_one("SELECT count(*) FROM Entries", [], |row| row
            .get::<_, i64>(0))?,
        0
    );
    Ok(())
}

#[test]
fn entry_size_must_match_only_while_the_entry_is_live() -> Result<()> {
    let (_dir, catalog) = catalog()?;
    catalog.save_public_key(&super::super::tests::public_key())?;
    let first = scan(&catalog, &[(b"/file", "one")])?;
    scan(&catalog, &[])?;
    let conn = catalog.pool.get()?;
    conn.execute("UPDATE Entries SET size = size + 1", [])?;
    let error = catalog
        .check()
        .err()
        .context("Accepted a live file of the wrong size")?;
    assert!(
        format!("{error:#}").contains("Invalid entry state"),
        "{error:#}"
    );
    conn.execute("DELETE FROM Versions WHERE version_id = ?1", [first])?;
    catalog.check()?;
    Ok(())
}

#[test]
fn accepted_loss_stat_cache_work_grows_with_names_and_slots() -> Result<()> {
    use crate::db::sqlite::{CACHED_DIRECTORY, read_cached_directory};
    use rusqlite::StatementStatus::VmStep;
    use std::{ffi::OsStr, path::Path};

    fn steps(size: i64) -> Result<i32> {
        let (_dir, catalog) = catalog()?;
        let conn = catalog.pool.get()?;
        conn.execute(
            "INSERT INTO Versions (started_at, scanned_at, completed_at, created_gen, needs_gen, system)
             VALUES (1, 1, 1, 1, 1, ?1)",
            [std::env::consts::OS],
        )?;
        conn.execute(
            "WITH RECURSIVE ids(n) AS (VALUES(1) UNION ALL SELECT n + 1 FROM ids WHERE n <= ?1)
             INSERT INTO Chunks SELECT n, CAST(printf('%032d', n) AS BLOB), 512 FROM ids",
            [size],
        )?;
        conn.execute(
            "INSERT INTO Contents (form, hash, size, chunks, profile)
             VALUES (2, zeroblob(32), ?1 * 512, ?1, 1)",
            [size],
        )?;
        conn.execute_batch(
            "INSERT INTO Paths (path) VALUES (x'2f');
             INSERT INTO Contents (form, chunk_id, size, chunks, profile)
             SELECT 1, max(chunk_id), 512, 1, 1 FROM Chunks;
             INSERT INTO ContentChunks
             SELECT 1, chunk_id - 1, chunk_id, (chunk_id - 1) * 512 FROM Chunks
             WHERE chunk_id != (SELECT chunk_id FROM Contents WHERE form = 1);
             INSERT INTO Entries (path_id, name, kind, content_id, size, first_version,
                                  mode, uid, gid, mtime_sec, mtime_nsec)
             SELECT 1, CAST(printf('file%d', Chunks.chunk_id) AS BLOB), 'file', f.content_id, f.size,
                    1, 0, 0, 0, 0, 0
             FROM Chunks CROSS JOIN Contents AS f
             WHERE f.content_id = CASE WHEN Chunks.chunk_id = (SELECT max(chunk_id) FROM Chunks)
                                       THEN 2 ELSE 1 END;
             INSERT INTO StatCache (entry_id, size, mtime_ns, ctime_ns, ino, dev, nlink, racy, weak)
             SELECT entry_id, size, 0, 0, entry_id, 1, 1, 0, 0 FROM Entries;",
        )?;
        accept_loss(&conn, size + 1, 1)?;
        let affected = LostReferences::read(&conn)?;
        let files = read_cached_directory(&conn, Path::new("/"), &affected)?;
        assert_eq!(i64::try_from(files.files.len())?, size);
        let steps = conn.prepare_cached(LOST_REFERENCES)?.get_status(VmStep)
            + conn.prepare_cached(CACHED_DIRECTORY)?.get_status(VmStep);

        // The same index lookup disqualifies a shared indirect attribute
        // without disqualifying a file with an otherwise identical manifest.
        conn.execute_batch(
            "INSERT INTO AttributeSets (hash, data) VALUES (zeroblob(32), x'00');
             INSERT INTO AttributeContents VALUES (1, 0, 2);
             UPDATE Entries SET attrs_id = 1, attrs_state = 1 WHERE name = x'66696c6531';",
        )?;
        let affected = LostReferences::read(&conn)?;
        let files = read_cached_directory(&conn, Path::new("/"), &affected)?;
        assert_eq!(i64::try_from(files.files.len())?, size - 1);
        assert!(!files.files.contains_key(OsStr::new("file1")));
        assert!(files.files.contains_key(OsStr::new("file2")));
        Ok(steps)
    }

    let (small, large) = (steps(512)?, steps(2048)?);
    assert!(
        large <= 5 * small,
        "stat cache grew from {small} to {large} instructions"
    );
    Ok(())
}

#[test]
fn malformed_manifests_leave_no_rows() -> Result<()> {
    let (_dir, catalog) = catalog()?;
    let conn = Connection::open_with_flags(catalog.db_path(), READ_ONLY)?;
    let hash = ContentId::from_bytes([1; 32]);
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
fn empty_content_has_no_identity_digest_or_chunks() -> Result<()> {
    let dir = crate::engine::testing::temp_config()?;
    let created = created(CreateBackupRequest {
        retention: Vec::new(),
        name: "pack".to_owned(),
        config_dir: dir.path().to_path_buf(),
        directories: Vec::new(),
        files: Vec::new(),
        destinations: Vec::new(),
    })?;
    let catalog = SqliteCatalog::open(&created.db_path)?;
    let conn = catalog.pool.get()?;

    let empty = blake3_keyed_bytes(b"", &[1; 32]);
    assert!(
        catalog
            .record_content(&empty, 0, [Ok(chunk(0, 0, 1, b"x"))])
            .is_err()
    );
    assert!(catalog.record_content(&empty, 1, []).is_err());
    catalog.record_content(&empty, 0, [])?;
    catalog.record_content(&empty, 0, [])?;
    let stored: (Option<[u8; 32]>, i64, i64) =
        conn.query_row("SELECT hash, size, chunks FROM Contents", [], |row| {
            Ok((row.get(0)?, row.get(1)?, row.get(2)?))
        })?;
    assert_eq!(stored, (None, 0, 0));
    assert_eq!(counts(&conn)?, (1, 0, 0));
    Ok(())
}

#[test]
fn a_single_chunk_is_the_content_identity() -> Result<()> {
    let (_dir, catalog) = catalog()?;
    let bytes = b"abc";
    let hash = blake3_keyed_bytes(bytes, &[1; 32]);
    catalog.record_content(&hash, 3, [Ok(chunk(0, 0, 3, bytes))])?;
    let conn = catalog.pool.get()?;
    let stored: (u8, Option<[u8; 32]>, ContentId) = conn.query_one(
        "SELECT form, hash, identity FROM Contents JOIN ContentIdentities USING (content_id)",
        [],
        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
    )?;
    assert_eq!(stored, (1, None, hash));
    assert_eq!(counts(&conn)?, (1, 1, 0));
    Ok(())
}

#[test]
fn recording_again_keeps_the_first_manifest() -> Result<()> {
    let (_dir, catalog) = catalog()?;
    let hash = ContentId::from_bytes(
        *ContentHash::hasher(&[1; 32])
            .update(b"aaaa")
            .finalize()
            .as_bytes(),
    );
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

    let (_dir, catalog) = catalog()?;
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
    let hash = ContentId::from_bytes([2; 32]);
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
        "SELECT size, chunks, (SELECT max(offset) FROM ContentChunks) FROM Contents JOIN ContentIdentities USING (content_id) WHERE identity = ?1",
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
fn versions_keep_their_manifests_and_restore_their_entries() -> Result<()> {
    let (_dir, catalog) = catalog()?;
    let path: &[u8] = b"/dir/file";

    let first = scan(&catalog, &[(path, "old")])?;
    let same = scan(&catalog, &[(path, "old")])?;
    assert_eq!(catalog.count_file_entries()?, 1);
    let changed = scan(&catalog, &[(path, "new")])?;
    let reverted = scan(&catalog, &[(path, "old")])?;
    let deleted = scan(&catalog, &[])?;
    assert_eq!(catalog.count_file_entries()?, 3);
    assert_eq!(restored(&catalog, deleted)?, Vec::new());
    for (version, label) in [
        (first, "old"),
        (same, "old"),
        (changed, "new"),
        (reverted, "old"),
    ] {
        assert_eq!(restored(&catalog, version)?, [(path.to_vec(), id(label))]);
        let manifest = catalog.content_manifest(&id(label))?;
        assert_eq!((manifest.size, manifest.chunks), (3, 1));
        let chunks = catalog.manifest_page(&manifest, 0)?;
        assert_eq!(
            chunks,
            [ManifestChunk {
                seq: 0,
                offset: 0,
                hash: ChunkHash::of(label.as_bytes(), &[0; 32]),
                size: 3
            }]
        );
    }
    let conn = catalog.pool.get()?;
    assert_eq!(counts(&conn)?, (2, 2, 0));
    Ok(())
}

#[test]
fn unlocated_live_content_requires_explicit_loss_before_publication() -> Result<()> {
    let (_dir, catalog) = catalog()?;
    scan(&catalog, &[(b"/dir/file", "bytes")])?;
    let conn = catalog.pool.get()?;
    let chunk = conn.query_one("SELECT chunk_id FROM Contents WHERE form = 1", [], |row| {
        row.get(0)
    })?;
    assert!(catalog.check_publication_locations().is_err());
    accept_loss(&conn, chunk, 123)?;
    catalog.check_publication_locations()?;
    assert!(accept_loss(&conn, chunk + 1, 123).is_err());
    Ok(())
}

#[test]
fn recording_requires_a_confirmed_copy_of_new_data() -> Result<()> {
    use crate::db::sqlite::tests::public_key;
    use crate::db::sqlite::{PackEntry, PackProposal, RecipientWrap};
    use crate::storage::PackHash;
    use crate::utils::{chunk::PackKeyWrap, hash::BlobDigest};

    let (_dir, catalog) = catalog()?;
    catalog.save_public_key(&public_key())?;
    scan(&catalog, &[(b"/dir/file", "bytes")])?;
    let conn = catalog.pool.get()?;
    conn.execute("INSERT INTO Destinations (dest_id, kind, target, ident) VALUES (1, 'filesystem', '/one', randomblob(16))", [])?;
    let hash =
        ChunkHash::from_bytes(conn.query_one("SELECT hash FROM Chunks", [], |row| row.get(0))?);
    let pack = PackHash::from_bytes([3; 32]);
    let key_id = [4; 16];
    let intents = catalog.propose_pack(
        &PackProposal {
            hash: pack,
            len: 39,
            entries: vec![PackEntry {
                chunk: hash,
                size: 5,
                key: key_id,
                seq: 0,
                codec: 0,
                offset: 16,
                digest: BlobDigest::of(&[0; 23]),
            }],
            wraps: vec![RecipientWrap {
                recipient: public_key(),
                wrap: PackKeyWrap {
                    key_id,
                    wrapped: vec![0; 61],
                    ephemeral_public_key: [1; 32],
                },
            }],
        },
        &[1],
    )?;
    catalog.check_publication_locations()?;
    let error = check_scan_locations(&conn, 1)
        .err()
        .context("write intent counted for an unstored chunk")?;
    assert!(
        error.to_string().contains("no stored pack location"),
        "{error}"
    );
    catalog.record_pack_copy(
        pack,
        1,
        intents.first().context("missing write intent")?.attempt,
    )?;
    check_scan_locations(&conn, 1)
}

#[test]
fn live_chunk_walk_expands_a_shared_manifest_and_attribute_set_once() -> Result<()> {
    fn steps(rows: i64, through_attributes: bool) -> Result<i32> {
        let (_dir, catalog) = catalog()?;
        let db = catalog.pool.get()?;
        db.execute_batch(
            "INSERT INTO Versions (scanned_at, completed_at, created_gen, needs_gen, system)
                 VALUES (1, 1, 1, 1, 'linux');
             INSERT INTO Paths (path) VALUES (x'2f');
             INSERT INTO AttributeSets (hash, data) VALUES (zeroblob(32), x'00');
             INSERT INTO Contents (form, hash, size, chunks, profile)
                 VALUES (2, zeroblob(32), 1, 2, 1);
             INSERT INTO AttributeContents VALUES (1, 0, 1);",
        )?;
        db.execute("UPDATE Contents SET size = ?1, chunks = ?1", [rows])?;
        db.execute(
            "WITH RECURSIVE series(value) AS (VALUES (1) UNION ALL SELECT value+1 FROM series WHERE value < ?1)
             INSERT INTO Chunks (hash, size) SELECT randomblob(32), 1 FROM series",
            [rows],
        )?;
        db.execute(
            "INSERT INTO ContentChunks SELECT 1, chunk_id - 1, chunk_id, chunk_id - 1 FROM Chunks",
            [],
        )?;
        db.execute(
            "WITH RECURSIVE series(value) AS (VALUES (1) UNION ALL SELECT value+1 FROM series WHERE value < ?1)
             INSERT INTO Entries (path_id, name, kind, first_version, size, mode, uid, gid,
                                  mtime_sec, mtime_nsec, content_id, attrs_id, attrs_state)
             SELECT 1, CAST(value AS BLOB), CASE WHEN ?2 THEN 'dir' ELSE 'file' END, 1,
                    CASE WHEN ?2 THEN NULL ELSE ?1 END, 448, 0, 0, 0, 0,
                    CASE WHEN ?2 THEN NULL ELSE 1 END, CASE WHEN ?2 THEN 1 END, ?2
             FROM series",
            params![rows, through_attributes],
        )?;
        let mut query = db.prepare("SELECT count(*) FROM LiveChunks")?;
        assert_eq!(query.query_one([], |row| row.get::<_, i64>(0))?, rows);
        Ok(query.get_status(rusqlite::StatementStatus::VmStep))
    }
    for attributes in [false, true] {
        let small = steps(128, attributes)?;
        let large = steps(512, attributes)?;
        assert!(
            large < 6 * small,
            "{small} to {large} VM steps, attributes={attributes}"
        );
    }
    Ok(())
}
