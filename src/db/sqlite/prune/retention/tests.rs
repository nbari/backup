use super::*;
use crate::db::sqlite::tests::{credit, test_writer};
use anyhow::Context;
use std::os::unix::ffi::OsStrExt;
use tempfile::NamedTempFile;

mod randomized;

const FIXTURE: &str = "

    INSERT INTO Destinations (dest_id, kind, target, ident, floor_gen, floor_head) VALUES
        (1, 'filesystem', '/one', randomblob(16), 0, NULL),
        (2, 'filesystem', '/two', randomblob(16), 0, NULL);


    INSERT INTO Versions (version_id, scanned_at, completed_at, created_gen, needs_gen, system)
    VALUES (1, 30, 30, 1, 1, 'linux'), (2, 100, 100, 2, 2, 'linux'),
           (3, 40, 40, 2, 2, 'linux'), (4, NULL, NULL, 3, 3, 'linux'),
           (5, 50, 50, 4, 4, 'linux'), (6, 10, 10, 5, 5, 'linux'), (7, NULL, NULL, 6, 6, 'linux');
    INSERT INTO UnreadRoots (version_id, path, subtree, reason_code, detail)
    VALUES (2, x'2f61ff', 1, 0, 'unread'), (3, x'2f62ff', 0, 0, 'unread');
    INSERT INTO MountPoints VALUES (3, x'2f62ff', 1, 2, NULL), (6, x'2f61ff', 2, 3, 10);
    INSERT INTO Paths VALUES (1, x'2f61ff'), (2, x'2f62ff');
    INSERT INTO LinkGroups VALUES (1, 1), (2, 3);
    INSERT INTO Chunks SELECT value, randomblob(32), 3 FROM json_each('[1,2,3,4,5]');
    INSERT INTO Contents (content_id, form, chunk_id, size, chunks, profile) VALUES
       (1, 1, 1, 3, 1, 1), (2, 1, 2, 3, 1, 1),
       (3, 0, NULL, 0, 0, 1), (4, 1, 4, 3, 1, 1);
    INSERT INTO Entries (entry_id, path_id, name, kind, content_id, first_version, size,
                         mode, uid, gid, mtime_sec, mtime_nsec, state, link_group) VALUES
       (1, 1, x'ff', 'file', 1, 1, 3, 420, 1, 1, 0, 0, 0, 1),
       (2, 2, x'61', 'file', 2, 3, 3, 420, 1, 1, 0, 0, 0, 2),
       (3, 1, x'61', 'file', 1, 5, 3, 420, 1, 1, 0, 0, 0, NULL),
       (4, 1, x'62', 'file', 3, 6, 0, 420, 1, 1, 0, 0, 0, NULL),
       (5, 1, x'63', 'file', 1, 1, 3, 420, 1, 1, 0, 0, 0, 1);
    INSERT INTO Ends VALUES (1, 2), (2, 5), (3, 6);
    INSERT INTO StatCache (entry_id, size, mtime_ns, ctime_ns, ino, dev, nlink, racy, weak)
    VALUES (4, 0, 0, 0, 1, 1, 1, 0, 0), (5, 3, 0, 0, 2, 1, 1, 0, 0);

    INSERT INTO SessionIdents VALUES(zeroblob(16));
    INSERT INTO Sessions VALUES(1,zeroblob(16),1,1,1);
    INSERT INTO Keys (key_id, ident, session_id)
    SELECT value, randomblob(16), 1 FROM json_each('[1,2,3,4]');
    INSERT INTO SessionWraps SELECT 1,recipient_id,zeroblob(1120),zeroblob(48) FROM Recipients;
    INSERT INTO Encodings VALUES
       (1, 1, 1, 0, 0, 19, randomblob(32)), (2, 2, 1, 1, 0, 19, randomblob(32)),
       (3, 3, 2, 0, 0, 19, randomblob(32)), (4, 1, 3, 0, 0, 19, randomblob(32)),
       (5, 5, 4, 0, 0, 19, randomblob(32));
    INSERT INTO Packs (pack_id, hash, len, body_len) VALUES
       (1, randomblob(32), 56, 54), (2, randomblob(32), 56, 54), (3, randomblob(32), 36, 35),
       (4, randomblob(32), 36, 35);
    INSERT INTO PackEntries VALUES
       (1, 16, 1), (1, 35, 2), (2, 16, 2), (2, 35, 3), (3, 16, 4), (4, 16, 3);
    INSERT INTO PackCopies (pack_id, dest_id, state, recorded_gen) VALUES
       (1, 1, 'verified', 3), (2, 1, 'uploaded', 2), (3, 2, 'uploaded', 4);
    INSERT INTO WriteIntents (pack_id, dest_id, state, attempt) VALUES (4, 1, 'conflict', 1);
";

fn fixture() -> Result<(tempfile::TempDir, SqliteCatalog)> {
    fixture_at(true)
}
fn fixture_at(credited: bool) -> Result<(tempfile::TempDir, SqliteCatalog)> {
    let dir = tempfile::tempdir()?;
    let catalog = SqliteCatalog::initialize(&dir.path().join("t.db"))?;
    catalog.save_definition(
        test_writer()?,
        &[],
        &[],
        &[],
        &std::collections::BTreeMap::default(),
        &[],
    )?;
    catalog.pool.get()?.execute_batch(FIXTURE)?;
    if credited {
        for id in [1, 2] {
            credit(&catalog, id, 5)?;
        }
    } else {
        crate::db::sqlite::tests::raise_generation(&catalog, 5)?;
    }
    catalog.check()?;
    Ok((dir, catalog))
}

#[test]
fn the_checker_refuses_a_holding_for_an_unfinished_version() -> Result<()> {
    let (_dir, catalog) = fixture()?;
    let db = catalog.pool.get()?;
    db.execute(
        "INSERT INTO HeldVersions (version_id, dest_id, seal_gen) VALUES (4, 1, 3)",
        [],
    )?;
    assert!(catalog.check().is_err());
    db.execute("UPDATE HeldVersions SET version_id = 3", [])?;
    catalog.check()?;
    Ok(())
}

fn plan(dir: &Path, catalog: &SqliteCatalog) -> Result<(NamedTempFile, RetentionMark)> {
    let scratch = NamedTempFile::new_in(dir)?;
    let marked = catalog.mark_retention(scratch.path(), |_, time, _| Ok(time == 100))?;
    Ok((scratch, marked))
}

fn integers(conn: &Connection, sql: &str) -> Result<Vec<i64>> {
    Ok(conn
        .prepare(sql)?
        .query_map([], |row| row.get(0))?
        .collect::<rusqlite::Result<_>>()?)
}

fn use_chunk_only_through_attribute(catalog: &SqliteCatalog) -> Result<()> {
    use crate::db::sqlite::attributes::{Binding, intern};
    use crate::utils::{
        attributes::encoding::{
            INLINE,
            catalog::{Item, write},
        },
        chunk::ChunkHash,
        hash::ContentId,
    };

    let db = catalog.pool.get()?;
    let size = i64::try_from(INLINE + 1)?;
    db.execute("UPDATE Chunks SET size = ?1 WHERE chunk_id = 1", [size])?;
    db.execute("UPDATE Contents SET size = ?1 WHERE content_id = 1", [size])?;
    let length = i64::try_from(
        crate::format1::sealed_stream::StreamLength::from_plain(u64::try_from(size)?)?.sealed(),
    )?;
    db.execute(
        "UPDATE Encodings SET enc_len = ?1 WHERE chunk_id = 1",
        [length],
    )?;
    db.execute(
        "UPDATE PackEntries SET offset = 16 + ?1 WHERE pack_id = 1 AND enc_id = 2",
        [length],
    )?;
    db.execute(
        "UPDATE Packs SET len = ?2, body_len = 35 + ?1 WHERE pack_id = 1",
        params![
            length,
            i64::try_from(crate::format1::padding::padme(u64::try_from(35 + length)?)?)?
        ],
    )?;
    db.execute(
        "UPDATE Packs SET len = ?2, body_len = 16 + ?1 WHERE pack_id = 3",
        params![
            length,
            i64::try_from(crate::format1::padding::padme(u64::try_from(16 + length)?)?)?
        ],
    )?;
    let digest = db.query_one("SELECT hash FROM Chunks WHERE chunk_id = 1", [], |row| {
        row.get(0)
    })?;
    let data = write(&[Item {
        kind: 1,
        name: b"user.large",
        size: u64::try_from(size)?,
        value: None,
    }])?;
    let binding = Binding {
        item: 0,
        content: 1,
        identity: ContentId::One(ChunkHash::from_bytes(digest)),
    };
    let set = intern(&db, &data, &[binding])?;
    db.execute(
        "UPDATE Entries SET content_id = 3, size = 0, attrs_id = ?1,
            attrs_capture = 1, attrs_system = 1, access_acl = 1, attrs_state = 1
         WHERE content_id = 1",
        [set],
    )?;
    catalog.check()
}

#[test]
fn catalog_check_refuses_a_raw_encoding_with_a_contiguous_but_wrong_length() -> Result<()> {
    let (_dir, catalog) = fixture()?;
    let db = catalog.pool.get()?;
    db.execute("UPDATE Encodings SET enc_len = 18 WHERE enc_id = 4", [])?;
    db.execute(
        "UPDATE Packs SET len = 36, body_len = 34 WHERE pack_id = 3",
        [],
    )?;
    let error = catalog
        .check()
        .err()
        .context("accepted an impossible raw encoding")?;
    assert!(format!("{error:#}").contains("Live encoding 4 has an invalid length"));
    Ok(())
}

#[test]
fn prune_keeps_packs_used_only_by_single_chunk_contents() -> Result<()> {
    for attribute in [false, true] {
        let (dir, catalog) = fixture()?;
        if attribute {
            use_chunk_only_through_attribute(&catalog)?;
        }
        let (_scratch, marked) = plan(dir.path(), &catalog)?;
        let marked = marked.check_witnesses(|_, _, _| Ok(true))?;
        marked.commit()?;
        let db = catalog.pool.get()?;
        assert_eq!(
            integers(
                &db,
                "SELECT pack_id FROM PackCopies WHERE state = 'retiring'"
            )?,
            [2],
            "attribute={attribute}"
        );
        assert_eq!(integers(&db, "SELECT chunk_id FROM ContentMap")?, [1]);
    }
    Ok(())
}

#[test]
fn giving_up_a_chunk_does_not_authorize_a_pack_delete() -> Result<()> {
    for attribute in [false, true] {
        let (dir, catalog) = fixture()?;
        if attribute {
            use_chunk_only_through_attribute(&catalog)?;
        }
        let db = catalog.pool.get()?;
        crate::db::sqlite::contents::accept_loss(&db, 1, 123)?;
        let (_scratch, marked) = plan(dir.path(), &catalog)?;
        let err = marked
            .check_witnesses(|destination, _, pack| Ok((destination, pack.id) != (2, 3)))?
            .commit()
            .err()
            .context("loss stood in for the only witness")?;
        assert!(format!("{err:#}").contains("lack checked pack coverage"));
        assert_eq!(
            integers(&db, "SELECT version_id FROM Versions ORDER BY version_id")?,
            [1, 2, 3, 4, 5, 6, 7]
        );
        assert_eq!(
            integers(
                &db,
                "SELECT pack_id FROM PackCopies WHERE state IN ('uploaded', 'verified') ORDER BY pack_id"
            )?,
            [1, 2, 3]
        );
        assert_eq!(
            integers(&db, "SELECT intent_id FROM DeleteIntents")?,
            [] as [i64; 0]
        );

        let (_scratch, marked) = plan(dir.path(), &catalog)?;
        marked.check_witnesses(|_, _, _| Ok(true))?.commit()?;
        assert_eq!(
            integers(
                &db,
                "SELECT pack_id FROM PackCopies WHERE state = 'retiring'"
            )?,
            [2]
        );
        assert_eq!(integers(&db, "SELECT chunk_id FROM LostChunks")?, [1]);
    }
    Ok(())
}

#[test]
fn loss_exception_requires_both_published_witnesses_and_a_current_row() -> Result<()> {
    for (published, current, permitted) in [
        (false, true, false),
        (true, false, false),
        (true, true, true),
    ] {
        let (dir, catalog) = fixture()?;
        let db = catalog.pool.get()?;
        if current {
            crate::db::sqlite::contents::accept_loss(&db, 1, 42)?;
        }
        let (_scratch, mark) = plan(dir.path(), &catalog)?;
        if published {
            mark.conn
                .execute("INSERT INTO mark.Accepted VALUES(2,1)", [])?;
        }
        let result = mark
            .check_witnesses(|dest, _, pack| Ok((dest, pack.id) != (2, 3)))?
            .commit();
        assert_eq!(result.is_ok(), permitted, "{result:?}");
        assert_eq!(
            db.query_one(
                "SELECT state FROM PackCopies WHERE dest_id=2 AND pack_id=3",
                [],
                |r| r.get::<_, String>(0)
            )?,
            "uploaded"
        );
    }
    Ok(())
}

#[test]
fn retention_refuses_a_destination_without_attempt_state() -> Result<()> {
    let (dir, catalog) = fixture()?;
    let db = catalog.pool.get()?;
    db.execute_batch(
        "DELETE FROM PackCopies WHERE dest_id = 2;
                      DELETE FROM DestinationAttempts WHERE dest_id = 2;",
    )?;
    let scratch = NamedTempFile::new_in(dir.path())?;
    let result = catalog
        .mark_retention(scratch.path(), |_, time, _| Ok(time == 100))
        .and_then(|mark| mark.check_witnesses(|_, _, _| Ok(true)))
        .and_then(RetentionMark::commit);
    let err = result
        .err()
        .context("missing bookkeeping removed a destination from proof")?;
    assert!(format!("{err:#}").contains("publication attempt state"));
    assert_eq!(
        integers(&db, "SELECT version_id FROM Versions ORDER BY version_id")?,
        [1, 2, 3, 4, 5, 6, 7]
    );
    Ok(())
}

#[test]
fn a_given_up_chunk_invalidates_reuse_until_a_copy_is_recorded() -> Result<()> {
    use crate::utils::stat::Signature;
    let (_dir, catalog) = fixture()?;
    let db = catalog.pool.get()?;
    db.execute("UPDATE Versions SET system = ?1", [std::env::consts::OS])?;
    let source = Path::new(std::ffi::OsStr::from_bytes(b"/a\xff/c"));
    let signature = Signature {
        size: 3,
        ino: 2,
        dev: 1,
        nlink: 1,
        ..Signature::default()
    };
    let cached = || catalog.unchanged_content(source, &signature);
    let before = cached()?.context("Missing cached source")?;
    crate::db::sqlite::contents::accept_loss(&db, 1, 123)?;
    assert!(cached()?.is_none());
    let first = db.query_one("SELECT hash FROM Packs WHERE pack_id = 1", [], |row| {
        row.get(0)
    })?;
    let pack = PackHash::from_bytes(first);
    assert!(catalog.record_pack_copy(pack, 2, 0).is_err());
    assert_eq!(integers(&db, "SELECT chunk_id FROM LostChunks")?, [1]);
    let attempt = catalog.intend_pack_write(pack, 2)?;
    catalog.record_pack_copy(pack, 2, attempt)?;
    assert_eq!(cached()?, Some(before));
    assert_eq!(
        integers(&db, "SELECT chunk_id FROM LostChunks")?,
        [] as [i64; 0]
    );
    Ok(())
}

#[test]
fn a_pin_added_after_the_proof_wins_in_the_retention_transaction() -> Result<()> {
    let (dir, catalog) = fixture()?;
    let (_scratch, marked) = plan(dir.path(), &catalog)?;
    let mut marked = marked.check_witnesses(|_, _, _| Ok(true))?;
    marked.finish_proof()?;
    let db = catalog.pool.get()?;
    db.execute("UPDATE Versions SET pinned = 1 WHERE version_id = 1", [])?;
    let error = marked
        .apply()
        .err()
        .context("Removed a version that was pinned")?;
    assert!(error.to_string().contains("pinned during retention"));
    assert_eq!(
        integers(&db, "SELECT version_id FROM Versions WHERE pinned")?,
        [1]
    );
    assert_eq!(
        integers(&db, "SELECT version_id FROM PrunedVersions")?,
        [] as [i64; 0]
    );
    assert_eq!(
        integers(
            &db,
            "SELECT pack_id FROM PackCopies WHERE state = 'retiring'"
        )?,
        [] as [i64; 0]
    );
    let (_scratch, marked) = plan(dir.path(), &catalog)?;
    marked.check_witnesses(|_, _, _| Ok(true))?.commit()?;
    assert_eq!(
        integers(&db, "SELECT version_id FROM Versions WHERE pinned")?,
        [1]
    );
    Ok(())
}

#[test]
fn holdings_and_seals_follow_single_chunk_contents_and_their_copy() -> Result<()> {
    for attribute in [false, true] {
        let (_dir, catalog) = fixture()?;
        if attribute {
            use_chunk_only_through_attribute(&catalog)?;
        }
        catalog.hold_complete_versions(&[1, 2])?;
        let db = catalog.pool.get()?;
        assert_eq!(
            integers(
                &db,
                "SELECT dest_id FROM HeldVersions WHERE version_id = 2 ORDER BY 1"
            )?,
            [1, 2]
        );
        assert_eq!(
            integers(
                &db,
                "SELECT dest_id FROM VersionSeals WHERE version_id = 2 ORDER BY 1"
            )?,
            [1, 2]
        );
        let hash = db.query_one("SELECT hash FROM Packs WHERE pack_id = 3", [], |row| {
            row.get(0)
        })?;
        catalog.record_pack_lost(PackHash::from_bytes(hash), 2)?;
        assert_eq!(
            integers(
                &db,
                "SELECT dest_id FROM HeldVersions WHERE version_id = 2 ORDER BY 1"
            )?,
            [1]
        );
        assert_eq!(
            integers(
                &db,
                "SELECT dest_id FROM VersionSeals WHERE version_id = 2 ORDER BY 1"
            )?,
            [1]
        );
    }
    Ok(())
}

#[test]
fn a_present_pack_covers_expired_encodings_even_when_their_keys_and_chunks_are_gone() -> Result<()>
{
    let (_dir, catalog) = fixture()?;
    let db = catalog.pool.get()?;
    // Chunk 3 is in two present packs and has no entry that uses its bytes.
    db.execute("DELETE FROM Chunks WHERE chunk_id = 3", [])?;
    db.execute("DELETE FROM Keys WHERE key_id = 2", [])?;
    catalog.check()?;
    db.execute_batch(
        "UPDATE Encodings SET key_id = 9 WHERE enc_id = 1;
         UPDATE sqlite_sequence SET seq = 9 WHERE name = 'Keys';",
    )?;
    let error = catalog
        .check()
        .err()
        .context("Accepted a missing live key")?;
    assert!(format!("{error:#}").contains("live pack encoding"));
    Ok(())
}

#[test]
fn a_scan_does_not_revive_an_expired_encoding_with_a_missing_key() -> Result<()> {
    scan_reuses_bytes_without_reviving_the_expired_encoding("DELETE FROM Keys WHERE key_id = 2;")
}

const EXPIRED_SHORT_ENCODING: &str = "UPDATE Encodings SET enc_len = 18 WHERE enc_id = 3;
     UPDATE Packs SET body_len = body_len - 1 WHERE pack_id IN (2, 4);";

fn enlarge_fixture_encoding(db: &Connection) -> Result<()> {
    for id in [2, 4] {
        let n:i64=db.query_one("SELECT p.body_len-19+e.enc_len FROM Packs p,Encodings e WHERE p.pack_id=? AND e.enc_id=3",[id],|r|r.get(0))?;
        db.execute(
            "UPDATE Packs SET body_len=?1,len=?2 WHERE pack_id=?3",
            params![
                n,
                i64::try_from(crate::format1::padding::padme(u64::try_from(n)?)?)?,
                id
            ],
        )?;
    }
    Ok(())
}

#[test]
fn verification_and_repair_ignore_chunks_selected_only_by_an_unfinished_version() -> Result<()> {
    use crate::db::sqlite::{
        attributes::{Binding, intern},
        pack_supply::Supply,
    };
    use crate::utils::{
        attributes::encoding::{
            INLINE,
            catalog::{Item, write},
        },
        chunk::ChunkHash,
        hash::ContentId,
    };

    for through_attribute in [false, true] {
        let (_dir, catalog) = fixture()?;
        let db = catalog.pool.get()?;
        let hash = ChunkHash::from_bytes(db.query_one(
            "SELECT hash FROM Chunks WHERE chunk_id = 3",
            [],
            |row| row.get(0),
        )?);
        db.execute_batch(
            "INSERT INTO Contents VALUES (5, 1, NULL, 3, 3, 1, 1);
             INSERT INTO Entries (entry_id, path_id, name, kind, content_id, first_version,
                                  size, mode, uid, gid, mtime_sec, mtime_nsec)
             VALUES (6, 1, x'64', 'file', 5, 4, 3, 420, 1, 1, 0, 0);
             INSERT INTO Ends VALUES (6, 4);",
        )?;
        if through_attribute {
            let size = INLINE + 1;
            let size_sql = i64::try_from(size)?;
            db.execute("UPDATE Chunks SET size = ?1 WHERE chunk_id = 3", [size_sql])?;
            db.execute(
                "UPDATE Contents SET size = ?1 WHERE content_id = 5",
                [size_sql],
            )?;
            db.execute(
                "UPDATE Encodings SET enc_len = ?1 WHERE enc_id = 3",
                [i64::try_from(
                    crate::format1::sealed_stream::StreamLength::from_plain(size as u64)?.sealed(),
                )?],
            )?;
            enlarge_fixture_encoding(&db)?;
            let data = write(&[Item {
                kind: 1,
                name: b"user.attr",
                size: size as u64,
                value: None,
            }])?;
            let set = intern(
                &db,
                &data,
                &[Binding {
                    item: 0,
                    content: 5,
                    identity: ContentId::One(hash),
                }],
            )?;
            db.execute(
                "UPDATE Entries SET content_id = 3, size = 0, attrs_id = ?1, attrs_capture = 1,
                    attrs_system = 1, access_acl = 1, attrs_state = 1 WHERE entry_id = 6",
                [set],
            )?;
        }
        catalog.check()?;
        assert_eq!(catalog.missing_chunks_page(2, 0, 8)?, [2]);
        assert!(!catalog.repair_chunk_needed(hash, &[2])?);
        assert_eq!(
            catalog.plan_pack_copy(4, &[2], &[2])?.lacking,
            [] as [i64; 0]
        );
        let expired_pack = catalog.pack_entries(4, 2, Supply::All)?;
        assert_eq!(
            catalog.repair_pack_destinations(&expired_pack, vec![2])?,
            [] as [i64; 0]
        );
        let entries = catalog.pack_entries(2, 2, Supply::Repair(None))?;
        assert_eq!(entries.len(), 1);
        assert_ne!(
            entries.first().context("missing live encoding")?.chunk,
            hash
        );

        db.execute("UPDATE Ends SET last_version = 5 WHERE entry_id = 6", [])?;
        catalog.check()?;
        assert_eq!(catalog.missing_chunks_page(2, 0, 8)?, [2, 3]);
        assert!(catalog.repair_chunk_needed(hash, &[2])?);
        assert_eq!(catalog.plan_pack_copy(4, &[2], &[2])?.lacking, [2]);
        assert_eq!(
            catalog.repair_pack_destinations(&expired_pack, vec![2])?,
            [2]
        );
    }
    Ok(())
}

#[test]
fn a_scan_does_not_revive_an_expired_encoding_with_an_incompatible_length() -> Result<()> {
    scan_reuses_bytes_without_reviving_the_expired_encoding(EXPIRED_SHORT_ENCODING)
}

fn scan_reuses_bytes_without_reviving_the_expired_encoding(damage: &str) -> Result<()> {
    use crate::{
        db::sqlite::{PackEntry, PackProposal},
        utils::{
            chunk::ChunkHash,
            hash::{BlobDigest, ContentId},
        },
    };

    let (_dir, catalog) = fixture()?;
    let db = catalog.pool.get()?;
    db.execute_batch(damage)?;
    db.execute_batch(
        "INSERT INTO Contents VALUES (5, 1, NULL, 3, 3, 1, 1);
         INSERT INTO Entries (entry_id, path_id, name, kind, content_id, first_version, size,
                              mode, uid, gid, mtime_sec, mtime_nsec, is_active)
         VALUES (6, 1, x'64', 'file', 5, 4, 3, 420, 1, 1, 0, 0, 0);
         INSERT INTO Ends VALUES (6, 4);",
    )?;
    catalog.check()?;
    let hash = ChunkHash::from_bytes(db.query_one(
        "SELECT hash FROM Chunks WHERE chunk_id = 3",
        [],
        |row| row.get(0),
    )?);
    // Only destination 1 is available. Its old copy would have satisfied
    // supply if the expired chunk number were still looked up by hash.
    catalog.prepare_chunk_reuse()?;
    let (lacking, source) = catalog.chunk_supply(hash, (i64::MIN, 0), &[1], &[1])?;
    assert_eq!(lacking, [1]);
    assert!(source.is_none());
    let pack = PackHash::from_bytes([9; 32]);
    let key = db.query_one("SELECT ident FROM Keys WHERE key_id = 4", [], |row| {
        row.get(0)
    })?;
    let intents = catalog.propose_test_pack(
        &PackProposal {
            hash: pack,
            body_len: 35,
            len: 36,
            entries: vec![PackEntry {
                chunk: hash,
                size: 3,
                key,
                seq: 1,
                codec: 0,
                offset: 16,
                digest: BlobDigest::of(&[0; 19]),
            }],
            keys: None,
        },
        &lacking,
    )?;
    catalog.record_pack_copy(pack, 1, intents.first().context("missing intent")?.attempt)?;
    catalog.record_content(
        &ContentId::One(hash),
        3,
        [Ok(crate::db::sqlite::ManifestChunk {
            seq: 0,
            offset: 0,
            hash,
            size: 3,
        })],
    )?;
    let fresh = db.query_one(
        "SELECT chunk_id FROM Chunks WHERE hash = ?1",
        [hash.as_bytes().as_slice()],
        |row| row.get::<_, i64>(0),
    )?;
    assert!(fresh > 5);
    assert_eq!(
        integers(
            &db,
            "SELECT pack_id FROM PackEntries WHERE enc_id = 3 ORDER BY 1"
        )?,
        [2, 4]
    );
    assert_eq!(
        integers(&db, "SELECT chunk_id FROM Encodings WHERE enc_id = 3")?,
        [3]
    );
    db.execute(
        "INSERT INTO Entries (path_id, name, kind, content_id, first_version, size,
                              mode, uid, gid, mtime_sec, mtime_nsec)
         SELECT 1, x'6e6577', 'file', content_id, 6, 3, 420, 1, 1, 0, 0
         FROM Contents WHERE chunk_id = ?1",
        [fresh],
    )?;
    catalog.check()?;
    catalog.check_publication_locations()
}

#[test]
fn recovery_discards_an_expired_identity_with_an_incompatible_encoding_length() -> Result<()> {
    let (_dir, catalog) = fixture()?;
    let db = catalog.pool.get()?;
    db.execute_batch(EXPIRED_SHORT_ENCODING)?;
    catalog.check()?;
    let tx = db.unchecked_transaction()?;
    crate::db::sqlite::contents::discard_unusable_expired_chunks(&tx)?;
    tx.commit()?;
    assert_eq!(
        integers(&db, "SELECT chunk_id FROM Chunks WHERE chunk_id = 3")?,
        [] as [i64; 0],
    );
    assert_eq!(
        integers(&db, "SELECT enc_len FROM Encodings WHERE enc_id = 3")?,
        [18]
    );
    assert_eq!(
        integers(
            &db,
            "SELECT pack_id FROM PackEntries WHERE enc_id = 3 ORDER BY 1"
        )?,
        [2, 4]
    );
    catalog.check()
}

#[test]
fn the_retention_sweep_preserves_numbers_from_unreferenced_encodings() -> Result<()> {
    let (dir, catalog) = fixture()?;
    let db = catalog.pool.get()?;
    db.execute(
        "INSERT INTO Encodings VALUES (6, 13, 11, 0, 0, 19, zeroblob(32))",
        [],
    )?;
    let scratch = NamedTempFile::new_in(dir.path())?;
    prepare_mark(&db, scratch.path())?;
    let tx = db.unchecked_transaction()?;
    mark_all(&tx)?;
    assert!(sweep::unreferenced(&tx).is_err());
    tx.execute_batch(
        "UPDATE sqlite_sequence SET seq = 13 WHERE name = 'Chunks';
         UPDATE sqlite_sequence SET seq = 11 WHERE name = 'Keys';",
    )?;
    sweep::unreferenced(&tx)?;
    tx.commit()?;
    assert_eq!(
        integers(&db, "SELECT enc_id FROM Encodings WHERE enc_id = 6")?,
        [] as [i64; 0],
    );
    assert_eq!(
        integers(
            &db,
            "SELECT seq FROM sqlite_sequence WHERE name IN ('Chunks', 'Keys') ORDER BY name"
        )?,
        [13, 11],
    );
    catalog.check()
}

#[test]
fn end_of_pack_coverage_checks_the_body_extent() -> Result<()> {
    let (_dir, catalog) = fixture()?;
    let db = catalog.pool.get()?;
    catalog.check()?;
    db.execute("UPDATE Packs SET body_len = len WHERE pack_id = 1", [])?;
    let error = catalog
        .check()
        .err()
        .context("Accepted a gap at the end of a pack")?;
    assert!(format!("{error:#}").contains("Pack 1 extents end at"));
    Ok(())
}

#[test]
fn swept_working_numbers_are_never_given_out_again() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let catalog = SqliteCatalog::initialize(&temp.path().join("t.db"))?;
    let db = catalog.pool.get()?;
    for (table, column, values) in [
        ("Paths", "path_id", "(path) VALUES (x'2f66')"),
        (
            "AttributeSets",
            "set_id",
            "(hash, data) VALUES (zeroblob(32), x'00')",
        ),
        (
            "Contents",
            "content_id",
            "(form, size, chunks, profile) VALUES (0, 0, 0, 1)",
        ),
        (
            "Chunks",
            "chunk_id",
            "(hash, size) VALUES (zeroblob(32), 1)",
        ),
        (
            "Encodings",
            "enc_id",
            "(chunk_id, key_id, seq, codec, enc_len, enc_hash) VALUES (1, 1, 0, 0, 19, zeroblob(32))",
        ),
        (
            "Packs",
            "pack_id",
            "(hash, len, body_len) VALUES (zeroblob(32), 36, 35)",
        ),
    ] {
        let insert = format!("INSERT INTO {table} {values} RETURNING {column}");
        let first: i64 = db.query_one(&insert, [], |row| row.get(0))?;
        db.execute(&format!("DELETE FROM {table} WHERE {column} = ?1"), [first])?;
        let next: i64 = db.query_one(&insert, [], |row| row.get(0))?;
        assert!(next > first, "{table}: {next} <= {first}");
    }
    Ok(())
}

#[test]
fn last_whole_reading_uses_completed_ids_inside_the_entry_interval() -> Result<()> {
    let (dir, catalog) = fixture()?;
    catalog.pool.get()?.execute_batch(
        "UPDATE Entries SET state = 1 WHERE entry_id = 4;
         INSERT INTO Entries (entry_id, path_id, name, kind, content_id, first_version, size,
                              mode, uid, gid, mtime_sec, mtime_nsec, state, is_active) VALUES
           (6, 1, x'62', 'file', 3, 1, 0, 420, 1, 1, 0, 0, 1, 0),
           (7, 1, x'62', 'file', 3, 3, 0, 420, 1, 1, 0, 0, 0, 0),
           (8, 1, x'64', 'file', 3, 4, 0, 420, 1, 1, 0, 0, 0, 0),
           (9, 1, x'64', 'file', 3, 6, 0, 420, 1, 1, 0, 0, 1, 1);
         INSERT INTO Ends VALUES (6, 2), (7, 4), (8, 4);",
    )?;
    let (_scratch, mark) = plan(dir.path(), &catalog)?;
    let readings = super::super::last_whole_readings(&mark.conn)?;
    assert_eq!(readings.count, 1);
    let path = Path::new(std::ffi::OsStr::from_bytes(b"/a\xff/b"));
    assert_eq!(
        readings.examples,
        [super::super::WholeReading {
            path: crate::utils::format::escaped_path(path),
            version: 3,
        }]
    );
    Ok(())
}

#[test]
fn retention_writer_refuses_non_wal_before_attaching_scratch() -> Result<()> {
    let scratch = NamedTempFile::new()?;
    let result = RetentionMark::new(Connection::open_in_memory()?, scratch.path());
    assert!(
        result.is_err(),
        "accepted a retention writer in memory journal mode"
    );
    let err = result.err().context("missing WAL refusal")?;
    assert!(err.to_string().contains("Cannot enable WAL"), "{err:#}");
    assert!(err.to_string().contains("memory"), "{err:#}");
    Ok(())
}

#[test]
fn retention_preserves_intervals_and_pins_and_fills_missing_holdings() -> Result<()> {
    let (dir, catalog) = fixture()?;
    let (_scratch, marked) = plan(dir.path(), &catalog)?;
    let mut seen = Vec::new();
    let marked = marked.check_witnesses(|dest, _, pack| {
        seen.push((dest, pack.id));
        Ok(true)
    })?;
    assert_eq!(seen, [(1, 1), (2, 3)]);
    marked.commit()?;

    let db = catalog.pool.get()?;
    for (sql, expected) in [
        (
            "SELECT version_id FROM PrunedVersions ORDER BY 1",
            &[1, 3, 5][..],
        ),
        ("SELECT entry_id FROM Entries ORDER BY 1", &[1, 3, 4, 5]),
        (
            "SELECT first_version FROM Entries ORDER BY entry_id",
            &[1, 5, 6, 1],
        ),
        ("SELECT last_version FROM Ends ORDER BY entry_id", &[2, 6]),
        ("SELECT version_id FROM UnreadRoots", &[2]),
        ("SELECT version_id FROM MountPoints", &[6]),
        ("SELECT entry_id FROM StatCache ORDER BY 1", &[4, 5]),
        ("SELECT path_id FROM Paths", &[1]),
        ("SELECT link_group FROM LinkGroups", &[1]),
        ("SELECT content_id FROM Contents ORDER BY 1", &[1, 3]),
        ("SELECT content_id FROM ContentMap", &[1]),
        ("SELECT chunk_id FROM Chunks ORDER BY 1", &[1, 2, 3]),
        ("SELECT enc_id FROM Encodings ORDER BY 1", &[1, 2, 3, 4]),
        ("SELECT key_id FROM Keys ORDER BY 1", &[1, 2, 3]),
        ("SELECT session_id FROM SessionWraps", &[1]),
        (
            "SELECT retired_gen FROM PackCopies WHERE state = 'retiring'",
            &[6],
        ),
        ("SELECT count(*) FROM PackEntries", &[6]),
        (
            "SELECT seal_gen FROM HeldVersions ORDER BY dest_id, version_id",
            &[6, 6, 4, 5],
        ),
        (
            "SELECT prune_barrier_gen FROM DestinationState ORDER BY dest_id",
            &[6, 6],
        ),
        ("SELECT losses FROM Generations", &[0]),
    ] {
        assert_eq!(integers(&db, sql)?, expected, "{sql}");
    }
    assert_eq!(catalog.latest_version()?, Some(6));
    assert_eq!(catalog.create_version()?, 8);
    assert_eq!(catalog.owed_publication(&[1, 2])?, [1, 2]);
    assert_eq!(catalog.packs_page(1, 0, 10)?.len(), 1);
    let expired = catalog.restore_entries(3)?;
    assert_eq!(expired, []);
    assert_eq!(catalog.view_entries(3, None)?, []);
    assert_eq!(catalog.file_path_at_version(5, 3)?, None);
    assert!(
        catalog
            .restore_entries(2)?
            .iter()
            .any(|file| { file.path.as_os_str().as_bytes() == b"/a\xff/\xff" })
    );
    assert_eq!(
        integers(&db, "SELECT dest_id FROM VersionSeals WHERE version_id = 2")?,
        [2]
    );
    let dead = db.query_row("SELECT hash FROM Packs WHERE pack_id = 2", [], |row| {
        row.get(0)
    })?;
    catalog.record_pack_lost(PackHash::from_bytes(dead), 1)?;
    assert_eq!(integers(&db, "SELECT losses FROM Generations")?, [0]);
    assert_eq!(
        integers(&db, "SELECT retired_gen FROM PackCopies WHERE pack_id = 2")?,
        [6]
    );

    db.execute("DELETE FROM HeldVersions WHERE dest_id = 2", [])?;
    catalog.hold_complete_versions(&[2])?;
    assert_eq!(
        integers(
            &db,
            "SELECT version_id FROM HeldVersions WHERE dest_id = 2 ORDER BY 1"
        )?,
        [2, 6]
    );
    assert_eq!(
        db.execute(
            "UPDATE Versions SET completed_at = 1 WHERE version_id = 3",
            []
        )?,
        0
    );
    catalog.check()
}

#[test]
fn retention_sweeps_only_unreferenced_attribute_sets() -> Result<()> {
    let (dir, catalog) = fixture()?;
    let db = catalog.pool.get()?;
    for (id, value) in [(1, b"a"), (2, b"b")] {
        use crate::utils::attributes::encoding::catalog::{Item, write};
        let data = write(&[Item {
            kind: 1,
            name: b"user.x",
            size: 1,
            value: Some(value),
        }])?;
        db.execute(
            "INSERT INTO AttributeSets VALUES (?1, ?2, ?3)",
            params![id, blake3::hash(&data).as_bytes(), data],
        )?;
        db.execute(
            "UPDATE Entries SET attrs_id = ?1, attrs_state = 1, acl_state = 0, attrs_capture = 1, access_acl = 1, attrs_system = 1
             WHERE entry_id = ?2",
            params![id, if id == 1 { 2 } else { 5 }],
        )?;
    }
    let (_scratch, mark) = plan(dir.path(), &catalog)?;
    mark.check_witnesses(|_, _, _| Ok(true))?.commit()?;
    assert_eq!(
        integers(&db, "SELECT set_id FROM AttributeSets ORDER BY 1")?,
        [2]
    );
    catalog.check()
}

#[test]
fn retention_uses_only_checked_counted_witnesses_at_each_marker() -> Result<()> {
    let (dir, catalog) = fixture()?;
    let (_scratch, marked) = plan(dir.path(), &catalog)?;
    let marked = marked.check_witnesses(|dest, _, _| Ok(dest == 1))?;
    let err = marked
        .commit()
        .err()
        .context("unproved coverage was accepted")?;
    assert!(err.to_string().contains("/two. Run verify --deep --repair"));
    let db = catalog.pool.get()?;
    assert_eq!(integers(&db, "SELECT count(*) FROM HeldVersions")?, [0]);
    assert_eq!(integers(&db, "SELECT count(*) FROM PrunedVersions")?, [0]);
    Ok(())
}

#[test]
fn retention_rolls_back_catalog_writes_if_sqlite_commit_fails() -> Result<()> {
    let (dir, catalog) = fixture()?;
    let db = catalog.pool.get()?;
    db.execute_batch(
        "CREATE TABLE UnmetParent(id INTEGER PRIMARY KEY);
         CREATE TABLE DeferredFailure(id INTEGER REFERENCES UnmetParent(id)
             DEFERRABLE INITIALLY DEFERRED);
         CREATE TRIGGER fail_commit AFTER UPDATE OF prune_barrier_gen ON DestinationAttempts
         WHEN NEW.prune_barrier_gen > OLD.prune_barrier_gen
         BEGIN INSERT INTO DeferredFailure VALUES (1); END;",
    )?;
    let before = dir.path().join("before.db");
    db.execute("VACUUM INTO ?", [before.to_str().context("snapshot name")?])?;
    let (_scratch, marked) = plan(dir.path(), &catalog)?;
    let mut marked = marked.check_witnesses(|_, _, _| Ok(true))?;
    marked.finish_proof()?;
    assert!(marked.conn.is_readonly("mark")?);
    let err = marked
        .apply()
        .err()
        .context("deferred foreign key failed to abort retention")?;
    assert!(err.to_string().contains("FOREIGN KEY constraint failed"));
    let after = dir.path().join("after.db");
    db.execute("VACUUM INTO ?", [after.to_str().context("snapshot name")?])?;
    assert_eq!(std::fs::read(&before)?, std::fs::read(&after)?);
    Ok(())
}

#[test]
fn retention_rejects_a_stale_mark_and_publishes_metadata_only_changes() -> Result<()> {
    let (dir, catalog) = fixture()?;
    let reader = SqliteCatalog::open_to_read(catalog.db_path())?;
    let err = plan(dir.path(), &reader)
        .err()
        .context("retention accepted a read-only catalog")?;
    assert!(err.to_string().contains("writable catalog"));
    let (_scratch, marked) = plan(dir.path(), &catalog)?;
    let mut marked = marked.check_witnesses(|_, _, _| Ok(true))?;
    marked.finish_proof()?;
    let db = catalog.pool.get()?;
    db.execute("DELETE FROM PackCopies WHERE pack_id = 2", [])?;
    let err = marked.apply().err().context("a stale mark was accepted")?;
    assert!(err.to_string().contains("Catalog changed"));
    let (_scratch, marked) = plan(dir.path(), &catalog)?;
    let marked = marked.check_witnesses(|_, _, _| Ok(true))?;
    marked.commit()?;
    assert_eq!(
        integers(
            &db,
            "SELECT count(*) FROM PackCopies WHERE state = 'retiring'"
        )?,
        [0]
    );
    assert_eq!(
        integers(
            &db,
            "SELECT prune_barrier_gen FROM DestinationState ORDER BY dest_id"
        )?,
        [6, 6]
    );
    assert_eq!(
        integers(
            &db,
            "SELECT seal_gen FROM HeldVersions ORDER BY dest_id, version_id"
        )?,
        [3, 5, 4, 5]
    );
    assert_eq!(catalog.owed_publication(&[1, 2])?, [1, 2]);
    Ok(())
}

#[test]
fn retention_refuses_format_39_without_changing_it() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("old.db");
    crate::db::sqlite::create_metadata_schema(&path)?;
    let db = Connection::open(&path)?;
    db.pragma_update(None, "user_version", 39)?;
    drop(db);
    let before = std::fs::read(&path)?;
    for open in [SqliteCatalog::open, SqliteCatalog::open_to_read] {
        let err = open(&path).err().context("format 39 was accepted")?;
        assert!(err.to_string().contains("Catalog format 39"));
    }
    assert_eq!(std::fs::read(&path)?, before);
    Ok(())
}

#[test]
fn retention_waits_for_a_stopped_first_write_and_retires_it_without_a_head_barrier() -> Result<()> {
    let (dir, catalog) = fixture_at(false)?;
    let db = catalog.pool.get()?;
    db.execute_batch(
        "DELETE FROM UnreadRoots;
         DELETE FROM MountPoints;
         DELETE FROM StatCache;
         DELETE FROM Entries;
         UPDATE Versions SET completed_at = NULL;
         DELETE FROM PackCopies WHERE pack_id = 2;
         INSERT INTO WriteIntents (pack_id, dest_id, state, attempt) VALUES (2, 1, 'intended', 2);",
    )?;
    let err = plan(dir.path(), &catalog)
        .err()
        .context("an unsettled write was accepted")?;
    assert!(err.to_string().contains("pending pack writes"));
    let dead = db.query_row("SELECT hash FROM Packs WHERE pack_id = 2", [], |row| {
        row.get(0)
    })?;
    catalog.record_pack_copy(PackHash::from_bytes(dead), 1, 2)?;
    let (_scratch, marked) = plan(dir.path(), &catalog)?;
    marked.commit()?;
    assert_eq!(
        integers(
            &db,
            "SELECT recorded_gen FROM PackCopies WHERE pack_id = 2 AND retired_gen = 6"
        )?,
        [6]
    );
    assert_eq!(
        integers(
            &db,
            "SELECT prune_barrier_gen FROM DestinationState ORDER BY dest_id"
        )?,
        [0, 0]
    );
    assert_eq!(catalog.owed_publication(&[1, 2])?, Vec::<i64>::new());
    assert_eq!(catalog.latest_version()?, None);
    assert_eq!(catalog.count_rows("Contents")?, 0);
    catalog.check()
}

#[test]
fn retention_refuses_a_catalog_change_before_checking_witnesses() -> Result<()> {
    let (dir, catalog) = fixture()?;
    let (_scratch, marked) = plan(dir.path(), &catalog)?;
    let db = catalog.pool.get()?;
    db.execute(
        "UPDATE Versions SET completed_at = 400 WHERE version_id = 6",
        [],
    )?;
    let mut checks = 0;
    let err = marked
        .check_witnesses(|_, _, _| {
            checks += 1;
            Ok(true)
        })
        .err()
        .context("stale mark reached witness checking")?;
    assert!(err.to_string().contains("Catalog changed"));
    assert_eq!(checks, 0);
    assert_eq!(integers(&db, "SELECT count(*) FROM PrunedVersions")?, [0]);
    Ok(())
}

#[test]
fn retention_checks_generation_capacity_against_the_counter_and_the_floor() -> Result<()> {
    for sql in [
        "UPDATE Format1State SET seen_gen = ?1",
        "UPDATE Destinations SET floor_gen = ?1 WHERE dest_id = 2",
    ] {
        let (dir, catalog) = fixture()?;
        let db = catalog.pool.get()?;
        db.execute(sql, [GENERATION_MAX])?;
        let (_scratch, marked) = plan(dir.path(), &catalog)?;
        let err = marked
            .check_witnesses(|_, _, _| Ok(true))?
            .commit()
            .err()
            .context("retention accepted an exhausted generation counter or floor")?;
        assert!(
            err.to_string()
                .contains("Prune needs two catalog generations")
        );
        assert_eq!(integers(&db, "SELECT count(*) FROM PrunedVersions")?, [0]);
        assert_eq!(integers(&db, "SELECT count(*) FROM HeldVersions")?, [0]);
    }
    Ok(())
}

#[test]
fn retention_publishes_holding_only_changes_and_leaves_a_noop_debt_free() -> Result<()> {
    use crate::db::sqlite::ScanRecord;
    // A version held at `a` only, both destinations credited at generation 1.
    let held_at_one = || -> Result<_> {
        let (dir, catalog, a, b) = crate::db::sqlite::tests::catalog_with(&["/one", "/two"])?;
        let version = catalog.create_version()?;
        catalog.record_scan(
            &ScanRecord {
                version,
                scanned_files: &[],
                others: &[],
                unread: &[],
                mounts: &[],
                let_go: &[],
                read_again: &[],
                admitted: Some(&[a]),
            },
            None,
        )?;
        for id in [a, b] {
            credit(&catalog, id, 1)?;
        }
        Ok((dir, catalog, a, b))
    };

    // A reserved generation is never given back, so exhaustion is checked
    // on a catalog of its own.
    {
        let (dir, catalog, a, _) = held_at_one()?;
        let db = catalog.pool.get()?;
        crate::db::sqlite::tests::raise_generation(&catalog, GENERATION_MAX)?;
        let (_scratch, marked) = plan(dir.path(), &catalog)?;
        let err = marked
            .commit()
            .err()
            .context("holding-only change exceeded capacity")?;
        assert!(
            err.to_string()
                .contains("Prune needs two catalog generations")
        );
        assert_eq!(
            integers(&db, "SELECT dest_id FROM HeldVersions ORDER BY 1")?,
            [a]
        );
    }

    let (dir, catalog, a, b) = held_at_one()?;
    let db = catalog.pool.get()?;
    assert_eq!(
        integers(&db, "SELECT dest_id FROM HeldVersions ORDER BY 1")?,
        [a]
    );
    assert_eq!(catalog.owed_publication(&[a, b])?, [] as [i64; 0]);
    let (_scratch, marked) = plan(dir.path(), &catalog)?;
    marked.commit()?;
    assert_eq!(
        integers(&db, "SELECT dest_id FROM HeldVersions ORDER BY 1")?,
        [a, b]
    );
    assert_eq!(
        integers(
            &db,
            "SELECT prune_barrier_gen FROM DestinationState ORDER BY 1"
        )?,
        [2, 2]
    );
    assert_eq!(catalog.owed_publication(&[a, b])?, [a, b]);

    for id in [a, b] {
        credit(&catalog, id, 2)?;
        assert!(!catalog.prune_barrier_met(id)?);
    }
    assert_eq!(catalog.owed_publication(&[a, b])?, [] as [i64; 0]);
    for id in [a, b] {
        credit(&catalog, id, 3)?;
        assert!(catalog.prune_barrier_met(id)?);
    }
    crate::db::sqlite::tests::raise_generation(&catalog, GENERATION_MAX)?;
    let (_scratch, marked) = plan(dir.path(), &catalog)?;
    marked.commit()?;
    assert_eq!(catalog.owed_publication(&[a, b])?, [] as [i64; 0]);
    assert_eq!(
        integers(
            &db,
            "SELECT prune_barrier_gen FROM DestinationState ORDER BY 1"
        )?,
        [2, 2]
    );
    Ok(())
}

#[test]
fn retention_raises_existing_seals_to_checked_requirements_and_keeps_higher_ones() -> Result<()> {
    let (dir, catalog) = fixture()?;
    let db = catalog.pool.get()?;
    db.execute_batch(
        "DELETE FROM PackCopies WHERE pack_id = 2;
         INSERT INTO HeldVersions (version_id, dest_id, seal_gen)
         VALUES (2, 2, 2), (6, 2, 5), (2, 1, 4);",
    )?;
    let (_scratch, marked) = plan(dir.path(), &catalog)?;
    marked.check_witnesses(|_, _, _| Ok(true))?.commit()?;
    assert_eq!(
        integers(
            &db,
            "SELECT seal_gen FROM HeldVersions ORDER BY dest_id, version_id"
        )?,
        [4, 5, 4, 5]
    );
    Ok(())
}

#[test]
fn retention_does_not_reuse_a_swept_entry_id() -> Result<()> {
    let (dir, catalog) = fixture()?;
    let db = catalog.pool.get()?;
    db.execute(
        "INSERT INTO Entries (entry_id, path_id, name, kind, first_version,
                              mode, uid, gid, mtime_sec, mtime_nsec, state)
         VALUES (6, 2, x'64', 'dir', 3, 493, 1, 1, 0, 0, 0)",
        [],
    )?;
    db.execute("INSERT INTO Ends VALUES (6, 3)", [])?;
    let (_scratch, marked) = plan(dir.path(), &catalog)?;
    marked.check_witnesses(|_, _, _| Ok(true))?.commit()?;
    db.execute(
        "INSERT INTO Entries (path_id, name, kind, first_version, mode, uid, gid,
                              mtime_sec, mtime_nsec, state)
         VALUES (1, x'64', 'dir', 6, 493, 1, 1, 0, 0, 0)",
        [],
    )?;
    assert_eq!(db.last_insert_rowid(), 7);
    Ok(())
}

#[test]
fn retention_removes_all_pages_of_an_expired_versions_unread_roots_and_mounts() -> Result<()> {
    let (dir, catalog) = fixture()?;
    let db = catalog.pool.get()?;
    db.execute_batch(
        "WITH RECURSIVE paths(n) AS (VALUES (1) UNION ALL SELECT n + 1 FROM paths WHERE n < 9000)
         INSERT INTO UnreadRoots (version_id, path, subtree, reason_code, detail)
         SELECT 3, CAST('/unread/' || n AS BLOB), 0, 0, 'unread' FROM paths;
         INSERT INTO MountPoints
         SELECT 3, path, 1, 2, NULL FROM UnreadRoots WHERE version_id = 3 AND subtree = 0
         AND path != x'2f62ff';",
    )?;
    let (_scratch, marked) = plan(dir.path(), &catalog)?;
    marked.check_witnesses(|_, _, _| Ok(true))?.commit()?;
    assert_eq!(integers(&db, "SELECT version_id FROM UnreadRoots")?, [2]);
    assert_eq!(integers(&db, "SELECT version_id FROM MountPoints")?, [6]);
    Ok(())
}

#[test]
fn prune_repack_charges_one_ordered_allowance_across_markers() -> Result<()> {
    let (dir, catalog) = fixture()?;
    let db = catalog.pool.get()?;
    db.execute_batch(
        "UPDATE Destinations SET ident = CASE dest_id WHEN 1 THEN randomblob(16) ELSE zeroblob(16) END;
         UPDATE Packs SET hash = zeroblob(32) WHERE pack_id = 1;
         INSERT INTO Packs (pack_id, hash, len, body_len) VALUES
             (5, randomblob(32), 80, 73), (6, randomblob(32), 80, 73), (7, randomblob(32), 56, 54);
         INSERT INTO PackEntries VALUES
             (5, 16, 1), (5, 35, 4), (5, 54, 3),
             (6, 16, 1), (6, 35, 2), (6, 54, 3),
             (7, 16, 1), (7, 35, 2);
         INSERT INTO PackCopies (pack_id, dest_id, state, recorded_gen) VALUES
             (1, 2, 'uploaded', 4), (5, 2, 'uploaded', 4),
             (6, 1, 'uploaded', 4), (7, 2, 'uploaded', 4);",
    )?;
    for (allowance, expected) in [
        (0, &[16][..]),
        (55, &[16][..]),
        (56, &[16, 21][..]),
        (111, &[16, 21][..]),
        (112, &[16, 21, 27][..]),
        (168, &[11, 16, 21, 27][..]),
        (248, &[11, 16, 21, 25, 27][..]),
    ] {
        let (_scratch, mut mark) = plan(dir.path(), &catalog)?;
        mark.select_repack(&RepackLimits {
            min_dead_percent: 50,
            max_repack: allowance,
        })?;
        assert_eq!(
            integers(
                &mark.conn,
                "SELECT dest_id * 10 + pack_id FROM mark.Retire WHERE pack_id != 2 ORDER BY 1"
            )?,
            expected,
            "allowance {allowance}"
        );
    }
    Ok(())
}

#[test]
fn repack_dead_share_excludes_padding_but_the_allowance_charges_it() -> Result<()> {
    let (dir, catalog) = fixture()?;
    catalog.pool.get()?.execute_batch(
        "
         INSERT INTO Packs (pack_id, hash, len, body_len) VALUES (5, randomblob(32), 80, 73);
         INSERT INTO PackEntries VALUES (5, 16, 1), (5, 35, 2), (5, 54, 3);
         INSERT INTO PackCopies (pack_id, dest_id, state, recorded_gen)
            VALUES (5, 1, 'uploaded', 4);",
    )?;
    for (threshold, allowance, expected) in [
        (50, 0, &[5][..]),
        (80, 79, &[1][..]),
        (80, 80, &[5][..]),
        (80, 136, &[1, 5][..]),
    ] {
        let (_scratch, mut mark) = plan(dir.path(), &catalog)?;
        mark.select_repack(&RepackLimits {
            min_dead_percent: threshold,
            max_repack: allowance,
        })?;
        assert_eq!(
            integers(
                &mark.conn,
                "SELECT pack_id FROM mark.Retire WHERE pack_id != 2 ORDER BY 1"
            )?,
            expected,
        );
    }
    Ok(())
}

#[test]
fn prune_repack_refuses_a_gap_in_a_fully_dead_pack_map() -> Result<()> {
    let (dir, catalog) = fixture()?;
    catalog.pool.get()?.execute(
        "DELETE FROM PackEntries WHERE pack_id = 2 AND offset = 16",
        [],
    )?;
    let (_scratch, mut mark) = plan(dir.path(), &catalog)?;
    let limits = RepackLimits {
        min_dead_percent: 49,
        max_repack: 0,
    };
    let Err(err) = mark.select_repack(&limits) else {
        anyhow::bail!("Accepted a gap in a fully dead pack map");
    };
    assert_eq!(err.to_string(), "Catalog check failed");
    assert!(format!("{err:#}").contains("Pack 2 has extent at 35, expected 16"));
    Ok(())
}
