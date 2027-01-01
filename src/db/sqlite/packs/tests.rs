use super::*;
use crate::db::sqlite::{
    Idents, Rebound, give_up_place,
    tests::{catalog_with, raise_generation},
};
use crate::format1::{chunk::MAX_ENCODING_LEN, padding::padme};
use rusqlite::params;

/// The stored length of a raw encoding of `size` bytes in one frame.
const fn sealed(size: u64) -> u64 {
    size + 16
}

/// One stream frame with its tag.
const SEALED_FRAME: u64 = 65_552;

struct Proposal {
    entries: Vec<PackEntry>,
    hash: PackHash,
}

impl Proposal {
    fn new(pack: u8, key: u8) -> Self {
        Self {
            entries: vec![PackEntry {
                chunk: ChunkHash::from_bytes([1; 32]),
                size: 4,
                key: [key; 16],
                seq: 0,
                codec: 0,
                offset: 16,
                digest: BlobDigest::of(&[key; 20]),
            }],
            hash: PackHash::from_bytes([pack; 32]),
        }
    }

    fn map(&self) -> Result<PackProposal> {
        let encodings = self.entries.iter().map(|entry| entry.digest.len).sum();
        let (body_len, len) = test_extent(encodings)?;
        Ok(PackProposal {
            hash: self.hash,
            len,
            body_len,
            entries: self.entries.clone(),
            keys: None,
        })
    }
}

fn setup() -> Result<(tempfile::TempDir, SqliteCatalog, i64, i64)> {
    let (dir, catalog, a, b) = catalog_with(&["/mnt/a", "/mnt/b"])?;
    initialize_test_writer(&catalog)?;
    Ok((dir, catalog, a, b))
}

/// The generation the next copy records against, after the last publication.
fn copies_changed(catalog: &SqliteCatalog) -> Result<i64> {
    Ok(catalog
        .pool
        .get()?
        .query_row("SELECT copies_changed_gen FROM Generations", [], |row| {
            row.get(0)
        })?)
}

#[test]
fn returned_copy_does_not_clear_orphan_at_another_disk() -> Result<()> {
    let (_dir, db, a, b) = setup()?;
    let pack = Proposal::new(1, 1);
    db.propose_test_pack(&pack.map()?, &[a, b])?;
    for dest in [a, b] {
        db.record_pack_copy(pack.hash, dest, intent(&db, dest)?.attempt)?;
        db.record_pack_lost(pack.hash, dest)?;
    }
    let attempt = db.intend_pack_write(pack.hash, a)?;
    db.record_pack_copy(pack.hash, a, attempt)?;
    assert!(
        db.pool.get()?.query_one(
            "SELECT orphaned FROM Packs WHERE hash=?",
            [pack.hash.as_bytes()],
            |r| r.get::<_, bool>(0)
        )?,
        "sibling lost orphan mark"
    );
    Ok(())
}

#[test]
fn replacing_a_lost_copy_does_not_inherit_its_full_read_date() -> Result<()> {
    let (_dir, catalog, a, b) = setup()?;
    let pack = Proposal::new(1, 1);
    catalog.propose_test_pack(&pack.map()?, &[a, b])?;
    for dest in [a, b] {
        catalog.record_pack_copy(pack.hash, dest, intent(&catalog, dest)?.attempt)?;
    }
    for dest in catalog.destinations()? {
        catalog.record_pack_reads(
            &[super::super::pack_reads::Reading {
                destination: dest.ident.context("destination marker")?,
                pack: pack.hash,
                at: 50,
            }],
            false,
        )?;
    }
    catalog.record_pack_lost(pack.hash, a)?;
    catalog.check_publication_locations()?;
    let attempt = catalog.intend_pack_write(pack.hash, a)?;
    catalog.record_pack_copy(pack.hash, a, attempt)?;
    let status = catalog.status_at(100)?;
    assert_eq!(
        status
            .destinations
            .iter()
            .map(|dest| dest.oldest_full_read)
            .collect::<Vec<_>>(),
        [None, Some(50)]
    );
    Ok(())
}

fn live_pack(catalog: &SqliteCatalog, a: i64) -> Result<()> {
    let first = Proposal::new(1, 1);
    catalog.propose_test_pack(&first.map()?, &[a])?;
    catalog.record_pack_copy(first.hash, a, intent(catalog, a)?.attempt)?;
    live_reference(catalog)
}

fn live_reference(catalog: &SqliteCatalog) -> Result<()> {
    catalog.pool.get()?.execute_batch(
        "INSERT INTO Contents (form, chunk_id, size, chunks, profile) VALUES (1, 1, 4, 1, 1);
         INSERT INTO Versions (scanned_at, completed_at, created_gen, needs_gen, system)
            VALUES (2, 2, 2, 2, 'linux');
         INSERT INTO Paths VALUES (1, x'2f');
         INSERT INTO Entries (path_id, name, kind, content_id, first_version, size,
                              mode, uid, gid, mtime_sec, mtime_nsec, state)
            VALUES (1, x'66', 'file', 1, 1, 4, 420, 1, 1, 0, 0, 0);",
    )?;
    Ok(())
}

#[test]
fn an_absent_proposal_keeps_the_only_location_unless_loss_was_accepted() -> Result<()> {
    for accepted in [false, true] {
        let (_dir, catalog, a, _) = setup()?;
        catalog.propose_test_pack(&Proposal::new(1, 1).map()?, &[a])?;
        live_reference(&catalog)?;
        if accepted {
            catalog
                .pool
                .get()?
                .execute("INSERT INTO LostChunks VALUES(1,-42,1)", [])?;
        }
        catalog.resolve_pack_intent(&intent(&catalog, a)?, IntentFound::Absent)?;
        catalog.check_publication_locations()?;
        let n = i64::from(!accepted);
        assert_eq!(counts(&catalog)?, [n, n, n, n, n, 1, 0, 0]);
    }
    Ok(())
}

#[test]
fn accepted_loss_keeps_the_last_absent_write_and_its_wrap() -> Result<()> {
    let (_dir, catalog, a, b) = setup()?;
    live_pack(&catalog, a)?;
    let pack = Proposal::new(1, 1);
    catalog.intend_pack_write(pack.hash, b)?;
    let conn = catalog.pool.get()?;
    conn.execute_batch(
        "UPDATE PackCopies SET state='deleted', retired_gen=recorded_gen;
         INSERT INTO LostChunks VALUES(1,-42,1);",
    )?;
    catalog.resolve_pack_intent(&intent(&catalog, b)?, IntentFound::Absent)?;
    assert_eq!(counts(&catalog)?, [1, 1, 1, 1, 1, 1, 1, 0]);
    assert_eq!(
        conn.query_one("SELECT count(*) FROM SessionWraps", [], |r| r
            .get::<_, i64>(0))?,
        1
    );
    let (owed, reader) =
        catalog.chunk_supply(ChunkHash::from_bytes([1; 32]), (0, 0), &[a, b], &[a, b])?;
    assert_eq!(owed, [a, b]);
    assert!(reader.is_none());
    Ok(())
}

#[test]
fn expiring_the_last_reference_releases_the_loss_and_absent_places() -> Result<()> {
    let (dir, catalog, a, b) = setup()?;
    live_pack(&catalog, a)?;
    let other = Proposal::new(2, 2);
    catalog.propose_test_pack(&other.map()?, &[b])?;
    catalog.record_pack_copy(other.hash, b, intent(&catalog, b)?.attempt)?;
    catalog.record_pack_lost(Proposal::new(1, 1).hash, a)?;
    catalog.record_pack_lost(other.hash, b)?;
    let conn = catalog.pool.get()?;
    conn.execute_batch(
        "INSERT INTO LostChunks VALUES(1,-42,1);
         INSERT INTO Ends VALUES(1,1);
         INSERT INTO Versions (scanned_at,completed_at,created_gen,needs_gen,system)
            VALUES(3,3,3,3,'linux');",
    )?;
    for dest in [a, b] {
        crate::db::sqlite::tests::credit(&catalog, dest, 3)?;
    }
    let prune = || -> Result<()> {
        let scratch = tempfile::NamedTempFile::new_in(dir.path())?;
        catalog
            .mark_retention(scratch.path(), |_, _, latest| Ok(latest))?
            .check_witnesses(|_, _, _| anyhow::bail!("orphan offered as a survivor"))?
            .commit()
    };
    prune()?;
    assert_eq!(
        conn.query_one("SELECT count(*) FROM LostChunks", [], |r| r
            .get::<_, i64>(0))?,
        0
    );
    assert_eq!(reclaim_orphans(&catalog)?, 2);
    assert_eq!(counts(&catalog)?, [0, 0, 0, 0, 0, 1, 0, 0]);
    assert_eq!(
        conn.query_one("SELECT count(*) FROM SessionWraps", [], |r| r
            .get::<_, i64>(0))?,
        0
    );
    // Repair leaves chunk numbers alone. The next sweep drops the unused one.
    prune()?;
    assert_eq!(counts(&catalog)?, [0; 8]);
    Ok(())
}

#[test]
fn removing_a_destination_is_not_proof_its_live_write_was_absent() -> Result<()> {
    let (_dir, catalog, a, b) = setup()?;
    live_pack(&catalog, b)?;
    catalog.propose_test_pack(&Proposal::new(2, 2).map()?, &[a, b])?;
    catalog.set_destinations(&["/mnt/b".into()], &Idents::new())?;
    catalog.resolve_pack_intent(&intent(&catalog, b)?, IntentFound::Absent)?;
    assert_eq!(counts(&catalog)?, [2, 2, 2, 2, 2, 1, 1, 0]);
    assert_eq!(reclaim_orphans(&catalog)?, 1);
    assert_eq!(counts(&catalog)?, [1, 1, 1, 1, 1, 1, 1, 0]);
    Ok(())
}

#[test]
fn a_loss_elsewhere_does_not_put_a_counted_copy_in_the_cleanup_preview() -> Result<()> {
    let (dir, catalog, a, b) = setup()?;
    live_pack(&catalog, a)?;
    let hash = Proposal::new(1, 1).hash;
    let attempt = catalog.intend_pack_write(hash, b)?;
    catalog.record_pack_copy(hash, b, attempt)?;
    catalog.record_pack_lost(hash, a)?;

    let mut work = Vec::new();
    catalog.preview_prune(
        dir.path(),
        None,
        &[],
        |_, _, _| Ok(true),
        |record| {
            if let crate::db::sqlite::PruneRecord::Pack { hash, .. } = record {
                work.push(hash);
            }
            Ok(())
        },
    )?;
    assert!(work.is_empty(), "{work:?}");
    Ok(())
}

#[test]
fn settling_one_disk_does_not_prove_a_damaged_pack_absent_elsewhere() -> Result<()> {
    let (_dir, catalog, a, b) = setup()?;
    live_pack(&catalog, a)?;
    let original = Proposal::new(1, 1);
    let attempt = catalog.intend_pack_write(original.hash, b)?;
    catalog.record_pack_copy(original.hash, b, attempt)?;
    let replacement = Proposal::new(2, 2);
    catalog.propose_test_pack(&replacement.map()?, &[a, b])?;
    for dest in [a, b] {
        catalog.record_pack_copy(replacement.hash, dest, intent(&catalog, dest)?.attempt)?;
    }

    let mut db = catalog.pool.get()?;
    db.execute(
        "UPDATE PackCopies SET state='retiring', retired_gen=recorded_gen
         WHERE pack_id=1 AND dest_id=?",
        [b],
    )?;
    // A damaged object can still contain readable encodings.
    catalog.record_pack_lost(original.hash, a)?;
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    tx.execute(
        "UPDATE PackCopies SET state='deleted' WHERE state='retiring'",
        [],
    )?;
    drop_settled_pack(&tx, 1)?;
    tx.commit()?;

    let orphans = catalog.orphan_packs_page(0)?;
    assert_eq!(
        orphans.iter().map(|p| p.hash).collect::<Vec<_>>(),
        [original.hash]
    );
    assert_eq!(counts(&catalog)?, [2, 2, 2, 2, 2, 1, 3, 0]);
    catalog.reclaim_orphan_pack(1)?;
    assert_eq!(counts(&catalog)?, [1, 1, 1, 1, 1, 1, 2, 0]);
    Ok(())
}

#[test]
fn settling_the_last_pack_keeps_its_map_until_the_chunk_is_supplied() -> Result<()> {
    let (_dir, catalog, a, b) = setup()?;
    live_pack(&catalog, a)?;
    let mut conn = catalog.pool.get()?;
    conn.execute(
        "UPDATE PackCopies SET state = 'deleted', retired_gen = recorded_gen",
        [],
    )?;
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    drop_settled_pack(&tx, 1)?;
    tx.commit()?;
    catalog.check_publication_locations()?;
    assert_eq!(counts(&catalog)?, [1, 1, 1, 1, 1, 1, 1, 0]);
    catalog.reclaim_orphan_pack(1)?;
    assert!(
        conn.query_one("SELECT orphaned FROM Packs WHERE pack_id = 1", [], |row| {
            row.get::<_, bool>(0)
        })?
    );
    let second = Proposal::new(2, 2);
    catalog.propose_test_pack(&second.map()?, &[b])?;
    catalog.record_pack_copy(second.hash, b, intent(&catalog, b)?.attempt)?;
    catalog.reclaim_orphan_pack(1)?;
    catalog.check_publication_locations()?;
    assert_eq!(counts(&catalog)?, [1, 1, 1, 1, 1, 1, 1, 0]);
    Ok(())
}

fn max_pack_proposal() -> Result<PackProposal> {
    let mut proposal = Proposal::new(1, 1);
    let entry = *proposal
        .entries
        .first()
        .context("missing fixture encoding")?;
    for seq in 1..65_536 {
        let seq = u64::try_from(seq)?;
        proposal.entries.push(PackEntry {
            seq,
            offset: entry.offset + seq * entry.digest.len,
            ..entry
        });
    }
    proposal.map()
}

#[test]
fn proposed_pack_maps_allow_at_most_65536_encodings() -> Result<()> {
    let mut map = max_pack_proposal()?;
    validate_map(&map)?;
    let mut extra = *map.entries.last().context("missing final encoding")?;
    extra.seq += 1;
    extra.offset = map.body_len;
    map.body_len += extra.digest.len;
    map.len = padme(map.body_len)?;
    map.entries.push(extra);
    let err = validate_map(&map)
        .err()
        .context("accepted an oversized proposal")?;
    assert!(
        format!("{err:#}").contains("invalid pack encoding extent"),
        "{err:#}"
    );
    Ok(())
}

#[test]
fn stored_pack_maps_allow_at_most_65536_encodings() -> Result<()> {
    let (_dir, catalog, dest, _) = setup()?;
    let map = max_pack_proposal()?;
    catalog.propose_test_pack(&map, &[dest])?;
    let conn = catalog.pool.get()?;
    super::super::check::pack_extents(&conn)?;
    conn.execute_batch(
        "INSERT INTO Encodings (chunk_id, key_id, seq, codec, enc_len, enc_hash)
         SELECT chunk_id, key_id, seq + 1, codec, enc_len, enc_hash
         FROM Encodings ORDER BY seq DESC LIMIT 1;
         INSERT INTO PackEntries SELECT pack_id, body_len, last_insert_rowid() FROM Packs;",
    )?;
    let body_len = map.body_len
        + map
            .entries
            .first()
            .context("missing fixture encoding")?
            .digest
            .len;
    conn.execute(
        "UPDATE Packs SET len = ?1, body_len = ?2",
        [i64::try_from(padme(body_len)?)?, i64::try_from(body_len)?],
    )?;
    let err = super::super::check::pack_extents(&conn)
        .err()
        .context("accepted an oversized stored map")?;
    assert!(err.to_string().contains("wrong number of extents"), "{err}");
    Ok(())
}

#[test]
fn a_new_pack_key_keeps_the_number_of_an_expired_key_reserved() -> Result<()> {
    let (_dir, catalog, dest, _) = setup()?;
    let db = catalog.pool.get()?;
    for key in 1..=5 {
        catalog.propose_test_pack(&Proposal::new(key, key).map()?, &[dest])?;
    }
    db.execute_batch(
        "UPDATE Encodings SET chunk_id = 2 WHERE key_id = 5;
         DELETE FROM Keys WHERE key_id = 5;
         DELETE FROM SessionWraps WHERE session_id = 5;
         DELETE FROM Sessions WHERE session_id = 5;
         UPDATE sqlite_sequence SET seq = 4 WHERE name = 'Keys';
         UPDATE sqlite_sequence SET seq = 2 WHERE name = 'Chunks';",
    )?;
    let error = catalog
        .check()
        .err()
        .context("Accepted a lowered key floor")?;
    assert!(format!("{error:#}").contains("sequence is below"));
    assert!(SqliteCatalog::open(catalog.db_path()).is_err());
    assert!(
        catalog
            .propose_test_pack(&Proposal::new(6, 6).map()?, &[dest])
            .is_err()
    );
    db.execute("UPDATE sqlite_sequence SET seq = 5 WHERE name = 'Keys'", [])?;
    catalog.propose_test_pack(&Proposal::new(6, 6).map()?, &[dest])?;
    let id: i64 = db.query_one("SELECT key_id FROM Encodings WHERE enc_id = 6", [], |row| {
        row.get(0)
    })?;
    assert_eq!(id, 6);
    catalog.check()?;
    Ok(())
}

#[test]
fn a_lowered_chunk_counter_cannot_reassign_a_coverage_reference() -> Result<()> {
    let (_dir, catalog, dest, _) = setup()?;
    catalog.propose_test_pack(&Proposal::new(1, 1).map()?, &[dest])?;
    let mut proposal = Proposal::new(2, 2);
    proposal
        .entries
        .first_mut()
        .context("missing encoding")?
        .chunk = ChunkHash::from_bytes([2; 32]);
    catalog.propose_test_pack(&proposal.map()?, &[dest])?;
    let db = catalog.pool.get()?;
    db.execute("DELETE FROM Chunks WHERE chunk_id = 2", [])?;
    catalog.check()?;
    db.execute(
        "UPDATE sqlite_sequence SET seq = 1 WHERE name = 'Chunks'",
        [],
    )?;
    assert!(catalog.check().is_err());
    let mut next = Proposal::new(3, 3);
    let entry = next.entries.first_mut().context("missing encoding")?;
    let hash = ChunkHash::from_bytes([3; 32]);
    entry.chunk = hash;
    let size = entry.size;
    let admission = SqliteCatalog::open(catalog.db_path())
        .err()
        .context("Writer admitted a lowered chunk floor")?;
    assert!(format!("{admission:#}").contains("Chunks catalog sequence"));
    let record = catalog
        .record_content(
            &crate::utils::hash::ContentId::One(hash),
            size,
            [Ok(super::super::ManifestChunk {
                seq: 0,
                offset: 0,
                hash,
                size,
            })],
        )
        .err()
        .context("Recording content reused the expired chunk number")?;
    assert!(format!("{record:#}").contains("Chunks catalog sequence"));
    let failure = catalog
        .propose_test_pack(&next.map()?, &[dest])
        .err()
        .context("Reused the expired chunk number")?;
    assert!(format!("{failure:#}").contains("Chunks catalog sequence"));
    assert_eq!(
        db.query_one("SELECT chunk_id FROM Encodings WHERE enc_id = 2", [], |r| r
            .get::<_, i64>(0))?,
        2
    );
    assert_eq!(
        db.query_one("SELECT count(*) FROM Chunks WHERE chunk_id = 2", [], |r| {
            r.get::<_, i64>(0)
        })?,
        0
    );
    Ok(())
}

#[test]
fn reclaim_before_allocation_preserves_coverage_only_numbers() -> Result<()> {
    let (_dir, catalog, dest, _) = setup()?;
    catalog.propose_test_pack(&Proposal::new(1, 1).map()?, &[dest])?;
    let db = catalog.pool.get()?;
    db.execute_batch(
        "UPDATE Encodings SET key_id = 5, chunk_id = 7;
         DELETE FROM WriteIntents;
         UPDATE Packs SET orphaned = 1;",
    )?;
    assert!(catalog.reclaim_orphan_pack(1).is_err());
    assert_eq!(
        db.query_one("SELECT count(*) FROM PackEntries", [], |row| row
            .get::<_, i64>(0))?,
        1
    );
    db.execute_batch(
        "UPDATE sqlite_sequence SET seq = 5 WHERE name = 'Keys';
         UPDATE sqlite_sequence SET seq = 7 WHERE name = 'Chunks';",
    )?;
    catalog.reclaim_orphan_pack(1)?;
    assert!(
        !db.query_one("SELECT EXISTS (SELECT 1 FROM Encodings)", [], |row| {
            row.get::<_, bool>(0)
        })?
    );
    let mut next = Proposal::new(2, 2);
    next.entries.first_mut().context("Missing entry")?.chunk = ChunkHash::from_bytes([2; 32]);
    catalog.propose_test_pack(&next.map()?, &[dest])?;
    let ids = db.query_one("SELECT key_id, chunk_id FROM Encodings", [], |row| {
        Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?))
    })?;
    assert_eq!(ids, (6, 8));
    catalog.check()
}

#[test]
fn absent_pack_mappings_keep_their_pack_and_encoding_numbers_reserved() -> Result<()> {
    let (_dir, catalog, dest, _) = setup()?;
    catalog.propose_test_pack(&Proposal::new(1, 1).map()?, &[dest])?;

    let db = catalog.pool.get()?;
    Connection::open(catalog.db_path())?.execute_batch(
        "PRAGMA foreign_keys = OFF;
         INSERT INTO PackEntries VALUES (8, 16, 7);
         UPDATE sqlite_sequence SET seq = 8 WHERE name = 'Packs';
         UPDATE sqlite_sequence SET seq = 7 WHERE name = 'Encodings';",
    )?;
    for (table, floor) in [("Packs", 8), ("Encodings", 7)] {
        db.execute(
            "UPDATE sqlite_sequence SET seq = 1 WHERE name = ?1",
            [table],
        )?;
        let error = SqliteCatalog::open(catalog.db_path())
            .err()
            .context("Writer admitted a lowered mapping floor")?;
        assert!(format!("{error:#}").contains(&format!("{table} catalog sequence")));
        db.execute(
            "UPDATE sqlite_sequence SET seq = ?2 WHERE name = ?1",
            params![table, floor],
        )?;
    }
    catalog.check()?;
    catalog.propose_test_pack(&Proposal::new(2, 2).map()?, &[dest])?;
    let ids = db.query_one(
        "SELECT pack_id, enc_id FROM PackEntries WHERE pack_id = 9",
        [],
        |row| Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?)),
    )?;
    assert_eq!(ids, (9, 8));
    catalog.check()?;
    Ok(())
}
/// A key opens through the wrap of the recipient asked for, in the key's
/// own session; a recipient without a wrap there gets none.
#[test]
fn key_opening_selects_the_requested_recipient() -> Result<()> {
    let (_dir, catalog, a, _) = setup()?;
    catalog.propose_test_pack(&Proposal::new(1, 1).map()?, &[a])?;
    catalog.propose_test_pack(&Proposal::new(2, 2).map()?, &[a])?;
    let conn = catalog.pool.get()?;
    conn.execute_batch(
        "INSERT INTO Recipients (recipient_id, suite, public_key, role, state)
            VALUES (1, 1, randomblob(1216), 2, 'pending');
         DELETE FROM SessionWraps;
         INSERT INTO SessionWraps SELECT session_id, recipient_id, randomblob(1120), randomblob(48)
            FROM Sessions CROSS JOIN Recipients;",
    )?;
    let wrap = |session: i64, recipient: i64| -> Result<Vec<u8>> {
        let (enc, wrapped): (Vec<u8>, Vec<u8>) = conn.query_row(
            "SELECT enc, wrapped FROM SessionWraps WHERE session_id = ?1 AND recipient_id = ?2",
            [session, recipient],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
        Ok([enc, wrapped].concat())
    };
    let (key_id, session_id, key, session): (i64, i64, Vec<u8>, Vec<u8>) = conn.query_row(
        "SELECT k.key_id, s.session_id, k.ident, s.ident FROM Keys AS k
         JOIN Sessions AS s USING (session_id) WHERE k.ident = ?1",
        [[2_u8; 16].as_slice()],
        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
    )?;
    for recipient in [0, 1] {
        let opening = catalog.key_opening(key_id, recipient)?;
        assert_eq!(opening.wrap.as_bytes(), wrap(session_id, recipient)?);
        assert_eq!(opening.key.as_bytes(), key);
        assert_eq!(opening.session.as_bytes(), session);
    }
    conn.execute(
        "DELETE FROM SessionWraps WHERE session_id = ?1 AND recipient_id = 1",
        [session_id],
    )?;
    assert!(catalog.key_opening(key_id, 1).is_err());
    assert!(catalog.key_opening(key_id + 1, 0).is_err());
    Ok(())
}

/// Packs, entries, encodings, keys, sessions, chunks, copies and intents.
fn counts(catalog: &SqliteCatalog) -> Result<[i64; 8]> {
    Ok(catalog.pool.get()?.query_row(
        "SELECT (SELECT count(*) FROM Packs), (SELECT count(*) FROM PackEntries),
                (SELECT count(*) FROM Encodings), (SELECT count(*) FROM Keys),
                (SELECT count(*) FROM Sessions), (SELECT count(*) FROM Chunks),
                (SELECT count(*) FROM PackCopies), (SELECT count(*) FROM WriteIntents)",
        [],
        |row| {
            Ok([
                row.get(0)?,
                row.get(1)?,
                row.get(2)?,
                row.get(3)?,
                row.get(4)?,
                row.get(5)?,
                row.get(6)?,
                row.get(7)?,
            ])
        },
    )?)
}

fn intent(catalog: &SqliteCatalog, dest: i64) -> Result<WriteIntent> {
    let intents = catalog.write_intents(&[dest])?;
    let [intent] = intents.as_slice() else {
        return Err(anyhow!("Expected one pack intent, got {intents:?}"));
    };
    Ok(intent.clone())
}

#[test]
fn a_failed_intent_rolls_back_the_whole_proposal() -> Result<()> {
    let (_dir, catalog, a, _) = setup()?;
    let proposal = Proposal::new(1, 1);
    assert!(
        catalog
            .propose_test_pack(&proposal.map()?, &[a, -1])
            .is_err()
    );
    assert_eq!(counts(&catalog)?, [0; 8]);
    assert!(
        catalog
            .write_intents(&[a])
            .is_ok_and(|rows| rows.is_empty())
    );
    Ok(())
}

/// Absence found after a stop drops the pack, its key and its session; the
/// session ident stays reserved so no later session takes it.
#[test]
fn absence_after_a_stop_drops_the_pack_its_key_and_session() -> Result<()> {
    let (_dir, catalog, a, _) = setup()?;
    catalog.propose_test_pack(&Proposal::new(1, 1).map()?, &[a])?;
    let path = catalog.db_path().to_owned();
    drop(catalog);
    let catalog = SqliteCatalog::open(&path)?;
    assert_eq!(counts(&catalog)?, [1, 1, 1, 1, 1, 1, 0, 1]);
    catalog.resolve_pack_intent(&intent(&catalog, a)?, IntentFound::Absent)?;
    assert_eq!(counts(&catalog)?, [0, 0, 0, 0, 0, 1, 0, 0]);
    let reserved: i64 =
        catalog
            .pool
            .get()?
            .query_row("SELECT count(*) FROM SessionIdents", [], |row| row.get(0))?;
    assert_eq!(reserved, 1);
    catalog.check()
}

#[test]
fn a_put_counts_only_for_its_attempt_and_records_its_generation() -> Result<()> {
    let (_dir, catalog, a, b) = setup()?;
    let proposal = Proposal::new(1, 1);
    catalog.propose_test_pack(&proposal.map()?, &[a, b])?;
    let stale = intent(&catalog, a)?;
    catalog.resolve_pack_intent(&stale, IntentFound::Absent)?;
    let attempt = catalog.intend_pack_write(proposal.hash, a)?;
    assert_eq!(catalog.intend_pack_write(proposal.hash, a)?, attempt);
    let path = catalog.db_path().to_owned();
    drop(catalog);

    let catalog = SqliteCatalog::open(&path)?;
    raise_generation(&catalog, 7)?;
    assert!(
        catalog
            .record_pack_copy(proposal.hash, a, stale.attempt)
            .is_err()
    );
    assert!(
        catalog
            .resolve_pack_intent(&stale, IntentFound::Absent)
            .is_err()
    );
    assert_eq!(counts(&catalog)?, [1, 1, 1, 1, 1, 1, 0, 2]);
    assert_eq!(
        (catalog.catalog_generation()?, copies_changed(&catalog)?),
        (7, 0)
    );

    catalog.record_pack_copy(proposal.hash, a, intent(&catalog, a)?.attempt)?;
    assert!(catalog.record_pack_copy(proposal.hash, a, attempt).is_err());
    assert!(catalog.intend_pack_write(proposal.hash, a).is_err());
    let copy = catalog.pool.get()?.query_row(
        "SELECT dest_id, state, recorded_gen FROM PackCopies",
        [],
        |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, i64>(2)?,
            ))
        },
    )?;
    assert_eq!(copy, (a, "uploaded".into(), 8));
    assert_eq!(
        (catalog.catalog_generation()?, copies_changed(&catalog)?),
        (7, 8)
    );
    assert_eq!(counts(&catalog)?, [1, 1, 1, 1, 1, 1, 1, 1]);
    Ok(())
}

#[test]
fn absence_at_b_preserves_a_copy_at_an_unreachable_a() -> Result<()> {
    let (_dir, catalog, a, b) = setup()?;
    let proposal = Proposal::new(1, 1);
    catalog.propose_test_pack(&proposal.map()?, &[a, b])?;
    catalog.record_pack_copy(proposal.hash, a, intent(&catalog, a)?.attempt)?;
    // A was detached during recovery and is unavailable to this command.
    catalog.pool.get()?.execute(
        "UPDATE Destinations SET kind = 'detached', target = 'detached:disk' WHERE dest_id = ?1",
        [a],
    )?;
    catalog.resolve_pack_intent(&intent(&catalog, b)?, IntentFound::Absent)?;
    assert_eq!(counts(&catalog)?, [1, 1, 1, 1, 1, 1, 1, 0]);
    Ok(())
}

#[test]
fn an_intended_write_or_a_conflict_at_another_destination_keeps_the_pack() -> Result<()> {
    for foreign in [false, true] {
        let (_dir, catalog, a, b) = setup()?;
        let proposal = Proposal::new(1, 1);
        catalog.propose_test_pack(&proposal.map()?, &[a, b])?;
        let old = intent(&catalog, a)?;
        if foreign {
            catalog.resolve_pack_intent(&old, IntentFound::Foreign)?;
            assert!(
                catalog
                    .record_pack_copy(proposal.hash, a, old.attempt)
                    .is_err()
            );
            assert!(catalog.intend_pack_write(proposal.hash, a).is_err());
            assert!(
                catalog
                    .resolve_pack_intent(&old, IntentFound::Absent)
                    .is_err()
            );
        }
        catalog.resolve_pack_intent(&intent(&catalog, b)?, IntentFound::Absent)?;
        let kept = intent(&catalog, a)?;
        assert_eq!(kept.conflict, foreign);
        assert_eq!(kept.attempt, old.attempt);
        assert_eq!(counts(&catalog)?, [1, 1, 1, 1, 1, 1, 0, 1]);
        catalog.resolve_pack_intent(&kept, IntentFound::Absent)?;
        assert_eq!(counts(&catalog)?, [0, 0, 0, 0, 0, 1, 0, 0]);
    }
    Ok(())
}

#[test]
fn two_encodings_of_one_chunk_are_kept() -> Result<()> {
    let (_dir, catalog, a, b) = setup()?;
    for (dest, key) in [(a, 1), (b, 2)] {
        let proposal = Proposal::new(key, key);
        catalog.propose_test_pack(&proposal.map()?, &[dest])?;
        catalog.record_pack_copy(proposal.hash, dest, intent(&catalog, dest)?.attempt)?;
    }
    assert_eq!(counts(&catalog)?, [2, 2, 2, 2, 2, 1, 2, 0]);
    Ok(())
}

/// A pack dropped as absent keeps the encoding, key and session that a
/// repack of it shares.
#[test]
fn dropping_a_pack_preserves_an_encoding_a_repack_shares() -> Result<()> {
    let (_dir, catalog, a, b) = setup()?;
    let first = Proposal::new(1, 1);
    catalog.propose_test_pack(&first.map()?, &[a])?;
    let second = Proposal::new(2, 1);
    catalog.propose_repack(&second.map()?, b)?;
    catalog.resolve_pack_intent(&intent(&catalog, a)?, IntentFound::Absent)?;
    assert_eq!(counts(&catalog)?, [1, 1, 1, 1, 1, 1, 0, 1]);
    catalog.record_pack_copy(second.hash, b, intent(&catalog, b)?.attempt)?;
    catalog.check()
}

#[test]
fn a_repack_requires_existing_encodings_and_keeps_them_findable_after_reclaim() -> Result<()> {
    let (_dir, catalog, a, b) = setup()?;
    let original = Proposal::new(1, 1);
    catalog.propose_test_pack(&original.map()?, &[a])?;
    catalog.record_pack_copy(original.hash, a, intent(&catalog, a)?.attempt)?;
    let chunk = original.entries.first().context("missing entry")?.chunk;
    let original_location = catalog
        .encoding_sources(chunk, (0, 0))?
        .into_iter()
        .next()
        .context("missing original location")?;
    let replacement = Proposal::new(2, 1).map()?;
    let mut altered = Proposal::new(2, 1).map()?;
    altered.entries.first_mut().context("missing entry")?.seq += 1;
    assert!(catalog.propose_repack(&altered, b).is_err());
    assert_eq!(counts(&catalog)?, [1, 1, 1, 1, 1, 1, 1, 0]);

    catalog.propose_repack(&replacement, b)?;
    catalog.record_pack_copy(replacement.hash, b, intent(&catalog, b)?.attempt)?;
    catalog.check()?;
    catalog.record_pack_lost(original.hash, a)?;
    catalog.reclaim_orphan_pack(original_location.cursor.1)?;
    let locations = catalog.encoding_sources(chunk, (0, 0))?;
    let [survivor] = locations.as_slice() else {
        anyhow::bail!("expected only the replacement location");
    };
    assert_eq!(survivor.cursor.0, original_location.cursor.0);
    assert_eq!(survivor.pack, replacement.hash);
    assert_eq!(survivor.holders, [b]);
    assert_eq!(counts(&catalog)?, [1, 1, 1, 1, 1, 1, 1, 0]);
    catalog.check()
}

#[test]
fn a_coverage_only_encoding_still_needs_valid_framing() -> Result<()> {
    use crate::db::sqlite::{ManifestChunk, ScanRecord, ScannedFile};
    use crate::utils::hash::ContentId;

    let (_dir, catalog, a, _) = setup()?;
    let mut proposal = Proposal::new(1, 1);
    let mut live = *proposal.entries.first().context("Missing entry")?;
    live.chunk = ChunkHash::from_bytes([2; 32]);
    live.seq = 1;
    live.offset += live.digest.len;
    proposal.entries.push(live);
    catalog.propose_test_pack(&proposal.map()?, &[a])?;
    catalog.record_pack_copy(proposal.hash, a, intent(&catalog, a)?.attempt)?;
    let content = ContentId::One(live.chunk);
    catalog.record_content(
        &content,
        live.size,
        [Ok(ManifestChunk {
            seq: 0,
            offset: 0,
            hash: live.chunk,
            size: live.size,
        })],
    )?;
    catalog.record_scan(
        &ScanRecord {
            version: catalog.create_version()?,
            scanned_files: &[ScannedFile::of("/live", content)],
            others: &[],
            unread: &[],
            mounts: &[],
            let_go: &[],
            read_again: &[],
            admitted: None,
        },
        None,
    )?;

    let conn = catalog.pool.get()?;
    conn.execute_batch(
        "UPDATE Encodings SET key_id = 123 WHERE seq = 0;
         UPDATE sqlite_sequence SET seq = 123 WHERE name = 'Keys';
         DELETE FROM Chunks WHERE chunk_id = (SELECT chunk_id FROM Encodings WHERE seq = 0);",
    )?;
    catalog.check()?;
    // Too short, too long, a last frame without plaintext, and a zstd
    // encoding that is not shorter than the largest raw chunk.
    let max_len = u64::try_from(MAX_ENCODING_LEN)?;
    for (codec, invalid) in [
        (0, 1),
        (0, max_len + 1),
        (0, SEALED_FRAME + 16),
        (1, max_len),
    ] {
        let tx = conn.unchecked_transaction()?;
        let invalid = i64::try_from(invalid)?;
        let offset = 16 + invalid;
        tx.execute(
            "UPDATE Encodings SET codec = ?1, enc_len = ?2 WHERE seq = 0",
            params![codec, invalid],
        )?;
        tx.execute(
            "UPDATE PackEntries SET offset = ?1 WHERE offset != 16",
            [offset],
        )?;
        let body_len = offset + i64::try_from(live.digest.len)?;
        tx.execute(
            "UPDATE Packs SET body_len = ?1, len = ?2",
            [body_len, i64::try_from(padme(u64::try_from(body_len)?)?)?],
        )?;
        super::super::check::pack_extents(&tx)?;
        let error = super::super::check::catalog(&tx)
            .err()
            .context("Invalid expired encoding was admitted")?;
        assert!(
            format!("{error:#}").contains("invalid framed length"),
            "{invalid}: {error:#}"
        );
        tx.rollback()?;
    }
    Ok(())
}

#[test]
fn a_proposal_requires_a_complete_padded_map() -> Result<()> {
    let (_dir, catalog, a, _) = setup()?;
    let proposal = Proposal::new(1, 1);
    let [entry] = proposal.entries.as_slice() else {
        return Err(anyhow!("expected one entry"));
    };
    for offset in [15, 17, u64::MAX] {
        let entries = [PackEntry { offset, ..*entry }];
        let map = PackProposal {
            entries: entries.to_vec(),
            ..proposal.map()?
        };
        assert!(catalog.propose_test_pack(&map, &[a]).is_err());
    }
    let end = proposal.map()?.body_len;
    for (body_len, len) in [
        (end - 1, padme(end - 1)?),
        (end + 1, padme(end + 1)?),
        (end, end - 1),
        (end, padme(end)? + 1),
    ] {
        let map = PackProposal {
            len,
            body_len,
            ..proposal.map()?
        };
        assert!(catalog.propose_test_pack(&map, &[a]).is_err());
    }
    assert!(catalog.propose_test_pack(&proposal.map()?, &[]).is_err());
    assert_eq!(counts(&catalog)?, [0; 8]);
    for offset in [end - 1, end + 1, end] {
        let entries = [
            *entry,
            PackEntry {
                seq: 1,
                offset,
                ..*entry
            },
        ];
        let body_len = offset + entry.digest.len;
        let map = PackProposal {
            entries: entries.to_vec(),
            body_len,
            len: padme(body_len)?,
            ..proposal.map()?
        };
        if offset == end {
            catalog.propose_test_pack(&map, &[a])?;
        } else {
            assert!(catalog.propose_test_pack(&map, &[a]).is_err());
        }
    }
    assert_eq!(counts(&catalog)?, [1, 2, 2, 1, 1, 1, 0, 1]);
    Ok(())
}

#[test]
fn a_proposal_checks_chunk_and_encoding_length_bounds() -> Result<()> {
    let (_dir, catalog, a, _) = setup()?;
    let min = sealed(1);
    let max_size = u64::try_from(MAX_CHUNK_LEN)?;
    let max_len = u64::try_from(MAX_ENCODING_LEN)?;
    for (pack, size, len, error) in [
        (1, 0, min, Some("Invalid chunk size")),
        (2, max_size + 1, min, Some("Invalid chunk size")),
        (3, 1, min - 1, Some("Invalid encoding extent")),
        (4, max_size, max_len + 1, Some("Invalid encoding extent")),
        (5, 4, sealed(4) + 1, Some("Invalid encoding extent")),
        (6, 1, min, None),
        (7, max_size, max_len, None),
    ] {
        let mut proposal = Proposal::new(pack, pack);
        let [entry] = proposal.entries.as_mut_slice() else {
            return Err(anyhow!("expected one entry"));
        };
        entry.chunk = ChunkHash::from_bytes([pack; 32]);
        entry.size = size;
        entry.digest.len = len;
        let result = catalog.propose_test_pack(&proposal.map()?, &[a]);
        if let Some(message) = error {
            let error = result
                .err()
                .ok_or_else(|| anyhow!("an out-of-bounds map was accepted"))?;
            assert!(error.to_string().contains(message), "{error}");
            assert_eq!(counts(&catalog)?, [0; 8]);
        } else {
            result?;
        }
    }
    Ok(())
}

#[test]
fn an_intent_alone_prevents_replacing_an_unmoved_disk() -> Result<()> {
    let (_dir, catalog, a, _) = setup()?;
    catalog.propose_test_pack(&Proposal::new(1, 1).map()?, &[a])?;
    let pending = intent(&catalog, a)?;
    catalog.pool.get()?.execute(
        "UPDATE Destinations SET target = '/mnt/S3:CANARY' WHERE dest_id = ?1",
        [a],
    )?;
    let before = catalog.destinations()?;
    let error = catalog
        .set_destinations(&["/mnt/b".into(), "/mnt/new".into()], &Idents::new())
        .err()
        .ok_or_else(|| anyhow!("a disk with a pending pack write was replaced"))?;
    assert!(
        error.to_string().contains("its records would be lost"),
        "{error}"
    );
    assert_eq!(catalog.destinations()?, before);
    assert_eq!(intent(&catalog, a)?, pending);
    assert_eq!(counts(&catalog)?, [1, 1, 1, 1, 1, 1, 0, 1]);
    catalog.set_destinations(&["/mnt/b".into()], &Idents::new())?;
    assert_eq!(counts(&catalog)?, [0, 0, 0, 0, 0, 1, 0, 0]);
    Ok(())
}

#[test]
fn giving_up_a_destination_preserves_packs_elsewhere_and_drops_orphans() -> Result<()> {
    let (_dir, catalog, a, b) = setup()?;
    catalog.propose_test_pack(&Proposal::new(1, 1).map()?, &[a, b])?;
    catalog.propose_test_pack(&Proposal::new(2, 2).map()?, &[a])?;
    let stored = Proposal::new(3, 3);
    catalog.propose_test_pack(&stored.map()?, &[a])?;
    let attempt = catalog
        .write_intents(&[a])?
        .into_iter()
        .find(|intent| intent.hash == stored.hash)
        .ok_or_else(|| anyhow!("missing attempt to store a pack"))?
        .attempt;
    catalog.record_pack_copy(stored.hash, a, attempt)?;
    catalog.set_destinations(&["/mnt/b".into()], &Idents::new())?;
    // The stored pack lost its last counted copy with the destination: its
    // map stays, flagged, until a repair finds no copy of it anywhere.
    assert_eq!(counts(&catalog)?, [2, 2, 2, 2, 2, 1, 0, 1]);
    assert_eq!(reclaim_orphans(&catalog)?, 1);
    assert_eq!(counts(&catalog)?, [1, 1, 1, 1, 1, 1, 0, 1]);
    Ok(())
}

/// What a repair does once no destination has an orphaned pack.
fn reclaim_orphans(catalog: &SqliteCatalog) -> Result<usize> {
    let orphans = catalog
        .pool
        .get()?
        .prepare("SELECT pack_id FROM Packs WHERE orphaned = 1")?
        .query_map([], |row| row.get::<_, i64>(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    for pack in &orphans {
        catalog.reclaim_orphan_pack(*pack)?;
    }
    Ok(orphans.len())
}

#[test]
fn giving_up_a_destination_reclaims_orphans_across_pages() -> Result<()> {
    for during_recovery in [false, true] {
        let (_dir, catalog, a, b) = setup()?;
        for pack in 0..130 {
            let mut proposal = Proposal::new(pack, 1);
            let [entry] = proposal.entries.as_mut_slice() else {
                return Err(anyhow!("expected one entry"));
            };
            entry.seq = u64::from(pack);
            let attempts = catalog.propose_test_pack(&proposal.map()?, &[a])?;
            let [attempt] = attempts.as_slice() else {
                return Err(anyhow!("expected one attempt"));
            };
            if pack % 2 == 0 {
                catalog.record_pack_copy(proposal.hash, a, attempt.attempt)?;
            }
            match pack {
                0 => {
                    catalog.intend_pack_write(proposal.hash, b)?;
                    catalog.resolve_pack_intent(&intent(&catalog, b)?, IntentFound::Foreign)?;
                }
                129 => {
                    let attempt = catalog.intend_pack_write(proposal.hash, b)?;
                    catalog.record_pack_copy(proposal.hash, b, attempt)?;
                }
                _ => {}
            }
        }
        assert_eq!(counts(&catalog)?, [130, 130, 130, 130, 130, 1, 66, 66]);
        if during_recovery {
            let mut conn = catalog.pool.get()?;
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            // Put records at an unenrolled S3 row to exercise their cleanup
            // when recovery removes that row. Normal writes refuse that row.
            let target = "s3://host/bucket/prefix";
            tx.execute(
                "UPDATE Destinations SET kind = 's3', ident = NULL, target = ?2 WHERE dest_id = ?1",
                params![a, target],
            )?;
            let mut rebound = Rebound::default();
            give_up_place(&tx, target, b, &mut rebound)?;
            assert_eq!(rebound.removed.len(), 1);
            tx.commit()?;
        } else {
            catalog.set_destinations(&["/mnt/b".into()], &Idents::new())?;
        }

        let destinations = catalog.destinations()?;
        assert_eq!(
            destinations.iter().map(|row| row.id).collect::<Vec<_>>(),
            [b]
        );
        // The 65 packs whose only counted copy went with the destination
        // keep their maps until a repair has looked for them elsewhere; the
        // first also keeps its map for the conflict on record at `b`.
        assert_eq!(counts(&catalog)?, [66, 66, 66, 66, 66, 1, 1, 1]);
        assert_eq!(reclaim_orphans(&catalog)?, 65);
        assert_eq!(counts(&catalog)?, [2, 2, 2, 2, 2, 1, 1, 1]);
        let conflict = intent(&catalog, b)?;
        assert_eq!(conflict.hash, Proposal::new(0, 1).hash);
        assert!(conflict.conflict);
        let (hash, dest_id): (Vec<u8>, i64) = catalog.pool.get()?.query_row(
            "SELECT hash, dest_id FROM PackCopies JOIN Packs USING (pack_id)",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
        assert_eq!(hash, Proposal::new(129, 1).hash.as_bytes().as_slice());
        assert_eq!(dest_id, b);
    }
    Ok(())
}

#[test]
fn a_copy_rolls_back_if_its_publication_debt_cannot_be_recorded() -> Result<()> {
    let (_dir, catalog, a, _) = setup()?;
    let proposal = Proposal::new(1, 1);
    catalog.propose_test_pack(&proposal.map()?, &[a])?;
    let intended = intent(&catalog, a)?;
    catalog.pool.get()?.execute_batch(
        "CREATE TRIGGER fail_copy_debt BEFORE UPDATE OF copies_changed_gen ON Generations
         BEGIN SELECT raise(ABORT, 'copy debt failed'); END;",
    )?;
    assert!(
        catalog
            .record_pack_copy(proposal.hash, a, intended.attempt)
            .is_err()
    );
    assert_eq!(intent(&catalog, a)?, intended);
    assert_eq!(counts(&catalog)?, [1, 1, 1, 1, 1, 1, 0, 1]);
    assert_eq!(
        (catalog.catalog_generation()?, copies_changed(&catalog)?),
        (0, 0)
    );
    Ok(())
}

#[test]
fn an_unenrolled_s3_destination_cannot_hold_a_pack_write() -> Result<()> {
    let (_dir, catalog, a, b) = setup()?;
    catalog.pool.get()?.execute(
        "UPDATE Destinations SET kind = 's3', ident = NULL WHERE dest_id = ?1",
        [b],
    )?;
    let proposal = Proposal::new(1, 1);
    assert!(
        catalog
            .propose_test_pack(&proposal.map()?, &[a, b])
            .is_err()
    );
    assert_eq!(counts(&catalog)?, [0; 8]);
    catalog.propose_test_pack(&proposal.map()?, &[a])?;
    assert!(catalog.intend_pack_write(proposal.hash, b).is_err());
    assert_eq!(counts(&catalog)?, [1, 1, 1, 1, 1, 1, 0, 1]);
    Ok(())
}

#[test]
fn reserved_pack_name_refuses_only_its_destination() -> Result<()> {
    let (_dir, catalog, a, b) = setup()?;
    let proposal = Proposal::new(1, 1);
    catalog.propose_test_pack(&proposal.map()?, &[a])?;
    let attempt = catalog.intend_pack_write(proposal.hash, a)?;
    catalog.record_pack_copy(proposal.hash, a, attempt)?;
    catalog.pool.get()?.execute(
        "UPDATE PackCopies SET state = 'retiring', retired_gen = 1 WHERE dest_id = ?1",
        [a],
    )?;
    let error = catalog
        .intend_pack_write(proposal.hash, a)
        .err()
        .context("refusal")?;
    assert!(error.is::<super::super::Refused>());
    assert!(catalog.intend_pack_write(proposal.hash, b).is_ok());
    Ok(())
}

/// A copy that a probe found counts again: a retiring one and an absent one
/// both from the next generation, verified, with the pending write gone. A
/// conflict on record at its name refuses.
#[test]
fn a_found_copy_counts_from_the_next_generation() -> Result<()> {
    let (_dir, catalog, a, b) = setup()?;
    let proposal = Proposal::new(1, 1);
    catalog.propose_test_pack(&proposal.map()?, &[a, b])?;
    catalog.record_pack_copy(proposal.hash, a, intent(&catalog, a)?.attempt)?;
    raise_generation(&catalog, 4)?;
    let mut conn = catalog.pool.get()?;
    conn.execute(
        "UPDATE PackCopies SET state = 'retiring', retired_gen = recorded_gen WHERE dest_id = ?1",
        [a],
    )?;
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    count_found_copy(&tx, 1, a)?;
    count_found_copy(&tx, 1, b)?;
    tx.commit()?;
    let copies = conn
        .prepare(
            "SELECT dest_id, state, recorded_gen, retired_gen FROM PackCopies ORDER BY dest_id",
        )?
        .query_map([], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, i64>(2)?,
                row.get::<_, Option<i64>>(3)?,
            ))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    assert_eq!(
        copies,
        [
            (a, "verified".to_owned(), 5, None),
            (b, "verified".to_owned(), 5, None)
        ]
    );
    assert_eq!(counts(&catalog)?, [1, 1, 1, 1, 1, 1, 2, 0]);

    catalog.propose_test_pack(&Proposal::new(2, 2).map()?, &[a])?;
    catalog.resolve_pack_intent(&intent(&catalog, a)?, IntentFound::Foreign)?;
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    assert!(count_found_copy(&tx, 2, a).is_err());
    Ok(())
}

#[test]
fn pack_cleanup_preserves_the_restore_entries_of_pack_versions() -> Result<()> {
    use crate::db::sqlite::{
        ManifestChunk,
        tests::{id, restored, scan},
    };
    let (_dir, catalog, a, _) = setup()?;
    for label in ["same", "old", "new"] {
        let size = u64::try_from(label.len())?;
        catalog.record_content(
            &id(label),
            size,
            [Ok(ManifestChunk {
                seq: 0,
                offset: 0,
                hash: ChunkHash::of(label.as_bytes(), &[0; 32]),
                size,
            })],
        )?;
    }
    let first = scan(&catalog, &[(b"/same", "same"), (b"/changed", "old")])?;
    catalog.propose_test_pack(&Proposal::new(1, 1).map()?, &[a])?;
    let second = scan(&catalog, &[(b"/same", "same"), (b"/changed", "new")])?;
    catalog.resolve_pack_intent(&intent(&catalog, a)?, IntentFound::Absent)?;
    for (version, label) in [(first, "old"), (second, "new")] {
        assert_eq!(
            restored(&catalog, version)?,
            vec![
                (b"/changed".to_vec(), id(label)),
                (b"/same".to_vec(), id("same"))
            ]
        );
    }
    Ok(())
}

#[test]
fn reclaiming_chunks_seeks_to_single_chunk_foreign_keys() -> anyhow::Result<()> {
    fn steps(rows: i64) -> anyhow::Result<i32> {
        let dir = tempfile::tempdir()?;
        let catalog = SqliteCatalog::initialize(&dir.path().join("t.db"))?;
        let db = catalog.pool.get()?;
        db.execute(
            "WITH RECURSIVE ids(id) AS (VALUES (1) UNION ALL SELECT id + 1 FROM ids WHERE id < 2 * ?1)
             INSERT INTO Chunks SELECT id, randomblob(32), 1 FROM ids",
            [rows],
        )?;
        db.execute(
            "INSERT INTO Contents(form, chunk_id, size, chunks, profile)
             SELECT 1, chunk_id, 1, 1, 1 FROM Chunks WHERE chunk_id <= ?1",
            [rows],
        )?;
        let mut reclaim = db.prepare("DELETE FROM Chunks WHERE chunk_id > ?1")?;
        assert_eq!(i64::try_from(reclaim.execute([rows])?)?, rows);
        Ok(reclaim.get_status(rusqlite::StatementStatus::VmStep))
    }
    let small = steps(256)?;
    let large = steps(1024)?;
    assert!(large < 6 * small, "{small} to {large} VM steps");
    Ok(())
}
