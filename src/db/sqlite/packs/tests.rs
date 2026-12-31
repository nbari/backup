use super::*;
use crate::db::sqlite::{
    Idents, Rebound, give_up_place,
    tests::{catalog_with, generations, public_key},
};
use crate::utils::chunk::{MIN_ENCODING_LEN, framed_len};
use crate::utils::chunk::{PackKey, Sealer};
use rusqlite::params;
use x25519_dalek::StaticSecret;

struct Proposal {
    entries: Vec<PackEntry>,
    wraps: Vec<RecipientWrap>,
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
                digest: BlobDigest::of(&[key; framed_len(4)]),
            }],
            wraps: vec![RecipientWrap {
                recipient: public_key(),
                wrap: PackKeyWrap {
                    key_id: [key; 16],
                    wrapped: vec![key; 61],
                    ephemeral_public_key: [key; 32],
                },
            }],
            hash: PackHash::from_bytes([pack; 32]),
        }
    }

    fn map(&self) -> PackProposal {
        PackProposal {
            hash: self.hash,
            len: 16
                + self
                    .entries
                    .iter()
                    .map(|entry| entry.digest.len)
                    .sum::<u64>(),
            entries: self.entries.clone(),
            wraps: self.wraps.clone(),
        }
    }
}

fn setup() -> Result<(tempfile::TempDir, SqliteCatalog, i64, i64)> {
    let (dir, catalog, a, b) = catalog_with(&["/mnt/a", "/mnt/b"])?;
    catalog.save_public_key(&public_key())?;
    Ok((dir, catalog, a, b))
}

#[test]
fn replacing_a_lost_copy_does_not_inherit_its_full_read_date() -> Result<()> {
    let (_dir, catalog, a, b) = setup()?;
    let pack = Proposal::new(1, 1);
    catalog.propose_pack(&pack.map(), &[a, b])?;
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

#[test]
fn settling_the_last_pack_keeps_its_map_until_the_chunk_is_supplied() -> Result<()> {
    let (_dir, catalog, a, b) = setup()?;
    let first = Proposal::new(1, 1);
    catalog.propose_pack(&first.map(), &[a])?;
    catalog.record_pack_copy(first.hash, a, intent(&catalog, a)?.attempt)?;
    let mut conn = catalog.pool.get()?;
    conn.execute_batch(
        "INSERT INTO Contents (form, chunk_id, size, chunks, profile) VALUES (1, 1, 4, 1, 1);
         INSERT INTO Versions (scanned_at, completed_at, created_gen, needs_gen, system)
            VALUES (2, 2, 2, 2, 'linux');
         INSERT INTO Paths VALUES (1, x'2f');
         INSERT INTO Entries (path_id, name, kind, content_id, first_version, size,
                              mode, uid, gid, mtime_sec, mtime_nsec, state)
            VALUES (1, x'66', 'file', 1, 1, 4, 420, 1, 1, 0, 0, 0);
         UPDATE PackCopies SET state = 'deleted', retired_gen = recorded_gen;",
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
    catalog.propose_pack(&second.map(), &[b])?;
    catalog.record_pack_copy(second.hash, b, intent(&catalog, b)?.attempt)?;
    catalog.reclaim_orphan_pack(1)?;
    catalog.check_publication_locations()?;
    assert_eq!(counts(&catalog)?, [1, 1, 1, 2, 1, 1, 1, 0]);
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
    Ok(proposal.map())
}

#[test]
fn proposed_pack_maps_allow_at_most_65536_encodings() -> Result<()> {
    let mut map = max_pack_proposal()?;
    validate_map(&map)?;
    let mut extra = *map.entries.last().context("missing final encoding")?;
    extra.seq += 1;
    extra.offset = map.len;
    map.len += extra.digest.len;
    map.entries.push(extra);
    let err = validate_map(&map)
        .err()
        .context("accepted an oversized proposal")?;
    assert!(err.to_string().contains("too many encodings"), "{err}");
    Ok(())
}

#[test]
fn stored_pack_maps_allow_at_most_65536_encodings() -> Result<()> {
    let (_dir, catalog, dest, _) = setup()?;
    let map = max_pack_proposal()?;
    catalog.propose_pack(&map, &[dest])?;
    let conn = catalog.pool.get()?;
    super::super::check::pack_extents(&conn)?;
    conn.execute_batch(
        "INSERT INTO Encodings (chunk_id, key_id, seq, codec, enc_len, enc_hash)
         SELECT chunk_id, key_id, seq + 1, codec, enc_len, enc_hash
         FROM Encodings ORDER BY seq DESC LIMIT 1;
         INSERT INTO PackEntries SELECT pack_id, body_len, last_insert_rowid() FROM Packs;",
    )?;
    let len = i64::try_from(
        map.len
            + map
                .entries
                .first()
                .context("missing fixture encoding")?
                .digest
                .len,
    )?;
    conn.execute("UPDATE Packs SET len = ?1, body_len = ?1", [len])?;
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
        catalog.propose_pack(&Proposal::new(key, key).map(), &[dest])?;
    }
    db.execute_batch(
        "UPDATE Encodings SET chunk_id = 2 WHERE key_id = 5;
         DELETE FROM KeyWraps WHERE key_id = 5;
         DELETE FROM Keys WHERE key_id = 5;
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
            .propose_pack(&Proposal::new(6, 6).map(), &[dest])
            .is_err()
    );
    db.execute("UPDATE sqlite_sequence SET seq = 5 WHERE name = 'Keys'", [])?;
    catalog.propose_pack(&Proposal::new(6, 6).map(), &[dest])?;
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
    catalog.propose_pack(&Proposal::new(1, 1).map(), &[dest])?;
    let mut proposal = Proposal::new(2, 2);
    proposal
        .entries
        .first_mut()
        .context("missing encoding")?
        .chunk = ChunkHash::from_bytes([2; 32]);
    catalog.propose_pack(&proposal.map(), &[dest])?;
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
        .propose_pack(&next.map(), &[dest])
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
    catalog.propose_pack(&Proposal::new(1, 1).map(), &[dest])?;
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
    catalog.propose_pack(&next.map(), &[dest])?;
    let ids = db.query_one("SELECT key_id, chunk_id FROM Encodings", [], |row| {
        Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?))
    })?;
    assert_eq!(ids, (6, 8));
    catalog.check()
}

#[test]
fn absent_pack_mappings_keep_their_pack_and_encoding_numbers_reserved() -> Result<()> {
    let (_dir, catalog, dest, _) = setup()?;
    catalog.propose_pack(&Proposal::new(1, 1).map(), &[dest])?;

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
    catalog.propose_pack(&Proposal::new(2, 2).map(), &[dest])?;
    let ids = db.query_one(
        "SELECT pack_id, enc_id FROM PackEntries WHERE pack_id = 9",
        [],
        |row| Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?)),
    )?;
    assert_eq!(ids, (9, 8));
    catalog.check()?;
    Ok(())
}
#[test]
fn pack_key_wrap_selects_the_requested_recipient() -> Result<()> {
    let (_dir, catalog, a, _) = setup()?;
    let sealer = Sealer::new();
    let backup_wrap = sealer.wrap_key(&public_key())?;
    let other_secret = StaticSecret::from([8; 32]);
    let other_public = PublicKey::from(&other_secret);
    let other_wrap = sealer.wrap_key(&other_public)?;
    let mut proposal = Proposal::new(1, 1).map();
    let [entry] = proposal.entries.as_mut_slice() else {
        return Err(anyhow!("expected one entry"));
    };
    entry.key = sealer.key_id();
    proposal.wraps = vec![RecipientWrap {
        recipient: public_key(),
        wrap: backup_wrap.clone(),
    }];
    catalog.propose_pack(&proposal, &[a])?;

    let conn = catalog.pool.get()?;
    let key_id: i64 = conn.query_one("SELECT key_id FROM Keys", [], |row| row.get(0))?;
    let recipient_id: i64 = conn.query_row(
        "INSERT INTO Recipients (public_key) VALUES (?1) RETURNING recipient_id",
        [other_public.as_bytes().as_slice()],
        |row| row.get(0),
    )?;
    conn.execute(
        "INSERT INTO KeyWraps (key_id, recipient_id, ephemeral_public_key, wrapped)
         VALUES (?1, ?2, ?3, ?4)",
        params![
            key_id,
            recipient_id,
            other_wrap.ephemeral_public_key.as_slice(),
            other_wrap.wrapped
        ],
    )?;
    drop(conn);
    let selected = catalog.pack_key_wrap(key_id, &public_key())?;
    assert_eq!(selected, backup_wrap);
    PackKey::unwrap(&selected, &StaticSecret::from([7; 32]))?;
    assert_eq!(catalog.pack_key_wrap(key_id, &other_public)?, other_wrap);
    Ok(())
}

/// Packs, entries, encodings, keys, wraps, chunks, copies and intents.
fn counts(catalog: &SqliteCatalog) -> Result<[i64; 8]> {
    Ok(catalog.pool.get()?.query_row(
        "SELECT (SELECT count(*) FROM Packs), (SELECT count(*) FROM PackEntries),
                (SELECT count(*) FROM Encodings), (SELECT count(*) FROM Keys),
                (SELECT count(*) FROM KeyWraps), (SELECT count(*) FROM Chunks),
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
    assert!(catalog.propose_pack(&proposal.map(), &[a, -1]).is_err());
    assert_eq!(counts(&catalog)?, [0; 8]);
    assert!(
        catalog
            .write_intents(&[a])
            .is_ok_and(|rows| rows.is_empty())
    );
    Ok(())
}

#[test]
fn absence_after_a_stop_drops_the_pack_and_retires_its_key() -> Result<()> {
    let (_dir, catalog, a, _) = setup()?;
    catalog.propose_pack(&Proposal::new(1, 1).map(), &[a])?;
    let path = catalog.db_path().to_owned();
    drop(catalog);
    let catalog = SqliteCatalog::open(&path)?;
    assert_eq!(counts(&catalog)?, [1, 1, 1, 1, 1, 1, 0, 1]);
    catalog.resolve_pack_intent(&intent(&catalog, a)?, IntentFound::Absent)?;
    assert_eq!(counts(&catalog)?, [0, 0, 0, 1, 0, 1, 0, 0]);
    let path = catalog.db_path().to_owned();
    drop(catalog);

    let catalog = SqliteCatalog::open(&path)?;
    let mut next = Proposal::new(2, 1);
    let [entry] = next.entries.as_mut_slice() else {
        return Err(anyhow!("expected one entry"));
    };
    entry.chunk = ChunkHash::from_bytes([2; 32]);
    entry.digest = BlobDigest::of(&[2; framed_len(4)]);
    let error = catalog
        .propose_pack(&next.map(), &[a])
        .err()
        .ok_or_else(|| anyhow!("a retired key was reused"))?;
    assert_eq!(error.to_string(), "Pack key is retired");
    assert_eq!(counts(&catalog)?, [0, 0, 0, 1, 0, 1, 0, 0]);
    Ok(())
}

#[test]
fn a_put_counts_only_for_its_attempt_and_records_its_generation() -> Result<()> {
    let (_dir, catalog, a, b) = setup()?;
    let proposal = Proposal::new(1, 1);
    catalog.propose_pack(&proposal.map(), &[a, b])?;
    let stale = intent(&catalog, a)?;
    catalog.resolve_pack_intent(&stale, IntentFound::Absent)?;
    let attempt = catalog.intend_pack_write(proposal.hash, a)?;
    assert_eq!(catalog.intend_pack_write(proposal.hash, a)?, attempt);
    let path = catalog.db_path().to_owned();
    drop(catalog);

    let catalog = SqliteCatalog::open(&path)?;
    catalog
        .pool
        .get()?
        .execute("UPDATE Generations SET catalog_gen = 7", [])?;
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
    assert_eq!(generations(&catalog)?, (7, 0));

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
    assert_eq!(generations(&catalog)?, (7, 8));
    assert_eq!(counts(&catalog)?, [1, 1, 1, 1, 1, 1, 1, 1]);
    Ok(())
}

#[test]
fn absence_at_b_preserves_a_copy_at_an_unreachable_a() -> Result<()> {
    let (_dir, catalog, a, b) = setup()?;
    let proposal = Proposal::new(1, 1);
    catalog.propose_pack(&proposal.map(), &[a, b])?;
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
        catalog.propose_pack(&proposal.map(), &[a, b])?;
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
        assert_eq!(counts(&catalog)?, [0, 0, 0, 1, 0, 1, 0, 0]);
    }
    Ok(())
}

#[test]
fn two_encodings_of_one_chunk_are_kept() -> Result<()> {
    let (_dir, catalog, a, b) = setup()?;
    for (dest, key) in [(a, 1), (b, 2)] {
        let proposal = Proposal::new(key, key);
        catalog.propose_pack(&proposal.map(), &[dest])?;
        catalog.record_pack_copy(proposal.hash, dest, intent(&catalog, dest)?.attempt)?;
    }
    assert_eq!(counts(&catalog)?, [2, 2, 2, 2, 2, 1, 2, 0]);
    Ok(())
}

#[test]
fn dropping_a_pack_preserves_a_shared_key_and_any_shared_encoding() -> Result<()> {
    for shared_encoding in [false, true] {
        let (_dir, catalog, a, b) = setup()?;
        let first = Proposal::new(1, 1);
        catalog.propose_pack(&first.map(), &[a])?;
        let mut second = Proposal::new(2, 1);
        second.wraps.clear();
        if !shared_encoding {
            second
                .entries
                .first_mut()
                .ok_or_else(|| anyhow!("missing entry"))?
                .seq = 1;
        }
        catalog.propose_pack(&second.map(), &[b])?;
        catalog.resolve_pack_intent(&intent(&catalog, a)?, IntentFound::Absent)?;
        assert_eq!(counts(&catalog)?, [1, 1, 1, 1, 1, 1, 0, 1]);
        catalog.record_pack_copy(second.hash, b, intent(&catalog, b)?.attempt)?;
    }
    Ok(())
}

#[test]
fn a_repack_requires_existing_encodings_and_keeps_them_findable_after_reclaim() -> Result<()> {
    let (_dir, catalog, a, b) = setup()?;
    let original = Proposal::new(1, 1);
    catalog.propose_pack(&original.map(), &[a])?;
    catalog.record_pack_copy(original.hash, a, intent(&catalog, a)?.attempt)?;
    let chunk = original.entries.first().context("missing entry")?.chunk;
    let original_location = catalog
        .encoding_sources(chunk, (0, 0))?
        .into_iter()
        .next()
        .context("missing original location")?;
    let mut replacement = Proposal::new(2, 1).map();
    replacement.wraps.clear();
    let mut altered = Proposal::new(2, 1).map();
    altered.wraps.clear();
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
    use crate::utils::sealing::FRAME_LEN;

    let (_dir, catalog, a, _) = setup()?;
    let mut proposal = Proposal::new(1, 1);
    let mut live = *proposal.entries.first().context("Missing entry")?;
    live.chunk = ChunkHash::from_bytes([2; 32]);
    live.seq = 1;
    live.offset += live.digest.len;
    proposal.entries.push(live);
    catalog.propose_pack(&proposal.map(), &[a])?;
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
    for (codec, invalid) in [
        (0, 1),
        (0, framed_len(MAX_CHUNK_LEN) + 1),
        (0, framed_len(FRAME_LEN) + 16),
        (1, framed_len(MAX_CHUNK_LEN)),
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
        tx.execute(
            "UPDATE Packs SET body_len = ?1, len = ?1",
            [offset + i64::try_from(live.digest.len)?],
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
fn a_proposal_requires_a_complete_map_and_all_wraps() -> Result<()> {
    let (_dir, catalog, a, _) = setup()?;
    let proposal = Proposal::new(1, 1);
    let [entry] = proposal.entries.as_slice() else {
        return Err(anyhow!("expected one entry"));
    };
    for offset in [15, 17, u64::MAX] {
        let entries = [PackEntry { offset, ..*entry }];
        let map = PackProposal {
            entries: entries.to_vec(),
            ..proposal.map()
        };
        assert!(catalog.propose_pack(&map, &[a]).is_err());
    }
    let end = proposal.map().len;
    for len in [end - 1, end + 1] {
        let map = PackProposal {
            len,
            ..proposal.map()
        };
        assert!(catalog.propose_pack(&map, &[a]).is_err());
    }
    let map = PackProposal {
        wraps: Vec::new(),
        ..proposal.map()
    };
    assert!(catalog.propose_pack(&map, &[a]).is_err());
    assert!(catalog.propose_pack(&proposal.map(), &[]).is_err());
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
        let map = PackProposal {
            entries: entries.to_vec(),
            len: offset + entry.digest.len,
            ..proposal.map()
        };
        if offset == end {
            catalog.propose_pack(&map, &[a])?;
        } else {
            assert!(catalog.propose_pack(&map, &[a]).is_err());
        }
    }
    assert_eq!(counts(&catalog)?, [1, 2, 2, 1, 1, 1, 0, 1]);
    Ok(())
}

#[test]
fn a_proposal_checks_chunk_and_encoding_length_bounds() -> Result<()> {
    let (_dir, catalog, a, _) = setup()?;
    let min = u64::try_from(MIN_ENCODING_LEN)?;
    let small_limit = u64::try_from(framed_len(4))?;
    let max_size = u64::try_from(MAX_CHUNK_LEN)?;
    let max_len = u64::try_from(framed_len(MAX_CHUNK_LEN))?;
    for (pack, size, len, error) in [
        (1, 0, min, Some("Invalid chunk size")),
        (2, max_size + 1, min, Some("Invalid chunk size")),
        (3, 1, min - 1, Some("Invalid encoding extent")),
        (4, max_size, max_len + 1, Some("Invalid encoding extent")),
        (5, 4, small_limit + 1, Some("Invalid encoding extent")),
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
        let result = catalog.propose_pack(&proposal.map(), &[a]);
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

/// A proposal whose wraps are not for the recipients on record is refused:
/// with none on record, and with two that are not the one it wraps to.
#[test]
fn a_proposal_needs_wraps_for_the_recipients_on_record() -> Result<()> {
    let (_dir, catalog, a, _) = setup()?;
    let proposal = Proposal::new(1, 1);
    let conn = catalog.pool.get()?;
    conn.execute("DELETE FROM Recipients", [])?;
    for recipients in [0_u8, 2] {
        for recipient in 1..=recipients {
            conn.execute(
                "INSERT INTO Recipients (public_key) VALUES (?1)",
                [[recipient; 32].as_slice()],
            )?;
        }
        let error = catalog
            .propose_pack(&proposal.map(), &[a])
            .err()
            .ok_or_else(|| anyhow!("a proposal for recipients not on record was accepted"))?;
        assert!(
            error
                .to_string()
                .contains("a recipient that is neither being added nor active"),
            "{error:#}"
        );
        assert_eq!(counts(&catalog)?, [0; 8]);
    }
    Ok(())
}

#[test]
fn an_intent_alone_prevents_replacing_an_unmoved_disk() -> Result<()> {
    let (_dir, catalog, a, _) = setup()?;
    catalog.propose_pack(&Proposal::new(1, 1).map(), &[a])?;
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
    assert_eq!(counts(&catalog)?, [0, 0, 0, 1, 0, 1, 0, 0]);
    Ok(())
}

#[test]
fn giving_up_a_destination_preserves_packs_elsewhere_and_drops_orphans() -> Result<()> {
    let (_dir, catalog, a, b) = setup()?;
    catalog.propose_pack(&Proposal::new(1, 1).map(), &[a, b])?;
    catalog.propose_pack(&Proposal::new(2, 2).map(), &[a])?;
    let stored = Proposal::new(3, 3);
    catalog.propose_pack(&stored.map(), &[a])?;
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
    assert_eq!(counts(&catalog)?, [2, 2, 2, 3, 2, 1, 0, 1]);
    assert_eq!(reclaim_orphans(&catalog)?, 1);
    assert_eq!(counts(&catalog)?, [1, 1, 1, 3, 1, 1, 0, 1]);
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
            if pack != 0 {
                proposal.wraps.clear();
            }
            let attempts = catalog.propose_pack(&proposal.map(), &[a])?;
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
        assert_eq!(counts(&catalog)?, [130, 130, 130, 1, 1, 1, 66, 66]);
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
        assert_eq!(counts(&catalog)?, [66, 66, 66, 1, 1, 1, 1, 1]);
        assert_eq!(reclaim_orphans(&catalog)?, 65);
        assert_eq!(counts(&catalog)?, [2, 2, 2, 1, 1, 1, 1, 1]);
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
        let retired: bool =
            catalog
                .pool
                .get()?
                .query_row("SELECT retired FROM Keys", [], |row| row.get(0))?;
        assert!(!retired);
    }
    Ok(())
}

#[test]
fn a_copy_rolls_back_if_its_publication_debt_cannot_be_recorded() -> Result<()> {
    let (_dir, catalog, a, _) = setup()?;
    let proposal = Proposal::new(1, 1);
    catalog.propose_pack(&proposal.map(), &[a])?;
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
    assert_eq!(generations(&catalog)?, (0, 0));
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
    assert!(catalog.propose_pack(&proposal.map(), &[a, b]).is_err());
    assert_eq!(counts(&catalog)?, [0; 8]);
    catalog.propose_pack(&proposal.map(), &[a])?;
    assert!(catalog.intend_pack_write(proposal.hash, b).is_err());
    assert_eq!(counts(&catalog)?, [1, 1, 1, 1, 1, 1, 0, 1]);
    Ok(())
}

#[test]
fn reserved_pack_name_refuses_only_its_destination() -> Result<()> {
    let (_dir, catalog, a, b) = setup()?;
    let proposal = Proposal::new(1, 1);
    catalog.propose_pack(&proposal.map(), &[a])?;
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
    catalog.propose_pack(&Proposal::new(1, 1).map(), &[a])?;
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

/// A recipient row for the tests: `key` stands for its public
/// key, `state` is its state, and its slot is 186 zero bytes.
fn add_recipient(catalog: &SqliteCatalog, key: u8, state: &str) -> Result<i64> {
    Ok(catalog.pool.get()?.query_row(
        "INSERT INTO Recipients (public_key, state, slot) VALUES (?1, ?2, zeroblob(186))
         RETURNING recipient_id",
        params![
            PublicKey::from(&StaticSecret::from([key; 32]))
                .as_bytes()
                .as_slice(),
            state
        ],
        |row| row.get(0),
    )?)
}

fn wrap_for(key: u8, pack_key: u8) -> RecipientWrap {
    RecipientWrap {
        recipient: PublicKey::from(&StaticSecret::from([key; 32])),
        wrap: PackKeyWrap {
            key_id: [pack_key; 16],
            wrapped: vec![key; 61],
            ephemeral_public_key: [key; 32],
        },
    }
}

/// A new key is wrapped to every recipient being added or active, by
/// number, and to no other: a wrap left out, one for a recipient being
/// removed and two for one recipient are each refused, with nothing
/// recorded.
#[test]
fn a_new_pack_key_is_wrapped_to_every_recipient_being_added_or_active() -> Result<()> {
    let (_dir, catalog, a, _) = setup()?;
    let adding = add_recipient(&catalog, 8, "adding")?;
    add_recipient(&catalog, 9, "removing")?;
    let founding = public_key();
    let added = PublicKey::from(&StaticSecret::from([8; 32]));
    assert_eq!(catalog.wrap_recipients()?, [founding, added]);
    catalog.check()?;

    let mut proposal = Proposal::new(1, 1).map();
    let refusals = [
        (vec![], format!("no wrap for recipient {adding}")),
        (
            vec![wrap_for(8, 1), wrap_for(9, 1)],
            "neither being added nor active".to_owned(),
        ),
        (
            vec![wrap_for(8, 1), wrap_for(8, 1)],
            "two wraps of one key".to_owned(),
        ),
    ];
    for (more, told) in refusals {
        let before = counts(&catalog)?;
        proposal.wraps = Proposal::new(1, 1).wraps;
        proposal.wraps.extend(more);
        let err = catalog
            .propose_pack(&proposal, &[a])
            .err()
            .context("an incomplete set of wraps was taken")?;
        assert!(format!("{err:#}").contains(&told), "{err:#}");
        assert_eq!(counts(&catalog)?, before);
    }
    proposal.wraps = Proposal::new(1, 1).wraps;
    proposal.wraps.push(wrap_for(8, 1));
    catalog.propose_pack(&proposal, &[a])?;
    let wrapped: Vec<i64> = catalog
        .pool
        .get()?
        .prepare("SELECT recipient_id FROM KeyWraps ORDER BY recipient_id")?
        .query_map([], |row| row.get(0))?
        .collect::<rusqlite::Result<_>>()?;
    assert_eq!(wrapped, [1, adding]);
    catalog.check()?;
    Ok(())
}

/// A reused key needs a wrap for every active recipient already on record.
#[test]
fn a_reused_pack_key_has_a_wrap_for_every_active_recipient() -> Result<()> {
    let (_dir, catalog, a, b) = setup()?;
    catalog.propose_pack(&Proposal::new(1, 1).map(), &[a])?;
    let active = add_recipient(&catalog, 8, "active")?;
    let mut reuse = Proposal::new(2, 1).map();
    reuse.wraps.clear();
    let err = catalog
        .propose_pack(&reuse, &[b])
        .err()
        .context("a reused key without a wrap for an active recipient was taken")?;
    assert!(
        format!("{err:#}").contains(&format!("no wrap for recipient {active}")),
        "{err:#}"
    );
    Ok(())
}

/// Each rule of the catalog check on recipients is told when it is broken:
/// at most 16 rows; exactly one without a slot; that one is the backup's
/// public key and active; every live key has a wrap for every active
/// recipient, while one being added or removed is not owed one.
#[test]
fn the_catalog_check_holds_the_rules_of_recipients() -> Result<()> {
    let broken = |change: &dyn Fn(&SqliteCatalog) -> Result<()>, told: &str| -> Result<()> {
        let (_dir, catalog, a, _) = setup()?;
        catalog.propose_pack(&Proposal::new(1, 1).map(), &[a])?;
        catalog.check()?;
        change(&catalog)?;
        let err = catalog
            .check()
            .err()
            .context("a broken rule was not told")?;
        assert!(format!("{err:#}").contains(told), "{err:#}");
        Ok(())
    };
    let sql = |statement: &'static str| {
        move |catalog: &SqliteCatalog| -> Result<()> {
            catalog.pool.get()?.execute_batch(statement)?;
            Ok(())
        }
    };
    broken(
        &|catalog| {
            for key in 10..26 {
                add_recipient(catalog, key, "adding")?;
            }
            Ok(())
        },
        "17 recipients, more than 16",
    )?;
    broken(
        &|catalog| {
            add_recipient(catalog, 8, "adding")?;
            sql("UPDATE Recipients SET slot = NULL")(catalog)
        },
        "2 recipients have no slot",
    )?;
    broken(
        &sql("UPDATE Recipients SET slot = zeroblob(186)"),
        "0 recipients have no slot",
    )?;
    broken(
        &sql("PRAGMA foreign_keys = OFF; UPDATE Recipients SET public_key = zeroblob(32)"),
        "not the backup's public key",
    )?;
    broken(
        &sql("UPDATE Recipients SET state = 'adding'"),
        "founding recipient is adding, not active",
    )?;
    broken(
        &|catalog| add_recipient(catalog, 8, "active").map(drop),
        "no wrap for an active recipient",
    )?;

    let (_dir, catalog, a, _) = setup()?;
    catalog.propose_pack(&Proposal::new(1, 1).map(), &[a])?;
    add_recipient(&catalog, 8, "adding")?;
    add_recipient(&catalog, 9, "removing")?;
    catalog.check()?;
    Ok(())
}

#[test]
fn recipient_statements_use_no_temporary_btree() -> Result<()> {
    let (_dir, catalog, _, _) = setup()?;
    let conn = catalog.pool.get()?;
    crate::db::sqlite::assert_indexed_queries(
        &conn,
        [
            ("wrap recipients", WRAP_RECIPIENTS),
            ("unwrapped recipient", UNWRAPPED_RECIPIENT),
            ("recipient counts", super::super::check::RECIPIENT_COUNTS),
            (
                "founding recipient",
                super::super::check::FOUNDING_RECIPIENT,
            ),
            ("invalid key", super::super::check::INVALID_KEY),
        ],
    )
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
