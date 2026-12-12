use super::*;
use crate::db::sqlite::tests::{catalog_with, generations, public_key};

struct Proposal {
    entries: Vec<PackEntry>,
    wraps: Vec<PackKeyWrap>,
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
                digest: BlobDigest::of(&[key; 6]),
            }],
            wraps: vec![PackKeyWrap {
                key_id: [key; 16],
                wrapped: vec![key; 61],
                ephemeral_public_key: [key; 32],
            }],
            hash: PackHash::from_bytes([pack; 32]),
        }
    }

    fn map(&self) -> PackProposal<'_> {
        PackProposal {
            hash: self.hash,
            len: 22,
            entries: &self.entries,
            wraps: &self.wraps,
        }
    }
}

fn setup() -> Result<(tempfile::TempDir, SqliteCatalog, i64, i64)> {
    let (dir, catalog, a, b) = catalog_with(&["/mnt/a", "/mnt/b"])?;
    catalog.save_public_key(&public_key())?;
    Ok((dir, catalog, a, b))
}

/// Packs, entries, encodings, keys, wraps, chunks, copies and intents.
fn counts(catalog: &SqliteCatalog) -> Result<[i64; 8]> {
    Ok(catalog.pool.get()?.query_row(
        "SELECT (SELECT count(*) FROM Packs), (SELECT count(*) FROM PackEntries),
                (SELECT count(*) FROM Encodings), (SELECT count(*) FROM Keys),
                (SELECT count(*) FROM KeyWraps), (SELECT count(*) FROM Chunks),
                (SELECT count(*) FROM PackCopies), (SELECT count(*) FROM PackIntents)",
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

fn intent(catalog: &SqliteCatalog, dest: i64) -> Result<PackIntent> {
    let intents = catalog.pack_intents(&[dest])?;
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
    assert!(catalog.pack_intents(&[a]).is_ok_and(|rows| rows.is_empty()));
    Ok(())
}

#[test]
fn absence_after_a_stop_drops_the_pack_but_keeps_the_chunk() -> Result<()> {
    let (_dir, catalog, a, _) = setup()?;
    catalog.propose_pack(&Proposal::new(1, 1).map(), &[a])?;
    let path = catalog.db_path().to_owned();
    drop(catalog);
    let catalog = SqliteCatalog::open(&path)?;
    assert_eq!(counts(&catalog)?, [1, 1, 1, 1, 1, 1, 0, 1]);
    catalog.resolve_pack_intent(&intent(&catalog, a)?, IntentFound::Absent)?;
    assert_eq!(counts(&catalog)?, [0, 0, 0, 0, 0, 1, 0, 0]);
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
    assert_eq!(generations(&catalog)?, (7, 0, 0));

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
    assert_eq!(generations(&catalog)?, (7, 0, 8));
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
        assert_eq!(counts(&catalog)?, [0, 0, 0, 0, 0, 1, 0, 0]);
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
fn a_proposal_requires_a_complete_map_and_all_wraps() -> Result<()> {
    let (_dir, catalog, a, _) = setup()?;
    let proposal = Proposal::new(1, 1);
    let [entry] = proposal.entries.as_slice() else {
        return Err(anyhow!("expected one entry"));
    };
    for offset in [15, 17, u64::MAX] {
        let entries = [PackEntry { offset, ..*entry }];
        let map = PackProposal {
            entries: &entries,
            ..proposal.map()
        };
        assert!(catalog.propose_pack(&map, &[a]).is_err());
    }
    for len in [21, 23] {
        let map = PackProposal {
            len,
            ..proposal.map()
        };
        assert!(catalog.propose_pack(&map, &[a]).is_err());
    }
    let map = PackProposal {
        wraps: &[],
        ..proposal.map()
    };
    assert!(catalog.propose_pack(&map, &[a]).is_err());
    assert!(catalog.propose_pack(&proposal.map(), &[]).is_err());
    assert_eq!(counts(&catalog)?, [0; 8]);
    for offset in [21, 23, 22] {
        let entries = [
            *entry,
            PackEntry {
                seq: 1,
                offset,
                ..*entry
            },
        ];
        let map = PackProposal {
            entries: &entries,
            len: offset + entry.digest.len,
            ..proposal.map()
        };
        if offset == 22 {
            catalog.propose_pack(&map, &[a])?;
        } else {
            assert!(catalog.propose_pack(&map, &[a]).is_err());
        }
    }
    assert_eq!(counts(&catalog)?, [1, 2, 2, 1, 1, 1, 0, 1]);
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
        .pack_intents(&[a])?
        .into_iter()
        .find(|intent| intent.hash == stored.hash)
        .ok_or_else(|| anyhow!("missing attempt to store a pack"))?
        .attempt;
    catalog.record_pack_copy(stored.hash, a, attempt)?;
    catalog.set_destinations(&["/mnt/b".into()], &crate::db::sqlite::Idents::new())?;
    assert_eq!(counts(&catalog)?, [1, 1, 1, 1, 1, 1, 0, 1]);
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
    assert_eq!(generations(&catalog)?, (0, 0, 0));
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
fn pack_cleanup_preserves_the_restore_entries_of_blob_versions() -> Result<()> {
    use crate::db::sqlite::tests::{id, restored, scan};
    let (_dir, catalog, a, _) = setup()?;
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
