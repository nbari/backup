use super::*;
use crate::{
    db::sqlite::{
        ManifestChunk, ScanRecord, ScannedFile, SqliteCatalog,
        tests::{idents_of, restored, vm_steps},
    },
    storage::PackHash,
    utils::{chunk::ChunkHash, hash::ContentId},
};
use rand::{RngExt, SeedableRng, rngs::StdRng};
use std::{collections::BTreeMap, ffi::OsStr, os::unix::ffi::OsStrExt as _, path::PathBuf};

fn setup() -> Result<(tempfile::TempDir, SqliteCatalog)> {
    let dir = tempfile::tempdir()?;
    let catalog = SqliteCatalog::initialize(&dir.path().join("test.db"))?;
    let targets = ["/a".to_string(), "/b".to_string(), "/c".to_string()];
    catalog.save_destinations(&targets, &idents_of(&targets))?;
    Ok((dir, catalog))
}

fn chunk_hash(byte: u8) -> ChunkHash {
    ChunkHash::from_bytes([byte; 32])
}

fn id(label: &str) -> ContentId {
    match label {
        "a" => ContentId::One(chunk_hash(1)),
        "b" => ContentId::One(chunk_hash(2)),
        "d" => ContentId::One(chunk_hash(4)),
        _ => ContentId::from_bytes(*blake3::hash(label.as_bytes()).as_bytes()),
    }
}

fn finish_scan(catalog: &SqliteCatalog, version: i64, files: &[(&[u8], &str)]) -> Result<()> {
    let files: Vec<_> = files
        .iter()
        .map(|(path, label)| ScannedFile::of(PathBuf::from(OsStr::from_bytes(path)), id(label)))
        .collect();
    catalog.record_scan(
        &ScanRecord {
            version,
            scanned_files: &files,
            others: &[],
            unread: &[],
            mounts: &[],
            let_go: &[],
            read_again: &[],
            admitted: None,
        },
        None,
    )
}

fn scan(catalog: &SqliteCatalog, files: &[(&[u8], &str)]) -> Result<i64> {
    let version = catalog.create_version()?;
    finish_scan(catalog, version, files)?;
    Ok(version)
}

fn manifest(catalog: &SqliteCatalog, label: &str, chunks: &[u8]) -> Result<()> {
    catalog.record_content(
        &id(label),
        u64::try_from(chunks.len())?,
        (0_u64..).zip(chunks).map(|(seq, &byte)| {
            Ok(ManifestChunk {
                seq,
                offset: seq,
                hash: chunk_hash(byte),
                size: 1,
            })
        }),
    )?;
    Ok(())
}

fn pack_hash(pack: u8) -> PackHash {
    PackHash::from_bytes([pack; 32])
}

fn pack(catalog: &SqliteCatalog, pack: u8, chunks: &[u8], copies: &[(i64, i64)]) -> Result<()> {
    pack_in_states(
        catalog,
        pack,
        chunks,
        copies
            .iter()
            .map(|&(dest, generation)| (dest, generation, "uploaded")),
    )
}

fn pack_in_states<'a>(
    catalog: &SqliteCatalog,
    pack: u8,
    chunks: &[u8],
    copies: impl IntoIterator<Item = (i64, i64, &'a str)>,
) -> Result<()> {
    let mut conn = catalog.pool.get()?;
    let tx = conn.transaction()?;
    tx.execute(
        "INSERT INTO Packs (pack_id, hash, len, body_len) VALUES (?1, ?2, 100, 100)",
        params![pack, pack_hash(pack).as_bytes().as_slice()],
    )?;
    tx.execute(
        "INSERT INTO Keys (key_id, ident, kind) VALUES (?1, ?2, 'pack')",
        params![pack, [pack; 16].as_slice()],
    )?;
    for (seq, &chunk) in (0_i64..).zip(chunks) {
        let enc_id: i64 = tx.query_row(
            "INSERT INTO Encodings (chunk_id, key_id, seq, codec, enc_len, enc_hash)
             SELECT chunk_id, ?1, ?2, 0, 21, zeroblob(32) FROM Chunks WHERE hash = ?3
             RETURNING enc_id",
            params![pack, seq, chunk_hash(chunk).as_bytes().as_slice()],
            |row| row.get(0),
        )?;
        tx.execute(
            "INSERT INTO PackEntries (pack_id, offset, enc_id) VALUES (?1, ?2, ?3)",
            params![pack, 16 + seq * 21, enc_id],
        )?;
    }
    for (dest, generation, state) in copies {
        tx.execute(
            "INSERT INTO PackCopies (pack_id, dest_id, state, recorded_gen, retired_gen)
             VALUES (?1, ?2, ?3, ?4, CASE WHEN ?3 = 'retiring' THEN ?4 END)",
            params![pack, dest, state, generation],
        )?;
    }
    tx.commit()?;
    Ok(())
}

fn ack(conn: &Connection, dest: i64, generation: i64) -> Result<()> {
    let tx = conn.unchecked_transaction()?;
    tx.execute(
        "UPDATE DestinationAttempts SET acked_gen = 0, acked_state_digest = NULL WHERE dest_id = ?1",
        [dest],
    )?;
    tx.execute(
        "UPDATE Destinations SET floor_gen = ?2, floor_head = zeroblob(32) WHERE dest_id = ?1",
        params![dest, generation],
    )?;
    tx.execute("UPDATE DestinationAttempts SET acked_gen = ?2, acked_state_digest = zeroblob(32) WHERE dest_id = ?1",
        params![dest, generation],
    )?;
    tx.commit()?;
    Ok(())
}

type Holdings = BTreeMap<(i64, i64), i64>;

fn holdings(conn: &Connection) -> Result<Holdings> {
    Ok(conn
        .prepare("SELECT version_id, dest_id, seal_gen FROM HeldVersions")?
        .query_map([], |row| Ok(((row.get(0)?, row.get(1)?), row.get(2)?)))?
        .collect::<rusqlite::Result<_>>()?)
}

fn sealed(conn: &Connection, version: i64, dest: i64) -> Result<bool> {
    Ok(conn.query_row(
        "SELECT EXISTS (SELECT 1 FROM VersionSeals WHERE version_id = ?1 AND dest_id = ?2)",
        params![version, dest],
        |row| row.get(0),
    )?)
}

/// Work from the definition in memory: find the oldest copy of each chunk a
/// version names, then take the newest of those and the version itself.
fn definition(conn: &Connection, version: i64, dest: i64) -> Result<Option<i64>> {
    let Some(mut needed) = conn
        .query_row(
            "SELECT needs_gen FROM Versions WHERE version_id = ?1 AND completed_at IS NOT NULL",
            [version],
            |row| row.get::<_, i64>(0),
        )
        .optional()?
    else {
        return Ok(None);
    };
    let mut chunks = BTreeMap::<i64, Option<i64>>::new();
    let mut stmt = conn.prepare(
        "SELECT c.chunk_id, p.recorded_gen
         FROM ContentMap c JOIN EntryContents ec USING (content_id)
         JOIN Entries e USING (entry_id)
         LEFT JOIN Ends AS x USING (entry_id)
         LEFT JOIN Encodings enc ON enc.chunk_id = c.chunk_id
         LEFT JOIN PackEntries pe ON pe.enc_id = enc.enc_id
         LEFT JOIN PackCopies p ON p.pack_id = pe.pack_id AND p.dest_id = ?2
              AND p.state IN ('uploaded', 'verified')
         WHERE e.first_version <= ?1 AND coalesce(x.last_version, ?1) >= ?1",
    )?;
    let mut rows = stmt.query(params![version, dest])?;
    while let Some(row) = rows.next()? {
        let oldest = chunks.entry(row.get(0)?).or_default();
        if let Some(copy) = row.get::<_, Option<i64>>(1)? {
            *oldest = Some(oldest.map_or(copy, |generation| generation.min(copy)));
        }
    }
    for generation in chunks.into_values() {
        let Some(generation) = generation else {
            return Ok(None);
        };
        needed = needed.max(generation);
    }
    Ok(Some(needed))
}

fn assert_loss(catalog: &SqliteCatalog, pack: u8, dest: i64) -> Result<bool> {
    let conn = catalog.pool.get()?;
    let before = holdings(&conn)?;
    let losses = catalog.losses()?;
    catalog.record_pack_lost(pack_hash(pack), dest)?;
    let after = holdings(&conn)?;
    for ((v, d), threshold) in before {
        let recorded = after.get(&(v, d)).copied();
        if d == dest {
            let exact = definition(&conn, v, d)?;
            assert_eq!(recorded.is_some(), exact.is_some(), "{v}/{d}");
            if let Some(exact) = exact {
                assert!(recorded.is_some_and(|value| value >= exact.max(threshold)));
            } else {
                assert!(!sealed(&conn, v, d)?);
            }
        } else {
            assert_eq!(recorded, Some(threshold));
        }
    }
    Ok(catalog.losses()? > losses)
}

fn assert_version(
    catalog: &SqliteCatalog,
    v: i64,
    destinations: &[i64],
    lost_since_previous: &[i64],
) -> Result<bool> {
    let conn = catalog.pool.get()?;
    let held = holdings(&conn)?;
    let mut complete = false;
    for &d in destinations {
        let exact = definition(&conn, v, d)?;
        let actual = held.get(&(v, d)).copied();
        assert_eq!(actual.is_some(), exact.is_some(), "{v}/{d}");
        if let Some(exact) = exact {
            complete = true;
            assert!(actual.is_some_and(|generation| generation >= exact));
            if !lost_since_previous.contains(&d) || !held.contains_key(&(v - 1, d)) {
                assert_eq!(actual, Some(exact), "{v}/{d}");
            }
        }
        let credit = conn.query_row(
            "SELECT acked_gen FROM DestinationState WHERE dest_id = ?1",
            [d],
            |row| row.get::<_, i64>(0),
        )?;
        assert_eq!(sealed(&conn, v, d)?, actual.is_some_and(|g| credit >= g));
        assert!(!sealed(&conn, v, d)? || exact.is_some_and(|g| credit >= g));
    }
    Ok(complete)
}

#[test]
fn incremental_holding_agrees_with_the_set_query_and_definition() -> Result<()> {
    const FILES: &[(&[u8], &str)] = &[(b"/ab", "ab"), (b"/b", "b"), (b"/cc", "cc"), (b"/d", "d")];
    let (mut held, mut missing) = (0, 0);
    for seed in 0..60 {
        let mut rng = StdRng::seed_from_u64(seed);
        let (_dir, catalog) = setup()?;
        let dests: Vec<_> = catalog.destinations()?.iter().map(|d| d.id).collect();
        for (label, chunks) in [
            ("ab", &[1, 2][..]),
            ("b", &[2]),
            ("cc", &[3, 3]),
            ("d", &[4]),
        ] {
            manifest(&catalog, label, chunks)?;
        }
        let conn = catalog.pool.get()?;
        let mut generation = 0;
        for next in 1..=8_u8 {
            let v = catalog.create_version()?;
            if rng.random_bool(0.6) {
                generation += 1;
                conn.execute("UPDATE Generations SET catalog_gen = ?1", [generation])?;
            }
            let a = rng.random_range(1..=4);
            let b = rng.random_range(1..=4);
            let copies = dests.iter().filter_map(|&dest| {
                if !rng.random_bool(0.7) {
                    return None;
                }
                let state = match rng.random_range(0..5) {
                    0 => "retiring",
                    1 => "verified",
                    _ => "uploaded",
                };
                Some((dest, generation + 1, state))
            });
            pack_in_states(&catalog, next, &[a, b], copies)?;
            let mut lost = Vec::new();
            for &d in &dests {
                ack(&conn, d, rng.random_range(1..=generation + 1))?;
                if rng.random_bool(0.4) && assert_loss(&catalog, rng.random_range(1..=next), d)? {
                    lost.push(d);
                }
            }
            let files: Vec<_> = FILES
                .iter()
                .copied()
                .filter(|_| rng.random_bool(0.4))
                .collect();
            finish_scan(&catalog, v, &files)?;
            if assert_version(&catalog, v, &dests, &lost)? {
                held += 1;
            } else {
                missing += 1;
            }
        }
        catalog.hold_complete_versions(&dests)?;
        assert_repaired_holdings(&conn, &dests)?;
    }
    assert!(
        held > 100 && missing > 100,
        "{held} held / {missing} missing"
    );
    Ok(())
}

fn assert_repaired_holdings(conn: &Connection, destinations: &[i64]) -> Result<()> {
    let recorded = holdings(conn)?;
    let mut versions =
        conn.prepare("SELECT version_id FROM Versions WHERE completed_at IS NOT NULL")?;
    let mut rows = versions.query([])?;
    while let Some(row) = rows.next()? {
        let version = row.get(0)?;
        for &dest in destinations {
            let expected = definition(conn, version, dest)?;
            let actual = recorded.get(&(version, dest)).copied();
            assert_eq!(actual.is_some(), expected.is_some(), "{version}/{dest}");
            if let Some(expected) = expected {
                assert!(
                    actual.is_some_and(|actual| actual >= expected),
                    "{version}/{dest}"
                );
            }
        }
    }
    Ok(())
}

#[test]
fn empty_version_and_chunks_without_encodings() -> Result<()> {
    let (_dir, catalog) = setup()?;
    manifest(&catalog, "ab", &[1, 2])?;
    pack(&catalog, 1, &[1], &[(1, 1), (2, 1)])?;
    let empty = scan(&catalog, &[])?;
    let conn = catalog.pool.get()?;
    assert_eq!(
        holdings(&conn)?,
        BTreeMap::from([((empty, 1), 1), ((empty, 2), 1), ((empty, 3), 1)])
    );
    for dest in 1..=3 {
        ack(&conn, dest, 1)?;
        assert!(sealed(&conn, empty, dest)?);
    }
    let missing = scan(&catalog, &[(b"/ab", "ab")])?;
    let still_missing = scan(&catalog, &[(b"/ab", "ab")])?;
    for v in [missing, still_missing] {
        assert!(!assert_version(&catalog, v, &[1, 2, 3], &[])?);
    }
    assert_eq!(holdings(&conn)?.len(), 3);

    pack_in_states(&catalog, 2, &[2], [(1, 3, "verified"), (2, 3, "retiring")])?;
    let completed = scan(&catalog, &[(b"/ab", "ab")])?;
    assert_eq!(holdings(&conn)?.get(&(completed, 1)), Some(&3));
    assert!(assert_version(&catalog, completed, &[1, 2, 3], &[])?);
    assert_eq!(holdings(&conn)?.len(), 4);
    Ok(())
}

#[test]
fn pack_loss_atomically_revokes_or_delays_seals() -> Result<()> {
    let (_dir, catalog) = setup()?;
    manifest(&catalog, "a", &[1])?;
    manifest(&catalog, "ab", &[1, 2])?;
    pack(&catalog, 1, &[1, 2], &[(1, 1), (2, 1)])?;
    pack(&catalog, 2, &[1], &[(1, 3)])?;
    let early = scan(&catalog, &[(b"/file", "ab")])?;
    let late = scan(&catalog, &[(b"/file", "a")])?;
    let same = scan(&catalog, &[(b"/file", "a")])?;
    let conn = catalog.pool.get()?;
    ack(&conn, 1, 1)?;
    ack(&conn, 2, 1)?;
    for v in [early, late, same] {
        assert!(sealed(&conn, v, 1)?);
        assert_eq!(
            restored(&catalog, v)?,
            [(b"/file".to_vec(), id(if v == early { "ab" } else { "a" }))]
        );
    }
    assert_eq!(catalog.count_file_entries()?, 2);
    conn.execute_batch(
        "CREATE TRIGGER reject_loss BEFORE UPDATE OF losses ON Generations
         BEGIN SELECT RAISE(ABORT, 'loss interrupted'); END;",
    )?;
    let before = holdings(&conn)?;
    assert!(catalog.record_pack_lost(pack_hash(1), 1).is_err());
    assert_eq!(holdings(&conn)?, before);
    assert_eq!(definition(&conn, early, 1)?, Some(1));
    conn.execute_batch("DROP TRIGGER reject_loss")?;

    assert_loss(&catalog, 1, 1)?;
    assert_eq!(catalog.losses()?, 1);
    let after = holdings(&conn)?;
    assert!(!after.contains_key(&(early, 1)));
    for v in [late, same] {
        assert_eq!(after.get(&(v, 1)), Some(&3));
        assert!(!sealed(&conn, v, 1)?);
    }
    assert!(sealed(&conn, early, 2)?);

    // Deletions can leave a conservative bound when the preceding version
    // is held. A destination without it gets the exact threshold.
    let empty = scan(&catalog, &[])?;
    assert_eq!(holdings(&conn)?.get(&(empty, 1)), Some(&3));
    assert_eq!(holdings(&conn)?.get(&(empty, 3)), Some(&1));
    assert_eq!(version_chunks_gen(&conn, empty, 1)?, Some(0));
    assert_eq!(definition(&conn, late, 1)?, Some(3));
    assert_eq!(definition(&conn, early, 1)?, None);
    ack(&conn, 1, 3)?;
    assert!(sealed(&conn, late, 1)?);
    assert!(!sealed(&conn, early, 1)?);

    catalog.record_pack_lost(pack_hash(1), 1)?;
    assert_eq!(catalog.losses()?, 1);
    catalog.record_pack_lost(pack_hash(1), 2)?;
    catalog.record_pack_lost(pack_hash(2), 1)?;
    assert!(!sealed(&conn, late, 1)?);
    assert!(sealed(&conn, empty, 1)?);
    let orphans = catalog.orphan_packs_page(0)?;
    assert_eq!(orphans.len(), 2);
    for pack in orphans {
        catalog.reclaim_orphan_pack(pack.id)?;
    }
    // The first pack is the last place known for a chunk that a kept version
    // needs, so its map stays as an orphan. The second holds nothing that the
    // first does not map as well.
    let kept: Vec<(Vec<u8>, bool)> = conn
        .prepare("SELECT hash, orphaned FROM Packs")?
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?
        .collect::<rusqlite::Result<_>>()?;
    assert_eq!(kept, [(pack_hash(1).as_bytes().to_vec(), true)]);
    Ok(())
}

#[test]
fn latest_catalog_requires_credit_for_the_surviving_pack_copy() -> Result<()> {
    let (_dir, catalog) = setup()?;
    let conn = catalog.pool.get()?;
    manifest(&catalog, "a", &[1])?;
    pack(&catalog, 1, &[1], &[(1, 1)])?;
    let older = scan(&catalog, &[(b"/file", "a")])?;
    let latest = scan(&catalog, &[(b"/file", "a")])?;
    ack(&conn, 1, 1)?;
    ack(&conn, 2, 1)?;
    assert!(sealed(&conn, latest, 1)?);
    assert_eq!(catalog.without_latest_catalog(&[1, 2, 3])?, [3]);

    conn.execute("UPDATE Generations SET catalog_gen = 1", [])?;
    pack(&catalog, 2, &[1], &[(1, 2)])?;
    catalog.record_pack_lost(pack_hash(1), 1)?;
    for version in [older, latest] {
        assert_eq!(holdings(&conn)?.get(&(version, 1)), Some(&2));
        assert_eq!(definition(&conn, version, 1)?, Some(2));
        assert!(!sealed(&conn, version, 1)?);
    }
    assert_eq!(catalog.without_latest_catalog(&[1, 2])?, [1]);

    conn.execute("UPDATE Generations SET catalog_gen = 2", [])?;
    ack(&conn, 1, 2)?;
    assert!(sealed(&conn, older, 1)?);
    assert!(sealed(&conn, latest, 1)?);
    assert_eq!(catalog.without_latest_catalog(&[1, 2])?, [] as [i64; 0]);

    conn.execute("UPDATE Generations SET catalog_gen = 3", [])?;
    let unfinished = catalog.create_version()?;
    assert_eq!(definition(&conn, unfinished, 1)?, None);
    ack(&conn, 1, 3)?;
    ack(&conn, 2, 3)?;
    assert!(sealed(&conn, older, 1)?);
    assert!(sealed(&conn, latest, 1)?);
    assert!(!sealed(&conn, latest, 2)?);
    assert_eq!(catalog.without_latest_catalog(&[1, 2])?, [] as [i64; 0]);
    Ok(())
}

#[test]
fn holding_gapped_history_does_not_expand_the_tree_per_version() -> Result<()> {
    fn steps(size: i64, empty_first: bool) -> Result<u64> {
        let (_temp, catalog) = setup()?;
        manifest(&catalog, "a", &[1])?;
        pack(&catalog, 1, &[1], &[(2, 2)])?;
        let conn = catalog.pool.get()?;
        conn.execute(
            "WITH RECURSIVE ids(id) AS (VALUES (1) UNION ALL SELECT id+2 FROM ids WHERE id < ?1)
             INSERT INTO Versions (version_id, scanned_at, completed_at, created_gen, needs_gen, system)
             SELECT id, id, id, 1, 1, 'linux' FROM ids",
            [size * 2 - 1],
        )?;
        conn.execute_batch("INSERT INTO Paths VALUES (1,x'2f');")?;
        conn.execute(
            "WITH RECURSIVE ids(id) AS (VALUES (1) UNION ALL SELECT id+1 FROM ids WHERE id < ?1)
             INSERT INTO Entries (path_id, name, kind, first_version, content_id, size, mode,
                                  uid, gid, mtime_sec, mtime_nsec)
             SELECT 1, CAST(id AS BLOB), 'file', CASE WHEN ?2 THEN 2 * id + 1 ELSE 1 END,
                    1, 1, 448, 0, 0, 0, 0 FROM ids",
            params![size, empty_first],
        )?;
        let tx = conn.unchecked_transaction()?;
        let count = vm_steps(&tx, || hold_checked(&tx, &[2]))?;
        tx.commit()?;
        let mut expected: BTreeMap<_, _> = (0..size).map(|i| ((i * 2 + 1, 2), 2)).collect();
        if empty_first {
            expected.insert((1, 2), 1);
        }
        assert_eq!(holdings(&conn)?, expected);
        Ok(count)
    }

    for empty_first in [false, true] {
        let small = steps(128, empty_first)?;
        let large = steps(512, empty_first)?;
        assert!(large < 7 * small, "{small} to {large} VM steps");
    }
    Ok(())
}

#[test]
fn losing_a_pack_visits_each_entry_of_a_shared_attribute_set_once() -> Result<()> {
    fn steps(size: i64) -> Result<u64> {
        let (_temp, catalog) = setup()?;
        let conn = catalog.pool.get()?;
        conn.execute_batch(
            "INSERT INTO Versions (version_id, scanned_at, completed_at, created_gen, needs_gen, system)
             VALUES (1, 1, 1, 1, 1, 'linux');
             INSERT INTO HeldVersions (version_id, dest_id, seal_gen) VALUES (1, 1, 1), (1, 2, 1);
             INSERT INTO Paths VALUES (1, x'2f');
             INSERT INTO AttributeSets VALUES (1, zeroblob(32), x'01');
             INSERT INTO Keys (key_id, ident, kind) VALUES (1, zeroblob(16), 'pack');",
        )?;
        conn.execute(
            "WITH RECURSIVE ids(id) AS (VALUES (1) UNION ALL SELECT id + 1 FROM ids WHERE id < ?1)
             INSERT INTO Chunks SELECT id, randomblob(32), 65537 FROM ids",
            [size],
        )?;
        conn.execute_batch(
            "INSERT INTO Contents (content_id, form, chunk_id, size, chunks, profile)
             SELECT chunk_id, 1, chunk_id, size, 1, 1 FROM Chunks;
             INSERT INTO AttributeContents SELECT 1, content_id - 1, content_id FROM Contents;
             INSERT INTO Entries (path_id, name, kind, first_version, mode, uid, gid,
                                  mtime_sec, mtime_nsec, attrs_id, attrs_state)
             SELECT 1, CAST(content_id AS BLOB), 'dir', 1, 448, 0, 0, 0, 0, 1, 1 FROM Contents;
             INSERT INTO Encodings SELECT chunk_id, chunk_id, 1, chunk_id, 0, 65571, zeroblob(32)
             FROM Chunks;
             INSERT INTO Packs (pack_id, hash, len, body_len)
             SELECT 1, zeroblob(32), 16 + sum(enc_len), 16 + sum(enc_len) FROM Encodings;
             INSERT INTO PackEntries SELECT 1, 16 + (enc_id - 1) * enc_len, enc_id FROM Encodings;",
        )?;
        let tx = conn.unchecked_transaction()?;
        let count = vm_steps(&tx, || lose_pack_holding(&tx, 1, 1))?;
        assert_eq!(holdings(&tx)?, BTreeMap::from([((1, 2), 1)]));
        Ok(count)
    }

    let small = steps(128)?;
    let large = steps(512)?;
    assert!(large < 6 * small, "{small} to {large} VM steps");
    Ok(())
}
