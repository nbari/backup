use super::*;
use rand::{RngExt, SeedableRng, rngs::StdRng};

#[test]
fn retention_matches_the_kept_history_and_coverage_for_random_catalogs() -> Result<()> {
    for seed in [
        0, 1, 2, 3, 5, 8, 13, 21, 34, 55, 89, 144, 233, 377, 610, 987,
    ] {
        compare_history(seed).with_context(|| format!("retention seed {seed}"))?;
    }
    Ok(())
}

fn compare_history(seed: u64) -> Result<()> {
    let mut rng = StdRng::seed_from_u64(seed);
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
    let db = catalog.pool.get()?;
    let latest = rng.random_range(3..=10);
    let cutoff = rng.random_range(2..=9);
    let versions = populate_history(&db, &mut rng, latest)?;
    for id in [1, 2] {
        credit(&catalog, id, 10)?;
    }
    populate_packs(&db, &mut rng)?;
    catalog.check()?;

    let mut kept = Vec::new();
    let mut expired = Vec::new();
    for (v, completed) in versions {
        if v == latest || completed >= cutoff {
            kept.push((
                v,
                catalog.restore_entries(v)?,
                catalog.other_entries(v)?,
                catalog.unread_roots(v)?,
                catalog.view_entries(v, None)?,
            ));
        } else {
            expired.push(v);
        }
    }
    let scratch = NamedTempFile::new_in(dir.path())?;
    catalog
        .mark_retention(scratch.path(), |_, time, _| Ok(time >= cutoff))?
        .check_witnesses(|_, _, _| Ok(true))?
        .commit()?;

    for (v, files, other, unread, view) in kept {
        assert!(catalog.is_completed_version(v)?, "version {v}");
        assert_eq!(catalog.restore_entries(v)?, files, "version {v}");
        assert_eq!(catalog.other_entries(v)?, other, "version {v}");
        assert_eq!(catalog.unread_roots(v)?, unread, "version {v}");
        assert_eq!(catalog.view_entries(v, None)?, view, "version {v}");
    }
    for v in expired {
        assert!(!catalog.is_completed_version(v)?, "version {v}");
        assert!(catalog.restore_entries(v)?.is_empty(), "version {v}");
        assert!(catalog.other_entries(v)?.is_empty(), "version {v}");
        assert!(catalog.unread_roots(v)?.is_empty(), "version {v}");
        assert!(catalog.view_entries(v, None)?.is_empty(), "version {v}");
    }
    check_coverage(&db)?;
    catalog.check()
}

fn populate_history(db: &Connection, rng: &mut StdRng, latest: i64) -> Result<Vec<(i64, i64)>> {
    db.execute_batch(
        "
         INSERT INTO Destinations (dest_id, kind, target, ident, floor_gen, floor_head) VALUES
             (1, 'filesystem', '/one', randomblob(16), 10, zeroblob(32)),
             (2, 'filesystem', '/two', randomblob(16), 10, zeroblob(32));
         
         INSERT INTO Paths VALUES (1, x'2f61'), (2, x'2f62ff'), (3, x'2f63');
         INSERT INTO LinkGroups VALUES (1, 1);
         INSERT INTO Contents (content_id, form, size, chunks, profile) VALUES (1, 0, 0, 0, 1);
         INSERT INTO Contents (content_id, form, hash, size, chunks, profile)
         SELECT value, 2, randomblob(32), 2, 2, 1 FROM json_each('[2,3,4,5,6]');",
    )?;
    let mut completed = Vec::new();
    for version in 1..=latest + 1 {
        let time = (version == latest || (version < latest && rng.random_bool(0.8)))
            .then(|| rng.random_range(1_i64..=10));
        let needs = rng.random_range(1..=10);
        db.execute(
            "INSERT INTO Versions (version_id, scanned_at, completed_at, created_gen, needs_gen, system) VALUES (?1, ?2, ?2, ?3, ?3, 'linux')",
            params![version, time, needs],
        )?;
        if let Some(time) = time {
            completed.push((version, time));
            db.execute(
                "INSERT INTO UnreadRoots (version_id, path, subtree, reason_code, detail) VALUES (?1, x'2f62ff', ?2, 0, 'unread')",
                params![version, rng.random_bool(0.5)],
            )?;
            db.execute(
                "INSERT INTO MountPoints VALUES (?1, x'2f62ff', 1, ?1, NULL)",
                [version],
            )?;
            for dest in [1, 2] {
                if rng.random_bool(0.5) {
                    db.execute(
                        "INSERT INTO HeldVersions (version_id, dest_id, seal_gen)
                                VALUES (?1, ?2, 10)",
                        params![version, dest],
                    )?;
                }
            }
        }
    }
    for path in 1..=3 {
        for name in [b"a".as_slice(), b"b", b"\xff"] {
            random_intervals(db, rng, latest, path, name)?;
        }
    }
    // A pair of hard links lives through the pruned gaps.
    db.execute(
        "INSERT INTO Entries (path_id, name, kind, content_id, first_version, mode, uid, gid,
                              mtime_sec, mtime_nsec, state, link_group, size)
         SELECT 2, CAST(value AS BLOB), 'file', 1, 1, 420, 1, 1, 0, 0, 0, 1, 0
         FROM json_each('[\"left\",\"right\"]')",
        [],
    )?;
    Ok(completed)
}

fn random_intervals(
    db: &Connection,
    rng: &mut StdRng,
    latest: i64,
    path: i64,
    name: &[u8],
) -> Result<()> {
    let mut start = rng.random_range(1..=latest);
    while start <= latest {
        let end = rng.random_range(start..=latest);
        let last = (end < latest || rng.random_bool(0.5)).then_some(end);
        let content = rng.random_bool(0.75).then(|| rng.random_range(1..=6));
        let kind = if content.is_some() { "file" } else { "dir" };
        db.execute(
            "INSERT INTO Entries (path_id, name, kind, content_id, first_version,
                                  mode, uid, gid, mtime_sec, mtime_nsec, state, size)
             VALUES (?1, ?2, ?3, ?4, ?5, 420, 1, 1, ?5, 0, 0,
                     (SELECT size FROM Contents WHERE content_id = ?4))",
            params![path, name, kind, content, start],
        )?;
        if let Some(last) = last {
            db.execute(
                "INSERT INTO Ends VALUES (?1, ?2)",
                params![db.last_insert_rowid(), last],
            )?;
        }
        start = end + rng.random_range(1..=3);
    }
    Ok(())
}

fn populate_packs(db: &Connection, rng: &mut StdRng) -> Result<()> {
    db.execute_batch(
        "INSERT INTO Chunks SELECT value, randomblob(32), 1 FROM json_each('[1,2,3,4,5,6,7,8]');
         INSERT INTO SessionIdents VALUES(zeroblob(16)); INSERT INTO Sessions VALUES(1,zeroblob(16),1,1,1); INSERT INTO Keys (key_id, ident, session_id)
         SELECT value, randomblob(16), 1 FROM json_each('[1,2,3]');
         INSERT INTO SessionWraps SELECT 1,recipient_id,zeroblob(1120),zeroblob(48) FROM Recipients;",
    )?;
    for content in 2..=6 {
        let size = rng.random_range(2..=3);
        db.execute(
            "UPDATE Contents SET size = ?2, chunks = ?2 WHERE content_id = ?1",
            params![content, size],
        )?;
        db.execute(
            "UPDATE Entries SET size = ?2 WHERE content_id = ?1",
            params![content, size],
        )?;
        for seq in 0..size {
            db.execute(
                "INSERT INTO ContentChunks VALUES (?1, ?2, ?3, ?2)",
                params![content, seq, rng.random_range(1..=7)],
            )?;
        }
    }

    let mut encodings = Vec::new();
    let mut packs = 0;
    for chunk in 1..=8 {
        for seq in 0..rng.random_range(1..=2) {
            let key = rng.random_range(1..=3);
            let enc = chunk * 2 + seq;
            db.execute(
                "INSERT INTO Encodings VALUES (?1, ?2, ?3, ?1, 0, 17, randomblob(32))",
                params![enc, chunk, key],
            )?;
            // Each chunk starts with one copy at both markers. Other packs
            // give the markers different generation minima and shared maps.
            if seq == 0 {
                packs += 1;
                add_pack(db, rng, packs, &[enc], true)?;
            }
            encodings.push(enc);
        }
    }
    for _ in 0..8 {
        use rand::seq::IndexedRandom;
        let count = rng.random_range(1..=3);
        let selected = encodings.sample(rng, count).copied().collect::<Vec<_>>();
        packs += 1;
        add_pack(db, rng, packs, &selected, false)?;
    }
    Ok(())
}

fn add_pack(
    db: &Connection,
    rng: &mut StdRng,
    pack: i64,
    encodings: &[i64],
    both: bool,
) -> Result<()> {
    db.execute(
        "INSERT INTO Packs (pack_id, hash, len, body_len) VALUES (?1, randomblob(32), ?3, ?2)",
        params![
            pack,
            16 + 17 * i64::try_from(encodings.len())?,
            i64::try_from(crate::format1::padding::padme(
                16 + 17 * u64::try_from(encodings.len())?
            )?)?
        ],
    )?;
    for (seq, enc) in encodings.iter().enumerate() {
        db.execute(
            "INSERT INTO PackEntries VALUES (?1, ?2, ?3)",
            params![pack, 16 + 17 * i64::try_from(seq)?, enc],
        )?;
    }
    for dest in [1, 2] {
        if both || rng.random_bool(0.65) {
            db.execute(
                "INSERT INTO PackCopies (pack_id, dest_id, state, recorded_gen)
                 VALUES (?1, ?2, 'uploaded', ?3)",
                params![pack, dest, rng.random_range(1..=10)],
            )?;
        }
    }
    Ok(())
}

fn check_coverage(db: &Connection) -> Result<()> {
    // Compute reachability directly across all version intervals and maps.
    let invalid = integers(
        db,
        "
        WITH Active AS (
            SELECT v.version_id, e.entry_id, e.content_id
            FROM Versions AS v JOIN Entries AS e ON e.first_version <= v.version_id
            LEFT JOIN Ends AS x USING (entry_id)
            WHERE v.completed_at IS NOT NULL
              AND (x.last_version IS NULL OR x.last_version >= v.version_id)
        ), Live AS (
            SELECT DISTINCT a.version_id, cc.chunk_id
            FROM Active AS a JOIN ContentChunks AS cc USING (content_id)
        ), Supply AS (
            SELECT e.chunk_id, pc.dest_id, min(pc.recorded_gen) AS gen
            FROM Encodings AS e JOIN PackEntries AS pe USING (enc_id)
            JOIN PackCopies AS pc USING (pack_id) JOIN Keys AS k USING (key_id)
            WHERE pc.state IN ('uploaded', 'verified')
            GROUP BY e.chunk_id, pc.dest_id
        )
        SELECT 1 FROM Entries AS e WHERE e.entry_id NOT IN (SELECT entry_id FROM Active)
        UNION ALL
        SELECT 2 FROM PackCopies AS pc WHERE
            (pc.state = 'retiring') = EXISTS (
                SELECT 1 FROM PackEntries AS pe JOIN Encodings AS e USING (enc_id)
                JOIN Live USING (chunk_id) WHERE pe.pack_id = pc.pack_id
            )
        UNION ALL
        SELECT 3 FROM Live CROSS JOIN Destinations AS d
        LEFT JOIN Supply ON Supply.chunk_id = Live.chunk_id AND Supply.dest_id = d.dest_id
        WHERE Supply.gen IS NULL
        UNION ALL
        SELECT 4 FROM HeldVersions JOIN PrunedVersions USING (version_id)
        UNION ALL
        SELECT 5 FROM Versions AS v CROSS JOIN Destinations AS d
        LEFT JOIN HeldVersions AS h ON h.version_id = v.version_id AND h.dest_id = d.dest_id
        WHERE v.completed_at IS NOT NULL AND (
            h.seal_gen IS NULL OR h.seal_gen < v.needs_gen OR h.seal_gen < (
                SELECT max(Supply.gen) FROM Live JOIN Supply USING (chunk_id)
                WHERE Live.version_id = v.version_id AND Supply.dest_id = d.dest_id
            ) OR h.seal_gen < (
                SELECT max(pc.retired_gen) FROM PackCopies AS pc WHERE pc.dest_id = d.dest_id
            )
        )
        UNION ALL
        SELECT 6 FROM DestinationAttempts WHERE prune_barrier_gen != 11
          AND (EXISTS (SELECT 1 FROM PrunedVersions)
               OR EXISTS (SELECT 1 FROM PackCopies WHERE state = 'retiring'));
    ",
    )?;
    assert!(invalid.is_empty(), "failed coverage checks {invalid:?}");
    Ok(())
}
