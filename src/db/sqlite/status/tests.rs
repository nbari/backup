use super::*;
use crate::db::sqlite::{
    OWED_GENERATION, VERSION_SEALS, assert_indexed_queries, owed_destinations,
    tests::{catalog_with, credit, raise_generation, scan_storing},
};
use anyhow::Context;
use std::collections::{BTreeMap, BTreeSet};

#[test]
fn configured_limits_count_distinct_catalog_pieces_at_each_destination() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let catalog = SqliteCatalog::initialize(&dir.path().join("catalog.db"))?;
    let conn = catalog.pool.get()?;
    conn.execute_batch(
        "INSERT INTO Destinations (kind, target, ident, size_limit)
         VALUES ('s3', 's3://archive/first', randomblob(16), 1048576),
                ('s3', 's3://archive/second', randomblob(16), 1048576);
         INSERT INTO CatalogObjects VALUES
           (1, 'piece', zeroblob(32), 400000, 1, 2),
           (1, 'piece', zeroblob(32), 400000, 4, 4),
           (1, 'piece', randomblob(32), 700000, 4, 4),
           (2, 'piece', zeroblob(32), 400000, 1, 1),
           (2, 'piece', zeroblob(32), 400000, 3, 3),
           (2, 'piece', zeroblob(32), 400000, 5, 5);",
    )?;
    let marker = MARKER_LEN as u64;
    let used = catalog.known_s3_bytes(1, true)?;
    assert_eq!(used, marker + 1_100_000);
    assert_eq!(catalog.known_s3_bytes(2, true)?, marker + 400_000);
    let (_, warnings) = crate::engine::capacity::configured_limits(catalog.saved_limits());
    assert_eq!(warnings.len(), 1, "{warnings:?}");
    assert!(
        warnings
            .first()
            .is_some_and(|warning| warning.contains("/first"))
    );
    let capacity = crate::engine::capacity::Capacity::s3(Some(used), None, Some(1_048_576));
    let warning = capacity
        .warning(
            "catalog",
            "s3://archive/first",
            crate::storage::DestinationKind::S3,
        )
        .context("Pieces alone should put this destination over its limit")?;
    assert!(
        warning.contains("catalog pieces once per object"),
        "{warning}"
    );
    assert!(
        include_str!("../../../../docs/monitoring.md").contains("catalog pieces once per object")
    );
    Ok(())
}

#[test]
fn coverage_expands_shared_attributes_once() -> Result<()> {
    use rusqlite::StatementStatus::VmStep;

    fn steps(size: i64) -> Result<i32> {
        let dir = tempfile::tempdir()?;
        let catalog = SqliteCatalog::initialize(&dir.path().join("t.db"))?;
        let conn = catalog.pool.get()?;
        conn.execute_batch(
            "INSERT INTO Destinations (dest_id, kind, target, ident)
             VALUES (1, 'filesystem', '/one', randomblob(16));
             INSERT INTO Paths (path) VALUES (x'2f');",
        )?;
        conn.execute(
            "WITH RECURSIVE ids(n) AS (VALUES(1) UNION ALL SELECT n + 1 FROM ids WHERE n < ?1)
             INSERT INTO Chunks (chunk_id, hash, size) SELECT n, randomblob(32), 512 FROM ids",
            [size],
        )?;
        conn.execute(
            "INSERT INTO Contents (form, hash, size, chunks, profile)
             VALUES (2, zeroblob(32), ?1 * 512, ?1, 1)",
            [size],
        )?;
        conn.execute_batch(
            "INSERT INTO ContentChunks SELECT 1, chunk_id - 1, chunk_id, (chunk_id - 1) * 512 FROM Chunks;
             INSERT INTO AttributeSets (set_id, hash, data)
             SELECT chunk_id, randomblob(32), x'00' FROM Chunks;
             INSERT INTO AttributeContents SELECT set_id, 0, 1 FROM AttributeSets;",
        )?;
        conn.execute(
            "INSERT INTO Versions (version_id, scanned_at, completed_at, created_gen, needs_gen, system)
             SELECT chunk_id, 1, 1, 1, 1, 'linux' FROM Chunks",
            [],
        )?;
        conn.execute(
            "INSERT INTO Entries (path_id, name, kind, first_version, mode, uid, gid,
                                  mtime_sec, mtime_nsec, attrs_id, attrs_state, is_active)
             SELECT 1, x'66', 'dir', chunk_id, 448, 1, 1, chunk_id, 0, chunk_id, 1, chunk_id = ?1
             FROM Chunks ORDER BY chunk_id",
            [size],
        )?;
        conn.execute(
            "INSERT INTO Ends SELECT entry_id, first_version FROM Entries WHERE is_active = 0",
            [],
        )?;
        let mut query = conn.prepare(COVERAGE)?;
        let counts: (i64, i64, i64, i64) = query.query_one([1], |row| {
            Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
        })?;
        assert_eq!(counts, (size, size * 512, 0, 0));
        conn.execute(
            "UPDATE Entries SET attrs_id = NULL, attrs_state = 0 WHERE is_active = 1",
            [],
        )?;
        query.reset_status(VmStep);
        let counts: (i64, i64, i64, i64) = query.query_one([1], |row| {
            Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
        })?;
        assert_eq!(counts, (0, 0, 0, 0));
        Ok(query.get_status(VmStep))
    }

    let (small, large) = (steps(256)?, steps(1024)?);
    assert!(
        large <= 5 * small,
        "coverage grew from {small} to {large} instructions"
    );
    Ok(())
}

#[test]
fn editing_old_versions_keeps_growth_and_advances_the_seal_requirement() -> Result<()> {
    use crate::{
        db::sqlite::history::{VersionEdit, edit_versions},
        engine::capacity::{Capacity, Pressure},
        storage::space::DiskSpace,
    };

    let (_dir, catalog, dest, _) = catalog_with(&["/mnt/a", "/mnt/b"])?;
    // Generation 3 is the newest allocated: an edit seals at the next one.
    raise_generation(&catalog, 3)?;
    let db = catalog.pool.get()?;
    db.execute_batch(
        "INSERT INTO Versions (version_id, scanned_at, completed_at, created_gen, needs_gen, system)
         VALUES (1, 1, 1, 1, 1, 'linux'), (2, 2, 2, 2, 2, 'linux'), (3, 3, 3, 3, 3, 'linux');
         INSERT INTO Packs (pack_id, hash, len, body_len)
         VALUES (1, randomblob(32), 10000, 10000), (2, randomblob(32), 2000, 2000),
                (3, randomblob(32), 600, 600);",
    )?;
    db.execute(
        "INSERT INTO PackCopies (pack_id, dest_id, state, recorded_gen, uploaded_at)
         SELECT pack_id, ?1, 'verified', pack_id, pack_id FROM Packs",
        [dest],
    )?;
    db.execute(
        "INSERT INTO HeldVersions (version_id, dest_id, seal_gen)
         VALUES (1, ?1, 1), (2, ?1, 2), (3, ?1, 3)",
        [dest],
    )?;
    let capacity = || -> Result<Capacity> {
        let disk = DiskSpace {
            device: 1,
            total: 100_000,
            used: 85_000,
            available: 15_000,
        };
        Ok(Capacity::disk(Some(disk), recent_growth(&db, dest)?, None))
    };
    let before = capacity()?;
    assert_eq!(before.pressure, Pressure::Low);
    assert_eq!(before.growth_bytes, Some(2000));
    for edit in [
        VersionEdit::Pin(1, true),
        VersionEdit::Label(2, "second".to_owned()),
        VersionEdit::Pin(1, false),
    ] {
        let tx = db.unchecked_transaction()?;
        edit_versions(&tx, &[edit])?;
        tx.commit()?;
        assert_eq!(capacity()?, before);
    }
    let seals = db
        .prepare("SELECT seal_gen FROM HeldVersions ORDER BY version_id")?
        .query_map([], |row| row.get::<_, i64>(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    assert_eq!(seals, [4, 4, 3]);
    Ok(())
}

#[test]
fn growth_uses_recent_nonempty_generations_and_leaves_out_the_first_full_run() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let db = dir.path().join("t.db");
    drop(SqliteCatalog::initialize(&db)?);
    let conn = Connection::open(db)?;
    conn.execute_batch(
        "INSERT INTO Destinations (dest_id, kind, target, ident) VALUES
            (1, 'filesystem', '/a', randomblob(16)), (2, 'filesystem', '/b', randomblob(16));
         WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<15)
         INSERT INTO Versions (version_id, started_at, scanned_at, completed_at, created_gen, needs_gen, system)
         SELECT i, i, i, i, i, i, 'linux' FROM n;
         INSERT INTO PrunedVersions (version_id, created_gen) SELECT version_id, created_gen FROM Versions WHERE version_id = 1;
         DELETE FROM Versions WHERE version_id = 1;
         INSERT INTO Packs (pack_id, hash, len, body_len) VALUES
            (1, randomblob(32), 10000, 10000), (2, randomblob(32), 5000, 5000),
            (3, randomblob(32), 100, 100), (4, randomblob(32), 99, 99), (5, randomblob(32), 80, 80),
            (6, randomblob(32), 30000, 30000), (7, randomblob(32), 25000, 25000);
         INSERT INTO PackCopies (pack_id, dest_id, state, recorded_gen, uploaded_at) VALUES
            (1, 1, 'verified', 1, 1), (2, 1, 'verified', 2, 2),
            (3, 1, 'verified', 3, 3), (4, 1, 'verified', 3, 3),
            (5, 1, 'verified', 14, 14), (1, 2, 'verified', 4, 4),
            (6, 1, 'verified', 15, NULL), (7, 1, 'verified', 16, 16);",
    )?;
    assert_eq!(recent_growth(&conn, 1)?, Some(5000));
    assert_eq!(recent_growth(&conn, 2)?, None);
    conn.execute_batch(
        "UPDATE PackCopies SET state = 'deleted', retired_gen = 6 WHERE dest_id = 2;
         INSERT INTO PackCopies (pack_id, dest_id, state, recorded_gen, uploaded_at)
         VALUES (3, 2, 'verified', 7, 7);",
    )?;
    assert_eq!(recent_growth(&conn, 2)?, Some(100));

    // Eleven newer writing generations push generations 2 and 3 out.
    // Dropping one write brings the combined total of generation 3 back.
    for generation in 4_i64..=12 {
        let pack = generation + 10;
        conn.execute(
            "INSERT INTO Packs (pack_id, hash, len, body_len) VALUES (?1, randomblob(32), 40, 40)",
            [pack],
        )?;
        conn.execute(
            "INSERT INTO PackCopies (pack_id, dest_id, state, recorded_gen, uploaded_at)
             VALUES (?1, 1, 'verified', ?2, ?2)",
            rusqlite::params![pack, generation],
        )?;
    }
    assert_eq!(recent_growth(&conn, 1)?, Some(80));
    conn.execute("DELETE FROM PackCopies WHERE recorded_gen = 12", [])?;
    assert_eq!(recent_growth(&conn, 1)?, Some(199));
    Ok(())
}

/// What a statement may go through whole: on the path of a destination that
/// holds the latest version, `Destinations` and `Versions` (one row per
/// destination or run) and the one row of `Generations`.
const HELD_PATH: &[&str] = &["d", "Destinations", "Versions", "Generations"];

/// Every statement status runs, with whether it is on the path of a
/// destination that holds the latest version, and the tables it may go
/// through whole.
fn statements() -> Vec<(&'static str, String, bool, &'static [&'static str])> {
    vec![
        (
            "version counts",
            VERSION_COUNTS.to_owned(),
            true,
            &["Versions", "sqlite_sequence"],
        ),
        ("latest version", LATEST.to_owned(), true, HELD_PATH),
        ("version seals", VERSION_SEALS.to_owned(), true, HELD_PATH),
        (
            "owed generation",
            OWED_GENERATION.to_owned(),
            true,
            HELD_PATH,
        ),
        (
            "owed destinations",
            owed_destinations(),
            true,
            // `r`: one row per person who is being removed.
            &["d", "Destinations", "Versions", "Generations", "r"],
        ),
        ("destinations", destinations_sql(), true, HELD_PATH),
        ("latest sealed", LATEST_SEALED.to_owned(), true, HELD_PATH),
        (
            "published floors",
            PUBLISHED_FLOORS.to_owned(),
            true,
            HELD_PATH,
        ),
        ("published head", PUBLISHED_HEAD.to_owned(), true, HELD_PATH),
        ("pack copies", COPIES.to_owned(), true, HELD_PATH),
        ("pack writes", WRITES.to_owned(), true, HELD_PATH),
        ("deletes", DELETES.to_owned(), true, HELD_PATH),
        ("refusals", REFUSALS.to_owned(), true, HELD_PATH),
        // What `verify` asks of a destination behind the latest version.
        ("since recovery", SINCE_RECOVERY.to_owned(), true, HELD_PATH),
    ]
}

/// Apart from combining and ordering the losses, no statement sorts,
/// builds a temporary table or an index of its own, and
/// on the path where every destination holds the latest version none goes
/// through `Entries`, `ContentChunks` or `PackEntries`: what is scanned
/// there is `Destinations` and `Versions`, one row per destination or run,
/// and the one row of `Generations`.
/// The chunk count for a lagging destination is tested separately.
#[test]
fn status_statements_are_indexed() -> Result<()> {
    let (_dir, catalog, _, _) = catalog_with(&["/mnt/a", "/mnt/b"])?;
    let conn = catalog.pool.get()?;
    // The loss list sorts and combines matches. Only the loss rows and the
    // matches themselves may be scanned, never the whole file history.
    let mut plan = conn.prepare(&format!("EXPLAIN QUERY PLAN {GIVEN_UP}"))?;
    let mut rows = plan.raw_query();
    while let Some(row) = rows.next()? {
        let detail: String = row.get(3)?;
        if let Some(scan) = detail.strip_prefix("SCAN ") {
            assert!(
                matches!(scan.split_whitespace().next(), Some("l" | "c")),
                "{detail}"
            );
        }
        assert!(!detail.contains("AUTOMATIC"), "{detail}");
    }
    let statements = statements();
    assert_indexed_queries(
        &conn,
        statements
            .iter()
            .map(|(name, sql, _, _)| (*name, sql.as_str())),
    )?;
    for (name, sql, held_path, allowed) in &statements {
        let mut plan = conn.prepare(&format!("EXPLAIN QUERY PLAN {sql}"))?;
        let mut rows = plan.raw_query();
        while let Some(row) = rows.next()? {
            let detail: String = row.get(3)?;
            if let Some(scanned) = detail.strip_prefix("SCAN ") {
                let table = scanned.split_whitespace().next().unwrap_or_default();
                assert!(
                    allowed.contains(&table) || table == "CONSTANT",
                    "{name} scans {detail}"
                );
            }
        }
        if *held_path {
            for table in ["Entries", "ContentChunks", "PackEntries"] {
                assert!(!sql.contains(table), "{name} reads {table}");
            }
        }
    }
    Ok(())
}

fn pack_id_of(conn: &Connection, chunk_bytes: &str) -> Result<i64> {
    Ok(conn.query_row(
        "SELECT pe.pack_id FROM PackEntries AS pe JOIN Encodings AS enc USING (enc_id)
         JOIN Chunks AS c USING (chunk_id) WHERE c.size = ?1 ORDER BY pe.pack_id LIMIT 1",
        [i64::try_from(chunk_bytes.len())?],
        |row| row.get(0),
    )?)
}

/// What `version` has at `dest`, counted here the plain way and not by the
/// rule status uses: every chunk of every name the version has (the names of
/// a version, as `show` and `restore` take them), put in a set, and looked
/// up among the copies that count (uploaded or verified: a retiring copy is
/// on its way out and a deleted one is gone).
fn counted(conn: &Connection, dest: i64, version: i64) -> Result<Coverage> {
    let chunks: BTreeMap<i64, i64> = conn
        .prepare(
            "SELECT cc.chunk_id, c.size FROM Entries AS e
             JOIN ContentMap AS cc ON cc.content_id = e.content_id
             JOIN Chunks AS c ON c.chunk_id = cc.chunk_id
             LEFT JOIN Ends AS x USING (entry_id)
             WHERE e.kind = 'file' AND e.first_version <= ?1
               AND (x.last_version IS NULL OR x.last_version >= ?1)",
        )?
        .query_map([version], |row| Ok((row.get(0)?, row.get(1)?)))?
        .collect::<rusqlite::Result<_>>()?;
    let stored: BTreeSet<i64> = conn
        .prepare(
            "SELECT enc.chunk_id FROM Encodings AS enc
             JOIN PackEntries AS pe ON pe.enc_id = enc.enc_id
             JOIN PackCopies AS pc ON pc.pack_id = pe.pack_id
             WHERE pc.dest_id = ?1 AND pc.state IN ('uploaded', 'verified')",
        )?
        .query_map([dest], |row| row.get(0))?
        .collect::<rusqlite::Result<_>>()?;
    let mut coverage = Coverage::default();
    for (chunk, size) in chunks {
        let size = u64::try_from(size)?;
        if stored.contains(&chunk) {
            coverage.held_chunks += 1;
            coverage.held_bytes += size;
        } else {
            coverage.owed_chunks += 1;
            coverage.owed_bytes += size;
        }
    }
    Ok(coverage)
}

/// The second destination misses a chunk of the latest version: its chunks
/// are counted (a chunk two files share once) and match a count made apart;
/// the first holds it and is not counted.
#[test]
fn a_destination_behind_is_counted_and_one_that_holds_is_not() -> Result<()> {
    let (_dir, catalog, a, b) = catalog_with(&["/mnt/a", "/mnt/b"])?;
    let first = scan_storing(
        &catalog,
        &[(b"/src/one", "alpha")],
        &[("alpha", a), ("alpha", b)],
    )?;
    let second = scan_storing(
        &catalog,
        &[
            (b"/src/one", "alpha"),
            (b"/src/same", "alpha"),
            (b"/src/two", "bravo bravo"),
        ],
        &[("bravo bravo", a)],
    )?;

    let status = catalog.status()?;
    assert_eq!(status.completed, 2);
    assert_eq!(status.pruned, 0);
    assert_eq!(status.latest.map(|latest| latest.version), Some(second));
    let [at_a, at_b] = status.destinations.as_slice() else {
        return Err(anyhow!("expected two destinations"));
    };
    assert_eq!((at_a.dest_id, at_a.label()), (a, "/mnt/a".to_owned()));
    assert!(at_a.enrolled && at_a.holds_latest);
    assert_eq!(at_a.latest_held, Some(second));
    assert_eq!(at_a.coverage, None);

    assert!(!at_b.holds_latest && !at_b.sealed_latest);
    assert_eq!(at_b.latest_held, Some(first));
    let conn = catalog.pool.get()?;
    let expected = counted(&conn, b, second)?;
    assert_eq!(at_b.coverage, Some(expected));
    assert_eq!(
        expected,
        Coverage {
            owed_chunks: 1,
            owed_bytes: 11,
            held_chunks: 1,
            held_bytes: 5,
        }
    );
    let pack_len = |pack: i64| -> Result<u64> {
        Ok(u64::try_from(conn.query_row(
            "SELECT len FROM Packs WHERE pack_id = ?1",
            [pack],
            |row| row.get::<_, i64>(0),
        )?)?)
    };
    let alpha = pack_id_of(&conn, "alpha")?;
    let bravo = pack_id_of(&conn, "bravo bravo")?;
    assert_eq!(
        at_a.packs,
        Tally {
            count: 2,
            bytes: pack_len(alpha)? + pack_len(bravo)?,
        }
    );
    assert_eq!(
        at_b.packs,
        Tally {
            count: 1,
            bytes: pack_len(alpha)?,
        }
    );
    Ok(())
}

/// A chunk whose only copy at a destination is one prune retires, or one it
/// deleted, is owed there: neither is a counted copy (`PackCopies`: only
/// uploaded and verified copies hold a chunk). A name the latest version
/// ended is not counted, though no copy of its chunk is there.
#[test]
fn retiring_and_deleted_copies_hold_nothing() -> Result<()> {
    let (_dir, catalog, a, b) = catalog_with(&["/mnt/a", "/mnt/b"])?;
    scan_storing(
        &catalog,
        &[(b"/src/one", "alpha"), (b"/src/gone", "delta delta delta")],
        &[("alpha", a), ("alpha", b), ("delta delta delta", a)],
    )?;
    let second = scan_storing(
        &catalog,
        &[
            (b"/src/one", "alpha"),
            (b"/src/two", "bravo bravo"),
            (b"/src/three", "charlie charlie charlie"),
        ],
        &[("bravo bravo", a), ("charlie charlie charlie", a)],
    )?;
    let conn = catalog.pool.get()?;
    let alpha = pack_id_of(&conn, "alpha")?;
    let bravo = pack_id_of(&conn, "bravo bravo")?;
    let charlie = pack_id_of(&conn, "charlie charlie charlie")?;
    conn.execute(
        "INSERT INTO PackCopies (pack_id, dest_id, state, recorded_gen, retired_gen)
         VALUES (?1, ?3, 'retiring', 1, 1), (?2, ?3, 'deleted', 1, 1)",
        params![bravo, charlie, b],
    )?;
    let len = |pack: i64| -> Result<u64> {
        Ok(u64::try_from(conn.query_row(
            "SELECT len FROM Packs WHERE pack_id = ?1",
            [pack],
            |row| row.get::<_, i64>(0),
        )?)?)
    };

    let status = catalog.status()?;
    let at_b = status
        .destinations
        .iter()
        .find(|d| d.dest_id == b)
        .context("destination b")?;
    // Delta of the first version is at the first destination alone.
    assert!(!at_b.holds_latest);
    assert_eq!(at_b.latest_held, None);
    // Owed: bravo (retiring there) and charlie (deleted there), 11 + 23
    // bytes; held: alpha, 5 bytes; delta, ended, is not of the version.
    let expected = Coverage {
        owed_chunks: 2,
        owed_bytes: 34,
        held_chunks: 1,
        held_bytes: 5,
    };
    assert_eq!(at_b.coverage, Some(expected));
    assert_eq!(counted(&conn, b, second)?, expected);
    assert_eq!(
        (at_b.packs, at_b.retiring),
        (
            Tally {
                count: 1,
                bytes: len(alpha)?,
            },
            Tally {
                count: 1,
                bytes: len(bravo)?,
            }
        )
    );
    Ok(())
}

/// The seal of the latest version goes by the credit of each destination,
/// as `view` and `verify` have it; the latest sealed is the newest so.
#[test]
fn the_latest_sealed_version_follows_the_credit() -> Result<()> {
    let (_dir, catalog, a, b) = catalog_with(&["/mnt/a", "/mnt/b"])?;
    let version = scan_storing(
        &catalog,
        &[(b"/src/one", "alpha")],
        &[("alpha", a), ("alpha", b)],
    )?;
    credit(&catalog, a, 1000)?;
    let status = catalog.status()?;
    let seals: Vec<_> = status
        .destinations
        .iter()
        .map(|d| {
            (
                d.holds_latest,
                d.sealed_latest,
                d.latest_sealed.map(|sealed| sealed.version),
            )
        })
        .collect();
    assert_eq!(seals, [(true, true, Some(version)), (true, false, None)]);
    let expected: Vec<bool> = catalog
        .version_seals(version)?
        .iter()
        .map(|seal| seal.sealed)
        .collect();
    assert_eq!(expected, [true, false]);
    let [at_a, at_b] = status.destinations.as_slice() else {
        return Err(anyhow!("expected two destinations"));
    };
    assert_eq!(at_a.publication.credited_gen, Some(1000));
    assert!(!at_a.publication.owed && at_b.publication.owed);
    assert_eq!(at_a.publication.recovered_gen, None);
    Ok(())
}

/// A destination that cannot hold records is not counted: the second, behind
/// and counted while it is a disk, is not once it is detached with its marker
/// identity and holdings kept (as a recovery leaves the disk it moved from).
#[test]
fn a_detached_destination_is_not_counted() -> Result<()> {
    let (_dir, catalog, a, b) = catalog_with(&["/mnt/a", "/mnt/b"])?;
    scan_storing(&catalog, &[(b"/src/one", "alpha")], &[("alpha", a)])?;
    let at_b = |status: &CatalogStatus| -> Result<DestinationStatus> {
        status
            .destinations
            .iter()
            .find(|d| d.dest_id == b)
            .cloned()
            .context("destination b")
    };
    let behind = at_b(&catalog.status()?)?;
    assert!(!behind.holds_latest);
    assert!(behind.coverage.is_some());

    let conn = catalog.pool.get()?;
    let ident: Vec<u8> = conn.query_row(
        "SELECT ident FROM Destinations WHERE dest_id = ?1",
        [b],
        |row| row.get(0),
    )?;
    conn.execute(
        "UPDATE Destinations SET kind = 'detached', target = ?1 WHERE dest_id = ?2",
        params![
            DestinationKind::detached_target(ident.as_slice().try_into()?),
            b
        ],
    )?;
    let detached = at_b(&catalog.status()?)?;
    assert!(detached.enrolled && !detached.holds_latest);
    assert!(!detached.can_hold_records());
    assert_eq!(detached.coverage, None);
    Ok(())
}

/// Unconfirmed writes and conflicts are counted apart, with the length of
/// their packs; deletes count only active pending rows of the destination's
/// marker, and tell the reasons on record.
#[test]
fn writes_and_deletes_on_record_are_counted() -> Result<()> {
    let (_dir, catalog, a, b) = catalog_with(&["/mnt/a", "/mnt/b"])?;
    scan_storing(
        &catalog,
        &[
            (b"/src/one", "alpha"),
            (b"/src/two", "bravo bravo"),
            (b"/src/three", "charlie charlie charlie"),
        ],
        &[
            ("alpha", a),
            ("bravo bravo", a),
            ("charlie charlie charlie", a),
        ],
    )?;
    let conn = catalog.pool.get()?;
    let alpha = pack_id_of(&conn, "alpha")?;
    let bravo = pack_id_of(&conn, "bravo bravo")?;
    let charlie = pack_id_of(&conn, "charlie charlie charlie")?;
    conn.execute(
        "INSERT INTO WriteIntents (pack_id, dest_id, state, attempt) VALUES
         (?1, ?4, 'intended', 1), (?3, ?4, 'intended', 1), (?2, ?4, 'conflict', 1)",
        params![alpha, bravo, charlie, b],
    )?;
    let ident_of = |dest: i64| -> Result<Vec<u8>> {
        Ok(conn.query_row(
            "SELECT ident FROM Destinations WHERE dest_id = ?1",
            [dest],
            |row| row.get(0),
        )?)
    };
    for (n, (dest, state, active, reason)) in [
        (b, "pending", 1, None),
        (b, "pending", 1, Some("denied by the provider")),
        (b, "pending", 0, Some("superseded by a new attempt")),
        (b, "settled", 1, None),
        (a, "pending", 1, Some("not at this destination")),
    ]
    .into_iter()
    .enumerate()
    {
        let n = u8::try_from(n)?;
        conn.execute(
            "INSERT INTO DeleteIntents (ident, kind, name, receipt, hash, object_len, generation,
                                        attempt, barrier_gen, state, active, reason, delete_mode)
             VALUES (?1, 'pack', ?2, ?3, zeroblob(32), 10, 0, 1, 0, ?4, ?5, ?6, 'disk')",
            params![
                ident_of(dest)?,
                format!("pack-{n}"),
                [n; 16].as_slice(),
                state,
                active,
                reason
            ],
        )?;
    }
    let len = |pack: i64| -> Result<u64> {
        Ok(u64::try_from(conn.query_row(
            "SELECT len FROM Packs WHERE pack_id = ?1",
            [pack],
            |row| row.get::<_, i64>(0),
        )?)?)
    };

    let status = catalog.status()?;
    let at_b = status
        .destinations
        .iter()
        .find(|d| d.dest_id == b)
        .context("destination b")?;
    assert_eq!(
        at_b.unconfirmed_writes,
        Tally {
            count: 2,
            bytes: len(alpha)? + len(charlie)?,
        }
    );
    assert_eq!(
        at_b.conflicts,
        Tally {
            count: 1,
            bytes: len(bravo)?
        }
    );
    assert_eq!(
        at_b.deletes,
        Deletes {
            pending: 2,
            refused: 1,
            refusals: vec!["pack: denied by the provider".to_owned()],
            ..Default::default()
        }
    );
    Ok(())
}

#[test]
fn missing_attempt_state_leaves_the_unsealed_destination_visible() -> Result<()> {
    let (_dir, catalog, a, b) = catalog_with(&["/mnt/a", "/mnt/b"])?;
    scan_storing(&catalog, &[(b"/src/one", "alpha")], &[("alpha", a)])?;
    let conn = catalog.pool.get()?;
    conn.execute("DELETE FROM DestinationAttempts WHERE dest_id = ?1", [b])?;
    let status = catalog.status()?;
    let [at_a, at_b] = status.destinations.as_slice() else {
        anyhow::bail!("expected both configured destinations");
    };
    assert_eq!((at_a.dest_id, at_b.dest_id), (a, b));
    assert!(at_a.holds_latest);
    assert!(!at_b.sealed_latest);
    assert!(at_b.publication.owed && at_b.publication.fresh_required);
    assert!(at_b.publication.prune_barrier_pending);
    assert!(!catalog.prune_barrier_met(b)?);
    assert_eq!(
        catalog
            .destinations()?
            .iter()
            .map(|dest| dest.id)
            .collect::<Vec<_>>(),
        [a, b]
    );
    assert_eq!(
        at_b.coverage
            .context("missing coverage report")?
            .owed_chunks,
        1
    );
    Ok(())
}

/// A floor above the credit is a head a recovery adopted: the destination
/// is told as not published since the recovery, until a publication of
/// this catalog is acknowledged there.
#[test]
fn a_floor_above_the_credit_is_one_a_recovery_adopted() -> Result<()> {
    let (_dir, catalog, a, b) = catalog_with(&["/mnt/a", "/mnt/b"])?;
    scan_storing(
        &catalog,
        &[(b"/src/one", "alpha")],
        &[("alpha", a), ("alpha", b)],
    )?;
    credit(&catalog, a, 7)?;
    catalog.pool.get()?.execute(
        "UPDATE Destinations SET floor_gen = 9, floor_head = zeroblob(32) WHERE dest_id = ?1",
        [b],
    )?;
    let status = catalog.status()?;
    let [at_a, at_b] = status.destinations.as_slice() else {
        return Err(anyhow!("expected two destinations"));
    };
    assert_eq!(
        (
            at_a.publication.credited_gen,
            at_a.publication.recovered_gen
        ),
        (Some(7), None)
    );
    assert_eq!(
        (
            at_b.publication.credited_gen,
            at_b.publication.recovered_gen
        ),
        (None, Some(9))
    );
    assert_eq!(catalog.unpublished_since_recovery(a)?, None);
    assert_eq!(catalog.unpublished_since_recovery(b)?, Some(9));
    credit(&catalog, b, 10)?;
    assert_eq!(catalog.unpublished_since_recovery(b)?, None);
    Ok(())
}

/// The names a chunk given up reaches are listed for every kept version
/// that has them, through the content or a large attribute value, and only
/// those; without a `LostChunks` row nothing is listed.
#[test]
fn given_up_names_follow_their_versions() -> Result<()> {
    let (_dir, catalog, a, _) = catalog_with(&["/mnt/a", "/mnt/b"])?;
    let first = scan_storing(
        &catalog,
        &[(b"/src/one", "alpha"), (b"/src/two", "bravo bravo")],
        &[("alpha", a), ("bravo bravo", a)],
    )?;
    let second = scan_storing(&catalog, &[(b"/src/one", "alpha")], &[])?;
    assert_eq!(catalog.given_up()?, Vec::new());
    assert!(catalog.status()?.given_up.is_empty());

    let conn = catalog.pool.get()?;
    conn.execute(
        "INSERT INTO LostChunks (chunk_id, accepted_at, shown_version)
         SELECT chunk_id, 1,1 FROM Chunks WHERE size = 5",
        [],
    )?;
    let given_up = catalog.given_up()?;
    let versions: Vec<i64> = given_up.iter().map(|(version, _)| *version).collect();
    assert_eq!(versions, [first, second]);
    for (_, paths) in &given_up {
        assert_eq!(paths.as_slice(), [PathBuf::from("/src/one")]);
    }
    assert_eq!(
        catalog.status()?.given_up.as_slice(),
        [PathBuf::from("/src/one")]
    );

    // A chunk only an ended name used is listed with that version alone.
    conn.execute("DELETE FROM LostChunks", [])?;
    conn.execute(
        "INSERT INTO LostChunks (chunk_id, accepted_at, shown_version)
         SELECT chunk_id, 1,1 FROM Chunks WHERE size = 11",
        [],
    )?;
    let given_up = catalog.given_up()?;
    assert!(
        matches!(given_up.as_slice(), [(version, paths)]
            if *version == first && paths.as_slice() == [PathBuf::from("/src/two")]),
        "{given_up:?}"
    );
    assert!(catalog.status()?.given_up.is_empty());
    Ok(())
}
