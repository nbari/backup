use super::*;
use crate::db::sqlite::PagedPublication;
use anyhow::Context;
use std::os::unix::ffi::OsStrExt;
use tempfile::NamedTempFile;

mod randomized;

const FIXTURE: &str = "
    UPDATE Generations SET catalog_gen = 5;
    INSERT INTO Destinations (dest_id, kind, target, ident, acked_gen, acked_state_digest,
                              floor_gen, floor_head)
    VALUES (1, 'filesystem', '/one', randomblob(16), 5, zeroblob(32), 5, zeroblob(32)),
           (2, 'filesystem', '/two', randomblob(16), 5, zeroblob(32), 5, zeroblob(32));

    INSERT INTO Versions (version_id, scanned_at, completed_at, needs_gen)
    VALUES (1, 30, 30, 1), (2, 100, 100, 2), (3, 40, 40, 2), (4, NULL, NULL, 3),
           (5, 50, 50, 4), (6, 10, 10, 5), (7, NULL, NULL, 6);
    INSERT INTO UnreadRoots (version_id, path, subtree, reason_code, detail)
    VALUES (2, x'2f61ff', 1, 0, 'unread'), (3, x'2f62ff', 0, 0, 'unread');
    INSERT INTO MountPoints VALUES (3, x'2f62ff', 1, 2, NULL), (6, x'2f61ff', 2, 3, 10);
    INSERT INTO Paths VALUES (1, x'2f61ff'), (2, x'2f62ff');
    INSERT INTO LinkGroups VALUES (1, 1), (2, 3);
    INSERT INTO Contents (content_id, hash, size, chunks) VALUES
       (1, randomblob(32), 1, 1), (2, randomblob(32), 1, 1),
       (3, randomblob(32), 0, 0), (4, randomblob(32), 1, 1);
    INSERT INTO Entries (entry_id, path_id, name, kind, content_id, first_version, size,
                         mode, uid, gid, mtime_sec, mtime_nsec, state, link_group) VALUES
       (1, 1, x'ff', 'file', 1, 1, 1, 420, 1, 1, 0, 0, 0, 1),
       (2, 2, x'61', 'file', 2, 3, 1, 420, 1, 1, 0, 0, 0, 2),
       (3, 1, x'61', 'file', 1, 5, 1, 420, 1, 1, 0, 0, 0, NULL),
       (4, 1, x'62', 'file', 3, 6, 0, 420, 1, 1, 0, 0, 0, NULL),
       (5, 1, x'63', 'file', 1, 1, 1, 420, 1, 1, 0, 0, 0, 1);
    INSERT INTO Ends VALUES (1, 2), (2, 5), (3, 6);
    INSERT INTO StatCache (entry_id, size, mtime_ns, ctime_ns, ino, dev, nlink, racy, weak)
    VALUES (4, 0, 0, 0, 1, 1, 1, 0, 0), (5, 1, 0, 0, 2, 1, 1, 0, 0);

    INSERT INTO Chunks SELECT value, randomblob(32), 1 FROM json_each('[1,2,3,4,5]');
    INSERT INTO ContentChunks VALUES (1, 0, 1, 0), (2, 0, 2, 0), (4, 0, 4, 0);
    INSERT INTO Keys (key_id, ident, kind)
    SELECT value, randomblob(16), 'pack' FROM json_each('[1,2,3,4]');
    INSERT INTO KeyWraps SELECT key_id, recipient_id, zeroblob(32), zeroblob(61)
    FROM Keys CROSS JOIN Recipients;
    INSERT INTO Encodings VALUES
       (1, 1, 1, 0, 0, 21, randomblob(32)), (2, 2, 1, 1, 0, 21, randomblob(32)),
       (3, 3, 2, 0, 0, 21, randomblob(32)), (4, 1, 3, 0, 0, 21, randomblob(32)),
       (5, 5, 4, 0, 0, 21, randomblob(32));
    INSERT INTO Packs (pack_id, hash, len) VALUES
       (1, randomblob(32), 58), (2, randomblob(32), 58), (3, randomblob(32), 37),
       (4, randomblob(32), 37);
    INSERT INTO PackEntries VALUES
       (1, 16, 1), (1, 37, 2), (2, 16, 2), (2, 37, 3), (3, 16, 4), (4, 16, 3);
    INSERT INTO PackCopies (pack_id, dest_id, state, recorded_gen) VALUES
       (1, 1, 'verified', 3), (2, 1, 'uploaded', 2), (3, 2, 'uploaded', 4);
    INSERT INTO WriteIntents (pack_id, dest_id, state, attempt) VALUES (4, 1, 'conflict', 1);
";

fn fixture() -> Result<(tempfile::TempDir, SqliteCatalog)> {
    let dir = tempfile::tempdir()?;
    let catalog = SqliteCatalog::initialize(&dir.path().join("t.db"))?;
    catalog.save_public_key(&x25519_dalek::PublicKey::from([3; 32]))?;
    catalog.pool.get()?.execute_batch(FIXTURE)?;
    catalog.check()?;
    Ok((dir, catalog))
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
        ("SELECT content_id FROM ContentChunks", &[1]),
        ("SELECT chunk_id FROM Chunks ORDER BY 1", &[1, 2, 3]),
        ("SELECT enc_id FROM Encodings ORDER BY 1", &[1, 2, 3, 4]),
        ("SELECT key_id FROM KeyWraps ORDER BY 1", &[1, 2, 3]),
        ("SELECT key_id FROM Keys WHERE retired", &[4]),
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
            "SELECT prune_barrier_gen FROM Destinations ORDER BY dest_id",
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
    for (id, data) in [
        (1, b"\x01\x01\x06\x01\0\0\0user.xa"),
        (2, b"\x01\x01\x06\x01\0\0\0user.xb"),
    ] {
        db.execute(
            "INSERT INTO AttributeSets VALUES (?1, ?2, ?3)",
            params![id, blake3::hash(data).as_bytes(), data],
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
         CREATE TRIGGER fail_commit AFTER UPDATE OF prune_barrier_gen ON Destinations
         WHEN NEW.prune_barrier_gen > OLD.prune_barrier_gen
         BEGIN INSERT INTO DeferredFailure VALUES (1); END;",
    )?;
    let before = dir.path().join("before.db");
    catalog.paged_snapshot_into(&before)?;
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
    catalog.paged_snapshot_into(&after)?;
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
            "SELECT prune_barrier_gen FROM Destinations ORDER BY dest_id"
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
    let (dir, catalog) = fixture()?;
    let db = catalog.pool.get()?;
    db.execute_batch(
        "DELETE FROM UnreadRoots;
         DELETE FROM MountPoints;
         DELETE FROM StatCache;
         DELETE FROM Entries;
         UPDATE Versions SET completed_at = NULL;
         UPDATE Destinations SET acked_gen = 0, acked_state_digest = NULL,
             floor_gen = 0, floor_head = NULL;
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
            "SELECT prune_barrier_gen FROM Destinations ORDER BY dest_id"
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
        "UPDATE Generations SET catalog_gen = ?1",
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
    use crate::utils::hash::BlobDigest;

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
    let reservation = catalog
        .reserve_paged_generation(0)?
        .context("no generation")?;
    let publications = [a, b].map(|dest_id| PagedPublication {
        dest_id,
        head: [1; 32],
        manifest: BlobDigest {
            len: 512,
            hash: [2; 32],
        },
        state_digest: [3; 32],
        base: None,
    });
    catalog.record_paged_publication(
        reservation,
        u64::try_from(version)?,
        &[4; 32],
        &publications,
    )?;
    for id in [a, b] {
        catalog.acknowledge(1, id, &[1; 32])?;
    }
    catalog.settle_publications()?;
    let db = catalog.pool.get()?;
    assert_eq!(
        integers(&db, "SELECT dest_id FROM HeldVersions ORDER BY 1")?,
        [a]
    );
    assert_eq!(catalog.owed_publication(&[a, b])?, [] as [i64; 0]);

    db.execute("UPDATE Generations SET catalog_gen = ?1", [GENERATION_MAX])?;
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

    db.execute("UPDATE Generations SET catalog_gen = 1", [])?;
    let (_scratch, marked) = plan(dir.path(), &catalog)?;
    marked.commit()?;
    assert_eq!(
        integers(&db, "SELECT dest_id FROM HeldVersions ORDER BY 1")?,
        [a, b]
    );
    assert_eq!(
        integers(&db, "SELECT prune_barrier_gen FROM Destinations ORDER BY 1")?,
        [2, 2]
    );
    assert_eq!(catalog.owed_publication(&[a, b])?, [a, b]);

    let reservation = catalog
        .reserve_paged_generation(1)?
        .context("no generation")?;
    catalog.record_paged_publication(
        reservation,
        u64::try_from(version)?,
        &[4; 32],
        &publications,
    )?;
    for id in [a, b] {
        catalog.acknowledge(2, id, &[1; 32])?;
    }
    catalog.settle_publications()?;
    assert_eq!(catalog.owed_publication(&[a, b])?, [a, b]);
    acknowledge_generation(&catalog, 3, version, &publications, [a, b])?;
    db.execute("UPDATE Generations SET catalog_gen = ?1", [GENERATION_MAX])?;
    let (_scratch, marked) = plan(dir.path(), &catalog)?;
    marked.commit()?;
    assert_eq!(catalog.owed_publication(&[a, b])?, [] as [i64; 0]);
    assert_eq!(
        integers(&db, "SELECT prune_barrier_gen FROM Destinations ORDER BY 1")?,
        [2, 2]
    );
    Ok(())
}

fn acknowledge_generation(
    catalog: &SqliteCatalog,
    generation: u64,
    version: i64,
    publications: &[PagedPublication],
    destinations: [i64; 2],
) -> Result<()> {
    let reservation = catalog
        .reserve_paged_generation(generation - 1)?
        .context("no generation")?;
    catalog.record_paged_publication(
        reservation,
        u64::try_from(version)?,
        &[4; 32],
        publications,
    )?;
    for id in destinations {
        catalog.acknowledge(generation, id, &[1; 32])?;
    }
    catalog.settle_publications()?;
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
         INSERT INTO Packs (pack_id, hash, len) VALUES
             (5, randomblob(32), 79), (6, randomblob(32), 79), (7, randomblob(32), 58);
         INSERT INTO PackEntries VALUES
             (5, 16, 1), (5, 37, 4), (5, 58, 3),
             (6, 16, 1), (6, 37, 2), (6, 58, 3),
             (7, 16, 1), (7, 37, 2);
         INSERT INTO PackCopies (pack_id, dest_id, state, recorded_gen) VALUES
             (1, 2, 'uploaded', 4), (5, 2, 'uploaded', 4),
             (6, 1, 'uploaded', 4), (7, 2, 'uploaded', 4);",
    )?;
    for (allowance, expected) in [
        (0, &[16][..]),
        (57, &[16][..]),
        (58, &[16, 21][..]),
        (115, &[16, 21][..]),
        (116, &[16, 21, 27][..]),
        (174, &[11, 16, 21, 27][..]),
        (253, &[11, 16, 21, 25, 27][..]),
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
    assert!(format!("{err:#}").contains("Pack 2 has extent at 37, expected 16"));
    Ok(())
}
