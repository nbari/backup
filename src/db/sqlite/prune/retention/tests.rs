use super::*;
use anyhow::Context;
use std::os::unix::ffi::OsStrExt;
use tempfile::NamedTempFile;

const FIXTURE: &str = "
    UPDATE Generations SET catalog_gen = 5;
    INSERT INTO Destinations (dest_id, kind, target, ident, acked_gen, acked_state_digest,
                              floor_gen, floor_head)
    VALUES (1, 'filesystem', '/one', randomblob(16), 5, zeroblob(32), 5, zeroblob(32)),
           (2, 'filesystem', '/two', randomblob(16), 5, zeroblob(32), 5, zeroblob(32));

    INSERT INTO Versions (version_id, completed_at, needs_gen)
    VALUES (1, 30, 1), (2, 100, 2), (3, 40, 2), (4, NULL, 3),
           (5, 50, 4), (6, 10, 5), (7, NULL, 6);
    INSERT INTO UnreadRoots VALUES (2, x'2f61ff', 1, 'unread'), (3, x'2f62ff', 0, 'unread');
    INSERT INTO MountPoints VALUES (3, x'2f62ff', 1, 2, NULL), (6, x'2f61ff', 2, 3, 10);
    INSERT INTO Paths VALUES (1, x'2f61ff'), (2, x'2f62ff');
    INSERT INTO LinkGroups VALUES (1, 1), (2, 3);
    INSERT INTO Contents (content_id, hash, size, chunks) VALUES
       (1, randomblob(32), 1, 1), (2, randomblob(32), 1, 1),
       (3, randomblob(32), 0, 0), (4, randomblob(32), 1, 1);
    INSERT INTO Entries (entry_id, path_id, name, kind, content_id, first_version, last_version,
                         mode, uid, gid, mtime_sec, mtime_nsec, torn, link_group) VALUES
       (1, 1, x'ff', 'file', 1, 1, 2,    420, 1, 1, 0, 0, 0, 1),
       (2, 2, x'61', 'file', 2, 3, 5,    420, 1, 1, 0, 0, 0, 2),
       (3, 1, x'61', 'file', 1, 5, 6,    420, 1, 1, 0, 0, 0, NULL),
       (4, 1, x'62', 'file', 3, 6, NULL, 420, 1, 1, 0, 0, 0, NULL),
       (5, 1, x'63', 'file', 1, 1, NULL, 420, 1, 1, 0, 0, 0, 1);
    INSERT INTO StatCache VALUES (4, 0, 0, 0, 1, 1, 1, 0, 0), (5, 1, 0, 0, 2, 1, 1, 0, 0);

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
    let marked = catalog.mark_retention(scratch.path(), |time, _| Ok(time == 100))?;
    Ok((scratch, marked))
}

fn integers(conn: &Connection, sql: &str) -> Result<Vec<i64>> {
    Ok(conn
        .prepare(sql)?
        .query_map([], |row| row.get(0))?
        .collect::<rusqlite::Result<_>>()?)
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
            "SELECT version_id FROM Versions WHERE pruned ORDER BY 1",
            &[1, 3, 5][..],
        ),
        ("SELECT entry_id FROM Entries ORDER BY 1", &[1, 3, 4, 5]),
        (
            "SELECT first_version FROM Entries ORDER BY entry_id",
            &[1, 5, 6, 1],
        ),
        (
            "SELECT last_version FROM Entries WHERE last_version IS NOT NULL ORDER BY entry_id",
            &[2, 6],
        ),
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
    assert!(
        db.execute(
            "UPDATE Versions SET completed_at = 1 WHERE version_id = 3",
            []
        )
        .is_err()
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
    assert!(err.to_string().contains("/two. Run verify --repair"));
    let db = catalog.pool.get()?;
    assert_eq!(integers(&db, "SELECT count(*) FROM HeldVersions")?, [0]);
    assert_eq!(
        integers(&db, "SELECT count(*) FROM Versions WHERE pruned")?,
        [0]
    );
    Ok(())
}

#[test]
fn retention_rolls_back_history_sweep_and_retirement_if_barrier_write_fails() -> Result<()> {
    let (dir, catalog) = fixture()?;
    let db = catalog.pool.get()?;
    db.execute_batch(
        "CREATE TRIGGER fail_barrier BEFORE UPDATE OF prune_barrier_gen ON Destinations
         BEGIN SELECT RAISE(ABORT, 'barrier failed'); END;",
    )?;
    let before = dir.path().join("before.db");
    catalog.paged_snapshot_into(&before)?;
    let (_scratch, marked) = plan(dir.path(), &catalog)?;
    let marked = marked.check_witnesses(|_, _, _| Ok(true))?;
    let err = marked
        .commit()
        .err()
        .context("trigger failed to abort retention")?;
    assert!(err.to_string().contains("barrier failed"));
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
    let marked = marked.check_witnesses(|_, _, _| Ok(true))?;
    let db = catalog.pool.get()?;
    db.execute("DELETE FROM PackCopies WHERE pack_id = 2", [])?;
    let err = marked.commit().err().context("a stale mark was accepted")?;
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
fn retention_refuses_format_38_without_changing_it() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("old.db");
    crate::db::sqlite::create_metadata_schema(&path)?;
    let db = Connection::open(&path)?;
    db.pragma_update(None, "user_version", 38)?;
    drop(db);
    let before = std::fs::read(&path)?;
    for open in [SqliteCatalog::open, SqliteCatalog::open_to_read] {
        let err = open(&path).err().context("format 38 was accepted")?;
        assert!(err.to_string().contains("Catalog format 38"));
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
