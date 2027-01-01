use super::*;
use crate::{
    db::sqlite::{ManifestChunk, MountPoint, ScanRecord, ScannedFile, UnreadRoot},
    utils::{chunk::ChunkHash, hash::ContentId},
};
use anyhow::Context as _;
use std::{
    os::unix::ffi::OsStrExt as _,
    path::{Path, PathBuf},
};

fn catalog() -> Result<(tempfile::TempDir, SqliteCatalog)> {
    let dir = crate::engine::testing::temp_config()?;
    let catalog = SqliteCatalog::initialize(&dir.path().join("history.db"))?;
    crate::db::sqlite::packs::initialize_test_writer(&catalog)?;
    catalog.check()?;
    Ok((dir, catalog))
}

fn content(catalog: &SqliteCatalog, text: &str) -> Result<ContentId> {
    let id = ContentId::One(ChunkHash::of(text.as_bytes(), &[0; 32]));
    let size = u64::try_from(text.len())?;
    catalog.record_content(
        &id,
        size,
        [Ok(ManifestChunk {
            seq: 0,
            offset: 0,
            hash: ChunkHash::of(text.as_bytes(), &[0; 32]),
            size,
        })],
    )?;
    Ok(id)
}

#[test]
fn a_version_requires_its_system() -> Result<()> {
    let (_dir, catalog) = catalog()?;
    let db = Connection::open(catalog.db_path())?;
    let error = db
        .execute(
            "INSERT INTO Versions(created_gen,needs_gen) VALUES(1,1)",
            [],
        )
        .err()
        .context("missing system was accepted")?;
    assert!(error.to_string().contains("Versions.system"), "{error}");
    Ok(())
}

#[test]
fn the_checker_refuses_a_missing_destination_attempt() -> Result<()> {
    let (_dir, catalog) = catalog()?;
    let db = Connection::open(catalog.db_path())?;
    db.execute(
        "INSERT INTO Destinations (kind, target) VALUES ('s3', 's3://bucket')",
        [],
    )?;
    catalog.check()?;
    db.execute("DELETE FROM DestinationAttempts", [])?;
    let error = catalog
        .check()
        .err()
        .context("missing destination attempt")?;
    assert!(format!("{error:#}").contains("Invalid destination publication state"));
    Ok(())
}

#[test]
fn the_checker_refuses_malformed_utf8_in_a_destination_target() -> Result<()> {
    let (_dir, catalog) = catalog()?;
    let db = catalog.pool.get()?;
    db.execute(
        "INSERT INTO Destinations (kind, target) VALUES ('s3', 'opaque spelling')",
        [],
    )?;
    catalog.check()?;
    db.execute("UPDATE Destinations SET target = CAST(x'2fff' AS TEXT)", [])?;
    let error = catalog
        .check()
        .err()
        .context("Malformed target was admitted")?;
    assert!(format!("{error:#}").contains("Invalid destination target"));
    Ok(())
}

#[test]
fn the_checker_refuses_a_chunk_sequence_below_its_extant_number() -> Result<()> {
    let (_dir, catalog) = catalog()?;
    content(&catalog, "data")?;
    catalog.check()?;
    let db = Connection::open(catalog.db_path())?;
    db.execute(
        "UPDATE sqlite_sequence SET seq = 0 WHERE name = 'Chunks'",
        [],
    )?;
    let error = catalog.check().err().context("reduced chunk sequence")?;
    assert!(format!("{error:#}").contains("below its highest allocated identifier"));
    Ok(())
}

#[test]
fn malformed_and_duplicate_allocation_counters_are_refused() -> Result<()> {
    for corruption in [
        "UPDATE sqlite_sequence SET seq = '0' WHERE name = 'Chunks'",
        "UPDATE sqlite_sequence SET seq = 2.5 WHERE name = 'Chunks'",
        "INSERT INTO sqlite_sequence VALUES ('Chunks', 1)",
        "INSERT INTO sqlite_sequence VALUES ('Sources', -1)",
    ] {
        let (_dir, catalog) = catalog()?;
        let db = catalog.pool.get()?;
        db.execute(
            "INSERT INTO Chunks (hash, size) VALUES (zeroblob(32), 1)",
            [],
        )?;
        db.execute_batch(corruption)?;
        let error = catalog
            .check()
            .err()
            .with_context(|| format!("accepted {corruption}"))?;
        assert!(format!("{error:#}").contains("allocation counter"));
        assert!(
            SqliteCatalog::open(catalog.db_path()).is_err(),
            "writer accepted {corruption}"
        );
        let tx = db.unchecked_transaction()?;
        assert!(
            super::super::check::pack_and_content_counters(&tx).is_err(),
            "reclamation accepted {corruption}"
        );
    }
    Ok(())
}

#[test]
fn expired_manifest_slots_reserve_their_missing_content_number() -> Result<()> {
    let (_dir, catalog) = catalog()?;
    content(&catalog, "data")?;
    let db = Connection::open(catalog.db_path())?;
    db.execute_batch(
        "PRAGMA foreign_keys = OFF;
         INSERT INTO ContentChunks VALUES (2, 0, 1, 0);
         UPDATE sqlite_sequence SET seq = 2 WHERE name = 'Contents';",
    )?;
    catalog.check()?;
    db.execute(
        "UPDATE sqlite_sequence SET seq = 1 WHERE name = 'Contents'",
        [],
    )?;
    let error = catalog
        .record_content(&ContentId::Empty, 0, [])
        .err()
        .context("Reassigned the content number of an expired manifest")?;
    assert!(format!("{error:#}").contains("Contents catalog sequence"));
    db.execute(
        "UPDATE sqlite_sequence SET seq = 2 WHERE name = 'Contents'",
        [],
    )?;
    catalog.record_content(&ContentId::Empty, 0, [])?;
    let id: i64 = db.query_one(
        "SELECT content_id FROM Contents WHERE form = 0",
        [],
        |row| row.get(0),
    )?;
    assert_eq!(id, 3);
    catalog.check()
}

#[test]
fn only_completed_versions_inside_an_overlap_make_it_invalid() -> Result<()> {
    let (_dir, catalog) = catalog()?;
    let db = catalog.pool.get()?;
    db.execute_batch(
        "INSERT INTO Versions (version_id, scanned_at, completed_at, created_gen, needs_gen, system)
         VALUES (1, 1, 1, 1, 1, 'linux'), (3, 3, 3, 3, 3, 'linux');
         INSERT INTO Paths VALUES (1, x'2f');
         INSERT INTO Entries (path_id, name, kind, first_version, mode, uid, gid, mtime_sec, mtime_nsec)
         VALUES (1, x'64', 'dir', 1, 448, 1, 1, 0, 0);
         INSERT INTO Ends VALUES (1, 2);
         INSERT INTO Entries (path_id, name, kind, first_version, mode, uid, gid, mtime_sec, mtime_nsec)
         VALUES (1, x'64', 'dir', 2, 448, 1, 1, 0, 0);",
    )?;
    catalog.check()?;
    db.execute(
        "INSERT INTO Versions (version_id, scanned_at, created_gen, needs_gen, system)
         VALUES (2, 2, 2, 2, 'linux')",
        [],
    )?;
    catalog.check()?;
    db.execute(
        "UPDATE Versions SET completed_at = 2 WHERE version_id = 2",
        [],
    )?;
    let error = catalog
        .check()
        .err()
        .context("overlap includes version 2")?;
    assert!(format!("{error:#}").contains("overlapping version intervals"));

    db.execute_batch(
        "DELETE FROM Versions WHERE version_id = 2;
         INSERT INTO Ends VALUES (2, 2);
         UPDATE Ends SET last_version = 3 WHERE entry_id = 1;
         INSERT INTO Entries (path_id, name, kind, first_version, mode, uid, gid, mtime_sec, mtime_nsec)
         VALUES (1, x'64', 'dir', 3, 448, 1, 1, 0, 0);",
    )?;
    let error = catalog
        .check()
        .err()
        .context("overlap includes version 3 across a nested interval")?;
    assert!(format!("{error:#}").contains("overlapping version intervals"));
    Ok(())
}

#[test]
fn dangling_references_are_checked_only_for_live_rows() -> Result<()> {
    for (damage, repaired, problem) in [
        (
            "DELETE FROM Chunks",
            "INSERT INTO Chunks VALUES (1, zeroblob(32), 1)",
            "missing extent",
        ),
        (
            "DELETE FROM Paths",
            "INSERT INTO Paths VALUES (1, x'2f')",
            "missing path",
        ),
        (
            "DELETE FROM Names",
            "INSERT INTO Names VALUES (1, 'user', x'75')",
            "wrong name kind",
        ),
        (
            "DELETE FROM LinkGroups",
            "INSERT INTO LinkGroups VALUES (1, 1)",
            "missing link group",
        ),
    ] {
        let (_dir, catalog) = catalog()?;
        let db = Connection::open(catalog.db_path())?;
        db.execute_batch(
            "PRAGMA foreign_keys = OFF;
             INSERT INTO Versions (version_id, scanned_at, completed_at, created_gen, needs_gen, system)
             VALUES (1, 1, 1, 1, 1, 'linux'), (2, 2, 2, 2, 2, 'linux');
             INSERT INTO Paths VALUES (1, x'2f');
             INSERT INTO Names VALUES (1, 'user', x'75');
             INSERT INTO LinkGroups VALUES (1, 1);
             INSERT INTO Chunks VALUES (1, zeroblob(32), 1);
             INSERT INTO Contents (form, chunk_id, size, chunks, profile) VALUES (1, 1, 1, 1, 1);
             INSERT INTO Entries (path_id, name, kind, content_id, size, first_version,
                                  mode, uid, gid, user_name_id, mtime_sec, mtime_nsec, link_group)
             VALUES (1, x'66', 'file', 1, 1, 1, 448, 1, 1, 1, 0, 0, 1);
             INSERT INTO Ends VALUES (1, 1);
             UPDATE Versions SET completed_at = NULL WHERE version_id = 1;",
        )?;
        db.execute_batch(damage)?;
        catalog
            .check()
            .with_context(|| format!("Expired row: {problem}"))?;
        db.execute(
            "UPDATE Versions SET completed_at = 1 WHERE version_id = 1",
            [],
        )?;
        assert!(catalog.check().is_err(), "Live row: {problem}");
        db.execute_batch(repaired)?;
        catalog.check()?;
    }
    Ok(())
}

#[test]
fn the_checker_bounds_each_historical_version_reference() -> Result<()> {
    for (baseline, corrupt) in [
        ("SELECT 1", "UPDATE Entries SET first_version = 100"),
        (
            "INSERT INTO Ends SELECT entry_id, 2 FROM Entries",
            "UPDATE Ends SET last_version = 100",
        ),
        (
            "INSERT INTO LinkGroups(first_version) VALUES (1);
             UPDATE Entries SET link_group = (SELECT max(link_group) FROM LinkGroups)",
            "UPDATE LinkGroups SET first_version = 100",
        ),
        (
            "INSERT INTO Format1Publications
                 (gen, term, term_salt, epoch, parent, published_at, latest_version, image_commitment)
             VALUES (1, 1, zeroblob(32), 1, zeroblob(32), 0, 2, zeroblob(32))",
            "UPDATE Format1Publications SET latest_version = 100",
        ),
    ] {
        let (_dir, catalog) = catalog()?;
        let hash = content(&catalog, "data")?;
        scan(
            &catalog,
            catalog.create_version()?,
            &[ScannedFile::of("/file", hash)],
            &[],
        )?;
        assert_eq!(catalog.create_version()?, 2);
        let db = catalog.pool.get()?;
        db.execute(
            "UPDATE Versions SET system = 'linux', scanned_at = coalesce(scanned_at, started_at),
                completed_at = coalesce(scanned_at, started_at)",
            [],
        )?;
        db.execute_batch(baseline)?;
        catalog.check()?;
        db.execute(corrupt, [])?;
        let error = catalog
            .check()
            .err()
            .with_context(|| format!("Admitted {corrupt}"))?;
        assert!(
            format!("{error:#}").contains("below its highest allocated identifier"),
            "{corrupt}: {error:#}"
        );
    }
    Ok(())
}

#[test]
fn the_checker_refuses_overlapping_catalog_object_ranges() -> Result<()> {
    let (_dir, catalog) = catalog()?;
    let db = Connection::open(catalog.db_path())?;
    db.execute_batch(
        "INSERT INTO Destinations (kind, target) VALUES ('s3', 's3://bucket');
         INSERT INTO CatalogObjects VALUES (1, 'piece', zeroblob(32), 1, 1, 2);",
    )?;
    catalog.check()?;
    db.execute(
        "INSERT INTO CatalogObjects VALUES (1, 'piece', zeroblob(32), 1, 2, 3)",
        [],
    )?;
    let error = catalog.check().err().context("overlapping ranges")?;
    assert!(format!("{error:#}").contains("Catalog object generation ranges overlap"));
    Ok(())
}

#[test]
fn the_checker_limits_resolved_paths_and_symlink_targets_in_bytes() -> Result<()> {
    use crate::db::sqlite::MAX_PATH_BYTES;
    let (_dir, catalog) = catalog()?;
    let hash = content(&catalog, "data")?;
    scan(
        &catalog,
        catalog.create_version()?,
        &[ScannedFile::of("/file", hash)],
        &[],
    )?;
    let db = catalog.pool.get()?;
    let name = vec![0xff; MAX_PATH_BYTES - 1];
    db.execute("UPDATE Entries SET name = ?1", [&name])?;
    catalog.check()?; // joining to slash adds no second separator
    db.execute("UPDATE Paths SET path = x'2F61'", [])?;
    let error = catalog
        .check()
        .err()
        .context("oversized resolved path was admitted")?;
    assert!(format!("{error:#}").contains("exceeds the catalog byte limit"));

    db.execute(
        "UPDATE Entries SET name = x'6c', kind = 'symlink', content_id = NULL, size = NULL, target = ?1",
        [vec![0xff; MAX_PATH_BYTES]],
    )?;
    catalog.check()?;
    db.execute(
        "UPDATE Entries SET target = CAST(target || x'ff' AS BLOB)",
        [],
    )?;
    let error = catalog
        .check()
        .err()
        .context("oversized symlink target was admitted")?;
    assert!(format!("{error:#}").contains("exceeds the catalog byte limit"));
    Ok(())
}

#[test]
fn expired_entries_keep_their_byte_limits_without_resolving_paths() -> Result<()> {
    use crate::db::sqlite::MAX_PATH_BYTES;
    let (_dir, catalog) = catalog()?;
    let db = Connection::open(catalog.db_path())?;
    db.execute_batch(
        "PRAGMA foreign_keys = OFF;
         INSERT INTO Versions (scanned_at, created_gen, needs_gen, system) VALUES (1, 1, 1, 'linux');
         INSERT INTO Paths (path) VALUES (x'2f61');
         INSERT INTO Entries (path_id, name, kind, target, first_version, mode, uid, gid, mtime_sec, mtime_nsec)
         VALUES (1, x'66', 'symlink', x'74', 1, 448, 1, 1, 0, 0);
         INSERT INTO Ends VALUES (1, 1);",
    )?;
    db.execute(
        "UPDATE Entries SET name = ?1",
        [vec![0xff; MAX_PATH_BYTES - 1]],
    )?;
    catalog.check()?;
    db.execute("UPDATE Versions SET completed_at = 1", [])?;
    let err = catalog
        .check()
        .err()
        .context("Accepted oversized live path")?;
    assert!(format!("{err:#}").contains("exceeds the catalog byte limit"));

    db.execute_batch("UPDATE Versions SET completed_at = NULL; DELETE FROM Paths;")?;
    db.execute(
        "UPDATE Entries SET target = ?1",
        [vec![0xff; MAX_PATH_BYTES + 1]],
    )?;
    let err = catalog
        .check()
        .err()
        .context("Accepted oversized expired target")?;
    assert!(format!("{err:#}").contains("exceeds the catalog byte limit"));
    Ok(())
}

#[test]
fn an_overlong_configured_source_cannot_enter_the_catalog() -> Result<()> {
    use crate::db::sqlite::MAX_PATH_BYTES;
    let (_dir, catalog) = catalog()?;
    let at_limit = PathBuf::from(format!("/{}", "a".repeat(MAX_PATH_BYTES - 1)));
    let oversized = at_limit.join("child");
    let db = catalog.pool.get()?;
    super::super::add_sources(&db, "dir", std::slice::from_ref(&at_limit))?;
    let error = super::super::add_sources(&db, "dir", &[oversized])
        .err()
        .context("oversized source was stored")?;
    assert!(
        error
            .to_string()
            .contains("Source path exceeds the catalog byte limit")
    );
    catalog.check()?;
    Ok(())
}

#[test]
fn unread_details_fit_the_catalog_byte_limit() -> Result<()> {
    use crate::db::sqlite::{MAX_PATH_BYTES, UnreadKind};
    let (_dir, catalog) = catalog()?;
    let at_limit = "é".repeat(MAX_PATH_BYTES / 2);
    let version = catalog.create_version()?;
    scan(
        &catalog,
        version,
        &[],
        &[
            UnreadRoot {
                path: "/within".into(),
                subtree: true,
                reason_code: 0,
                reason: at_limit.clone(),
                kind: UnreadKind::Other,
            },
            UnreadRoot {
                path: "/overlong".into(),
                subtree: true,
                reason_code: 0,
                reason: format!("{at_limit}a"),
                kind: UnreadKind::Mount,
            },
        ],
    )?;
    catalog.check()?;
    let unread = catalog.unread_roots(version)?;
    assert!(
        unread
            .iter()
            .any(|root| root.path == Path::new("/within") && root.reason == at_limit)
    );
    assert!(unread.iter().any(|root| root.path == Path::new("/overlong")
        && root.kind == UnreadKind::Mount
        && root.reason == "See the skipped files log for details"));

    let db = catalog.pool.get()?;
    db.execute(
        "UPDATE UnreadRoots SET detail = ?1 WHERE path = CAST('/overlong' AS BLOB)",
        [format!("{at_limit}a")],
    )?;
    let error = catalog
        .check()
        .err()
        .context("oversized unread detail was admitted")?;
    assert!(format!("{error:#}").contains("Unread root detail exceeds"));
    Ok(())
}

#[test]
fn the_checker_refuses_malformed_utf8_in_unread_details() -> Result<()> {
    let (_dir, catalog) = catalog()?;
    let version = catalog.create_version()?;
    scan(
        &catalog,
        version,
        &[],
        &[UnreadRoot {
            path: "/tracked".into(),
            subtree: false,
            reason_code: 0,
            reason: "Could not read".into(),
            kind: super::super::UnreadKind::Other,
        }],
    )?;
    let db = catalog.pool.get()?;
    db.execute("UPDATE UnreadRoots SET detail = CAST(x'ff' AS TEXT)", [])?;
    let error = catalog
        .check()
        .err()
        .context("Malformed unread detail was admitted")?;
    assert!(format!("{error:#}").contains("Invalid unread root detail"));
    Ok(())
}

fn scan(
    catalog: &SqliteCatalog,
    version: i64,
    files: &[ScannedFile],
    unread: &[UnreadRoot],
) -> Result<()> {
    catalog.record_scan(
        &ScanRecord {
            version,
            scanned_files: files,
            others: &[],
            unread,
            mounts: &[MountPoint {
                path: "/src/tree".into(),
                dev: u64::MAX,
                ino: 42,
                volume_id: Some(u64::MAX - 1),
            }],
            let_go: &[],
            read_again: &[],
            admitted: None,
        },
        None,
    )?;
    catalog.check()
}

#[test]
fn simultaneous_observations_cannot_create_two_keys_for_one_path() -> Result<()> {
    use crate::{db::sqlite::ScannedEntry, utils::stat::Special};

    let (_dir, catalog) = catalog()?;
    let path = PathBuf::from("/src/nested");
    catalog.set_directories(std::slice::from_ref(&path))?;
    let hash = content(&catalog, "one")?;
    let file = ScannedFile::of(path.clone(), hash);
    let directory = ScannedEntry {
        path: path.clone(),
        special: Special::Directory,
        attributes: Attributes::default(),
    };
    let fifo = ScannedEntry {
        special: Special::Fifo,
        ..directory.clone()
    };
    let version = catalog.create_version()?;
    for (files, others) in [
        (std::slice::from_ref(&file), vec![directory.clone()]),
        (&[][..], vec![directory, fifo.clone()]),
    ] {
        let error = catalog
            .record_scan(
                &ScanRecord {
                    version,
                    scanned_files: files,
                    others: &others,
                    unread: &[],
                    mounts: &[],
                    let_go: &[],
                    read_again: &[],
                    admitted: None,
                },
                None,
            )
            .err()
            .context("both keys were accepted")?;
        assert!(error.to_string().contains("held by two entries"));
        assert_eq!(catalog.latest_version()?, None);
        catalog.check()?;
    }
    catalog.record_scan(
        &ScanRecord {
            version,
            scanned_files: &[],
            others: &[fifo],
            unread: &[],
            mounts: &[],
            let_go: &[],
            read_again: &[],
            admitted: None,
        },
        None,
    )?;
    catalog.check()?;
    assert_eq!(
        catalog
            .other_entries(version)?
            .first()
            .context("missing fifo")?
            .path,
        path
    );
    Ok(())
}

#[test]
fn filesystem_metadata_extremes_can_be_recorded_together() -> Result<()> {
    use crate::{
        db::sqlite::ScannedEntry,
        utils::stat::{Observed, Special},
    };
    use rustix::fs::{self, AtFlags, FileType};
    use std::{ffi::OsStr, time::SystemTime};

    let (_dir, catalog) = catalog()?;
    let long = (0..25).fold(PathBuf::from("/src"), |path, _| path.join("a".repeat(200)));
    let path = long.join(OsStr::from_bytes(b"odd\n\xff"));
    let mut stat = fs::statat(fs::CWD, "/", AtFlags::SYMLINK_NOFOLLOW)?;
    stat.st_mode = FileType::RegularFile.as_raw_mode() | 0o7777;
    #[cfg(target_os = "linux")]
    {
        stat.st_mode |= 1 << 31;
    }
    stat.st_uid = u32::MAX;
    stat.st_gid = u32::MAX;
    stat.st_mtime = i64::MAX;
    stat.st_mtime_nsec = 1_000_000_000;
    stat.st_ctime = i64::MIN;
    stat.st_ctime_nsec = 123;
    stat.st_size = 3;
    #[cfg(any(target_os = "macos", target_os = "freebsd"))]
    {
        stat.st_birthtime = i64::MIN;
        stat.st_birthtime_nsec = 1_000_000_000;
        stat.st_flags = u32::MAX;
    }
    let observed = Observed::of_stat(&stat);
    assert_eq!(observed.attributes.mode, 0o7777);
    assert_eq!(
        (observed.attributes.uid, observed.attributes.gid),
        (u32::MAX, u32::MAX)
    );
    assert_eq!(
        (
            observed.attributes.mtime_sec,
            observed.attributes.mtime_nsec
        ),
        (i64::MAX, 0)
    );
    assert_eq!(observed.attributes.birth_time, None);
    assert_eq!(observed.signature.ctime_ns, i64::MIN);
    let mut file = ScannedFile::of(path, content(&catalog, "two")?);
    file.observed = observed;
    file.racy = observed.is_racy(SystemTime::now());

    stat.st_mode = FileType::Fifo.as_raw_mode() | 0o644;
    stat.st_size = i64::MAX;
    let fifo = ScannedEntry {
        path: long.join("pipe"),
        special: Special::of_stat(&stat, || Err(std::io::Error::other("unexpected link")))?
            .context("missing fifo kind")?,
        attributes: Observed::of_stat(&stat).attributes,
    };
    let device = ScannedEntry {
        path: long.join("device"),
        special: Special::BlockDevice {
            major: u32::MAX,
            minor: u32::MAX,
        },
        attributes: observed.attributes,
    };
    let link = ScannedEntry {
        path: long.join("link"),
        special: Special::Symlink(OsStr::from_bytes(b"../target\xff\n").into()),
        attributes: Attributes {
            birth_time: Some((i64::MIN, 999_999_999)),
            ..observed.attributes
        },
    };
    let others = [device, link, fifo];
    let version = catalog.create_version()?;
    catalog.record_scan(
        &ScanRecord {
            version,
            scanned_files: std::slice::from_ref(&file),
            others: &others,
            unread: &[],
            mounts: &[],
            let_go: &[],
            read_again: &[],
            admitted: None,
        },
        None,
    )?;
    catalog.check()?;
    let files = catalog.restore_entries(version)?;
    assert!(
        matches!(files.as_slice(), [entry] if entry.path == file.path
        && entry.attributes == observed.attributes && entry.size == 3)
    );
    assert_eq!(catalog.other_entries(version)?, others);
    Ok(())
}

#[derive(Debug, Eq, PartialEq)]
struct EntryRow {
    name: String,
    id: i64,
    first: i64,
    last: Option<i64>,
    content: i64,
    group: Option<i64>,
    state: i64,
}

fn entries(catalog: &SqliteCatalog) -> Result<Vec<EntryRow>> {
    let conn = catalog.pool.get()?;
    let mut stmt = conn.prepare(
        "SELECT CAST(name AS TEXT), entry_id, first_version, last_version, content_id, link_group, state
         FROM Entries LEFT JOIN Ends USING (entry_id) ORDER BY entry_id",
    )?;
    Ok(stmt
        .query_map([], |row| {
            Ok(EntryRow {
                name: row.get(0)?,
                id: row.get(1)?,
                first: row.get(2)?,
                last: row.get(3)?,
                content: row.get(4)?,
                group: row.get(5)?,
                state: row.get(6)?,
            })
        })?
        .collect::<rusqlite::Result<_>>()?)
}

#[test]
#[allow(clippy::too_many_lines)]
fn history_rows_survive_changes_renames_and_a_middle_prune() -> Result<()> {
    let (dir, catalog) = catalog()?;
    let one = content(&catalog, "one")?;
    let linked = content(&catalog, "two")?;
    let other = content(&catalog, "three")?;
    let changed = content(&catalog, "four")?;
    let file = |name: &str, hash| ScannedFile::of(Path::new("/src").join(name), hash);
    let link = |name| {
        let mut file = file(name, linked);
        file.observed.signature.ino = 987;
        file.observed.signature.nlink = 2;
        file
    };
    let initial = [
        file("a", one),
        file("copy", one),
        file("deleted", other),
        link("h1"),
        link("h2"),
        file("old", linked),
        file("torn", other),
        file("tree/item", other),
    ];
    let v1 = catalog.create_version()?;
    scan(&catalog, v1, &initial, &[])?;
    let row = |name: &str, id, first, last, content, group, state| EntryRow {
        name: name.into(),
        id,
        first,
        last,
        content,
        group,
        state,
    };
    assert_eq!(
        entries(&catalog)?,
        [
            row("a", 1, 1, None, 1, None, 0),
            row("copy", 2, 1, None, 1, None, 0),
            row("deleted", 3, 1, None, 3, None, 0),
            row("h1", 4, 1, None, 2, Some(1), 0),
            row("h2", 5, 1, None, 2, Some(1), 0),
            row("old", 6, 1, None, 2, None, 0),
            row("torn", 7, 1, None, 3, None, 0),
            row("item", 8, 1, None, 3, None, 0),
        ]
    );
    let first = entries(&catalog)?;
    scan(&catalog, catalog.create_version()?, &initial, &[])?;
    assert_eq!(entries(&catalog)?, first);

    let mut torn = file("torn", other);
    torn.torn = true;
    let v3 = catalog.create_version()?;
    scan(
        &catalog,
        v3,
        &[
            file("a", changed),
            file("copy", one),
            link("h1"),
            link("h2"),
            file("new", linked),
            torn,
            file("tree/item", other),
        ],
        &[],
    )?;
    let v4 = catalog.create_version()?;
    let failure = |name, subtree| UnreadRoot {
        path: Path::new("/src").join(name),
        subtree,
        reason: "permission denied".into(),
        reason_code: i64::from(libc::EACCES),
        kind: UnreadKind::Other,
    };
    let unread = [
        failure("copy", false),
        failure("torn", false),
        failure("tree", true),
    ];
    scan(
        &catalog,
        v4,
        &[file("a", one), link("h1"), link("h2"), file("new", linked)],
        &unread,
    )?;
    let expected = [
        row("a", 1, 1, Some(2), 1, None, 0),
        row("copy", 2, 1, Some(3), 1, None, 0),
        row("deleted", 3, 1, Some(2), 3, None, 0),
        row("h1", 4, 1, None, 2, Some(1), 0),
        row("h2", 5, 1, None, 2, Some(1), 0),
        row("old", 6, 1, Some(2), 2, None, 0),
        row("torn", 7, 1, Some(2), 3, None, 0),
        row("item", 8, 1, Some(3), 3, None, 0),
        row("a", 9, 3, Some(3), 4, None, 0),
        row("new", 10, 3, None, 2, None, 0),
        row("torn", 11, 3, Some(3), 3, None, 1),
        row("a", 12, 4, None, 1, None, 0),
        row("copy", 13, 4, None, 1, None, 2),
        row("torn", 14, 4, None, 3, None, 3),
        row("item", 15, 4, None, 3, None, 2),
    ];
    assert_eq!(entries(&catalog)?, expected);
    assert_eq!(catalog.unread_roots(v4)?, unread);
    let details3 = catalog.version_details(v3)?.context("version 3")?;
    let details4 = catalog.version_details(v4)?.context("version 4")?;
    assert_eq!(details3.files_torn, 1);
    assert_eq!(
        (
            details4.files_read,
            details4.files_carried,
            details4.files_unread,
            details4.files_torn,
            details4.meta_omitted
        ),
        (4, 3, 3, 1, 4)
    );
    assert_eq!(
        catalog.mount_points()?.get(Path::new("/src/tree")),
        Some(&(u64::MAX, 42))
    );

    let conn = catalog.pool.get()?;
    conn.execute(
        "INSERT INTO Destinations (dest_id, kind, target, ident) VALUES
             (1, 'filesystem', '/disk', randomblob(16))",
        [],
    )?;
    crate::db::sqlite::tests::credit(&catalog, 1, 10)?;
    crate::db::sqlite::packs::insert_test_key(&conn, 1, [1; 16])?;
    conn.execute_batch(
        "INSERT INTO Encodings (enc_id, chunk_id, key_id, seq, codec, enc_len, enc_hash)
         SELECT chunk_id, chunk_id, 1, chunk_id, 0, 16 + size, randomblob(32) FROM Chunks;
         INSERT INTO Packs (pack_id, hash, len, body_len)
         SELECT 1, randomblob(32), 16 + sum(enc_len), 16 + sum(enc_len) FROM Encodings;
         INSERT INTO PackEntries
         SELECT 1, 16 + coalesce(sum(enc_len) OVER (
             ORDER BY enc_id ROWS BETWEEN UNBOUNDED PRECEDING AND 1 PRECEDING
         ), 0), enc_id FROM Encodings;
         INSERT INTO PackCopies (pack_id, dest_id, state, recorded_gen)
         VALUES (1, 1, 'verified', 1);",
    )?;
    let body_len: i64 = conn.query_row("SELECT body_len FROM Packs", [], |row| row.get(0))?;
    conn.execute(
        "UPDATE Packs SET len = ?1",
        [i64::try_from(crate::format1::padding::padme(
            u64::try_from(body_len)?,
        )?)?],
    )?;
    drop(conn);
    catalog.check()?;
    let scratch = tempfile::NamedTempFile::new_in(dir.path())?;
    let mark = catalog.mark_retention(scratch.path(), |version, _, _| Ok(version != v3))?;
    mark.check_witnesses(|_, _, _| Ok(true))?.commit()?;
    catalog.check()?;
    assert_eq!(
        entries(&catalog)?,
        expected
            .into_iter()
            .filter(|entry| !matches!(entry.id, 9 | 11))
            .collect::<Vec<_>>()
    );
    assert_eq!(catalog.restore_entries(v3)?, []);
    assert_eq!(catalog.restore_entries(v4)?.len(), 7);
    assert_eq!(catalog.count_rows("Contents")?, 3);
    assert_eq!(catalog.create_version()?, 5);
    Ok(())
}

#[test]
fn reopening_between_transactions_keeps_intervals_and_clamps_the_clock() -> Result<()> {
    const CHILD_DB: &str = "BACKUP_TEST_STOP_AFTER_VERSION_START";
    const STOPPED: i32 = 73;
    const STARTED: i64 = 4_000_000_000;
    if let Some(db) = std::env::var_os(CHILD_DB) {
        let catalog = SqliteCatalog::open(Path::new(&db))?;
        catalog.create_scanned_version(STARTED + 1, Some(STARTED + 2))?;
        std::process::exit(STOPPED);
    }
    let (dir, catalog) = catalog()?;
    let path = dir.path().join("history.db");
    let hash = content(&catalog, "whole")?;
    let file = ScannedFile::of("/src/file", hash);
    let original = catalog.create_scanned_version(STARTED, Some(STARTED - 1))?;
    scan(&catalog, original, std::slice::from_ref(&file), &[])?;
    let times = catalog
        .version_details(original)?
        .context("first version")?;
    assert_eq!(
        (times.started_at, times.scanned_at, times.completed_at),
        (STARTED, STARTED, STARTED)
    );
    let before = entries(&catalog)?;
    drop(catalog);
    let child = std::process::Command::new(std::env::current_exe()?)
        .args([
            "--exact",
            "db::sqlite::history::tests::reopening_between_transactions_keeps_intervals_and_clamps_the_clock",
            "--nocapture",
        ])
        .env(CHILD_DB, &path)
        .output()?;
    assert_eq!(child.status.code(), Some(STOPPED), "{child:?}");
    let stopped = original + 1;
    let catalog = SqliteCatalog::open(&path)?;
    catalog.check()?;
    assert_eq!(entries(&catalog)?, before);
    assert!(!catalog.is_completed_version(stopped)?);

    let mut changed = file;
    changed.observed.attributes.mode = 0o600;
    let conn = catalog.pool.get()?;
    conn.execute_batch(
        "CREATE TRIGGER stop_before_complete BEFORE UPDATE OF completed_at ON Versions
         BEGIN SELECT RAISE(ABORT, 'interrupted'); END;",
    )?;
    assert!(scan(&catalog, stopped, std::slice::from_ref(&changed), &[]).is_err());
    assert_eq!(entries(&catalog)?, before);
    conn.execute_batch("DROP TRIGGER stop_before_complete")?;
    drop(conn);
    drop(catalog);

    let catalog = SqliteCatalog::open(&path)?;
    catalog.check()?;
    let retried = catalog.create_version()?;
    assert_eq!(retried, stopped + 1);
    scan(&catalog, retried, &[changed], &[])?;
    drop(catalog);
    let catalog = SqliteCatalog::open(&path)?;
    let after = entries(&catalog)?;
    assert_eq!(
        after
            .iter()
            .map(|e| (e.id, e.first, e.last))
            .collect::<Vec<_>>(),
        [(1, original, Some(stopped)), (2, retried, None)]
    );
    catalog.check()
}

#[test]
fn a_later_observation_replaces_omission_without_rewriting_history() -> Result<()> {
    let (_dir, catalog) = catalog()?;
    let hash = content(&catalog, "a")?;
    let mut file = ScannedFile::of(PathBuf::from("/src/file"), hash);
    scan(
        &catalog,
        catalog.create_version()?,
        std::slice::from_ref(&file),
        &[],
    )?;
    file.observed.attributes.flags = crate::utils::file_flags::Observation::Known(0);
    file.observed.attributes.birth_time = Some((-2, 750_000_000));
    scan(&catalog, catalog.create_version()?, &[file], &[])?;
    let conn = catalog.pool.get()?;
    let mut rows = conn.prepare(
        "SELECT first_version, btime_sec, btime_nsec, flags, flags_state, attrs_state, acl_state
         FROM Entries ORDER BY first_version",
    )?;
    assert_eq!(
        rows.query_map([], |r| Ok((
            r.get::<_, i64>(0)?,
            r.get::<_, Option<i64>>(1)?,
            r.get::<_, Option<i64>>(2)?,
            r.get::<_, Option<i64>>(3)?,
            r.get::<_, i64>(4)?,
            r.get::<_, i64>(5)?,
            r.get::<_, i64>(6)?,
        )))?
        .collect::<rusqlite::Result<Vec<_>>>()?,
        [
            (1, None, None, None, 4, 4, 4),
            (2, Some(-2), Some(750_000_000), None, 0, 4, 4)
        ]
    );
    assert_eq!(
        catalog
            .restore_entries(2)?
            .first()
            .context("restorable file")?
            .attributes
            .flags,
        crate::utils::file_flags::Observation::Known(0)
    );
    Ok(())
}

#[test]
fn another_system_restarts_open_intervals_and_marks_carried_platform_fields_omitted() -> Result<()>
{
    let (_dir, catalog) = catalog()?;
    let hash = content(&catalog, "file")?;
    let mut file = ScannedFile::of("/src/file", hash);
    file.observed.attributes.flags = crate::utils::file_flags::Observation::Known(1024);
    let old = catalog.create_version()?;
    scan(&catalog, old, &[file], &[])?;
    let conn = catalog.pool.get()?;
    let foreign = if std::env::consts::OS == "linux" {
        "freebsd"
    } else {
        "linux"
    };
    conn.execute(
        "UPDATE Versions SET system = ?1 WHERE version_id = ?2",
        params![foreign, old],
    )?;
    // An access ACL that was looked at and lost there.
    conn.execute(
        "UPDATE Entries SET attrs_capture = 2, attrs_missing = 4, access_acl = 3, attrs_state = 0,
             acl_state = 3, attrs_system = ?1",
        [if foreign == "freebsd" { 3 } else { 1 }],
    )?;
    conn.execute("UPDATE StatCache SET racy = 0, attrs_seen = 1", [])?;
    let next = catalog.create_version()?;
    scan(
        &catalog,
        next,
        &[],
        &[UnreadRoot {
            path: "/src/file".into(),
            subtree: false,
            reason: "unreadable".into(),
            reason_code: i64::from(libc::EACCES),
            kind: UnreadKind::Other,
        }],
    )?;
    let mut stmt = conn.prepare(
        "SELECT first_version, last_version, state, flags, flags_state
         FROM Entries LEFT JOIN Ends USING (entry_id) ORDER BY first_version",
    )?;
    let rows = stmt
        .query_map([], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, Option<i64>>(1)?,
                r.get::<_, i64>(2)?,
                r.get::<_, Option<i64>>(3)?,
                r.get::<_, i64>(4)?,
            ))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    assert_eq!(
        rows,
        [(old, Some(old), 0, Some(1024), 1), (next, None, 2, None, 4)]
    );
    // The loss stays told, on the new system, and the file is looked at again.
    let carried: [i64; 7] = conn.query_one(
        "SELECT access_acl, acl_state, attrs_state, attrs_missing, attrs_system, racy, attrs_seen
         FROM Entries JOIN StatCache USING (entry_id) WHERE first_version = ?1",
        [next],
        |r| {
            Ok([
                r.get(0)?,
                r.get(1)?,
                r.get(2)?,
                r.get(3)?,
                r.get(4)?,
                r.get(5)?,
                r.get(6)?,
            ])
        },
    )?;
    let native = i64::from(crate::utils::attributes::SYSTEM);
    assert_eq!(carried, [3, 3, 0, 2, native, 1, 0]);
    assert_eq!(catalog.current_missing_attributes()?, 1);
    // This counts what the run itself looked at, never what it carried.
    let details = catalog.version_details(next)?.context("carried version")?;
    assert_eq!((details.files_carried, details.meta_omitted), (1, 0));
    Ok(())
}

#[test]
fn account_errors_preserve_only_names_for_the_same_numeric_ids() -> Result<()> {
    let (_dir, catalog) = catalog()?;
    let hash = content(&catalog, "file")?;
    let original = ScannedFile::of("/src/file", hash);
    let first = catalog.create_version()?;
    scan(&catalog, first, std::slice::from_ref(&original), &[])?;
    let conn = catalog.pool.get()?;
    conn.execute_batch(
        "DELETE FROM Names WHERE name_id NOT IN (
             SELECT user_name_id FROM Entries UNION SELECT group_name_id FROM Entries
         );
         INSERT INTO Names (kind, name) VALUES ('user', x'617363616E2D75736572'),
                                                ('group', x'617363616E2D67726F7570');
         UPDATE Entries SET user_name_id = (SELECT max(name_id) - 1 FROM Names),
                            group_name_id = (SELECT max(name_id) FROM Names);",
    )?;
    let names = |version| {
        conn.query_row(
            "SELECT user_name_id, group_name_id FROM Entries WHERE first_version = ?1",
            [version],
            |row| Ok((row.get::<_, Option<i64>>(0)?, row.get::<_, Option<i64>>(1)?)),
        )
    };
    let first_names = names(first)?;
    ACCOUNT_LOOKUP_ERROR.set(Some(libc::EIO));
    let result = (|| -> Result<()> {
        scan(
            &catalog,
            catalog.create_version()?,
            std::slice::from_ref(&original),
            &[],
        )?;
        assert_eq!(entries(&catalog)?.len(), 1);
        let mut changed = original;
        changed.observed.attributes.gid += 1;
        let next = catalog.create_version()?;
        scan(&catalog, next, &[changed], &[])?;
        assert_eq!(names(next)?, (first_names.0, None));
        Ok(())
    })();
    ACCOUNT_LOOKUP_ERROR.set(None);
    result
}

#[test]
fn a_large_link_group_allows_different_content_for_a_carried_name() -> Result<()> {
    let (_dir, catalog) = catalog()?;
    let old = content(&catalog, "one")?;
    let new = content(&catalog, "two")?;
    let mut file = ScannedFile::of("/src/first", old);
    file.observed.signature.ino = 17;
    file.observed.signature.nlink = 2;
    let mut second = file.clone();
    second.path = "/src/second".into();
    scan(
        &catalog,
        catalog.create_version()?,
        &[file.clone(), second.clone()],
        &[],
    )?;
    file.hash = new;
    second.hash = new;
    scan(&catalog, catalog.create_version()?, &[file, second], &[])?;

    let conn = catalog.pool.get()?;
    conn.execute_batch(
        "UPDATE Entries SET link_group = (SELECT min(link_group) FROM LinkGroups);
         WITH RECURSIVE n(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM n WHERE i<20000)
         INSERT INTO Entries (path_id, name, kind, content_id, size, first_version,
                              mode, uid, gid, mtime_sec, mtime_nsec, link_group)
         SELECT path_id, CAST(printf('link-%05d', i) AS BLOB), kind, content_id, size,
                first_version, mode, uid, gid, mtime_sec, mtime_nsec, link_group
         FROM Entries CROSS JOIN n WHERE entry_id = 3;",
    )?;
    catalog.check()?;
    conn.execute(
        "UPDATE Entries SET content_id = (SELECT min(content_id) FROM Contents), state = 2
         WHERE name = CAST('link-20000' AS BLOB)",
        [],
    )?;
    catalog.check()
}

#[test]
fn unsupported_attributes_cannot_authorize_removing_restore_target_attributes() -> Result<()> {
    let (_dir, catalog) = catalog()?;
    let hash = content(&catalog, "one")?;
    let version = catalog.create_version()?;
    scan(
        &catalog,
        version,
        &[ScannedFile::of("/src/file", hash)],
        &[],
    )?;
    let conn = catalog.pool.get()?;
    conn.execute(
        "UPDATE Entries SET attrs_capture = 1, attrs_system = ?1, access_acl = 1",
        [crate::utils::attributes::SYSTEM],
    )?;
    for (state, expected) in [(0, 1), (2, 2), (4, 2)] {
        conn.execute("UPDATE Entries SET attrs_state = ?1", [state])?;
        catalog.check()?;
        let restored = catalog
            .restore_snapshot("history", Some(version), None)?
            .context("version missing")?;
        assert_eq!(
            restored
                .files
                .first()
                .context("file missing")?
                .extended
                .state,
            expected
        );
    }
    Ok(())
}

#[test]
fn file_flag_states_and_unknown_bits_round_trip() -> Result<()> {
    use crate::utils::file_flags::Observation;

    let (_dir, catalog) = catalog()?;
    let hash = content(&catalog, "flags")?;
    let mut file = ScannedFile::of("/src/file", hash);
    for flags in [
        Observation::Omitted,
        Observation::Unsupported,
        Observation::Unreadable,
        Observation::Known(0),
        Observation::Known(0x8000_0000_0000_0001),
    ] {
        file.observed.attributes.flags = flags;
        let version = catalog.create_version()?;
        scan(&catalog, version, std::slice::from_ref(&file), &[])?;
        let restored = catalog.restore_entries(version)?;
        assert_eq!(
            restored
                .first()
                .context("file in version")?
                .attributes
                .flags,
            flags
        );
    }
    Ok(())
}
