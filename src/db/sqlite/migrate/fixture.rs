//! Write and read back a catalog made by the engine, including stopped cleanup.

use super::{CATALOG_FORMAT, OLDEST_FORMAT, bring_forward, formats, schema, sequence};
use crate::{
    db::sqlite::SqliteCatalog,
    engine::lock::CatalogLock,
    utils::{format::escaped_path, stat::Special},
};
use anyhow::{Context, Result, ensure};
use rusqlite::{Connection, OpenFlags};
use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
};

const VERSIONS: &str = "SELECT version_id, timestamp, completed_at, pruned, needs_gen
    FROM Versions ORDER BY version_id";
const CONTENTS: &str = "SELECT hash FROM Contents ORDER BY hash";
const CHUNKS: &str = "SELECT hash FROM Chunks ORDER BY hash";
const TABLES: &str = "SELECT name FROM main.sqlite_schema
    WHERE type = 'table' AND substr(name, 1, 7) != 'sqlite_' ORDER BY name";

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/catalog")
}

pub(crate) fn write_schema_fixture() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("fresh.db");
    super::super::create_metadata_schema(&path)?;
    let text = schema::text(&Connection::open(&path)?)?;
    let path = fixtures().join(format!("schema-{CATALOG_FORMAT}.sql"));
    match fs::read_to_string(&path) {
        Ok(old) => ensure!(old == text, "Refusing to replace {}", escaped_path(&path)),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(path)?
                .write_all(text.as_bytes())?;
        }
        Err(err) => return Err(err.into()),
    }
    Ok(())
}

pub(crate) fn write_catalog_fixture(path: &Path) -> Result<()> {
    let stem = format!("format-{OLDEST_FORMAT}");
    let database = fixtures().join(format!("{stem}.db"));
    let expected = fixtures().join(format!("{stem}.expected"));
    let dir = tempfile::tempdir_in(fixtures())?;
    let image = dir.path().join("fixture.db");
    SqliteCatalog::open_to_read(path)?.paged_snapshot_into(&image)?;
    let reader = SqliteCatalog::open_private_image(&image)?;
    let listing = dir.path().join("listing");
    let mut out = fs::File::create_new(&listing)?;
    write_listing(&reader, &mut out)?;
    drop(out);
    drop(reader);
    fs::rename(image, database)?;
    fs::rename(listing, expected)?;
    Ok(())
}

pub(crate) fn prepare_fixtures() -> Result<()> {
    write_schema_fixture()?;
    for entry in fs::read_dir(fixtures())? {
        let entry = entry?;
        let name = entry.file_name();
        let obsolete = name
            .to_str()
            .and_then(|name| {
                if let Some(number) = name
                    .strip_prefix("schema-")
                    .and_then(|n| n.strip_suffix(".sql"))
                {
                    number.parse::<i64>().ok()
                } else {
                    let (number, ext) = name.strip_prefix("format-")?.split_once('.')?;
                    matches!(ext, "db" | "expected")
                        .then(|| number.parse::<i64>().ok())
                        .flatten()
                }
            })
            .is_some_and(|number| number < OLDEST_FORMAT);
        if obsolete {
            fs::remove_file(entry.path())?;
        }
    }
    Ok(())
}

fn write_listing(catalog: &SqliteCatalog, mut out: impl Write) -> Result<()> {
    let conn = Connection::open_with_flags(catalog.db_path(), OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    {
        let mut query = conn.prepare(VERSIONS)?;
        let mut rows = query.query([])?;
        while let Some(row) = rows.next()? {
            let id: i64 = row.get(0)?;
            let timestamp: i64 = row.get(1)?;
            let completed_at: Option<i64> = row.get(2)?;
            let pruned: bool = row.get(3)?;
            let needs_gen: i64 = row.get(4)?;
            writeln!(
                out,
                "version {id} timestamp={timestamp} completed_at={completed_at:?} pruned={pruned} needs_gen={needs_gen}"
            )?;
            if completed_at.is_some() {
                write_version(catalog, id, &mut out)?;
            }
        }
    }
    write_contents(catalog, &conn, &mut out)?;
    write_locations(catalog, &conn, &mut out)?;
    for name in ["Entries", "LinkGroups"] {
        let seq = sequence(&conn, name)?.with_context(|| format!("Missing {name} sequence"))?;
        writeln!(out, "sequence {name} {seq}")?;
    }
    write_rows(&conn, &mut out)
}

/// Every row of every table, in the order of its columns: what the catalog's
/// own queries leave out (an owner, a copy on its way out, a pending delete,
/// a head, a mount point) shows here when a step loses or changes it.
fn write_rows(conn: &Connection, out: &mut impl Write) -> Result<()> {
    use rusqlite::types::ValueRef;
    let tables = conn
        .prepare(TABLES)?
        .query_map([], |row| row.get::<_, String>(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    for table in tables {
        let name = schema::quote(&table);
        let columns = conn
            .prepare(&format!("SELECT * FROM main.{name}"))?
            .column_count();
        let order = (1..=columns)
            .map(|column| column.to_string())
            .collect::<Vec<_>>()
            .join(", ");
        let mut query = conn.prepare(&format!("SELECT * FROM main.{name} ORDER BY {order}"))?;
        writeln!(
            out,
            "table {table} {}",
            query.column_names().collect::<Vec<_>>().join(",")
        )?;
        let mut rows = query.query([])?;
        while let Some(row) = rows.next()? {
            write!(out, " ")?;
            for column in 0..columns {
                match row.get_ref(column)? {
                    ValueRef::Null => write!(out, " NULL")?,
                    ValueRef::Integer(value) => write!(out, " {value}")?,
                    ValueRef::Real(value) => write!(out, " {value:?}")?,
                    ValueRef::Text(value) => match std::str::from_utf8(value) {
                        Ok(text) => write!(out, " {text:?}")?,
                        Err(_) => write!(out, " text:{}", hex::encode(value))?,
                    },
                    ValueRef::Blob(value) => write!(out, " x'{}'", hex::encode(value))?,
                }
            }
            writeln!(out)?;
        }
    }
    Ok(())
}

/// The listing without the rows of the tables a step changed, which the test
/// of that step reads itself.
fn without(listing: &str, changed: &[&str]) -> String {
    let mut left_out = false;
    let mut kept = String::with_capacity(listing.len());
    for line in listing.split_inclusive('\n') {
        if !line.starts_with(' ') {
            left_out = line
                .strip_prefix("table ")
                .and_then(|rest| rest.split(' ').next())
                .is_some_and(|table| changed.contains(&table));
        }
        if !left_out {
            kept.push_str(line);
        }
    }
    kept
}

fn write_version(catalog: &SqliteCatalog, version: i64, out: &mut impl Write) -> Result<()> {
    for entry in catalog.restore_entries(version)? {
        let path = hex::encode(entry.path.as_os_str().as_encoded_bytes());
        let attr = entry.attributes;
        let size = catalog.content_manifest(&entry.hash)?.size;
        writeln!(
            out,
            "  file {path} mode={:04o} mtime={}.{:09} size={size} content={} link={:?}",
            attr.mode,
            attr.mtime_sec,
            attr.mtime_nsec,
            entry.hash.to_hex(),
            entry.link_group
        )?;
    }
    for entry in catalog.other_entries(version)? {
        let path = hex::encode(entry.path.as_os_str().as_encoded_bytes());
        let attr = entry.attributes;
        write!(
            out,
            "  {} {path} mode={:04o} mtime={}.{:09} size=- content=- link=-",
            entry.special.kind(),
            attr.mode,
            attr.mtime_sec,
            attr.mtime_nsec
        )?;
        if let Special::Symlink(target) = entry.special {
            write!(
                out,
                " target={}",
                hex::encode(target.as_os_str().as_encoded_bytes())
            )?;
        }
        writeln!(out)?;
    }
    for root in catalog.unread_roots(version)? {
        let path = hex::encode(root.path.as_os_str().as_encoded_bytes());
        writeln!(out, "  unread {path} subtree={}", root.subtree)?;
    }
    Ok(())
}

fn write_contents(catalog: &SqliteCatalog, conn: &Connection, out: &mut impl Write) -> Result<()> {
    let mut query = conn.prepare(CONTENTS)?;
    let mut rows = query.query([])?;
    while let Some(row) = rows.next()? {
        let id: crate::utils::hash::ContentId = row.get(0)?;
        let manifest = catalog.content_manifest(&id)?;
        writeln!(
            out,
            "content {} size={} chunks={}",
            id.to_hex(),
            manifest.size,
            manifest.chunks
        )?;
        let mut from = 0;
        while from < manifest.chunks {
            let page = catalog.manifest_page(&manifest, from)?;
            ensure!(!page.is_empty(), "Incomplete content {}", id.to_hex());
            for chunk in page {
                writeln!(
                    out,
                    "  chunk {} seq={} offset={} size={}",
                    hex::encode(chunk.hash.as_bytes()),
                    chunk.seq,
                    chunk.offset,
                    chunk.size
                )?;
                from = chunk.seq + 1;
            }
        }
    }
    Ok(())
}

fn write_locations(catalog: &SqliteCatalog, conn: &Connection, out: &mut impl Write) -> Result<()> {
    let mut query = conn.prepare(CHUNKS)?;
    let mut rows = query.query([])?;
    while let Some(row) = rows.next()? {
        let hash = crate::utils::chunk::ChunkHash::from_bytes(row.get(0)?);
        writeln!(out, "locations {}", hex::encode(hash.as_bytes()))?;
        let mut from = (0, 0);
        loop {
            let page = catalog.encoding_sources(hash, from)?;
            if page.is_empty() {
                break;
            }
            for location in page {
                writeln!(
                    out,
                    "  pack {} len={} offset={} encoding={} encoding_len={} key={} seq={} holders={:?}",
                    location.pack.to_hex(),
                    location.pack_len,
                    location.offset,
                    hex::encode(location.digest.hash),
                    location.digest.len,
                    location.key_id,
                    location.seq,
                    location.holders
                )?;
                from = location.cursor;
            }
        }
    }
    Ok(())
}

fn copy() -> Result<(tempfile::TempDir, PathBuf, Vec<u8>)> {
    let dir = crate::engine::testing::temp_config()?;
    let path = dir.path().join("t.db");
    let stem = format!("format-{OLDEST_FORMAT}");
    fs::copy(fixtures().join(format!("{stem}.db")), &path)?;
    let expected = fs::read(fixtures().join(format!("{stem}.expected")))?;
    let conn = Connection::open_with_flags(&path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    assert_eq!(
        conn.query_row("PRAGMA journal_mode", [], |row| row.get::<_, String>(0))?,
        "delete"
    );
    assert_eq!(super::format_number(&conn)?, OLDEST_FORMAT);
    Ok((dir, path, expected))
}

fn compare(path: &Path, expected: &[u8], changed: &[&str]) -> Result<()> {
    let catalog = SqliteCatalog::open_to_read(path)?;
    catalog.check()?;
    let conn = catalog.pool.get()?;
    super::super::assert_indexed_queries(
        &conn,
        [VERSIONS, CONTENTS, CHUNKS].map(|sql| (sql, sql)),
    )?;
    drop(conn);
    let mut actual = Vec::new();
    write_listing(&catalog, &mut actual)?;
    assert_eq!(
        without(std::str::from_utf8(&actual)?, changed),
        without(std::str::from_utf8(expected)?, changed)
    );
    Ok(())
}

#[test]
fn migration_fixture_listing_leaves_out_only_the_tables_named() {
    let listing = "version 1\n  file a\ntable A x\n  1\ntable AB x\n  2\nsequence A 3\n";
    assert_eq!(without(listing, &[]), listing);
    assert_eq!(
        without(listing, &["A"]),
        "version 1\n  file a\ntable AB x\n  2\nsequence A 3\n"
    );
}

/// The listing sees a change of any row, also where no query of the catalog
/// tells it: here the owner of an entry, a copy on its way out that is
/// settled, a pending delete that is gone and a head no longer retained.
#[test]
fn migration_fixture_listing_sees_every_row() -> Result<()> {
    for (change, table) in [
        (
            "UPDATE Entries SET uid = uid + 1 WHERE entry_id = (SELECT min(entry_id) FROM Entries)",
            "Entries",
        ),
        (
            "UPDATE PackCopies SET state = 'deleted' WHERE state = 'retiring'",
            "PackCopies",
        ),
        (
            "DELETE FROM DeleteIntents WHERE rowid = (SELECT max(rowid) FROM DeleteIntents)",
            "DeleteIntents",
        ),
        (
            "UPDATE PublicationHeads SET retained = 0 WHERE retained != 0",
            "PublicationHeads",
        ),
        (
            "UPDATE Destinations SET target = target || 'x' WHERE dest_id = 1",
            "Destinations",
        ),
        ("DELETE FROM MountPoints", "MountPoints"),
        (
            "DELETE FROM HeldVersions WHERE version_id = (SELECT max(version_id) FROM HeldVersions)",
            "HeldVersions",
        ),
    ] {
        let (_dir, path, expected) = copy()?;
        let conn = Connection::open(&path)?;
        conn.execute_batch("PRAGMA foreign_keys = OFF")?;
        ensure!(conn.execute(change, [])? > 0, "{change} changed nothing");
        let mut actual = Vec::new();
        write_rows(&conn, &mut actual)?;
        let actual = String::from_utf8(actual)?;
        let expected = std::str::from_utf8(&expected)?;
        let rows = expected
            .find("table ")
            .and_then(|at| expected.get(at..))
            .context("No rows in the expected listing")?;
        assert_ne!(actual, rows, "{change}");
        assert_eq!(
            without(&actual, &[table]),
            without(rows, &[table]),
            "{change}"
        );
    }
    Ok(())
}

#[test]
fn migration_fixture_opens_and_matches_its_expected_history() -> Result<()> {
    let (dir, path, expected) = copy()?;
    let lock = CatalogLock::try_acquire(dir.path(), "t")?;
    let before = fs::read(&path)?;
    bring_forward(&path, &lock)?;
    if OLDEST_FORMAT == CATALOG_FORMAT {
        assert_eq!(fs::read(&path)?, before);
        assert!(
            !dir.path()
                .join(format!("t.db.format-{OLDEST_FORMAT}"))
                .exists()
        );
    }
    compare(&path, &expected, &[])
}

#[test]
fn migration_fixture_rebuilds_real_entries_and_link_groups_without_reusing_ids() -> Result<()> {
    use super::{Formats, Migration, test_formats};
    const SCHEMA: &str = include_str!("../../../../tests/fixtures/catalog/schema-48.sql");
    const ADD: &str = "CREATE TABLE History (completed INTEGER NOT NULL) STRICT";
    const TARGET: &str = concat!(
        include_str!("../../../../tests/fixtures/catalog/schema-48.sql"),
        "\nCREATE TABLE History (completed INTEGER NOT NULL) STRICT;",
    );
    let (dir, path, expected) = copy()?;
    let lock = CatalogLock::try_acquire(dir.path(), "t")?;
    // Keep using the format-48 fixture for the synthetic rebuild while it
    // remains the oldest supported format.
    ensure!(
        OLDEST_FORMAT == 48,
        "Update the fixture rebuild for the new oldest format"
    );
    let _formats = test_formats(Formats {
        oldest: 48,
        current: 50,
        schemas: &[SCHEMA, SCHEMA, TARGET],
        steps: &[
            Migration {
                release: "rebuild test",
                apply: |tx, rebuild| {
                    rebuild.tables(tx, |tables| {
                        for name in ["Entries", "LinkGroups"] {
                            tables.table(name, |tx, new| {
                                tx.execute_batch(&format!(
                                    "INSERT INTO {new} SELECT * FROM {name}"
                                ))?;
                                Ok(())
                            })?;
                        }
                        Ok(())
                    })
                },
            },
            Migration {
                release: "history test",
                apply: |tx, _| {
                    tx.execute(ADD, [])?;
                    tx.execute("INSERT INTO History SELECT count(*) FROM Versions WHERE completed_at IS NOT NULL", [])?;
                    Ok(())
                },
            },
        ],
    });
    bring_forward(&path, &lock)?;
    let db = Connection::open(&path)?;
    formats().schema(50)?.compare(&db)?;
    assert_eq!(
        db.query_row("SELECT completed FROM History", [], |row| row
            .get::<_, i64>(0))?,
        4
    );
    // The table the second step added is the only one the fixture lacks.
    compare(&path, &expected, &["History"])
}
