//! Write and read back a catalog made by the engine, including stopped cleanup.

mod upgrade;
mod writer;
pub(crate) use writer::{prepare_fixtures, write_schema_fixture};

use super::{
    CATALOG_FORMAT, Formats, Migration, OLDEST_FORMAT, OLDEST_RELEASE, bring_forward, formats,
    schema, sequence,
};
use crate::{db::sqlite::SqliteCatalog, engine::lock::CatalogLock, utils::stat::Special};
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
const RELEASE_SCHEMA: &str = include_str!("../../../../tests/fixtures/catalog/schema-48.sql");

// One independent change to the release listing per step, in migration order.
type Change = fn(&mut String) -> Result<()>;
const CHANGES: &[Change] = &[|listing| {
    use std::fmt::Write as _;
    let mut next = String::with_capacity(listing.len());
    let mut suffix = "";
    for line in listing.lines() {
        if let Some(table) = line.strip_prefix("table ") {
            suffix = "";
            if table.starts_with("Chunks ") {
                next.push_str("table AttributeSets set_id,hash,data\n");
            } else if table.starts_with("Config ") {
                writeln!(&mut next, "{line}\n  \"minimum_release:49\" \"0.5.5\"")?;
                continue;
            } else if table.starts_with("Entries ") {
                writeln!(
                    &mut next,
                    "{line},attrs_id,attrs_state,access_acl,default_acl,attrs_missing,attrs_system"
                )?;
                suffix = " NULL 0 0 0 0 NULL";
                continue;
            } else if table.starts_with("StatCache ") {
                writeln!(&mut next, "{line},attrs_seen")?;
                suffix = " 0";
                continue;
            }
        }
        writeln!(&mut next, "{line}{suffix}")?;
    }
    *listing = next;
    Ok(())
}];

fn check_formats(chain: Formats, changes: &[Change]) -> Result<()> {
    ensure!(chain.oldest == 48, "The catalog floor moved from 48");
    let count = chain.offset(chain.current)?;
    ensure!(
        chain.steps.len() == count,
        "Expected {count} migration steps"
    );
    ensure!(chain.schemas.len() == count + 1, "Missing or extra schema");
    ensure!(
        chain.schemas.first() == Some(&RELEASE_SCHEMA),
        "Wrong initial schema"
    );
    ensure!(changes.len() == count, "Expected {count} listing changes");
    Ok(())
}

#[test]
fn migration_fixture_only_the_ceiling_can_move_with_a_step() -> Result<()> {
    let next = Formats {
        oldest: 48,
        current: 49,
        schemas: &[RELEASE_SCHEMA, RELEASE_SCHEMA],
        steps: &[Migration {
            release: "0.0.1",
            apply: |_, _| Ok(()),
        }],
    };
    let moved = Formats {
        oldest: 49,
        schemas: &[RELEASE_SCHEMA],
        steps: &[],
        ..next
    };
    let unchanged: &[Change] = &[|_| Ok(())];
    assert!(check_formats(moved, &[]).is_err());
    assert!(check_formats(Formats { steps: &[], ..next }, unchanged).is_err());
    assert!(
        check_formats(
            Formats {
                schemas: &[RELEASE_SCHEMA],
                ..next
            },
            unchanged
        )
        .is_err()
    );
    assert!(check_formats(next, &[]).is_err());
    check_formats(next, unchanged)
}

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/catalog")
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
pub(super) fn write_rows(conn: &Connection, out: &mut impl Write) -> Result<()> {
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

/// Isolate a deliberate edit in the test of the listing itself. Migration
/// comparisons always include every table.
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

fn copy() -> Result<(tempfile::TempDir, PathBuf, String)> {
    let dir = crate::engine::testing::temp_config()?;
    let path = dir.path().join("t.db");
    fs::copy(fixtures().join("format-48.db"), &path)?;
    let expected = fs::read_to_string(fixtures().join("format-48.expected"))?;
    let conn = Connection::open_with_flags(&path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    assert_eq!(
        conn.query_row("PRAGMA journal_mode", [], |row| row.get::<_, String>(0))?,
        "delete"
    );
    assert_eq!(super::format_number(&conn)?, 48);
    Ok((dir, path, expected))
}

fn compare(path: &Path, mut expected: String, changes: &[Change]) -> Result<()> {
    check_formats(formats(), changes)?;
    for change in changes {
        change(&mut expected)?;
    }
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
        String::from_utf8(actual)?,
        expected,
        "Migrated history differs"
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

/// The release files and the writer that must still open them are independent
/// of the fixture generator and of any synthetic format override.
#[test]
fn migration_fixture_opens_and_matches_its_expected_history() -> Result<()> {
    use sha2::{Digest, Sha256};

    assert_eq!(OLDEST_FORMAT, 48);
    assert_eq!(OLDEST_RELEASE, "0.5.1");
    const { assert!(CATALOG_FORMAT >= 48) };
    for (name, digest) in [
        (
            "schema-48.sql",
            "b7bf0b700050381549c8248b22fe857438bc62b8ba4fe07ae6b3dac1b56fe1bc",
        ),
        (
            "format-48.db",
            "ef2ccd9f783f79a15fbbd86c13ca403b2c28d782818a2aa5460894e30f6f939f",
        ),
        (
            "format-48.expected",
            "e2b22281374356e233cd8e53695db751ca9e438bd9c6d9ef2f8942a107c8fa90",
        ),
    ] {
        let bytes = fs::read(fixtures().join(name))?;
        assert_eq!(hex::encode(Sha256::digest(bytes)), digest, "{name}");
    }
    let (dir, path, expected) = copy()?;
    let lock = CatalogLock::try_acquire(dir.path(), "t")?;
    let before = fs::read(&path)?;
    bring_forward(&path, &lock)?;
    if OLDEST_FORMAT == CATALOG_FORMAT {
        assert_eq!(fs::read(&path)?, before);
        assert!(!dir.path().join("t.db.format-48").exists());
    }
    assert_eq!(SqliteCatalog::open(&path)?.format()?, CATALOG_FORMAT);
    compare(&path, expected, CHANGES)
}

#[test]
fn migration_fixture_rebuilds_real_entries_and_link_groups_without_reusing_ids() -> Result<()> {
    use super::test_formats;
    const ADD: &str = "CREATE TABLE History (completed INTEGER NOT NULL) STRICT";
    const TARGET: &str = concat!(
        include_str!("../../../../tests/fixtures/catalog/schema-48.sql"),
        "\nCREATE TABLE History (completed INTEGER NOT NULL) STRICT;",
    );
    let (dir, path, expected) = copy()?;
    let lock = CatalogLock::try_acquire(dir.path(), "t")?;
    let _formats = test_formats(Formats {
        oldest: 48,
        current: 50,
        schemas: &[RELEASE_SCHEMA, RELEASE_SCHEMA, TARGET],
        steps: &[
            Migration {
                release: "0.6.0",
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
                release: "0.7.0",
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
    // Each step adds its own stamp before public_key. The rebuild preserves
    // all rows; History counts the four completed versions of the fixture.
    compare(
        &path,
        expected,
        &[
            |listing| {
                let at = listing
                    .find("  \"public_key\"")
                    .context("Missing public key")?;
                listing.insert_str(at, "  \"minimum_release:49\" \"0.6.0\"\n");
                Ok(())
            },
            |listing| {
                let at = listing
                    .find("  \"public_key\"")
                    .context("Missing public key")?;
                listing.insert_str(at, "  \"minimum_release:50\" \"0.7.0\"\n");
                let at = listing
                    .find("table KeyWraps ")
                    .context("Missing KeyWraps")?;
                listing.insert_str(at, "table History completed\n  4\n");
                Ok(())
            },
        ],
    )
}
