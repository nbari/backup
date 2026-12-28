//! Checkout tests against the backup captured at the 0.5.1 tag.

mod recovery;
mod replay;
mod restored;
mod working;

use super::{
    Change, Formats, Migration, RELEASE_SCHEMA, SqliteCatalog, bring_forward, check_formats,
    formats, write_listing,
};
use crate::{
    db::sqlite::migrate::test_formats,
    engine::{
        catalog_pages::testing::{FOUNDING_PHRASE, OTHER_PHRASE},
        lock::CatalogLock,
        testing::temp_config,
    },
};
use anyhow::{Context as _, Result};
use replay::{Bucket, Capture};
use rusqlite::Connection;
use std::{
    fs,
    os::unix::fs::PermissionsExt as _,
    path::{Path, PathBuf},
};
use tempfile::TempDir;

fn data() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/compat/0.5.1/data")
}

const SCHEMA_49: &str = concat!(
    include_str!("../../../../../tests/fixtures/catalog/schema-48.sql"),
    "CREATE TABLE History (version INTEGER PRIMARY KEY) STRICT;",
);
const SCHEMA_50: &str = concat!(
    include_str!("../../../../../tests/fixtures/catalog/schema-48.sql"),
    "CREATE TABLE History (version INTEGER PRIMARY KEY, copies INTEGER) STRICT;",
);
const UPGRADE: Formats = Formats {
    oldest: 48,
    current: 50,
    schemas: &[RELEASE_SCHEMA, SCHEMA_49, SCHEMA_50],
    steps: &[
        Migration {
            release: "0.6.0",
            apply: |tx, _| {
                tx.execute_batch(
                    "CREATE TABLE History (version INTEGER PRIMARY KEY) STRICT;
                     INSERT INTO History SELECT version_id FROM Versions WHERE NOT pruned;",
                )?;
                Ok(())
            },
        },
        Migration {
            release: "0.7.0",
            apply: |tx, _| {
                tx.execute_batch(
                    "ALTER TABLE History ADD COLUMN copies INTEGER;
                     UPDATE History SET copies = (SELECT count(*) FROM HeldVersions
                                                  WHERE version_id = History.version);",
                )?;
                Ok(())
            },
        },
    ],
};

fn replace(listing: &mut String, old: &str, new: &str) -> Result<()> {
    let at = listing
        .find(old)
        .with_context(|| format!("Missing {old}"))?;
    listing.replace_range(at..at + old.len(), new);
    Ok(())
}

const KEPT: &str = "table History version\n  2\n  3\n  4\n  6\n";
const CHANGES: &[Change] = &[
    |listing| {
        replace(
            listing,
            "table Config name,value\n",
            "table Config name,value\n  \"minimum_release:49\" \"0.6.0\"\n",
        )?;
        let at = listing
            .find("table KeyWraps ")
            .context("Missing KeyWraps")?;
        listing.insert_str(at, KEPT);
        Ok(())
    },
    |listing| {
        let at = listing
            .find("  \"public_key\"")
            .context("Missing public key")?;
        listing.insert_str(at, "  \"minimum_release:50\" \"0.7.0\"\n");
        replace(
            listing,
            KEPT,
            "table History version,copies\n  2 2\n  3 2\n  4 2\n  6 2\n",
        )
    },
];

fn compare(path: &Path, expected: &str, formats: Formats) -> Result<()> {
    let _formats = test_formats(formats);
    let catalog = SqliteCatalog::open_private_image(path)?;
    assert_eq!(catalog.format()?, formats.current);
    let db = Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    let mode: String = db.query_one("PRAGMA journal_mode", [], |row| row.get(0))?;
    assert_eq!(mode, "delete");
    formats.schema(formats.current)?.compare(&db)?;
    catalog.check()?;
    let mut actual = Vec::new();
    write_listing(&catalog, &mut actual)?;
    let actual = String::from_utf8(actual)?;
    // Report the first difference, not a dump of every wrap and pack.
    let mut rows = actual.split_inclusive('\n');
    for (i, line) in expected.split_inclusive('\n').enumerate() {
        assert_eq!(rows.next(), Some(line), "listing line {}", i + 1);
    }
    assert_eq!(rows.next(), None, "extra catalog rows");
    Ok(())
}

fn private_copy(input: &Path) -> Result<TempDir> {
    let dir = temp_config()?;
    let path = dir.path().join("t.db");
    fs::copy(input, &path)?;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
    Ok(dir)
}

fn migrated(input: &Path, chain: Formats, changes: &[Change]) -> Result<(TempDir, String)> {
    check_formats(chain, changes)?;
    let _formats = test_formats(chain);
    let dir = private_copy(input)?;
    let path = dir.path().join("t.db");
    let mut expected = fs::read_to_string(data().join("t.expected"))?;
    let lock = CatalogLock::try_acquire(dir.path(), "t")?;
    bring_forward(&path, &lock)?;
    // A standalone SQLite backup, not a byte copy of the pager header.
    compare(
        &dir.path().join("t.db.format-48"),
        &expected,
        Formats {
            oldest: 48,
            current: 48,
            schemas: &[RELEASE_SCHEMA],
            steps: &[],
        },
    )?;
    for change in changes {
        change(&mut expected)?;
    }
    compare(&path, &expected, chain)?;
    Ok((dir, expected))
}

#[test]
fn release_051_migrates_a_private_copy_of_a_read_only_catalog() -> Result<()> {
    let _formats = test_formats(UPGRADE);
    let dir = temp_config()?;
    let input = dir.path().join("t.db");
    fs::copy(data().join("t.db"), &input)?;
    fs::set_permissions(&input, fs::Permissions::from_mode(0o444))?;
    let (working, _) = migrated(&input, UPGRADE, CHANGES)?;
    let copy = working.path().join("t.db");
    assert_eq!(copy.metadata()?.permissions().mode() & 0o7777, 0o600);
    assert_eq!(input.metadata()?.permissions().mode() & 0o7777, 0o444);
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn release_051_migrates_intact_and_restores_from_either_site() -> Result<()> {
    let chain = formats();
    let (original, listing) = migrated(&data().join("t.db"), chain, super::CHANGES)?;
    let capture = Capture::read()?;
    // Only one target has objects. Do not detach the other in the catalog.
    let [_, remote] = &capture.destinations;
    for site in &capture.destinations {
        let cfg = temp_config()?;
        let target = capture.relocate(
            cfg.path(),
            (&original.path().join("t.db"), listing.clone()),
            Bucket::Shared,
        )?;
        let _served = if site.id == remote.id {
            Some(remote.serve(&target)?)
        } else {
            capture.disk(&cfg.path().join("disk"))?;
            None
        };
        for phrase in [FOUNDING_PHRASE, OTHER_PHRASE] {
            for version in [2, 3, 4, 6] {
                capture
                    .restore(cfg.path(), version, phrase)
                    .await
                    .with_context(|| {
                        format!(
                            "site {}, version {version}, founder={}",
                            site.id,
                            phrase == FOUNDING_PHRASE
                        )
                    })?;
            }
        }
    }
    Ok(())
}
