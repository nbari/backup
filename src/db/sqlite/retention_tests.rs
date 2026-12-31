//! The explicit retention of an S3 destination in the catalog: its checks,
//! what an edit of it changes and owes, and what a detached row keeps.

use super::{Idents, SqliteCatalog};
use crate::storage::{retention::Retention, s3::protection::RetentionMode};
use anyhow::Result;
use rusqlite::Connection;

const BUCKET: &str = "s3://bucket/b";
const OTHER: &str = "s3://bucket/c";
const DISK: &str = "/mnt/a";

fn retention(mode: RetentionMode, days: u32) -> Result<Retention> {
    Retention::new(mode, days)
}

fn idents() -> Idents {
    Idents::from([
        (BUCKET.to_string(), [2; 16]),
        (OTHER.to_string(), [3; 16]),
        (DISK.to_string(), [1; 16]),
    ])
}

fn targets() -> Vec<String> {
    vec![DISK.to_string(), BUCKET.to_string(), OTHER.to_string()]
}

fn catalog() -> Result<(tempfile::TempDir, SqliteCatalog, std::path::PathBuf)> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("catalog");
    let catalog = SqliteCatalog::initialize(&path)?;
    catalog.set_destinations(&targets(), &idents())?;
    Ok((dir, catalog, path))
}

fn recorded(catalog: &SqliteCatalog, target: &str) -> Result<Option<Retention>> {
    Ok(catalog
        .destinations()?
        .into_iter()
        .find(|destination| destination.target == target)
        .and_then(|destination| destination.retention))
}

fn debt(path: &std::path::Path) -> Result<i64> {
    Ok(Connection::open(path)?.query_row(
        "SELECT copies_changed_gen FROM Generations",
        [],
        |row| row.get(0),
    )?)
}

/// Raise the generation the next publication takes, as a publication at
/// the disk does with its floor.
fn advance_generation(path: &std::path::Path) -> Result<()> {
    Connection::open(path)?.execute(
        "UPDATE Destinations SET floor_gen = floor_gen + 5, floor_head = zeroblob(32)
         WHERE target = ?1",
        [DISK],
    )?;
    Ok(())
}

#[test]
fn the_catalog_checks_the_pair_the_range_the_mode_and_the_kind() -> Result<()> {
    let (_dir, _catalog, path) = catalog()?;
    let conn = Connection::open(&path)?;
    let set = |sql: &str| conn.execute(sql, []);
    for refused in [
        "UPDATE Destinations SET s3_retention_mode = 'COMPLIANCE' WHERE target = 's3://bucket/b'",
        "UPDATE Destinations SET s3_retention_days = 3 WHERE target = 's3://bucket/b'",
        "UPDATE Destinations SET s3_retention_mode = 'COMPLIANCE', s3_retention_days = 0 WHERE target = 's3://bucket/b'",
        "UPDATE Destinations SET s3_retention_mode = 'COMPLIANCE', s3_retention_days = 366 WHERE target = 's3://bucket/b'",
        "UPDATE Destinations SET s3_retention_mode = 'compliance', s3_retention_days = 3 WHERE target = 's3://bucket/b'",
        "UPDATE Destinations SET s3_retention_mode = 'FOREVER', s3_retention_days = 3 WHERE target = 's3://bucket/b'",
        "UPDATE Destinations SET s3_retention_mode = 'COMPLIANCE', s3_retention_days = 3 WHERE target = '/mnt/a'",
    ] {
        assert!(set(refused).is_err(), "{refused}");
    }
    for taken in [1, 365] {
        set(&format!(
            "UPDATE Destinations SET s3_retention_mode = 'GOVERNANCE', s3_retention_days = {taken} \
             WHERE target = 's3://bucket/b'"
        ))?;
    }
    Ok(())
}

#[test]
fn an_edit_sets_changes_and_clears_one_destination_and_owes_only_a_change() -> Result<()> {
    let (_dir, catalog, path) = catalog()?;
    let thirty = retention(RetentionMode::Compliance, 30)?;
    let ask = |wanted: Option<Retention>| {
        catalog.set_destinations_with(&targets(), &idents(), &[(BUCKET.to_string(), wanted)])
    };
    assert_eq!(recorded(&catalog, BUCKET)?, None);
    advance_generation(&path)?;
    let before = debt(&path)?;
    ask(None)?;
    assert_eq!(debt(&path)?, before, "clearing an unset one owes nothing");

    ask(Some(thirty))?;
    assert_eq!(recorded(&catalog, BUCKET)?, Some(thirty));
    assert_eq!(
        recorded(&catalog, OTHER)?,
        None,
        "no other destination changes"
    );
    let owed = debt(&path)?;
    assert!(owed > before);
    advance_generation(&path)?;
    ask(Some(thirty))?;
    assert_eq!(debt(&path)?, owed, "an identical setting owes nothing new");

    let governance = retention(RetentionMode::Governance, 365)?;
    ask(Some(governance))?;
    assert!(debt(&path)? > owed, "a changed setting owes again");
    assert_eq!(recorded(&catalog, BUCKET)?, Some(governance));
    ask(None)?;
    assert_eq!(recorded(&catalog, BUCKET)?, None);
    Ok(())
}

#[test]
fn an_edit_that_fails_changes_nothing_and_a_disk_takes_no_retention() -> Result<()> {
    let (_dir, catalog, path) = catalog()?;
    let thirty = retention(RetentionMode::Compliance, 30)?;
    let before = debt(&path)?;
    assert!(
        catalog
            .set_destinations_with(
                &targets(),
                &idents(),
                &[
                    (BUCKET.to_string(), Some(thirty)),
                    (DISK.to_string(), Some(thirty)),
                ],
            )
            .is_err()
    );
    assert_eq!(recorded(&catalog, BUCKET)?, None, "rolled back whole");
    assert_eq!(debt(&path)?, before);
    assert!(
        catalog
            .set_destinations_with(
                &targets(),
                &idents(),
                &[("s3://bucket/gone".to_string(), Some(thirty))],
            )
            .is_err()
    );
    Ok(())
}

#[test]
fn a_detached_row_keeps_its_retention_with_its_marker_and_an_edit_overrides_it() -> Result<()> {
    let (_dir, catalog, path) = catalog()?;
    let detached = format!("detached-s3:{}", "02".repeat(16));
    let thirty = retention(RetentionMode::Compliance, 30)?;
    let sixty = retention(RetentionMode::Governance, 60)?;
    catalog.set_destinations_with(&targets(), &idents(), &[(BUCKET.to_string(), Some(thirty))])?;
    Connection::open(&path)?.execute(
        "UPDATE Destinations SET kind = 'detached', target = ?2 WHERE target = ?1",
        [BUCKET, detached.as_str()],
    )?;
    let moved = "s3://bucket/moved".to_string();
    let now = vec![
        DISK.to_string(),
        detached.clone(),
        moved.clone(),
        OTHER.to_string(),
    ];
    let with_marker = Idents::from([
        (DISK.to_string(), [1; 16]),
        (moved.clone(), [2; 16]),
        (OTHER.to_string(), [3; 16]),
    ]);
    catalog.set_destinations(&now, &with_marker)?;
    assert_eq!(
        recorded(&catalog, &moved)?,
        Some(thirty),
        "the same marker is the same row, with its setting"
    );

    let settled = vec![DISK.to_string(), moved.clone(), OTHER.to_string()];
    catalog.set_destinations_with(&settled, &with_marker, &[(moved.clone(), Some(sixty))])?;
    assert_eq!(recorded(&catalog, &moved)?, Some(sixty));

    let fresh = "s3://bucket/fresh".to_string();
    let more = vec![fresh.clone()];
    catalog.set_destinations(&more, &Idents::from([(fresh.clone(), [7; 16])]))?;
    assert_eq!(
        recorded(&catalog, &fresh)?,
        None,
        "a new marker starts unset"
    );
    Ok(())
}
