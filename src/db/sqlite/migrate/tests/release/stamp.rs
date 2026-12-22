use super::*;

const NEXT: Formats = Formats {
    current: 49,
    schemas: &[CURRENT_SCHEMA; 2],
    steps: &[Migration {
        release: "1.20.0",
        apply: |tx, _| {
            tx.execute("INSERT INTO Config VALUES ('effect', 'once')", [])?;
            Ok(())
        },
    }],
    ..FLOOR
};

fn config(conn: &Connection) -> Result<Vec<(String, String)>> {
    Ok(conn
        .prepare("SELECT name, value FROM Config ORDER BY name")?
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?
        .collect::<rusqlite::Result<_>>()?)
}

#[test]
fn creation_stamps_only_above_48_and_48_tolerates_a_hint() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("t.db");
    let _floor = test_formats(FLOOR);
    create_metadata_schema(&path)?;
    let conn = Connection::open(&path)?;
    assert_eq!(format_number(&conn)?, 48);
    assert_eq!(config(&conn)?, Vec::new());
    conn.execute(
        "INSERT INTO Config VALUES ('minimum_release:48', '0.5.1')",
        [],
    )?;
    drop(conn);
    assert_eq!(SqliteCatalog::open_to_read(&path)?.format()?, 48);
    let _next = test_formats(NEXT);
    let fresh = dir.path().join("fresh.db");
    create_metadata_schema(&fresh)?;
    let conn = Connection::open(&fresh)?;
    assert_eq!(format_number(&conn)?, 49);
    assert_eq!(
        config(&conn)?,
        [("minimum_release:49".into(), "1.20.0".into())]
    );
    Ok(())
}

#[test]
fn step_stamp_and_effect_commit_together_or_not_at_all() -> Result<()> {
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("t.db");
    let _floor = test_formats(FLOOR);
    create_metadata_schema(&path)?;
    let mut conn = Connection::open(&path)?;
    let attempts = Arc::new(AtomicUsize::new(0));
    let seen = Arc::clone(&attempts);
    conn.commit_hook(Some(move || seen.fetch_add(1, Ordering::SeqCst) == 0))?;
    let _next = test_formats(NEXT);
    refusal(run_step(&mut conn, formats(), 48, 49))?;
    assert_eq!(attempts.load(Ordering::SeqCst), 1);
    assert_eq!(format_number(&conn)?, 48);
    assert_eq!(config(&conn)?, Vec::new());
    run_step(&mut conn, formats(), 48, 49)?;
    assert_eq!(attempts.load(Ordering::SeqCst), 2);
    assert_eq!(format_number(&conn)?, 49);
    assert_eq!(
        config(&conn)?,
        [
            ("effect".into(), "once".into()),
            ("minimum_release:49".into(), "1.20.0".into()),
        ]
    );
    Ok(())
}
