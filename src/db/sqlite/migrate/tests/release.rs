mod stamp;

use super::*;
use crate::db::sqlite::{self, UnsupportedFormat, check_catalog_format, create_metadata_schema};
use rusqlite::hooks::{AuthAction, AuthContext, Authorization};

const FLOOR: Formats = Formats {
    oldest: 48,
    current: 48,
    schemas: &[CURRENT_SCHEMA],
    steps: &[],
};
const NOTE: &str = "the catalog reports that format 49 needs backup 1.20.0 or later";
const GENERIC: &str = "Catalog format 49 is not supported by this version of backup. The newest supported format is 48. Use a newer release.";

fn probe(conn: &Connection) -> Result<String> {
    let err = refusal(check_catalog_format(conn, Path::new("t.db")))?;
    Ok(format!("{err:#}"))
}

fn newer() -> Result<Connection> {
    let conn = Connection::open_in_memory()?;
    conn.pragma_update(None, "application_id", APPLICATION_ID)?;
    conn.pragma_update(None, "user_version", 49)?;
    Ok(conn)
}

#[test]
fn invalid_release_is_never_quoted() -> Result<()> {
    let _formats = test_formats(FLOOR);
    let conn = newer()?;
    conn.execute_batch(sqlite::CONFIG_SCHEMA)?;
    for value in [
        "",
        "1.2",
        "1..2",
        "1.2.3.4",
        "01.2.3",
        "1.00.3",
        "1.2.03",
        "+1.2.3",
        "1.-2.3",
        "1.2.3 ",
        "1.2.3\n",
        "1.2.3\0",
        "1.2.\x1b[31m3",
        "1.2.18446744073709551616",
        "12345678901.1234567890.1234567890",
    ] {
        conn.execute(
            "REPLACE INTO Config VALUES ('minimum_release:49', ?1)",
            [value],
        )?;
        assert_eq!(probe(&conn)?, GENERIC, "{value:?}");
    }
    conn.execute_batch("UPDATE Config SET value = CAST(x'312e322e33ff' AS TEXT)")?;
    assert_eq!(probe(&conn)?, GENERIC);
    conn.execute_batch("UPDATE Config SET value = '1234567890.1234567890.1234567890'")?;
    assert!(probe(&conn)?.contains("backup 1234567890.1234567890.1234567890 or later"));
    Ok(())
}

#[test]
fn wrong_storage_class_under_the_frozen_schema_is_ignored() -> Result<()> {
    let _formats = test_formats(FLOOR);
    for (sql, kind) in [
        ("123", "integer"),
        ("x'ff'", "blob"),
        ("x'312e322e33'", "blob"),
    ] {
        let conn = newer()?;
        // STRICT would coerce the integer or refuse the blob on insert.
        // Give the in-memory fixture its frozen declaration after seeding it.
        conn.execute_batch(&format!(
            "CREATE TABLE Config(name TEXT PRIMARY KEY, value ANY NOT NULL) STRICT;
             INSERT INTO Config VALUES ('minimum_release:49', {sql});
             PRAGMA writable_schema = ON;
             UPDATE sqlite_schema SET sql = replace(sql, 'ANY', 'TEXT') WHERE name = 'Config';
             PRAGMA writable_schema = RESET;"
        ))?;
        let stored: String =
            conn.query_row("SELECT typeof(value) FROM Config", [], |r| r.get(0))?;
        assert_eq!(stored, kind);
        assert_eq!(probe(&conn)?, GENERIC, "{sql}");
    }
    Ok(())
}

#[test]
fn only_the_exact_key_in_the_frozen_main_table_counts() -> Result<()> {
    let _formats = test_formats(FLOOR);
    let conn = newer()?;
    assert_eq!(probe(&conn)?, GENERIC);
    conn.execute_batch(sqlite::CONFIG_SCHEMA)?;
    conn.execute_batch(
        "INSERT INTO Config VALUES ('minimum_release:50', '1.20.0');
         CREATE TEMP TABLE Config(name TEXT PRIMARY KEY, value TEXT NOT NULL) STRICT;
         INSERT INTO temp.Config VALUES ('minimum_release:49', '1.20.0');",
    )?;
    assert_eq!(probe(&conn)?, GENERIC);
    for declaration in [
        "(name TEXT, value TEXT)",
        "(Name TEXT PRIMARY KEY, value TEXT NOT NULL) STRICT",
        "(name TEXT PRIMARY KEY, Value TEXT NOT NULL) STRICT",
        "(name text PRIMARY KEY, value TEXT NOT NULL) STRICT",
        "(name TEXT PRIMARY KEY, value ANY NOT NULL) STRICT",
        "(name TEXT UNIQUE, value TEXT NOT NULL) STRICT",
        "(name TEXT PRIMARY KEY, value TEXT) STRICT",
        "(name TEXT COLLATE NOCASE PRIMARY KEY, value TEXT NOT NULL) STRICT",
        "(name TEXT PRIMARY KEY, value TEXT NOT NULL)",
    ] {
        conn.execute_batch(&format!(
            "DROP TABLE main.Config;
             CREATE TABLE main.Config{declaration};
             INSERT INTO main.Config SELECT * FROM temp.Config;"
        ))?;
        assert_eq!(probe(&conn)?, GENERIC, "{declaration}");
    }
    conn.execute_batch(
        "DROP TABLE main.Config;
         CREATE TABLE main.Config(name TEXT primary key, value TEXT nOt null) strict;
         INSERT INTO main.Config SELECT * FROM temp.Config;",
    )?;
    assert!(probe(&conn)?.contains(NOTE));
    conn.execute_batch(
        "DROP TABLE main.Config;
         CREATE VIEW main.Config AS SELECT 'minimum_release:49' AS name, '1.20.0' AS value;",
    )?;
    assert_eq!(probe(&conn)?, GENERIC);
    Ok(())
}

#[test]
fn only_marked_newer_catalogs_try_config_and_denial_is_silent() -> Result<()> {
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };
    let _formats = test_formats(FLOOR);
    let mut conn = newer()?;
    conn.execute_batch(sqlite::CONFIG_SCHEMA)?;
    conn.execute_batch("INSERT INTO Config VALUES ('minimum_release:49', '1.20.0')")?;
    let read = Arc::new(AtomicBool::new(false));
    let seen = Arc::clone(&read);
    conn.authorizer(Some(move |ctx: AuthContext<'_>| {
        if matches!(
            ctx.action,
            AuthAction::Read {
                table_name: "Config",
                ..
            }
        ) {
            seen.store(true, Ordering::SeqCst);
            return Authorization::Deny;
        }
        Authorization::Allow
    }))?;
    for mark in [0, 123] {
        conn.pragma_update(None, "application_id", mark)?;
        assert_eq!(probe(&conn)?, "Not a backup catalog");
    }
    conn.pragma_update(None, "application_id", APPLICATION_ID)?;
    conn.pragma_update(None, "user_version", 47)?;
    assert!(probe(&conn)?.contains("oldest supported format"));
    conn.pragma_update(None, "user_version", 48)?;
    check_catalog_format(&conn, Path::new("t.db"))?;
    assert!(!read.load(Ordering::SeqCst));
    conn.pragma_update(None, "user_version", 49)?;
    assert_eq!(probe(&conn)?, GENERIC);
    assert!(read.load(Ordering::SeqCst));
    Ok(())
}

#[test]
fn release_comes_from_the_classification_snapshot() -> Result<()> {
    let _formats = test_formats(FLOOR);
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("t.db");
    create_metadata_schema(&path)?;
    let writer = Connection::open(&path)?;
    writer.execute_batch(
        "PRAGMA journal_mode = WAL; PRAGMA user_version = 49;
         INSERT INTO Config VALUES ('minimum_release:49', '1.20.0');",
    )?;
    let mut conn = Connection::open_with_flags(&path, READ_ONLY)?;
    let mut other = Some(writer);
    conn.authorizer(Some(move |ctx: AuthContext<'_>| {
        if matches!(
            ctx.action,
            AuthAction::Read {
                table_name: "Config",
                ..
            }
        ) && let Some(writer) = other.take()
            && writer
                .execute_batch("UPDATE Config SET value = '2.0.0'")
                .is_err()
        {
            return Authorization::Deny;
        }
        Authorization::Allow
    }))?;
    assert!(probe(&conn)?.contains(NOTE));
    let tx = conn.transaction()?;
    assert!(probe(&tx)?.contains("needs backup 2.0.0 or later"));
    assert!(!tx.is_autocommit());
    Ok(())
}

#[tokio::test]
async fn newer_catalog_names_its_release_without_changing_either_image() -> Result<()> {
    use crate::{
        cli::{
            actions::{Action, run, status},
            globals::GlobalArgs,
        },
        engine::show,
    };
    let _formats = test_formats(FLOOR);
    let dir = crate::engine::testing::temp_config()?;
    let home = dir.path();
    let path = home.join("t.db");
    let staging = home.join("private.image");
    let cache = home.join("t.wkey");
    fs::write(&cache, b"unchanged")?;
    create_metadata_schema(&path)?;
    Connection::open(&path)?.execute_batch(
        "PRAGMA user_version = 49;
         INSERT INTO Config VALUES ('minimum_release:50', '9.9.9'), ('minimum_release:49', '1.20.0');",
    )?;
    fs::copy(&path, &staging)?;
    let before = fs::read(&path)?;
    let check = |err: anyhow::Error| -> Result<()> {
        assert!(err.is::<UnsupportedFormat>(), "{err:#}");
        assert!(format!("{err:#}").contains(NOTE), "{err:#}");
        assert!(fs::read(&path)? == before && fs::read(&staging)? == before);
        assert_eq!(fs::read(&cache)?, b"unchanged");
        Ok(())
    };
    check(refusal(sqlite::get_public_key(&path))?)?;
    check(refusal(SqliteCatalog::open(&path))?)?;
    check(refusal(SqliteCatalog::initialize(&path))?)?;
    check(refusal(SqliteCatalog::open_to_read(&path))?)?;
    check(refusal(SqliteCatalog::open_private_image(&staging))?)?;
    check(refusal(bring_forward_private(&staging))?)?;
    {
        let lock = CatalogLock::try_acquire(home, "t")?;
        check(refusal(bring_forward(&path, &lock))?)?;
    }
    let listed = show::list(home)?;
    let [entry] = listed.as_slice() else {
        anyhow::bail!("expected t only")
    };
    assert_eq!(entry.name, "t");
    assert!(
        entry
            .note
            .as_deref()
            .is_some_and(|note| note.contains(NOTE))
    );
    let globals = GlobalArgs::new(home, true);
    let action = Action::Status {
        s3_limits: Vec::new(),
        name: "t".to_owned(),
        json: true,
        max_age: None,
        allow_behind: None,
    };
    let mut output = Vec::new();
    check(refusal(status::handle_to(
        action,
        &globals,
        0,
        &mut output,
    ))?)?;
    assert_eq!(output, Vec::<u8>::new());
    check(refusal(run::handle(a_run(), globals).await)?)?;
    assert!(!home.join("t.db.format-49").try_exists()?);
    Ok(())
}
