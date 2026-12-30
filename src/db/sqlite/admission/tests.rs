use super::admit_writer;
use crate::{
    db::sqlite::{CATALOG_FORMAT, SqliteCatalog, UnsupportedFormat, create_metadata_schema},
    engine::lock::{CatalogBusy, CatalogLock, reader_lock},
};
use anyhow::{Context, Result, ensure};
use rusqlite::Connection;
use std::{fs, path::Path};

const OWNER_CHILD: &str = "BACKUP_TEST_READER_LOCK_OWNER";

pub(super) fn refusal(result: Result<impl Sized>) -> Result<anyhow::Error> {
    result.err().context("Expected refusal")
}

fn fixture() -> Result<(tempfile::TempDir, std::path::PathBuf)> {
    let dir = crate::engine::testing::temp_config()?;
    let path = dir.path().join("t.db");
    create_metadata_schema(&path)?;
    Ok((dir, path))
}

#[test]
fn fresh_catalog_matches_the_frozen_format_60_schema() -> Result<()> {
    let (_dir, path) = fixture()?;
    let conn = Connection::open_with_flags(path, super::super::READ_ONLY)?;
    assert_eq!(super::super::format_number(&conn)?, 60);
    let frozen = Connection::open_in_memory()?;
    frozen.execute_batch(include_str!(
        "../../../../tests/fixtures/catalog/schema-60.sql"
    ))?;
    let schema = |db: &Connection| -> Result<Vec<String>> {
        let mut statement =
            db.prepare("SELECT sql FROM sqlite_schema WHERE sql IS NOT NULL ORDER BY type, name")?;
        Ok(statement
            .query_map([], |row| row.get(0))?
            .collect::<rusqlite::Result<_>>()?)
    };
    assert_eq!(schema(&conn)?, schema(&frozen)?);
    Ok(())
}

#[test]
fn reader_lock_lives_with_borrowed_pool_and_attached_connection() -> Result<()> {
    use std::sync::{Arc, Weak};
    let (_dir, path) = fixture()?;
    let open = || SqliteCatalog::open_to_read(&path);
    // An r2d2 worker can still be opening an idle connection after the
    // catalog is dropped. Wait until the holders left are the ones kept here.
    let settled = |held: &Weak<crate::engine::lock::HeldLock>, holders: usize| -> Result<()> {
        // Long enough for a loaded machine; the wait ends as soon as it can.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        // The last holder is no longer counted a moment before it unlocks.
        while held.strong_count() != holders || (holders == 0 && reader_lock(&path, true).is_err())
        {
            ensure!(
                std::time::Instant::now() < deadline,
                "The reader lock has {} holders, not {holders}",
                held.strong_count()
            );
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        Ok(())
    };

    // A connection of the pool alone: the catalog that made it is gone.
    let reader = open()?;
    let held = Arc::downgrade(reader.reader.as_ref().context("No reader lock")?);
    let pooled = reader.pool.get()?;
    drop(reader);
    assert!(refusal(reader_lock(&path, true))?.is::<CatalogBusy>());
    drop(pooled);
    settled(&held, 0)?;

    // A connection the catalog was attached to, alone.
    let reader = open()?;
    let held = Arc::downgrade(reader.reader.as_ref().context("No reader lock")?);
    let mut attached = crate::db::sqlite::CatalogConnection::new(Connection::open_in_memory()?);
    reader.attach_work(&mut attached)?;
    drop(reader);
    settled(&held, 1)?;
    assert!(refusal(reader_lock(&path, true))?.is::<CatalogBusy>());
    attached.detach_catalog()?;
    settled(&held, 0)?;

    drop(reader_lock(&path, true)?);
    Ok(())
}

#[test]
fn reader_lock_owner_process() -> Result<()> {
    let Some(path) = std::env::var_os(OWNER_CHILD) else {
        return Ok(());
    };
    let path = Path::new(&path);
    drop(reader_lock(path, false)?);
    drop(reader_lock(path, true)?);
    Ok(())
}

#[test]
fn reader_lock_inherits_catalog_permissions_and_owner() -> Result<()> {
    use rustix::fs::{Gid, Uid, chown};
    use std::{
        os::unix::{
            fs::{MetadataExt, PermissionsExt},
            process::CommandExt,
        },
        process::Command,
    };
    let (dir, path) = fixture()?;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o640))?;
    let root = rustix::process::geteuid().is_root();
    let executable = std::env::current_exe()?;
    let mut owner = if root {
        let uid = Uid::from_raw(65534);
        let gid = Gid::from_raw(65534);
        chown(&path, Some(uid), Some(gid))?;
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o755))?;
        let local = dir.path().join("test-owner");
        if fs::hard_link(&executable, &local).is_err() {
            fs::copy(&executable, &local)?;
        }
        let _made_by_root = reader_lock(&path, false)?;
        let mut cmd = Command::new(local);
        cmd.uid(uid.as_raw()).gid(gid.as_raw());
        cmd
    } else {
        Command::new(executable)
    };
    let status = owner
        .args([
            "--exact",
            "db::sqlite::admission::tests::reader_lock_owner_process",
        ])
        .env(OWNER_CHILD, &path)
        .output()?;
    ensure!(
        status.status.success(),
        "Catalog owner could not take both locks: {}",
        String::from_utf8_lossy(&status.stdout)
    );
    let catalog = fs::metadata(&path)?;
    let lock = fs::metadata(path.with_extension("read"))?;
    assert_eq!(
        (catalog.mode(), catalog.uid(), catalog.gid()),
        (lock.mode(), lock.uid(), lock.gid())
    );
    drop(reader_lock(&path, false)?);
    drop(reader_lock(&path, true)?);
    Ok(())
}

#[test]
fn reader_fails_closed_when_the_lock_file_cannot_be_opened() -> Result<()> {
    let (_dir, path) = fixture()?;
    let before = fs::read(&path)?;
    fs::create_dir(path.with_extension("read"))?;
    let err = refusal(SqliteCatalog::open_to_read(&path))?;
    assert!(format!("{err:#}").contains("t.read"), "{err:#}");
    assert_eq!(fs::read(&path)?, before);
    Ok(())
}

#[test]
fn shared_reader_does_not_switch_to_immutable_to_bypass_a_lock() -> Result<()> {
    let (dir, path) = fixture()?;
    fs::create_dir(path.with_extension("read"))?;
    let _read_only = crate::engine::testing::Unwritable::new(dir.path())?;
    let err = refusal(SqliteCatalog::open_to_read(&path))?;
    assert!(format!("{err:#}").contains("t.read"), "{err:#}");
    Ok(())
}

#[tokio::test]
async fn old_catalog_copies_and_reader_locks_are_reserved_in_a_run() -> Result<()> {
    use crate::{
        cli::{
            actions::{Action, run},
            globals::GlobalArgs,
        },
        engine::create::{CreateBackupRequest, created},
    };
    let dir = crate::engine::testing::TempRoot::new()?;
    let request = || CreateBackupRequest {
        retention: Vec::new(),
        name: "t".to_owned(),
        config_dir: dir.path().into(),
        directories: vec![dir.path().into()],
        files: vec![],
        destinations: vec![],
    };
    let copy = dir.path().join("t.db.format-43-tmp-arbitrary");
    fs::write(&copy, b"copy contents")?;
    assert!(format!("{:#}", refusal(created(request()))?).contains("t.db.format-43"));
    fs::remove_file(&copy)?;
    fs::write(dir.path().join("t.read"), [])?;
    created(request())?;
    fs::write(&copy, b"copy contents")?;
    run::handle(
        Action::Run {
            strict: false,
            s3_limits: Vec::new(),
            json: false,
            name: "t".to_owned(),
            gitignore: false,
            no_ignore: false,
            exclude_caches: false,
            dry_run: false,
            metadata_only: true,
            rehash: false,
            ignore_inode: false,
            ignore_ctime: false,
            accept_unmounted: vec![],
            carry_unmounted: false,
            allow_absent: false,
            temp_dir: None,
            wait: false,
        },
        GlobalArgs::new(dir.path(), true),
    )
    .await?;
    let catalog = SqliteCatalog::open_to_read(&dir.path().join("t.db"))?;
    let version = catalog.latest_version()?.context("No completed version")?;
    let entries = catalog.restore_entries(version)?;
    assert!(
        !entries
            .iter()
            .any(|entry| entry.path == copy || entry.path.ends_with("t.read"))
    );
    assert_eq!(fs::read(copy)?, b"copy contents");
    Ok(())
}

#[test]
fn recovery_key_keeps_the_frozen_config_contract() -> Result<()> {
    use crate::db::sqlite::{IDENTITY_FORMAT, RECOVERY_PUBLIC_KEY, recovery_public_key};
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("t.db");
    crate::db::sqlite::create_metadata_schema(&path)?;
    let conn = Connection::open(&path)?;
    let config: String = conn.query_row(
        "SELECT sql FROM sqlite_schema WHERE type = 'table' AND name = 'Config'",
        [],
        |row| row.get(0),
    )?;
    assert_eq!(
        config
            .split_ascii_whitespace()
            .collect::<Vec<_>>()
            .join(" "),
        "CREATE TABLE Config ( name TEXT PRIMARY KEY, value TEXT NOT NULL ) STRICT",
    );
    let key = x25519_dalek::PublicKey::from([0; 32]);
    let mut conn = conn;
    let tx = conn.transaction()?;
    crate::db::sqlite::save_public_key_in(&tx, &key)?;
    let stored: String = tx.query_row(
        "SELECT value FROM Config WHERE name='public_key'",
        [],
        |row| row.get(0),
    )?;
    assert_eq!(stored, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=");
    tx.commit()?;
    crate::db::sqlite::assert_indexed_queries(
        &conn,
        [("recovery public key", RECOVERY_PUBLIC_KEY)],
    )?;
    // The bound is the first format of the fixed key row (0.5.0), below the
    // format this release opens.
    assert_eq!(IDENTITY_FORMAT, 45);
    for format in [IDENTITY_FORMAT, CATALOG_FORMAT, CATALOG_FORMAT + 1] {
        conn.pragma_update(None, "user_version", format)?;
        let expected = fs::read(&path)?;
        assert_eq!(recovery_public_key(&path)?, key);
        assert_eq!(fs::read(&path)?, expected);
        assert!(!path.with_extension("read").exists());
    }
    conn.pragma_update(None, "user_version", IDENTITY_FORMAT - 1)?;
    assert!(recovery_public_key(&path).is_err());
    conn.pragma_update(None, "user_version", IDENTITY_FORMAT)?;
    conn.pragma_update(None, "application_id", 0)?;
    assert!(recovery_public_key(&path).is_err());
    Ok(())
}

#[test]
fn recovery_reads_a_clean_release_05_wal_identity_without_sidecars() -> Result<()> {
    let (dir, path) = fixture()?;
    let mut conn = Connection::open(&path)?;
    let key = x25519_dalek::PublicKey::from([7; 32]);
    let tx = conn.transaction()?;
    super::super::save_public_key_in(&tx, &key)?;
    tx.commit()?;
    conn.pragma_update(None, "user_version", 49)?;
    conn.pragma_update(None, "journal_mode", "wal")?;
    conn.close().map_err(|(_, err)| err)?;
    let before = fs::read(&path)?;
    assert_eq!(super::super::recovery_public_key(&path)?, key);
    assert_eq!(fs::read(&path)?, before);
    assert_eq!(fs::read_dir(dir.path())?.count(), 1);
    Ok(())
}

#[test]
fn writer_admission_needs_the_lock_of_its_own_backup() -> Result<()> {
    let (dir, path) = fixture()?;
    let before = fs::read(&path)?;
    fs::copy(&path, dir.path().join("other.db"))?;
    let other = CatalogLock::try_acquire(dir.path(), "other")?;
    // A matching stem alone does not make a path the locked catalog.
    let other_image = dir.path().join("other.image");
    fs::copy(&path, &other_image)?;
    let err = refusal(admit_writer(&other_image, &other))?;
    assert!(
        format!("{err:#}").contains("Not the locked catalog"),
        "{err:#}"
    );
    assert_eq!(fs::read(other_image)?, before);
    let err = refusal(admit_writer(&path, &other))?;
    assert!(
        format!("{err:#}").contains("not the lock of backup"),
        "{err:#}"
    );
    assert_eq!(fs::read(&path)?, before);
    Ok(())
}

#[test]
fn show_lists_a_catalog_behind_the_exclusive_reader_gate() -> Result<()> {
    let (dir, path) = fixture()?;
    crate::db::sqlite::create_metadata_schema(&path.with_file_name("current.db"))?;
    let _exclusive = reader_lock(&path, true)?;
    let backups = crate::engine::show::list(dir.path())?;
    assert_eq!(backups.len(), 2);
    for backup in &backups {
        let note = backup.note.as_deref();
        if backup.name == "t" {
            assert!(note.is_some_and(|note| note.contains("Another command")));
        } else {
            assert_eq!(note, None);
        }
    }
    Ok(())
}

#[test]
fn status_refuses_an_older_catalog_and_reports_a_busy_gate() -> Result<()> {
    use crate::cli::{
        actions::{Action, status::handle_to},
        exit,
        globals::GlobalArgs,
    };
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("t.db");
    crate::db::sqlite::create_metadata_schema(&path)?;
    let globals = GlobalArgs::new(dir.path(), false);
    let status = || {
        let action = Action::Status {
            s3_limits: Vec::new(),
            name: "t".to_owned(),
            json: true,
            max_age: None,
            allow_behind: None,
        };
        let mut out = Vec::new();
        let result = handle_to(action, &globals, 0, &mut out);
        (result, out)
    };
    {
        Connection::open(&path)?.pragma_update(None, "user_version", 49)?;
        let before = fs::read(&path)?;
        let (result, out) = status();
        let err = refusal(result)?;
        assert!(
            err.chain()
                .any(<dyn std::error::Error>::is::<UnsupportedFormat>),
            "{err:#}"
        );
        assert!(
            format!("{err:#}").contains(crate::RELEASE_05_ADVICE),
            "{err:#}"
        );
        assert_eq!(exit::status(&err), exit::FAILURE);
        assert_eq!(out, Vec::<u8>::new());
        assert_eq!(fs::read(&path)?, before);
    }
    Connection::open(&path)?.pragma_update(None, "user_version", CATALOG_FORMAT)?;
    let exclusive = reader_lock(&path, true)?;
    let (result, out) = status();
    let err = refusal(result)?;
    assert_eq!(exit::status(&err), exit::BUSY);
    assert_eq!(out, Vec::<u8>::new());
    drop(exclusive);
    let (result, _) = status();
    assert!(
        refusal(result)?
            .to_string()
            .contains("No completed version"),
        "the catalog reads once the gate is released"
    );
    Ok(())
}

#[test]
fn private_catalog_reader_leaves_only_the_image() -> Result<()> {
    let (dir, path) = fixture()?;
    let before = fs::read(&path)?;
    let catalog = SqliteCatalog::open_private_image(&path)?;
    assert_eq!(catalog.format()?, CATALOG_FORMAT);
    assert_eq!(fs::read(&path)?, before);
    assert_eq!(fs::read_dir(dir.path())?.count(), 1);
    Ok(())
}
