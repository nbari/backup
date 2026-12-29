use super::*;

mod release;

#[test]
fn migration_fresh_schema_matches_format() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("fresh.db");
    super::super::create_metadata_schema(&path)?;
    formats()
        .schema(CATALOG_FORMAT)?
        .compare(&Connection::open(&path)?)
}

#[test]
#[ignore = "write the schema fixture for a new catalog format"]
fn migration_write_schema_fixture() -> Result<()> {
    super::fixture::write_schema_fixture()
}

use crate::db::sqlite::{NeedsMigration, SqliteCatalog};
use crate::engine::lock::CatalogBusy;
use std::{fs, path::PathBuf};

const BEFORE: &str = "
CREATE TABLE A (id INTEGER PRIMARY KEY AUTOINCREMENT, value TEXT NOT NULL);
CREATE TABLE B (id INTEGER PRIMARY KEY REFERENCES A(id));
CREATE INDEX a_value ON A(value);
CREATE INDEX b_id ON B(id);
CREATE VIEW values_of_a AS SELECT value FROM A;
CREATE TRIGGER b_write AFTER INSERT ON B BEGIN UPDATE A SET value = value || '!' WHERE id = new.id; END;
";
const AFTER: &str = "
CREATE TABLE A (id INTEGER PRIMARY KEY AUTOINCREMENT, value TEXT NOT NULL CHECK (length(value) > 0));
CREATE TABLE B (id INTEGER PRIMARY KEY REFERENCES A(id));
CREATE INDEX a_value ON A(value);
CREATE INDEX b_id ON B(id);
CREATE VIEW values_of_a AS SELECT value FROM A;
CREATE TRIGGER b_write AFTER INSERT ON B BEGIN UPDATE A SET value = value || '?' WHERE id = new.id; END;
";
const SCHEMAS: &[&str] = &[BEFORE, AFTER, AFTER];
const SEED: &str = "INSERT INTO A(value) VALUES ('first'), ('second'), ('third');
    INSERT INTO B VALUES (1); DELETE FROM A WHERE id = 3;";

const TWO_STEPS: Formats = Formats {
    oldest: 43,
    current: 45,
    schemas: SCHEMAS,
    steps: &[
        Migration {
            release: "test release one",
            apply: rebuild_a,
        },
        Migration {
            release: "test release two",
            apply: update_a,
        },
    ],
};

const ONE_STEP: Formats = Formats {
    current: 44,
    schemas: &[BEFORE, AFTER],
    steps: &[Migration {
        release: "test release one",
        apply: rebuild_a,
    }],
    ..TWO_STEPS
};

fn rebuild_a(tx: &Transaction<'_>, rebuild: &Rebuild<'_>) -> Result<()> {
    ensure!(format_number(tx)? == 43, "First step ran out of order");
    rebuild.tables(tx, |tables| {
        tables.table("A", |tx, name| {
            tx.execute_batch(&format!(
                "INSERT INTO {name}(id,value) SELECT id,value FROM A"
            ))?;
            Ok(())
        })
    })
}

fn update_a(tx: &Transaction<'_>, _: &Rebuild<'_>) -> Result<()> {
    ensure!(format_number(tx)? == 44, "Second step ran out of order");
    tx.execute("UPDATE A SET value = 'migrated' WHERE id = 1", [])?;
    Ok(())
}

fn fixture() -> Result<(tempfile::TempDir, PathBuf)> {
    let dir = crate::engine::testing::temp_config()?;
    let path = dir.path().join("t.db");
    let conn = Connection::open(&path)?;
    conn.execute_batch(BEFORE)?;
    conn.execute_batch(SEED)?;
    conn.pragma_update(None, "application_id", APPLICATION_ID)?;
    conn.pragma_update(None, "user_version", 43)?;
    Ok((dir, path))
}

fn value(path: &Path) -> Result<String> {
    let conn = Connection::open_with_flags(path, READ_ONLY)?;
    Ok(conn.query_row("SELECT value FROM A WHERE id = 1", [], |r| r.get(0))?)
}

pub(super) fn format_at(path: &Path) -> Result<i64> {
    format_number(&Connection::open_with_flags(path, READ_ONLY)?)
}

pub(super) fn refusal(result: Result<impl Sized>) -> Result<anyhow::Error> {
    result.err().context("Expected refusal")
}

#[test]
fn migration_steps_are_ordered_and_copy_is_single_file() -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let (dir, path) = fixture()?;
    let before = fs::read(&path)?;
    let _test = test_formats(TWO_STEPS);
    let lock = CatalogLock::try_acquire(dir.path(), "t")?;
    let copy = dir.path().join("t.db.format-43");
    fs::write(&copy, "previous attempt")?;
    let err = refusal(bring_forward(&path, &lock))?;
    assert!(format!("{err:#}").contains(&escaped_path(&copy)), "{err:#}");
    assert!(format!("{err:#}").contains("separately"), "{err:#}");
    assert_eq!(fs::read(&copy)?, b"previous attempt");
    assert_eq!(fs::read(&path)?, before);
    fs::remove_file(&copy)?;
    bring_forward(&path, &lock)?;
    assert_eq!(format_at(&path)?, 45);
    assert_eq!(value(&path)?, "migrated");
    assert_eq!(format_at(&copy)?, 43);
    assert_eq!(value(&copy)?, "first!");
    assert_eq!(fs::metadata(&copy)?.permissions().mode() & 0o777, 0o600);
    let copied = fs::read(&copy)?;
    // SQLite changes header bookkeeping (including the schema cookie) on backup.
    assert_eq!(copied.get(100..), before.get(100..));
    for suffix in ["-wal", "-shm", "-journal"] {
        assert!(!dir.path().join(format!("t.db.format-43{suffix}")).exists());
    }
    let conn = Connection::open(&path)?;
    formats().schema(45)?.compare(&conn)?;
    assert_eq!(sequence(&conn, "A")?, Some(3));
    conn.execute_batch("INSERT INTO A (value) VALUES ('fourth'); INSERT INTO B VALUES (4)")?;
    assert_eq!(
        conn.query_row("SELECT value FROM A WHERE id=4", [], |r| r
            .get::<_, String>(0))?,
        "fourth?"
    );
    bring_forward(&path, &lock)?;
    assert!(!dir.path().join("t.db.format-45").exists());
    Ok(())
}

const FAILURES: [(&str, Step); 5] = [
    // All of the next format but the CHECK of its table.
    ("Schema differs for table A", |tx, _| {
        tx.execute_batch(
            "DROP TRIGGER b_write;
            CREATE TRIGGER b_write AFTER INSERT ON B BEGIN
                UPDATE A SET value = value || '?' WHERE id = new.id; END;",
        )?;
        Ok(())
    }),
    ("stopped in body", |tx, rebuild| {
        rebuild_a(tx, rebuild)?;
        Err(anyhow!("stopped in body"))
    }),
    ("Foreign-key violation", |tx, rebuild| {
        rebuild_a(tx, rebuild)?;
        tx.execute("INSERT INTO B VALUES (999)", [])?;
        Ok(())
    }),
    ("Missing view", |tx, rebuild| {
        rebuild_a(tx, rebuild)?;
        tx.execute("DROP VIEW values_of_a", [])?;
        Ok(())
    }),
    ("sqlite_sequence for A went down", |tx, rebuild| {
        rebuild_a(tx, rebuild)?;
        tx.execute("UPDATE sqlite_sequence SET seq = 1 WHERE name = 'A'", [])?;
        Ok(())
    }),
];

#[test]
fn migration_checks_roll_back_body_foreign_key_schema_and_sequence_failures() -> Result<()> {
    for (message, step) in FAILURES {
        let (_dir, path) = fixture()?;
        let before = fs::read(&path)?;
        let mut conn = Connection::open(&path)?;
        conn.pragma_update(None, "foreign_keys", false)?;
        let migration = Migration {
            release: "test",
            apply: step,
        };
        let err = refusal(run_step_with(&mut conn, ONE_STEP, migration, 43, 44))?;
        assert!(format!("{err:#}").contains(message), "{err:#}");
        drop(conn);
        assert_eq!(fs::read(&path)?, before);
        assert_eq!(format_at(&path)?, 43);
    }
    Ok(())
}

#[test]
fn migration_resumes_from_last_committed_format() -> Result<()> {
    const STOP: Formats = Formats {
        steps: &[
            Migration {
                release: "test release one",
                apply: rebuild_a,
            },
            Migration {
                release: "test release two",
                apply: |_, _| Err(anyhow!("stopped between steps")),
            },
        ],
        ..TWO_STEPS
    };
    let (dir, path) = fixture()?;
    let lock = CatalogLock::try_acquire(dir.path(), "t")?;
    {
        let _test = test_formats(STOP);
        let err = refusal(bring_forward(&path, &lock))?;
        assert!(format!("{err:#}").contains("44 to 45"), "{err:#}");
    }
    assert_eq!(format_at(&path)?, 44);
    assert_eq!(value(&path)?, "first!");
    let _test = test_formats(TWO_STEPS);
    bring_forward(&path, &lock)?;
    assert_eq!(format_at(&path)?, 45);
    assert_eq!(format_at(&dir.path().join("t.db.format-43"))?, 43);
    assert_eq!(format_at(&dir.path().join("t.db.format-44"))?, 44);
    Ok(())
}

#[test]
fn migration_refuses_wrong_formats_and_bad_source_without_a_copy() -> Result<()> {
    let _test = test_formats(TWO_STEPS);
    for (sql, message) in [
        ("PRAGMA user_version=42", "make it again with `backup new`"),
        ("PRAGMA user_version=46", "newer release"),
        (
            "PRAGMA application_id=0; CREATE TABLE BackupVersions(id)",
            "0.1.x",
        ),
        ("PRAGMA application_id=0", "Not a backup catalog"),
        ("DROP VIEW values_of_a", "Missing view"),
        ("INSERT INTO B VALUES (999)", "Foreign-key violation"),
    ] {
        let (dir, path) = fixture()?;
        let conn = Connection::open(&path)?;
        conn.execute_batch("PRAGMA foreign_keys=OFF")?;
        conn.execute_batch(sql)?;
        drop(conn);
        let before = fs::read(&path)?;
        let lock = CatalogLock::try_acquire(dir.path(), "t")?;
        let names = || -> Result<Vec<std::ffi::OsString>> {
            let mut names = fs::read_dir(dir.path())?
                .map(|entry| Ok(entry?.file_name()))
                .collect::<Result<Vec<_>>>()?;
            names.sort();
            Ok(names)
        };
        let listed = names()?;
        let err = refusal(bring_forward(&path, &lock))?;
        assert!(format!("{err:#}").contains(message), "{err:#}");
        if sql == "PRAGMA user_version=42" {
            assert!(
                err.to_string().contains("oldest supported format is 43"),
                "{err:#}"
            );
        }
        if sql == "PRAGMA user_version=46" {
            assert!(
                err.to_string().contains("newest supported format is 45"),
                "{err:#}"
            );
            assert!(!err.to_string().contains("backup new"), "{err:#}");
        }
        // A reader and an ordinary open refuse it as well, and write as little.
        refusal(SqliteCatalog::open_to_read(&path))?;
        refusal(SqliteCatalog::open(&path))?;
        assert_eq!(fs::read(&path)?, before);
        // No copy and no file of SQLite's. Only what carries the catalog
        // mark gets the lock of its readers: another database gets nothing.
        let mut left = names()?;
        if !matches!(message, "0.1.x" | "Not a backup catalog") {
            left.retain(|name| name != "t.read");
        }
        assert_eq!(left, listed, "{message}");
    }
    Ok(())
}

#[test]
fn migration_copy_failure_leaves_catalog_byte_for_byte() -> Result<()> {
    let (dir, path) = fixture()?;
    let _test = test_formats(TWO_STEPS);
    let before = fs::read(&path)?;
    fs::create_dir(dir.path().join("t.db.format-43"))?;
    let lock = CatalogLock::try_acquire(dir.path(), "t")?;
    let err = refusal(bring_forward(&path, &lock))?;
    assert!(format!("{err:#}").contains("Cannot keep a copy"), "{err:#}");
    assert_eq!(fs::read(&path)?, before);
    Ok(())
}

#[test]
fn migration_readers_and_writers_refuse_an_older_supported_format() -> Result<()> {
    let (_dir, path) = fixture()?;
    let _test = test_formats(TWO_STEPS);
    let before = fs::read(&path)?;
    for open in [SqliteCatalog::open_to_read, SqliteCatalog::open] {
        let err = refusal(open(&path))?.downcast::<NeedsMigration>()?;
        // With the source lost, a run would record it empty.
        let told = err.to_string();
        let (repair, run) = (told.find("--repair` once"), told.find("`backup run "));
        assert!(repair.is_some() && repair < run, "{told}");
        assert_eq!(err.format, 43);
        assert!(err.to_string().contains("backup run t"));
        assert_eq!(fs::read(&path)?, before);
    }
    Ok(())
}

#[test]
fn migration_reader_lock_lives_with_borrowed_pool_and_attached_connection() -> Result<()> {
    use std::sync::{Arc, Weak};
    let (dir, path) = fixture()?;
    let open = || {
        let _test = test_formats(Formats {
            current: 43,
            steps: &[],
            schemas: &[BEFORE],
            ..TWO_STEPS
        });
        SqliteCatalog::open_to_read(&path)
    };
    // An r2d2 worker can still be opening an idle connection after the
    // catalog is dropped. Wait until the holders left are the ones kept here.
    let settled = |held: &Weak<crate::engine::lock::ReaderLock>, holders: usize| -> Result<()> {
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
    let _test = test_formats(TWO_STEPS);
    let lock = CatalogLock::try_acquire(dir.path(), "t")?;

    // A connection of the pool alone: the catalog that made it is gone.
    let reader = open()?;
    let held = Arc::downgrade(reader.reader.as_ref().context("No reader lock")?);
    let pooled = reader.pool.get()?;
    drop(reader);
    assert!(refusal(bring_forward(&path, &lock))?.is::<CatalogBusy>());
    drop(pooled);
    settled(&held, 0)?;

    // A connection the catalog was attached to, alone.
    let reader = open()?;
    let held = Arc::downgrade(reader.reader.as_ref().context("No reader lock")?);
    let mut attached = super::super::CatalogConnection::new(Connection::open_in_memory()?);
    reader.attach_work(&mut attached)?;
    drop(reader);
    settled(&held, 1)?;
    assert!(refusal(bring_forward(&path, &lock))?.is::<CatalogBusy>());
    attached.detach_catalog()?;
    settled(&held, 0)?;

    bring_forward(&path, &lock)?;
    assert_eq!(format_at(&path)?, 45);
    Ok(())
}

fn no_reader_during_step(tx: &Transaction<'_>, rebuild: &Rebuild<'_>) -> Result<()> {
    let path: String = tx.query_row(
        "SELECT file FROM pragma_database_list WHERE name = 'main'",
        [],
        |row| row.get(0),
    )?;
    let err = refusal(SqliteCatalog::open_to_read(Path::new(&path)))?;
    ensure!(err.is::<CatalogBusy>(), "{err:#}");
    rebuild_a(tx, rebuild)
}

#[test]
fn migration_reader_that_starts_during_step_is_refused() -> Result<()> {
    const READER_DURING_STEP: Formats = Formats {
        steps: &[Migration {
            release: "test",
            apply: no_reader_during_step,
        }],
        ..ONE_STEP
    };
    let (dir, path) = fixture()?;
    let _test = test_formats(READER_DURING_STEP);
    let lock = CatalogLock::try_acquire(dir.path(), "t")?;
    bring_forward(&path, &lock)?;
    let catalog = SqliteCatalog::open_to_read(&path)?;
    assert_eq!(format_at(catalog.db_path())?, 44);
    Ok(())
}

#[test]
fn migration_private_image_uses_no_copy_or_reader_lock() -> Result<()> {
    let (dir, path) = fixture()?;
    let _test = test_formats(TWO_STEPS);
    bring_forward_private(&path)?;
    let catalog = SqliteCatalog::open_private_image(&path)?;
    assert_eq!(format_at(catalog.db_path())?, 45);
    assert_eq!(fs::read_dir(dir.path())?.count(), 1);
    drop(catalog);
    dir.close()?;
    Ok(())
}

#[test]
fn migration_queries_do_not_use_temporary_btrees() -> Result<()> {
    let (_dir, path) = fixture()?;
    super::super::assert_indexed_queries(
        &Connection::open(path)?,
        [
            ("sequence lookup", SEQUENCE),
            ("raise sequence", RAISE_SEQUENCE),
            ("insert sequence", INSERT_SEQUENCE),
            ("foreign keys", "PRAGMA main.foreign_key_check"),
            ("page count", copy::PAGE_COUNT),
        ],
    )
}

const WAL_CHILD: &str = "BACKUP_TEST_MIGRATION_WAL";
const OWNER_CHILD: &str = "BACKUP_TEST_MIGRATION_OWNER";

#[test]
fn migration_wal_process() -> Result<()> {
    let Some(dir) = std::env::var_os(WAL_CHILD) else {
        return Ok(());
    };
    let dir = Path::new(&dir);
    let path = dir.join("t.db");
    let keeps_wal = Connection::open(&path)?;
    keeps_wal.execute_batch(
        "PRAGMA journal_mode = WAL; PRAGMA wal_autocheckpoint = 0;
        UPDATE A SET value = 'committed only in WAL' WHERE id = 1;",
    )?;
    let _test = test_formats(TWO_STEPS);
    let lock = CatalogLock::try_acquire(dir, "t")?;
    bring_forward(&path, &lock)?;
    // Keep the original SQLite connection open so the last close cannot
    // checkpoint and remove the WAL when the migration returns.
    fs::write(dir.join("ready"), [])?;
    std::thread::sleep(std::time::Duration::from_secs(30));
    drop(keeps_wal);
    Ok(())
}

#[test]
fn migration_copy_carries_committed_wal_and_can_be_restored_after_kill() -> Result<()> {
    use std::{
        process::Command,
        time::{Duration, Instant},
    };
    let (dir, path) = fixture()?;
    let mut child = Command::new(std::env::current_exe()?)
        .args([
            "--exact",
            "db::sqlite::migrate::tests::migration_wal_process",
        ])
        .env(WAL_CHILD, dir.path())
        .spawn()?;
    let mut ready = false;
    // Long enough for a loaded machine; the wait ends as soon as it can.
    let deadline = Instant::now() + Duration::from_secs(30);
    while Instant::now() < deadline && child.try_wait()?.is_none() {
        if dir.path().join("ready").exists() {
            ready = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    if child.try_wait()?.is_none() {
        child.kill()?;
    }
    child.wait()?;
    ensure!(ready, "Migration child failed to leave its WAL");
    let log = dir.path().join("t.db-wal");
    assert!(fs::metadata(&log)?.len() > 32);
    let copy = dir.path().join("t.db.format-43");
    // One file that needs no log: the header says rollback journal, not WAL.
    assert_eq!(fs::read(&copy)?.get(18..20), Some(&[1, 1][..]));
    assert_eq!(value(&copy)?, "committed only in WAL");
    fs::remove_file(log)?;
    fs::remove_file(dir.path().join("t.db-shm"))?;
    if dir.path().join("t.db-journal").exists() {
        fs::remove_file(dir.path().join("t.db-journal"))?;
    }
    fs::rename(&path, dir.path().join("migrated.db"))?;
    fs::rename(copy, &path)?;
    assert_eq!(format_at(&path)?, 43);
    assert_eq!(value(&path)?, "committed only in WAL");
    Ok(())
}

#[test]
fn migration_lock_owner_process() -> Result<()> {
    let Some(path) = std::env::var_os(OWNER_CHILD) else {
        return Ok(());
    };
    let path = Path::new(&path);
    drop(reader_lock(path, false)?);
    drop(reader_lock(path, true)?);
    Ok(())
}

#[test]
fn migration_lock_inherits_catalog_permissions_and_owner() -> Result<()> {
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
            "db::sqlite::migrate::tests::migration_lock_owner_process",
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
fn migration_fails_closed_when_the_lock_file_cannot_be_opened() -> Result<()> {
    let (dir, path) = fixture()?;
    let before = fs::read(&path)?;
    fs::create_dir(path.with_extension("read"))?;
    let lock = CatalogLock::try_acquire(dir.path(), "t")?;
    let _test = test_formats(TWO_STEPS);
    for err in [
        refusal(bring_forward(&path, &lock))?,
        refusal(SqliteCatalog::open_to_read(&path))?,
    ] {
        assert!(format!("{err:#}").contains("t.read"), "{err:#}");
    }
    assert_eq!(fs::read(&path)?, before);
    Ok(())
}

#[test]
fn migration_shared_reader_does_not_switch_to_immutable_to_bypass_a_lock() -> Result<()> {
    let (dir, path) = fixture()?;
    let _test = test_formats(Formats {
        current: 43,
        steps: &[],
        schemas: &[BEFORE],
        ..TWO_STEPS
    });
    fs::create_dir(path.with_extension("read"))?;
    let _read_only = crate::engine::testing::Unwritable::new(dir.path())?;
    let err = refusal(SqliteCatalog::open_to_read(&path))?;
    assert!(format!("{err:#}").contains("t.read"), "{err:#}");
    Ok(())
}

#[tokio::test]
async fn migration_show_and_dry_run_and_read_only_edit() -> Result<()> {
    use crate::{
        cli::{
            actions::{Action, run},
            globals::GlobalArgs,
        },
        engine::{
            edit::{EditBackupRequest, edit},
            show,
        },
    };
    let (dir, path) = fixture()?;
    let current = path.with_file_name("current.db");
    fs::write(path.with_file_name("t.db.format-reserved.db"), b"reserved")?;
    super::super::create_metadata_schema(&current)?;
    // The catalog that is current under the formats of this test.
    Connection::open(&current)?.pragma_update(None, "user_version", TWO_STEPS.current)?;
    // Pre-existing locks are reusable and no command should need to create
    // or change one to refuse the older format.
    drop(reader_lock(&path, false)?);
    fs::write(path.with_extension("lock"), "original writer lock")?;
    let _test = test_formats(TWO_STEPS);
    let before = fs::read(&path)?;
    let backups = show::list(dir.path())?;
    assert_eq!(backups.len(), 2);
    assert!(
        backups
            .iter()
            .any(|entry| entry.name == "t" && entry.note.is_some())
    );
    assert!(
        backups
            .iter()
            .any(|entry| entry.name == "current" && entry.note.is_none())
    );
    let err = refusal(edit(EditBackupRequest {
        retention: Vec::new(),
        name: "t".to_owned(),
        config_dir: dir.path().to_path_buf(),
        add_directories: vec![],
        add_files: vec![],
        add_destinations: vec![],
        remove_directories: vec![],
        remove_files: vec![],
        remove_destinations: vec![],
        remove_destination_ids: vec![],
        ask_phrase: None,
    }))?;
    assert!(err.is::<NeedsMigration>());
    let err = refusal(
        run::handle(
            Action::Run {
                strict: false,
                s3_limits: Vec::new(),
                json: false,
                name: "t".to_owned(),
                gitignore: false,
                no_ignore: false,
                exclude_caches: false,
                dry_run: true,
                metadata_only: false,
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
        .await,
    )?;
    assert!(err.is::<NeedsMigration>());
    assert_eq!(fs::read(&path)?, before);
    assert_eq!(
        fs::read(path.with_extension("lock"))?,
        b"original writer lock"
    );
    assert!(!dir.path().join("t.db.format-43").exists());
    assert!(!dir.path().join("t.wkey").exists());
    Ok(())
}

#[tokio::test]
async fn migration_copy_and_read_lock_are_reserved_in_a_run() -> Result<()> {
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

#[tokio::test]
async fn migration_wait_retries_the_reader_lock() -> Result<()> {
    let (dir, path) = fixture()?;
    let _test = test_formats(TWO_STEPS);
    let lock = CatalogLock::try_acquire(dir.path(), "t")?;
    let reader = reader_lock(&path, false)?;
    let globals = crate::cli::globals::GlobalArgs::new(dir.path(), true);
    let waiting = crate::cli::actions::migrate_backup(&globals, "t", true, &lock);
    let release = async {
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        let before = format_at(&path);
        drop(reader);
        before
    };
    let (migrated, before) = tokio::join!(waiting, release);
    assert_eq!(before?, 43);
    migrated?;
    assert_eq!(format_at(&path)?, 45);
    Ok(())
}

#[test]
fn migration_recovery_key_keeps_the_frozen_config_contract() -> Result<()> {
    use super::super::{IDENTITY_FORMAT, RECOVERY_PUBLIC_KEY, recovery_public_key};
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("t.db");
    super::super::create_metadata_schema(&path)?;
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
    super::super::save_public_key_in(&tx, &key)?;
    let stored: String = tx.query_row(
        "SELECT value FROM Config WHERE name='public_key'",
        [],
        |row| row.get(0),
    )?;
    assert_eq!(stored, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=");
    tx.commit()?;
    super::super::assert_indexed_queries(&conn, [("recovery public key", RECOVERY_PUBLIC_KEY)])?;
    // The bound is the first format of the fixed key row (0.5.0), below the
    // oldest format this release opens, whatever the formats table says.
    assert_eq!(IDENTITY_FORMAT, 45);
    let _test = test_formats(TWO_STEPS);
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

/// The format moves in the commit of the step, not in one after it: a stop
/// between the two would leave the new schema under the old number.
#[test]
fn migration_step_commits_once_with_its_format() -> Result<()> {
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };
    let (_dir, path) = fixture()?;
    let mut conn = Connection::open(&path)?;
    conn.execute_batch("PRAGMA foreign_keys = OFF")?;
    let commits = Arc::new(AtomicUsize::new(0));
    let seen = Arc::clone(&commits);
    conn.commit_hook(Some(move || {
        seen.fetch_add(1, Ordering::SeqCst);
        false
    }))?;
    run_step(&mut conn, ONE_STEP, 43, 44)?;
    assert_eq!(commits.load(Ordering::SeqCst), 1);
    assert_eq!(format_number(&conn)?, 44);
    assert_eq!(value(&path)?, "first!");
    Ok(())
}

/// Admission rechecks the owner under the lock; the copy preserves the
/// admitted catalog's ownership, including a different group.
#[test]
fn migration_copy_belongs_to_the_catalog_owner() -> Result<()> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let (dir, path) = fixture()?;
    let lock = CatalogLock::try_acquire(dir.path(), "t")?;
    if rustix::process::geteuid().is_root() {
        let nobody = rustix::fs::Uid::from_raw(65534);
        let group = rustix::fs::Gid::from_raw(65534);
        rustix::fs::chown(&path, Some(nobody), Some(group))?;
        let err = refusal(bring_forward(&path, &lock))?;
        assert!(err.is::<crate::engine::ownership::Refused>(), "{err:#}");
        assert!(!dir.path().join("t.db.format-43").try_exists()?);
        rustix::fs::chown(&path, Some(rustix::process::geteuid()), None)?;
    }
    let _test = test_formats(ONE_STEP);
    bring_forward(&path, &lock)?;
    let catalog = fs::metadata(&path)?;
    let copy = fs::metadata(dir.path().join("t.db.format-43"))?;
    assert_eq!((copy.uid(), copy.gid()), (catalog.uid(), catalog.gid()));
    assert_eq!(copy.permissions().mode() & 0o7777, 0o600);
    Ok(())
}

/// The lock held is the lock of the catalog brought forward.
#[test]
fn migration_needs_the_lock_of_its_own_backup() -> Result<()> {
    let (dir, path) = fixture()?;
    let before = fs::read(&path)?;
    fs::copy(&path, dir.path().join("other.db"))?;
    let _test = test_formats(TWO_STEPS);
    let other = CatalogLock::try_acquire(dir.path(), "other")?;
    // A matching stem alone does not make a path the locked catalog.
    let other_image = dir.path().join("other.image");
    fs::copy(&path, &other_image)?;
    let err = refusal(bring_forward(&other_image, &other))?;
    assert!(
        format!("{err:#}").contains("Not the locked catalog"),
        "{err:#}"
    );
    assert_eq!(fs::read(other_image)?, before);
    let err = refusal(bring_forward(&path, &other))?;
    assert!(
        format!("{err:#}").contains("not the lock of backup"),
        "{err:#}"
    );
    assert_eq!(fs::read(&path)?, before);
    assert!(!dir.path().join("t.db.format-43").exists());
    Ok(())
}

#[test]
fn migration_show_lists_a_catalog_that_is_being_brought_forward() -> Result<()> {
    let (dir, path) = fixture()?;
    super::super::create_metadata_schema(&path.with_file_name("current.db"))?;
    let _migrating = reader_lock(&path, true)?;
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

/// `status` reads as every reader does: a catalog in an older format is
/// refused with the readers' message (status 1) and left as it is, and one
/// that another command is bringing forward is busy (status 75).
#[test]
fn migration_status_refuses_an_older_catalog_and_is_busy_during_a_migration() -> Result<()> {
    use crate::cli::{
        actions::{Action, status::handle_to},
        exit,
        globals::GlobalArgs,
    };
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("t.db");
    super::super::create_metadata_schema(&path)?;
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
        let _test = test_formats(BEHIND);
        Connection::open(&path)?.pragma_update(None, "user_version", BEHIND.oldest)?;
        let before = fs::read(&path)?;
        let (result, out) = status();
        let err = refusal(result)?;
        assert!(
            err.chain()
                .any(<dyn std::error::Error>::is::<NeedsMigration>),
            "{err:#}"
        );
        assert!(format!("{err:#}").contains("backup run t"), "{err:#}");
        assert_eq!(exit::status(&err), exit::FAILURE);
        assert_eq!(out, Vec::<u8>::new());
        assert_eq!(fs::read(&path)?, before);
    }
    Connection::open(&path)?.pragma_update(None, "user_version", CATALOG_FORMAT)?;
    let migrating = reader_lock(&path, true)?;
    let (result, out) = status();
    let err = refusal(result)?;
    assert_eq!(exit::status(&err), exit::BUSY);
    assert_eq!(out, Vec::<u8>::new());
    drop(migrating);
    let (result, _) = status();
    assert!(
        refusal(result)?
            .to_string()
            .contains("No completed version"),
        "the catalog reads once the migration is done"
    );
    Ok(())
}

/// A real catalog one format behind, by a step that changes nothing.
const BEHIND: Formats = Formats {
    oldest: CATALOG_FORMAT - 1,
    current: CATALOG_FORMAT,
    schemas: &[CURRENT_SCHEMA; 2],
    steps: &[Migration {
        release: "0.0.1",
        apply: |_, _| Ok(()),
    }],
};

fn a_run() -> crate::cli::actions::Action {
    crate::cli::actions::Action::Run {
        strict: false,
        s3_limits: Vec::new(),
        json: false,
        name: "t".to_owned(),
        gitignore: false,
        no_ignore: false,
        exclude_caches: false,
        dry_run: false,
        metadata_only: false,
        rehash: false,
        ignore_inode: false,
        ignore_ctime: false,
        accept_unmounted: vec![],
        carry_unmounted: false,
        allow_absent: false,
        temp_dir: None,
        wait: false,
    }
}

/// Each command that writes brings the catalog forward itself, before its
/// own work, and keeps the copy.
#[tokio::test]
async fn migration_every_writing_command_brings_the_catalog_forward() -> Result<()> {
    use crate::{
        cli::{
            actions::{Action, prune, run, verify},
            globals::GlobalArgs,
        },
        engine::{
            create::{CreateBackupRequest, created},
            edit::{EditBackupRequest, edit},
        },
    };
    let dir = crate::engine::testing::TempRoot::new()?;
    let cfg = dir.path().join("cfg");
    let src = dir.path().join("src");
    let disk = dir.path().join("disk");
    crate::engine::create::make_config_dir(&cfg)?;
    for made in [&src, &disk, &dir.path().join("more")] {
        fs::create_dir(made)?;
    }
    fs::write(src.join("a.txt"), b"hello")?;
    created(CreateBackupRequest {
        retention: Vec::new(),
        name: "t".to_owned(),
        config_dir: cfg.clone(),
        directories: vec![src],
        files: vec![],
        destinations: vec![
            disk.to_str()
                .context("Temporary path is not text")?
                .to_owned(),
        ],
    })?;
    let path = cfg.join("t.db");
    let copy = cfg.join(format!("t.db.format-{}", BEHIND.oldest));
    let behind = || -> Result<()> {
        Connection::open(&path)?.pragma_update(None, "user_version", BEHIND.oldest)?;
        Ok(())
    };
    let arrived = |command: &str| -> Result<()> {
        ensure!(
            format_at(&path)? == BEHIND.current,
            "{command} left the catalog behind"
        );
        fs::remove_file(&copy).with_context(|| format!("{command} kept no copy"))
    };
    let _test = test_formats(BEHIND);
    let globals = GlobalArgs::new(&cfg, true);

    behind()?;
    run::handle(a_run(), GlobalArgs::new(&cfg, true)).await?;
    arrived("run")?;

    behind()?;
    verify::handle(
        Action::Verify {
            json: false,
            name: "t".to_owned(),
            repair: true,
            temp_dir: None,
            depth: crate::engine::verify::Depth::Size,
            wait: false,
            protection: false,
        },
        &globals,
    )
    .await?;
    arrived("verify --repair")?;

    behind()?;
    let limits = crate::engine::prune::RepackLimits::default();
    prune::handle(
        Action::Prune {
            yes: true,
            abandon: None,
            json: false,
            name: "t".to_owned(),
            policy: crate::engine::prune::Retention::default(),
            min_dead_percent: limits.min_dead_percent,
            max_repack: limits.max_repack,
            s3_admin_config: None,
            deep: false,
            allow_large: None,
            wait: false,
            dry_run: false,
        },
        &globals,
    )
    .await?;
    arrived("prune")?;

    behind()?;
    edit(EditBackupRequest {
        retention: Vec::new(),
        name: "t".to_owned(),
        config_dir: cfg.clone(),
        add_directories: vec![dir.path().join("more")],
        add_files: vec![],
        add_destinations: vec![],
        remove_directories: vec![],
        remove_files: vec![],
        remove_destinations: vec![],
        remove_destination_ids: vec![],
        ask_phrase: None,
    })?;
    arrived("edit")
}
