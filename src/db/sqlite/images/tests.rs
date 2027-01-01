use std::{cell::Cell, io, os::unix::process::ExitStatusExt as _, process::Command};

use rand::{RngExt as _, SeedableRng as _, rngs::StdRng};
use rusqlite::params;

use super::*;
use crate::{
    engine::testing::{temp_config, temp_config_in},
    format1::padding::padme,
};
use anyhow::Context as _;

const ID: [u8; 32] = [42; 32];
const META: Metadata<'static> = Metadata {
    backup_id: &ID,
    created_at: -27,
    minimum_release: "0.6.0",
    profiles: &[(1, [0, 4, 0, 0, 0, 16, 0, 0, 0, 64, 0, 0])],
};

struct Fixture {
    dir: TempDir,
    catalog: SqliteCatalog,
    db: Connection,
    files: PathBuf,
    lock: std::sync::Arc<CatalogLock>,
    rows: Rows,
}

struct Rows {
    founder: Vec<u8>,
    reader: Vec<u8>,
    slot: Vec<u8>,
    ancestors: bool,
}

fn frozen(name: &str) -> Result<Vec<u8>> {
    let json: serde_json::Value = serde_json::from_str(include_str!(
        "../../../../tests/fixtures/format1/vectors.json"
    ))?;
    Ok(hex::decode(
        json.get("done")
            .and_then(|cases| cases.get(name))
            .and_then(|case| case.get("out"))
            .and_then(serde_json::Value::as_str)
            .context("Missing fixture")?,
    )?)
}

impl FormatRows for Rows {
    fn stage(&self, db: &Connection) -> Result<()> {
        db.execute(
            "INSERT INTO ImageRecipients VALUES (0,1,?1,0,NULL,-27,'active',NULL)",
            [&self.founder],
        )?;
        if self.ancestors {
            db.execute(
                "INSERT INTO ImageRecipients VALUES (4,1,?1,2,'a reader',3,'active',?2)",
                params![self.reader, self.slot],
            )?;
            db.execute_batch(
                "INSERT INTO ImagePublications VALUES
                    (1,CAST(zeroblob(31)||x'01' AS BLOB),zeroblob(32),1,8,1,1);",
            )?;
        }
        db.execute_batch(
            "INSERT INTO ImageKeySessions SELECT key_id,session_id FROM main.Keys;
             INSERT INTO ImageSessions
             SELECT DISTINCT session_id,CAST(printf('%016x',session_id) AS BLOB),-5,2,3
             FROM ImageKeySessions;
             INSERT INTO ImageSessionWraps SELECT session_id,recipient_id,zeroblob(1120),zeroblob(48)
             FROM ImageSessions CROSS JOIN ImageRecipients WHERE state='active';"
        )?;
        Ok(())
    }

    fn floor(&self, table: &str) -> Result<i64> {
        match table {
            "Recipients" => Ok(if self.ancestors { 9 } else { 0 }),
            "Sessions" => Ok(10_000),
            _ => unreachable!(),
        }
    }
}

fn build_fixture(
    catalog: &SqliteCatalog,
    lock: &CatalogLock,
    directory: &Path,
    metadata: &Metadata<'_>,
    rows: &Rows,
    now: i64,
    compact: bool,
) -> Result<BuiltPair> {
    catalog.ensure_writer_lock(lock)?;
    catalog.build_images_with(directory, metadata, rows, now, compact, &mut |_, _, _| {
        Ok(())
    })
}

impl Fixture {
    fn new() -> Result<Self> {
        Self::at(temp_config()?)
    }

    fn at(dir: TempDir) -> Result<Self> {
        let path = dir.path().join("working.db");
        let lock = CatalogLock::try_acquire(dir.path(), "working")?;
        let catalog = SqliteCatalog::initialize(&path)?;
        let db = Connection::open(&path)?;
        db.execute_batch(
            "PRAGMA foreign_keys=ON;
            INSERT INTO Paths(path) VALUES (x'2f64');
            INSERT INTO Contents(form,size,chunks,profile) VALUES (0,0,0,1);",
        )?;
        let files = dir.path().join("images");
        fs::create_dir(&files)?;
        Ok(Self {
            dir,
            catalog,
            db,
            files,
            lock: std::sync::Arc::new(lock),
            rows: Rows {
                founder: frozen("founder.xwing_public")?,
                reader: frozen("reader.xwing_public")?,
                slot: frozen("slot.reader")?,
                ancestors: false,
            },
        })
    }

    fn version(&self) -> Result<i64> {
        Ok(self.db.query_one(
            "INSERT INTO Versions(started_at,scanned_at,completed_at,system,created_gen,needs_gen)
             VALUES(1,2,3,'linux',1,1) RETURNING version_id",
            [],
            |r| r.get(0),
        )?)
    }

    fn entry(&self, path: i64, name: &[u8], version: i64, state: i64) -> Result<i64> {
        Ok(self.db.query_one(
            "INSERT INTO Entries(path_id,name,kind,content_id,size,first_version,mode,uid,gid,
                mtime_sec,mtime_nsec,state)
             VALUES(?,?,'file',1,0,?,420,1,2,-8,67,?) RETURNING entry_id",
            params![path, name, version, state],
            |r| r.get(0),
        )?)
    }

    fn end(&self, entry: i64, version: i64) -> Result<()> {
        self.db
            .execute("INSERT INTO Ends VALUES (?,?)", params![entry, version])?;
        Ok(())
    }

    fn build(&self, now: i64, compact: bool) -> Result<BuiltPair> {
        build_fixture(
            &self.catalog,
            &self.lock,
            &self.files,
            &META,
            &self.rows,
            now,
            compact,
        )
    }

    fn fault(
        &self,
        inject: &mut impl FnMut(Boundary, &Files, &Connection) -> Result<()>,
    ) -> Result<BuiltPair> {
        self.catalog
            .build_images_with(&self.files, &META, &self.rows, 6, false, inject)
    }

    fn current(&self) -> Result<bool> {
        Ok(self.db.query_one(
            "SELECT EXISTS(SELECT 1 FROM ImageMark WHERE checked_at IS NOT NULL)",
            [],
            |r| r.get(0),
        )?)
    }

    fn prune(&self, id: i64, when: i64) -> Result<()> {
        self.db.execute(
            "INSERT OR IGNORE INTO ImageExpiry
             SELECT 'Entries',e.entry_id,0,?2 FROM main.Entries e JOIN main.Ends d USING(entry_id)
             WHERE ?1 BETWEEN e.first_version AND d.last_version
                AND NOT EXISTS(SELECT 1 FROM Versions v WHERE v.version_id<>?1
                   AND v.version_id BETWEEN e.first_version AND d.last_version
                   AND v.completed_at IS NOT NULL)",
            params![id, when],
        )?;
        self.db.execute(
            "INSERT OR IGNORE INTO ImageExpiry SELECT 'Ends',d.last_version,d.entry_id,?1
             FROM main.Ends d JOIN main.ImageExpiry e ON e.table_name='Entries' AND e.first_id=d.entry_id",
            [when])?;
        self.db
            .execute("DELETE FROM Versions WHERE version_id=?", [id])?;
        self.db.execute(
            "DELETE FROM Entries WHERE entry_id NOT IN (SELECT entry_id FROM LiveEntries)",
            [],
        )?;
        self.db.execute(
            "DELETE FROM Paths WHERE path_id NOT IN (SELECT path_id FROM Entries)",
            [],
        )?;
        Ok(())
    }
}

fn number(image: &BuiltImage, sql: &str) -> Result<i64> {
    Ok(Connection::open(&image.path)?.query_one(sql, [], |r| r.get(0))?)
}

#[test]
fn build_through_symlinked_configuration_directory() -> Result<()> {
    let f = Fixture::new()?;
    let root = temp_config()?;
    let path = f.dir.path();
    let parent = root.path().join("parent");
    std::os::unix::fs::symlink(path.parent().context("Missing fixture parent")?, &parent)?;
    let alias = parent.join(path.file_name().context("Missing fixture name")?);
    // Both spellings name the lock held by the fixture.
    drop(f.lock);
    let lock = CatalogLock::try_acquire(&alias, "working")?;
    let catalog = SqliteCatalog::open(&alias.join("working.db"))?;
    let pair = build_fixture(
        &catalog,
        &lock,
        &alias.join("images"),
        &META,
        &f.rows,
        1,
        false,
    )?;
    assert!(pair.names.rebuilt && pair.content.rebuilt);
    Ok(())
}

#[test]
fn lost_pair() -> Result<()> {
    let f = Fixture::new()?;
    let v = f.version()?;
    f.entry(1, b"\xff", v, 0)?;
    let first = f.build(1, false)?;
    assert!(first.names.rebuilt && first.content.rebuilt);
    assert!(!f.build(2, false)?.names.rebuilt);
    let prior = fs::read(&first.names.path)?;
    f.version()?;
    assert!(!f.build(3, false)?.names.rebuilt);
    fs::write(&first.names.path, &prior)?;
    assert!(f.build(4, false)?.content.rebuilt);
    fs::write(&first.content.path, b"short")?;
    assert!(f.build(5, false)?.names.rebuilt);
    fs::remove_file(&first.names.path)?;
    assert!(f.build(6, false)?.content.rebuilt);
    fs::write(
        first.content.path.with_file_name("content.db-journal"),
        b"interrupted",
    )?;
    assert!(f.build(7, false)?.names.rebuilt);
    f.db.execute("UPDATE ImageMark SET backup_id=zeroblob(32)", [])?;
    assert!(f.build(8, false)?.names.rebuilt);
    assert!(f.current()?);
    Ok(())
}

#[test]
fn allocation_floors_survive_a_rejected_pair() -> Result<()> {
    let f = Fixture::new()?;
    let v = f.version()?;
    f.entry(1, b"a", v, 0)?;
    f.db.execute("UPDATE sqlite_sequence SET seq=90 WHERE name='Entries'", [])?;
    let pair = f.build(1, false)?;
    fs::remove_file(&pair.names.path)?;
    f.db.execute("UPDATE sqlite_sequence SET seq=1 WHERE name='Entries'", [])?;
    assert!(
        f.build(2, false)
            .err()
            .context("A decreased floor was accepted")?
            .to_string()
            .contains("allocation floors")
    );
    assert!(!f.current()?);
    f.db.execute("UPDATE sqlite_sequence SET seq=90 WHERE name='Entries'", [])?;
    let n = f.entry(1, b"b", v, 0)?;
    assert_eq!(n, 91);
    let repaired = f.build(3, false)?;
    assert_eq!(
        number(
            &repaired.names,
            "SELECT value FROM Meta WHERE name='highwater/Entries'"
        )?,
        91
    );
    Ok(())
}

#[test]
fn readable_pair_blocks_a_rolled_back_catalog() -> Result<()> {
    for (table, during_compact) in [("Entries", false), ("Contents", true)] {
        let f = Fixture::new()?;
        let v = f.version()?;
        f.entry(1, b"a", v, 0)?;
        f.db.execute("UPDATE sqlite_sequence SET seq=90 WHERE name=?", [table])?;
        let pair = f.build(1, false)?;
        let before = [fs::read(&pair.names.path)?, fs::read(&pair.content.path)?];
        // The mark and the sequence went back together.
        f.db.execute_batch("DELETE FROM ImageMark;")?;
        f.db.execute("UPDATE sqlite_sequence SET seq=1 WHERE name=?", [table])?;
        if !rustix::process::geteuid().is_root() {
            // No room for the comparison is no reason to go on without it.
            use std::os::unix::fs::PermissionsExt as _;
            fs::set_permissions(&f.files, fs::Permissions::from_mode(0o500))?;
            let error = f.build(2, during_compact).err();
            fs::set_permissions(&f.files, fs::Permissions::from_mode(0o700))?;
            let error = error.context("The pair was not compared")?.to_string();
            assert!(error.contains("cannot be compared"), "{error}");
            // A file that cannot be read is not one that is not there.
            fs::set_permissions(&pair.names.path, fs::Permissions::from_mode(0o0))?;
            let error = f.build(2, during_compact).err();
            fs::set_permissions(&pair.names.path, fs::Permissions::from_mode(0o600))?;
            let error = error.context("The pair was not compared")?.to_string();
            assert!(error.contains("cannot be compared"), "{error}");
        }
        let error = f
            .build(2, during_compact)
            .err()
            .context("The old pair is ahead")?
            .to_string();
        assert!(error.contains("newer than the working catalog"), "{error}");
        assert!(error.contains("names.db and content.db in /"), "{error}");
        assert_eq!(
            [fs::read(&pair.names.path)?, fs::read(&pair.content.path)?],
            before
        );
        assert!(!f.current()?);

        // The very same files are replaceable for a different backup ID.
        let other = Metadata {
            backup_id: &[43; 32],
            ..META
        };
        let rebuilt = build_fixture(&f.catalog, &f.lock, &f.files, &other, &f.rows, 2, false)?;
        assert!(rebuilt.names.rebuilt && rebuilt.content.rebuilt);
    }
    Ok(())
}

#[test]
fn compaction_of_a_checked_pair_needs_no_room_for_a_copy_of_it() -> Result<()> {
    let f = Fixture::new()?;
    let v = f.version()?;
    f.entry(1, b"a", v, 0)?;
    f.db.execute("UPDATE sqlite_sequence SET seq=90 WHERE name='Entries'", [])?;
    f.build(1, false)?;
    // A comparison would refuse this pair, but the mark ties it to the catalog.
    f.db.execute("UPDATE ImageMark SET floors=x''", [])?;
    f.db.execute("UPDATE sqlite_sequence SET seq=1 WHERE name='Entries'", [])?;
    let pair = f.build(2, true)?;
    assert!(pair.names.rebuilt && pair.content.rebuilt);
    Ok(())
}

#[test]
fn carry_then_prune() -> Result<()> {
    let f = Fixture::new()?;
    let whole = f.version()?;
    let e = f.entry(1, b"a", whole, 0)?;
    let torn = f.version()?;
    f.end(e, whole)?;
    let t = f.entry(1, b"a", torn, 1)?;
    let carried = f.version()?;
    f.end(t, torn)?;
    f.entry(1, b"a", carried, 3)?;
    let pair = f.build(10, false)?;
    assert_eq!(
        number(
            &pair.names,
            "SELECT state FROM Entries WHERE first_version=3"
        )?,
        3
    );
    f.prune(torn, 11)?;
    let pair = admitted(&f.files, &f.build(11, true)?)?;
    assert!(pair.names().entries(torn).is_err());
    for (version, state) in [(whole, 0), (carried, 3)] {
        let mut selected = pair.names().entries(version)?;
        let mut rows = selected.rows();
        let entry = rows.next().transpose()?.context("Missing kept entry")?;
        assert_eq!(entry.path, Path::new("/d/a"));
        assert_eq!(entry.state, state);
        assert_eq!(
            pair.content(entry.content_id.context("Missing kept content")?)?,
            Some(crate::format1::image::Content::Empty { profile: 1 })
        );
        assert!(rows.next().is_none());
    }
    Ok(())
}

#[test]
fn prune_gap() -> Result<()> {
    let f = Fixture::new()?;
    let v1 = f.version()?;
    let a = f.entry(1, b"a", v1, 0)?;
    f.build(1, false)?;
    let v2 = f.version()?;
    f.end(a, v1)?;
    f.entry(1, b"a", v2, 0)?;
    f.prune(v1, 2)?;
    let pair = f.build(2, false)?;
    assert!(pair.names.rebuilt && pair.content.rebuilt);
    assert_eq!(number(&pair.names, "SELECT count(*) FROM Ends")?, 0);
    assert_eq!(
        number(
            &pair.names,
            "SELECT value FROM Meta WHERE name='highwater/Entries'"
        )?,
        2
    );
    Ok(())
}

#[test]
fn bad_builder() -> Result<()> {
    let f = Fixture::new()?;
    let v = f.version()?;
    f.entry(1, b"hidden filename", v, 0)?;
    f.db.execute("INSERT INTO Excludes VALUES (x'534543524554',1)", [])?;
    f.build(1, false)?;
    for faults in [1, 2] {
        let injected = Cell::new(0);
        let result = f.fault(&mut |where_, files, _| {
            if where_ == Boundary::BeforeCheck && injected.get() < faults {
                injected.set(injected.get() + 1);
                Connection::open(files.path(ImageKind::Content))?
                    .execute("DELETE FROM Excludes", [])?;
            }
            Ok(())
        });
        assert_eq!(injected.get(), faults);
        if faults == 1 {
            assert!(result?.content.rebuilt);
        } else {
            let error = result
                .err()
                .context("Fault should refuse the pair")?
                .to_string();
            assert!(error.contains("Excludes"));
            assert!(!error.contains("SECRET") && !error.contains("hidden filename"));
            assert!(!f.current()?);
            assert!(!f.files.join("names.db").exists());
        }
    }
    assert!(f.build(8, false)?.names.rebuilt);
    Ok(())
}

#[test]
fn retries_log_only_the_stage_and_table() -> Result<()> {
    const CHILD: &str = "BACKUP_IMAGE_TEST_LOG_CHILD";
    // Isolate tracing's process-wide callsite cache from concurrent tests.
    if std::env::var_os(CHILD).is_none() {
        let output = Command::new(std::env::current_exe()?)
            .args([
                "--exact",
                "db::sqlite::images::tests::retries_log_only_the_stage_and_table",
                "--nocapture",
            ])
            .env(CHILD, "1")
            .output()?;
        let logs = String::from_utf8(output.stdout)?;
        assert!(output.status.success(), "{logs}");
        assert!(
            logs.contains("Retrying image build stage=\"compare\" table=\"Excludes\""),
            "{logs}"
        );
        assert_eq!(logs.matches("Retrying image build").count(), 2);
        assert!(!logs.contains("hidden filename") && !logs.contains("SECRET"));
        return Ok(());
    }

    tracing::subscriber::set_global_default(
        tracing_subscriber::fmt()
            .with_max_level(tracing::Level::DEBUG)
            .with_ansi(false)
            .finish(),
    )?;
    let f = Fixture::new()?;
    f.version()?;
    f.db.execute("INSERT INTO Excludes VALUES (x'534543524554',1)", [])?;
    f.build(1, false)?;
    let corrupt = Cell::new(true);
    let rebuilt = f.fault(&mut |point, files, _| {
        if point == Boundary::BeforeCheck && corrupt.replace(false) {
            Connection::open(files.path(ImageKind::Content))?
                .execute("DELETE FROM Excludes", [])?;
        }
        Ok(())
    })?;
    assert!(rebuilt.content.rebuilt);
    let fail = Cell::new(true);
    f.fault(&mut |point, _, _| {
        if point == Boundary::BeforeCheck && fail.replace(false) {
            anyhow::bail!("hidden filename");
        }
        Ok(())
    })?;
    Ok(())
}

#[test]
fn removes_abandoned_staging_and_checker_copies() -> Result<()> {
    let f = Fixture::new()?;
    let version = f.version()?;
    f.entry(1, b"old name", version, 0)?;
    let pair = f.build(1, false)?;
    let staging = Files::new(&f.files)?.staging()?.keep();
    fs::copy(&pair.names.path, staging.join("image"))?;
    assert!(staging.file_name().is_some_and(|name| {
        name.as_encoded_bytes()
            .starts_with(STAGING_PREFIX.as_bytes())
    }));
    let checked = admitted(&f.files, &pair)?;
    let scratch: String = checked.checked_rows().query_one(
        "SELECT file FROM pragma_database_list WHERE name='n'",
        [],
        |r| r.get(0),
    )?;
    let scratch = Path::new(&scratch)
        .parent()
        .context("Missing checker scratch directory")?;
    assert!(scratch.file_name().is_some_and(|name| {
        name.as_encoded_bytes()
            .starts_with(CHECK_SCRATCH_PREFIX.as_bytes())
    }));
    let abandoned = scratch.with_extension("crashed");
    fs::rename(scratch, &abandoned)?;
    drop(checked);

    let unrelated = f.files.join(".tmp-unrelated");
    fs::create_dir(&unrelated)?;
    assert!(!f.build(2, false)?.names.rebuilt);
    assert!(!staging.exists());
    assert!(!abandoned.exists());
    assert!(unrelated.is_dir());
    Ok(())
}

fn synthetic_key(db: &Connection) -> Result<i64> {
    let session: i64 =
        db.query_one("SELECT 1+coalesce(max(key_id),0)/1024 FROM Keys", [], |r| {
            r.get(0)
        })?;
    db.execute(
        "INSERT OR IGNORE INTO SessionIdents VALUES(CAST(printf('%016x',?1) AS BLOB))",
        [session],
    )?;
    db.execute(
        "INSERT OR IGNORE INTO Sessions VALUES(?1,CAST(printf('%016x',?1) AS BLOB),-5,2,3)",
        [session],
    )?;
    Ok(db.query_one(
        "INSERT INTO Keys(ident,session_id) VALUES(randomblob(16),?1) RETURNING key_id",
        [session],
        |r| r.get(0),
    )?)
}

fn encoding(db: &Connection, chunk: i64, size: i64) -> Result<i64> {
    let key = synthetic_key(db)?;
    Ok(db.query_one(
        "INSERT INTO Encodings(chunk_id,key_id,seq,codec,enc_len,enc_hash)
         VALUES(?,?,0,0,?,randomblob(32)) RETURNING enc_id",
        params![
            chunk,
            key,
            i64::try_from(
                crate::format1::sealed_stream::StreamLength::from_plain(u64::try_from(size)?)?
                    .sealed()
            )?
        ],
        |r| r.get(0),
    )?)
}

fn pack(db: &Connection, entries: &[(i64, i64)]) -> Result<i64> {
    let end = 16 + entries.iter().map(|(_, size)| size).sum::<i64>();
    let len = i64::try_from(padme(u64::try_from(end)?)?)?;
    let id: i64 = db.query_one(
        "INSERT INTO Packs(hash,len,body_len,orphaned) VALUES(randomblob(32),?,?,1) RETURNING pack_id",
        params![len,end], |r| r.get(0),
    )?;
    let mut offset = 16;
    for &(encoding, size) in entries {
        db.execute(
            "INSERT INTO PackEntries VALUES(?,?,?)",
            params![id, offset, encoding],
        )?;
        offset += size;
    }
    Ok(id)
}

#[test]
fn mixed_pack() -> Result<()> {
    let f = Fixture::new()?;
    let v = f.version()?;
    f.entry(1, b"a", v, 0)?;
    let db = &f.db;
    db.execute_batch(
        "INSERT INTO Chunks(hash,size) VALUES (randomblob(32),2),(randomblob(32),65537),(randomblob(32),5);
         INSERT INTO Contents(form,chunk_id,size,chunks,profile) VALUES (1,2,65537,1,1),(1,3,5,1,1);
         INSERT INTO LostChunks VALUES(3,-13,1);",
    )?;
    let data = hex::decode("0000000101000000060000000000010001757365722e61")?;
    let digest: Vec<u8> =
        db.query_one("SELECT hash FROM Chunks WHERE chunk_id=2", [], |r| r.get(0))?;
    let mut hash = blake3::Hasher::new();
    hash.update(&data).update(&[0, 0, 0, 0, 1]).update(&digest);
    db.execute(
        "INSERT INTO AttributeSets(hash,data) VALUES(?,?)",
        params![hash.finalize().as_bytes(), data],
    )?;
    db.execute_batch(
        "INSERT INTO AttributeContents VALUES(1,0,2);
         UPDATE Entries SET attrs_id=1,attrs_state=1,content_id=3,size=5;",
    )?;
    let expired = encoding(db, 1, 2)?;
    let live = encoding(db, 2, 65537)?;
    pack(db, &[(expired, 18), (live, 65569)])?;
    pack(db, &[(live, 65569)])?;
    let pair = f.build(1, true)?;
    assert_eq!(
        number(&pair.content, "SELECT max(offset) FROM PackEntries")?,
        34
    );
    assert_eq!(number(&pair.content, "SELECT count(*) FROM PackCopies")?, 0);
    assert_eq!(
        number(
            &pair.content,
            "SELECT count(*) FROM Chunks WHERE chunk_id=1"
        )?,
        0
    );
    assert_eq!(
        number(
            &pair.content,
            "SELECT count(*) FROM Encodings WHERE chunk_id=1"
        )?,
        1
    );
    assert_eq!(number(&pair.content, "SELECT count(*) FROM Keys")?, 1);
    assert_eq!(
        number(
            &pair.content,
            "SELECT accepted_at FROM LostChunks WHERE chunk_id=3"
        )?,
        -13
    );
    assert_eq!(
        number(
            &pair.content,
            "SELECT content_id FROM AttributeContents WHERE set_id=1"
        )?,
        2
    );
    db.execute("DELETE FROM LostChunks", [])?;
    assert!(
        f.build(2, false)
            .err()
            .context("Unlocated chunk should refuse the pair")?
            .to_string()
            .contains("no location or accepted loss")
    );
    Ok(())
}

#[test]
fn unfinished_indirect_attributes_do_not_block_the_kept_version() -> Result<()> {
    let f = Fixture::new()?;
    let kept = f.version()?;
    f.entry(1, b"kept", kept, 0)?;
    let uncompleted = f.version()?;
    let e = f.entry(1, b"unfinished", uncompleted, 0)?;
    let db = &f.db;
    db.execute(
        "UPDATE Versions SET completed_at=NULL WHERE version_id=?",
        [uncompleted],
    )?;
    db.execute_batch(
        "INSERT INTO Chunks(hash,size) VALUES (randomblob(32),65537);
         INSERT INTO Contents(form,chunk_id,size,chunks,profile) VALUES(1,1,65537,1,1);
         INSERT INTO AttributeSets(hash,data) VALUES (randomblob(32),x'0000000101000000060000000000010001757365722e61');
         INSERT INTO AttributeContents VALUES(1,0,2);"
    )?;
    db.execute(
        "UPDATE Entries SET attrs_id=1,attrs_state=1 WHERE entry_id=?",
        [e],
    )?;
    let pair = f.build(3, false)?;
    assert_eq!(
        number(
            &pair.names,
            "SELECT count(*) FROM Versions WHERE completed_at IS NULL"
        )?,
        1
    );
    assert_eq!(
        number(&pair.content, "SELECT count(*) FROM AttributeContents")?,
        0
    );
    assert_eq!(
        number(
            &pair.content,
            "SELECT value FROM Meta WHERE name='highwater/AttributeSets'"
        )?,
        1
    );
    Ok(())
}

#[test]
fn round_trip_every_table_and_entry_kind() -> Result<()> {
    let mut f = Fixture::new()?;
    f.rows.ancestors = true;
    let v1 = f.version()?;
    let file = f.entry(1, b"\xfe", v1, 0)?;
    let v2 = f.version()?;
    f.end(file, v1)?;
    f.entry(1, b"\xfe", v2, 2)?;
    let db = &f.db;
    db.execute_batch(
        "UPDATE Versions SET system='freebsd';
         UPDATE Versions SET started_at=101,scanned_at=102,completed_at=103,as_of=104,
              label='first label',pinned=1,
              files_read=105,files_carried=106,files_unread=107,files_torn=108,meta_omitted=109
              WHERE version_id=1;
         INSERT INTO Names(kind,name) VALUES('user',x'ff'),('group',x'67');
         INSERT INTO LinkGroups(first_version) VALUES(1);
         UPDATE Entries SET user_name_id=1,group_name_id=2,btime_sec=-9,btime_nsec=8,
             flags=-1,flags_state=1,link_group=1;
         INSERT INTO Entries(path_id,name,kind,target,rdev_major,rdev_minor,
                first_version,mode,uid,gid,mtime_sec,mtime_nsec)
         VALUES(1,x'','dir',NULL,NULL,NULL,1,493,7,8,9,10),
               (1,x'73','symlink',x'fe',NULL,NULL,1,511,7,8,9,10),
               (1,x'66','fifo',NULL,NULL,NULL,1,384,7,8,9,10),
               (1,x'6f','socket',NULL,NULL,NULL,1,384,7,8,9,10),
               (1,x'63','char',NULL,3,4,1,384,7,8,9,10),
               (1,x'62','block',NULL,5,6,1,384,7,8,9,10);
         INSERT INTO UnreadRoots(version_id,path,subtree,reason_code,detail)
            VALUES(1,x'2f64',1,-1,'only a limit'),(2,x'2f64ff',0,2,'unread');
         INSERT INTO MountPoints VALUES(1,x'2f6d',-1,-2,-3);
         INSERT INTO Sources(kind,path,explicit,profile,added_at) VALUES('dir',x'2f64',1,1,-14);
         INSERT INTO Excludes VALUES(x'ff',-15);
         INSERT INTO Destinations(kind,target,ident,created_at,floor_gen,floor_head,
              s3_retention_mode,s3_retention_days,host_can_delete,term_seen,size_limit)
            VALUES('s3','s3://bucket/prefix',zeroblob(16),-16,1,zeroblob(32),'COMPLIANCE',4,0,2,100000);
         INSERT INTO HeldVersions VALUES(2,1,-17,1);
         INSERT INTO CatalogObjects VALUES(1,'manifest',zeroblob(32),119,1,1),
              (1,'piece',zeroblob(32),27,1,2);
         INSERT INTO Chunks(hash,size) VALUES(randomblob(32),13),(randomblob(32),17),(randomblob(32),65537);
         INSERT INTO Contents(form,hash,size,chunks,profile) VALUES(2,randomblob(32),30,2,1);
         INSERT INTO Contents(form,chunk_id,size,chunks,profile) VALUES(1,3,65537,1,1);
         INSERT INTO ContentChunks VALUES(2,0,1,0),(2,1,2,13);
         INSERT INTO LostChunks VALUES(3,-20,1);
         UPDATE Entries SET content_id=2,size=30 WHERE entry_id=2;",
    )?;
    let data = hex::decode("0000000101000000060000000000010001757365722e61")?;
    let digest: Vec<u8> =
        db.query_one("SELECT hash FROM Chunks WHERE chunk_id=3", [], |r| r.get(0))?;
    let mut hash = blake3::Hasher::new();
    hash.update(&data).update(&[0, 0, 0, 0, 1]).update(&digest);
    db.execute(
        "INSERT INTO AttributeSets(hash,data) VALUES(?,?)",
        params![hash.finalize().as_bytes(), data],
    )?;
    db.execute_batch(
        "INSERT INTO AttributeContents VALUES(1,0,3);
         UPDATE Entries SET attrs_id=1,attrs_state=1 WHERE entry_id=2;",
    )?;
    let a = encoding(db, 1, 13)?;
    let b = encoding(db, 2, 17)?;
    let p = pack(db, &[(a, 29), (b, 33)])?;
    db.execute(
        "INSERT INTO PackCopies(pack_id,dest_id,state,recorded_gen) VALUES(?,1,'verified',1)",
        [p],
    )?;
    db.execute("INSERT INTO PackReads VALUES(1,?,-19)", [p])?;

    let pair = f.build(10, false)?;
    stage_fixture(db, &f.rows)?;
    compare_round_trip(
        db,
        &pair.names,
        "'Versions','Paths','Names','Entries','LinkGroups'",
    )?;
    compare_round_trip(
        db,
        &pair.content,
        "'AttributeSets','Sources','Keys','Contents','Chunks','Encodings','Packs','Destinations'",
    )?;

    db.execute_batch(
        "UPDATE UnreadRoots SET detail='changed' WHERE version_id=1;
                      UPDATE HeldVersions SET held_at=-22; DELETE FROM Excludes;",
    )?;
    let pair = f.build(11, false)?;
    assert!(!pair.names.rebuilt && !pair.content.rebuilt);
    assert_eq!(
        number(&pair.content, "SELECT held_at FROM HeldVersions")?,
        -22
    );
    assert_eq!(number(&pair.content, "SELECT count(*) FROM Excludes")?, 0);
    Ok(())
}

// The fixture gives every row a place in the image. Read working tables
// directly, using the published schema for column names and order.
fn compare_round_trip(db: &Connection, image: &BuiltImage, floor_tables: &str) -> Result<()> {
    let image = Connection::open(&image.path)?;
    let mut schema = image.prepare(
        "SELECT name FROM sqlite_schema WHERE type='table' AND name NOT LIKE 'sqlite_%'",
    )?;
    for table in schema.query_map([], |r| r.get::<_, String>(0))? {
        let table = table?;
        let mut columns = image.prepare("SELECT name FROM pragma_table_info(?) ORDER BY cid")?;
        let columns = columns
            .query_map([&table], |r| r.get::<_, String>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let list = columns.join(",");
        let expected = match table.as_str() {
            "Meta" => format!(
                "SELECT * FROM (VALUES ('format',1),('backup_id',x'{}'),('chunker','fastcdc'),
                    ('created_at',-27),('minimum_release','0.6.0'),
                    ('profile/1',x'000400000010000000400000'))
                 UNION ALL SELECT 'highwater/'||name,seq FROM main.sqlite_sequence
                    WHERE name IN ({floor_tables}){}",
                hex::encode(ID),
                if floor_tables.contains("'Keys'") {
                    " UNION ALL SELECT 'highwater/Recipients',9 UNION ALL SELECT 'highwater/Sessions',10000"
                } else { "" },
            ),
            "Keys" => "SELECT key_id,k.ident,s.session_id FROM main.Keys k JOIN temp.ImageKeySessions s USING(key_id)".to_owned(),
            "Publications" | "Recipients" | "Sessions" | "SessionWraps" =>
                format!("SELECT {list} FROM temp.Image{table}"),
            _ => format!("SELECT {list} FROM main.{table}"),
        };
        assert!(
            verify::matching_rows(
                db,
                &image,
                &format!("{expected} ORDER BY 1,2"),
                &format!("SELECT {list} FROM main.{table} ORDER BY 1,2"),
                columns.len()
            )?
            .is_some(),
            "Round-trip rows differ in {table}"
        );
    }
    Ok(())
}

#[test]
fn oversized_paths_and_targets_are_unread() -> Result<()> {
    let f = Fixture::new()?;
    let v = f.version()?;
    let high = [b"/a/".as_slice(), &vec![b'b'; 65_532]].concat();
    f.db.execute("INSERT INTO Paths(path) VALUES(?)", [&high])?;
    f.entry(2, b"a", v, 0)?; // exactly 65537 bytes after joining
    f.db.execute(
        "INSERT INTO Entries(path_id,name,kind,target,first_version,mode,uid,gid,mtime_sec,mtime_nsec)
         VALUES (1,x'73','symlink',?,?,511,0,0,0,0)",
        params![vec![b't'; 65_537],v]
    )?;
    let pair = f.build(1, false)?;
    assert_eq!(number(&pair.names, "SELECT count(*) FROM Entries")?, 0);
    let names = Connection::open(&pair.names.path)?;
    let unread = names
        .prepare("SELECT path,subtree,reason_code FROM UnreadRoots ORDER BY path")?
        .query_map([], |r| {
            Ok((
                r.get::<_, Vec<u8>>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, i64>(2)?,
            ))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    assert_eq!(unread, vec![(high, 1, -1), (b"/d/s".to_vec(), 0, 0)]);
    assert_eq!(number(&pair.names, "SELECT files_unread FROM Versions")?, 2);
    Ok(())
}

#[test]
fn expiry_age_and_recreated_path() -> Result<()> {
    let f = Fixture::new()?;
    let a = f.version()?;
    let gone = f.entry(1, b"old", a, 0)?;
    f.db.execute("INSERT INTO Paths(path) VALUES(x'2f65')", [])?;
    for n in 0..24 {
        f.entry(2, format!("keep-{n}").as_bytes(), a, 0)?;
    }
    let b = f.version()?;
    f.end(gone, a)?;
    f.db.execute(
        "INSERT INTO Sources(kind,path,explicit,profile) VALUES ('dir',x'2f67',1,1)",
        [],
    )?;
    f.build(1, false)?;
    f.prune(a, 5)?;
    f.db.execute("DELETE FROM Sources", [])?;
    let carried = f.build(6, false)?;
    let removed = "SELECT content_private_expired_at FROM ImageMark";
    let removed_at = || f.db.query_one(removed, [], |r| r.get::<_, Option<i64>>(0));
    assert_eq!(removed_at()?, Some(6));
    assert!(!carried.names.rebuilt);
    assert_eq!(
        number(
            &carried.names,
            "SELECT value FROM Meta WHERE name='oldest_expired_at'"
        )?,
        5
    );
    let age = f.build(5 + 30 * DAY, false)?;
    assert!(age.names.rebuilt && !age.content.rebuilt);
    // One rebuilt image is enough: both are sealed afresh.
    assert_eq!(removed_at()?, None);
    assert_eq!(number(&age.names, "SELECT count(*) FROM Entries")?, 24);
    assert_eq!(
        number(
            &age.names,
            "SELECT value FROM Meta WHERE name='highwater/Entries'"
        )?,
        25
    );

    let old_path: i64 = f.db.query_one(
        "INSERT INTO Paths(path) VALUES(x'2f66') RETURNING path_id",
        [],
        |r| r.get(0),
    )?;
    let c = f.version()?;
    let old = f.entry(old_path, b"old", b, 0)?;
    f.end(old, b)?;
    f.build(5 + 30 * DAY + 1, false)?;
    f.prune(b, 5 + 30 * DAY + 2)?;
    let new_path: i64 = f.db.query_one(
        "INSERT INTO Paths(path) VALUES(x'2f66') RETURNING path_id",
        [],
        |r| r.get(0),
    )?;
    assert!(new_path > old_path);
    f.entry(new_path, b"new", c, 0)?;
    let pair = f.build(5 + 30 * DAY + 3, false)?;
    assert!(pair.names.rebuilt && pair.content.rebuilt);
    assert_eq!(
        number(&pair.names, "SELECT count(*) FROM Paths WHERE path=x'2f66'")?,
        1
    );
    Ok(())
}

const OLDEST: &str = "SELECT value FROM Meta WHERE name='oldest_expired_at'";

#[test]
fn future_expiry_ages_from_the_first_build_after_clock_correction() -> Result<()> {
    let f = Fixture::new()?;
    let old = f.version()?;
    let entry = f.entry(1, b"old", old, 0)?;
    f.end(entry, old)?;
    let kept = f.version()?;
    for i in 0..8 {
        f.entry(1, format!("keep-{i}").as_bytes(), kept, 0)?;
    }
    f.build(1, false)?;
    f.prune(old, 365 * DAY)?;
    let pair = f.build(2, false)?;
    assert!(!pair.names.rebuilt);
    assert_eq!(number(&pair.names, OLDEST)?, 2);
    let compacted = f.build(2 + 30 * DAY, false)?;
    assert!(compacted.names.rebuilt);
    assert_eq!(number(&compacted.names, "SELECT count(*) FROM Entries")?, 8);
    Ok(())
}

#[test]
fn names_compact_only_above_one_quarter() -> Result<()> {
    for expired in [3, 4] {
        let f = Fixture::new()?;
        let old = f.version()?;
        let kept = f.version()?;
        f.db.execute("INSERT INTO Paths(path) VALUES(x'2f65')", [])?;
        let a = f.entry(if expired == 3 { 2 } else { 1 }, b"a", old, 0)?;
        let b = f.entry(1, b"b", old, 0)?;
        f.end(a, old)?;
        f.end(b, if expired == 3 { kept } else { old })?;
        for i in 0..6 {
            let path = if expired == 4 && i == 0 { 2 } else { 1 };
            f.entry(path, format!("keep-{i}").as_bytes(), kept, 0)?;
        }
        let first = f.build(1, false)?;
        let rows = "SELECT (SELECT count(*) FROM Paths)+(SELECT count(*) FROM Entries)+(SELECT count(*) FROM Ends)";
        assert_eq!(number(&first.names, rows)?, 12);
        f.prune(old, 2)?;
        let pair = f.build(3, false)?;
        assert_eq!(pair.names.rebuilt, expired > 3);
        assert_eq!(
            number(&pair.names, rows)?,
            if expired == 3 { 12 } else { 8 }
        );
        assert!(!pair.content.rebuilt);
    }
    Ok(())
}

#[test]
fn content_compacts_only_above_one_quarter_excluding_pack_coverage() -> Result<()> {
    for expired in [2, 3] {
        let f = Fixture::new()?;
        let v = f.version()?;
        f.entry(1, b"a", v, 0)?;
        f.db.execute_batch(
            "INSERT INTO Chunks(hash,size) VALUES (randomblob(32),8),(randomblob(32),9),(randomblob(32),10);
             INSERT INTO Contents(form,chunk_id,size,chunks,profile) VALUES(1,1,8,1,1);
             UPDATE Entries SET content_id=2,size=8;"
        )?;
        let live = encoding(&f.db, 1, 8)?;
        let covered = encoding(&f.db, 2, 9)?;
        let dead = encoding(&f.db, 3, 10)?;
        for _ in 0..(5 - expired) {
            pack(&f.db, &[(live, 24), (covered, 25)])?;
        }
        pack(&f.db, &[(covered, 25)])?;
        let packs = (0..(expired - 1))
            .map(|_| pack(&f.db, &[(dead, 26)]))
            .collect::<Result<Vec<_>>>()?;
        let first = f.build(1, false)?;
        let rows = "SELECT (SELECT count(*) FROM Contents)+(SELECT count(*) FROM Chunks)
                         +(SELECT count(*) FROM Encodings)+(SELECT count(*) FROM PackEntries)";
        let coverage = 7 - expired;
        assert_eq!(number(&first.content, rows)?, 8 + coverage);
        for id in packs {
            f.catalog.reclaim_orphan_pack(id)?;
        }
        let pair = f.build(2, false)?;
        assert_eq!(pair.content.rebuilt, expired > 2);
        assert_eq!(
            number(&pair.content, rows)?,
            8 + coverage - if expired == 2 { 0 } else { expired }
        );
        assert!(!pair.names.rebuilt);
    }
    Ok(())
}

#[test]
fn retention_and_pack_reclamation_feed_the_next_image_build() -> Result<()> {
    let f = Fixture::new()?;
    let old = f.version()?;
    let removed = f.entry(1, b"old", old, 0)?;
    f.end(removed, old)?;
    let kept = f.version()?;
    for i in 0..8 {
        f.entry(1, format!("keep-{i}").as_bytes(), kept, 0)?;
    }
    f.db.execute_batch(
        "INSERT INTO Destinations(kind,target,ident)
            VALUES('filesystem','/one',zeroblob(16));
         INSERT INTO Chunks(hash,size) VALUES(randomblob(32),8),(randomblob(32),9);
         INSERT INTO Contents(form,chunk_id,size,chunks,profile) VALUES(1,1,8,1,1),(1,2,9,1,1);
         UPDATE Entries SET content_id=2,size=8 WHERE entry_id=2;
         UPDATE Entries SET content_id=3,size=9 WHERE entry_id=3;",
    )?;
    crate::db::sqlite::tests::credit(&f.catalog, 1, 1)?;
    let enc = encoding(&f.db, 1, 8)?;
    let spare = encoding(&f.db, 2, 9)?;
    let removed_pack = pack(&f.db, &[(enc, 24)])?;
    let kept_pack = pack(&f.db, &[(enc, 24), (spare, 25)])?;
    f.db.execute("UPDATE Packs SET orphaned=0 WHERE pack_id=?", [kept_pack])?;
    f.db.execute(
        "INSERT INTO PackCopies(pack_id,dest_id,state,recorded_gen) VALUES(?,1,'verified',1)",
        [kept_pack],
    )?;
    f.build(1, false)?;

    let before: i64 = f.db.query_one("SELECT unixepoch()", [], |r| r.get(0))?;
    let scratch = tempfile::NamedTempFile::new_in(f.dir.path())?;
    f.catalog
        .mark_retention(scratch.path(), |id, _, _| Ok(id == kept))?
        .check_witnesses(|_, _, _| Ok(true))?
        .commit()?;
    f.catalog.reclaim_orphan_pack(removed_pack)?;
    let after: i64 = f.db.query_one("SELECT unixepoch()", [], |r| r.get(0))?;

    let pair = f.build(after + 10, false)?;
    for image in [&pair.names, &pair.content] {
        assert!(!image.rebuilt);
        assert!((before..=after).contains(&number(image, OLDEST)?));
    }
    Ok(())
}

#[test]
fn expiry_records_the_rows_that_lose_their_last_reference() -> Result<()> {
    let f = Fixture::new()?;
    let old = f.version()?;
    let new = f.version()?;
    f.db.execute("INSERT INTO Paths(path) VALUES(x'2f65')", [])?;
    let first = f.entry(1, b"old", old, 0)?;
    let kept = f.entry(2, b"new", new, 0)?;
    f.end(first, old)?;
    let db = &f.db;
    db.execute_batch(
        "INSERT INTO Chunks(hash,size) VALUES(randomblob(32),8);
         INSERT INTO Contents(form,chunk_id,size,chunks,profile) VALUES(1,1,8,1,1);
         UPDATE Entries SET content_id=2,size=8 WHERE first_version=1;",
    )?;
    let live = encoding(db, 1, 8)?;
    let pack_id = pack(db, &[(live, 24)])?;
    f.build(1, false)?;

    db.execute_batch(
        "ATTACH ':memory:' AS mark;
         CREATE TABLE mark.LiveEntries(entry_id INTEGER PRIMARY KEY);
         CREATE TABLE mark.LiveContents(content_id INTEGER PRIMARY KEY);
         CREATE TABLE mark.LiveChunks(chunk_id INTEGER PRIMARY KEY);
         INSERT INTO mark.LiveContents VALUES(1);",
    )?;
    db.execute("INSERT INTO mark.LiveEntries VALUES(?)", [kept])?;
    let tx = db.unchecked_transaction()?;
    expiry::retention(&tx)?;
    expiry::pack_removed(&tx, pack_id)?;
    tx.commit()?;
    let expired: Vec<String> = db
        .prepare("SELECT table_name FROM ImageExpiry ORDER BY table_name")?
        .query_map([], |r| r.get(0))?
        .collect::<rusqlite::Result<_>>()?;
    assert_eq!(
        expired,
        [
            "Chunks",
            "Contents",
            "Encodings",
            "Ends",
            "Entries",
            "PackEntries",
            "Paths"
        ]
    );
    db.execute("DELETE FROM Versions WHERE version_id=?", [old])?;
    db.execute("DELETE FROM Entries WHERE entry_id=?", [first])?;
    db.execute("DELETE FROM Paths WHERE path_id=1", [])?;
    let kept = f.build(2, true)?;
    assert_eq!(number(&kept.content, "SELECT count(*) FROM Chunks")?, 0);
    assert_eq!(
        number(&kept.content, "SELECT count(*) FROM PackEntries")?,
        1
    );
    assert_eq!(
        db.query_one("SELECT count(*) FROM ImageExpiry", [], |r| r
            .get::<_, i64>(0))?,
        0
    );
    Ok(())
}

#[test]
fn random_history_matches_full_build() -> Result<()> {
    let f = Fixture::new()?;
    let alternate = f.dir.path().join("full");
    fs::create_dir(&alternate)?;
    let reference = temp_config()?;
    let reference_lock = CatalogLock::try_acquire(reference.path(), "reference")?;
    let reference_path = reference.path().join("reference.db");
    let mut rng = StdRng::seed_from_u64(0x51c0);
    let mut kept = Vec::new();
    let mut active = Vec::new();
    for n in 0..32 {
        let version = f.version()?;
        f.db.execute("INSERT OR IGNORE INTO Paths(path) VALUES(x'2f64')", [])?;
        let path =
            f.db.query_one("SELECT path_id FROM Paths WHERE path=x'2f64'", [], |r| {
                r.get(0)
            })?;
        if !active.is_empty() && rng.random_bool(0.8) {
            let which = rng.random_range(0..active.len());
            f.end(active.swap_remove(which), version - 1)?;
        }
        let entry = f.entry(
            path,
            format!("file-{n}").as_bytes(),
            version,
            rng.random_range(0..=3),
        )?;
        if rng.random_bool(0.7) {
            let chunk: i64 = f.db.query_one(
                "INSERT INTO Chunks(hash,size) VALUES(randomblob(32),8)
                RETURNING chunk_id",
                [],
                |r| r.get(0),
            )?;
            let content: i64 = f.db.query_one(
                "INSERT INTO Contents(form,chunk_id,size,chunks,profile)
                VALUES(1,?,8,1,1) RETURNING content_id",
                [chunk],
                |r| r.get(0),
            )?;
            let enc = encoding(&f.db, chunk, 8)?;
            pack(&f.db, &[(enc, 24)])?;
            f.db.execute(
                "UPDATE Entries SET content_id=?,size=8 WHERE entry_id=?",
                params![content, entry],
            )?;
        }
        active.push(entry);
        kept.push(version);
        if kept.len() > 3 && rng.random_bool(0.6) {
            let which = rng.random_range(0..kept.len() - 1);
            f.prune(kept.remove(which), n)?;
        }
        let incremental = f.build(n, rng.random_bool(0.15))?;
        {
            let mut copy = Connection::open(&reference_path)?;
            let backup = rusqlite::backup::Backup::new(&f.db, &mut copy)?;
            backup.run_to_completion(128, std::time::Duration::ZERO, None)?;
        }
        let full = build_fixture(
            &SqliteCatalog::open(&reference_path)?,
            &reference_lock,
            &alternate,
            &META,
            &f.rows,
            n,
            true,
        )?;
        let a = admitted(&f.files, &incremental)?;
        let b = admitted(&alternate, &full)?;
        projection::reader_sets(a.checked_rows())?;
        projection::reader_sets(b.checked_rows())?;
        for (kind, alias) in KINDS.into_iter().zip(["n", "c"]) {
            for table in tables(kind) {
                if table.name == "Meta" {
                    continue;
                }
                let sql = table.archive(alias, true);
                assert!(
                    verify::matching_rows(
                        a.checked_rows(),
                        b.checked_rows(),
                        &sql,
                        &sql,
                        table.columns().count()
                    )?
                    .is_some(),
                    "{} at version {version}",
                    table.name
                );
            }
        }
    }
    Ok(())
}

fn admitted(dir: &Path, pair: &BuiltPair) -> Result<crate::format1::image::ImagePair> {
    use crate::format1::image::{ImageFile, check_writer_images};
    Ok(check_writer_images(
        ImageFile {
            path: &pair.names.path,
            digest: pair.names.digest,
        },
        ImageFile {
            path: &pair.content.path,
            digest: pair.content.digest,
        },
        dir,
        ID,
    )?)
}

const BOUNDARIES: [Boundary; 14] = [
    Boundary::BeforeUnchecked,
    Boundary::Unchecked,
    Boundary::Rows(ImageKind::Names),
    Boundary::Committed(ImageKind::Names),
    Boundary::Synced(ImageKind::Names),
    Boundary::Replaced(ImageKind::Names),
    Boundary::Rows(ImageKind::Content),
    Boundary::Committed(ImageKind::Content),
    Boundary::Synced(ImageKind::Content),
    Boundary::Replaced(ImageKind::Content),
    Boundary::DirectorySynced,
    Boundary::BeforeCheck,
    Boundary::BeforeCurrent,
    Boundary::Current,
];

#[test]
fn kill_every_boundary() -> Result<()> {
    for (index, boundary) in BOUNDARIES.into_iter().enumerate() {
        let root = tempfile::tempdir()?;
        let status = Command::new(std::env::current_exe()?)
            .args([
                "--exact",
                "db::sqlite::images::tests::image_crash_child",
                "--ignored",
            ])
            .env("BACKUP_IMAGE_TEST_ROOT", root.path())
            .env("BACKUP_IMAGE_TEST_BOUNDARY", index.to_string())
            .status()?;
        assert_eq!(status.signal(), Some(libc::SIGKILL), "{boundary:?}");
        let mut paths = fs::read_dir(root.path())?;
        let dir = paths.next().context("Missing child catalog")??.path();
        let f = reopen(&dir)?;
        let had_current = matches!(boundary, Boundary::BeforeUnchecked | Boundary::Current);
        assert_eq!(f.current()?, had_current);
        let v = f.version()?;
        f.entry(1, b"after crash", v, 0)?;
        let repaired = f.build(10, false)?;
        assert_eq!(repaired.names.rebuilt, !had_current);
        assert_eq!(number(&repaired.names, "SELECT count(*) FROM Entries")?, 3);
    }
    for boundary in BOUNDARIES {
        let f = Fixture::new()?;
        let v = f.version()?;
        f.entry(1, b"a", v, 0)?;
        let result = f.fault(&mut |point, _, _| {
            if point == boundary {
                return Err(io::Error::from_raw_os_error(libc::ENOSPC).into());
            }
            Ok(())
        });
        assert!(result.is_err(), "{boundary:?}");
        assert_eq!(f.current()?, boundary == Boundary::Current);
        let v = f.version()?;
        f.entry(1, b"after disk full", v, 0)?;
        assert_eq!(
            number(&f.build(10, false)?.names, "SELECT count(*) FROM Entries")?,
            2
        );
    }
    Ok(())
}

#[test]
fn an_integrity_timeout_leaves_the_images_in_place() -> Result<()> {
    let f = Fixture::new()?;
    f.version()?;
    f.build(1, false)?;
    let mut checks = 0;
    let mut replaced = Vec::new();
    let error = f
        .fault(&mut |point, _, _| {
            if let Boundary::Replaced(kind) = point {
                replaced.push(kind);
            }
            if point == Boundary::BeforeCheck {
                checks += 1;
                return Err(Refusal::IntegrityTimeout.into());
            }
            Ok(())
        })
        .err()
        .context("Expected an integrity timeout")?;
    assert_eq!(error.downcast_ref(), Some(&Refusal::IntegrityTimeout));
    assert_eq!(error.to_string(), "Image integrity check timed out.");
    // No second build on a disk that is too slow for the first.
    assert_eq!((checks, replaced), (1, Vec::new()));
    assert!(KINDS.into_iter().all(|kind| {
        f.files
            .join(match kind {
                ImageKind::Names => "names.db",
                ImageKind::Content => "content.db",
            })
            .is_file()
    }));
    assert!(!f.current()?);
    f.build(2, false)?;
    assert!(f.current()?);
    Ok(())
}

#[test]
fn sqlite_full_rolls_back_the_image_transaction() -> Result<()> {
    let f = Fixture::new()?;
    let v = f.version()?;
    f.entry(1, b"a", v, 0)?;
    f.build(1, false)?;
    let calls = Cell::new(0);
    let result = f.fault(&mut |point, _, db| {
        if point == Boundary::Rows(ImageKind::Names) {
            let pages: i64 = db.pragma_query_value(Some("image"), "page_count", |r| r.get(0))?;
            db.pragma_update(Some("image"), "max_page_count", pages)?;
            let err = db
                .execute(
                    "INSERT INTO image.Meta VALUES ('force-full',zeroblob(1048576))",
                    [],
                )
                .err()
                .context("Expected a full SQLite pager")?;
            assert_eq!(err.sqlite_error_code(), Some(rusqlite::ErrorCode::DiskFull));
            calls.set(calls.get() + 1);
            return Err(err.into());
        }
        Ok(())
    });
    assert!(result.is_err());
    assert_eq!(calls.get(), 1);
    assert!(!f.current()?);
    assert!(f.build(2, false)?.names.rebuilt);
    Ok(())
}

#[test]
#[ignore = "child process for the crash test"]
fn image_crash_child() -> Result<()> {
    let root = std::env::var_os("BACKUP_IMAGE_TEST_ROOT").context("Missing crash root")?;
    let boundary = BOUNDARIES
        .get(std::env::var("BACKUP_IMAGE_TEST_BOUNDARY")?.parse::<usize>()?)
        .context("Unknown crash boundary")?;
    let mut dir = temp_config_in(Path::new(&root))?;
    dir.disable_cleanup(true);
    let f = Fixture::at(dir)?;
    let v = f.version()?;
    f.entry(1, b"before", v, 0)?;
    f.build(2, false)?;
    let v = f.version()?;
    f.entry(1, b"next", v, 0)?;
    // Replacement boundaries require a full build. The others also exercise
    // commits to a previously checked pair in place.
    let compact = matches!(boundary, Boundary::Replaced(_));
    f.catalog
        .build_images_with(&f.files, &META, &f.rows, 6, compact, &mut |point, _, _| {
            if point == *boundary {
                crate::engine::testing::crash();
            }
            Ok(())
        })?;
    unreachable!("crash point was not reached")
}

fn reopen(path: &Path) -> Result<Fixture> {
    let working = path.join("working.db");
    let mut scratch = tempfile::tempdir_in(path)?;
    scratch.disable_cleanup(true);
    Ok(Fixture {
        dir: scratch,
        lock: std::sync::Arc::new(CatalogLock::try_acquire(path, "working")?),
        catalog: SqliteCatalog::open(&working)?,
        db: Connection::open(working)?,
        files: path.join("images"),
        rows: Rows {
            founder: frozen("founder.xwing_public")?,
            reader: Vec::new(),
            slot: Vec::new(),
            ancestors: false,
        },
    })
}

mod measure;
mod publication;
#[cfg(target_os = "linux")]
mod rebuilt;
