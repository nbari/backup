use super::*;
use crate::{
    cli::exit,
    db::sqlite::CATALOG_FORMAT,
    engine::{
        create::{CreateBackupRequest, created},
        lock::{CatalogLock, reader_lock},
        run::{IgnoreRules, RunBackupRequest, run as run_backup},
        testing::TempRoot,
        wkey,
    },
    format1::text::KeyFile,
    utils::stat::Unchecked,
};
use anyhow::Context;
use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD},
};
use rusqlite::{Connection, OpenFlags, types::ValueRef};
use std::fmt::Write as _;
use std::{
    collections::BTreeSet,
    ffi::OsStr,
    fs,
    os::unix::{
        ffi::OsStrExt,
        fs::{PermissionsExt, symlink},
    },
    path::Path,
};

/// Run backup `t` of `cfg` once.
pub(crate) async fn run(cfg: &Path) -> Result<()> {
    run_backup(RunBackupRequest {
        label: None,
        name: "t".into(),
        config_dir: cfg.to_path_buf(),
        ignore_rules: IgnoreRules::backupignore_only(),
        dry_run: false,
        rehash: false,
        unchecked: Unchecked::NONE,
        accept_unmounted: Vec::new(),
        carry_unmounted: None,
        allow_absent: false,
        temp_dir: None,
        progress: None,
        lock: CatalogLock::try_acquire(cfg, "t")?,
    })
    .await?;
    Ok(())
}

/// What a sealed export holds, opened with `key`.
pub(crate) fn open(sealed: &[u8], key: &ViewKey) -> Result<Vec<u8>> {
    seal::open(sealed, key)
}

/// An export with no rows, sealed to `key` at `path`.
pub(crate) fn sealed_export(path: &Path, key: &ViewKey) -> Result<()> {
    let dir = tempfile::tempdir()?;
    let db = dir.path().join("export.db");
    {
        let conn = Connection::open(&db)?;
        build::create(&conn)?;
        conn.execute_batch(&format!(
            "PRAGMA application_id = {}; PRAGMA user_version = {};",
            build::APPLICATION_ID,
            build::EXPORT_FORMAT
        ))?;
    }
    fs::write(path, seal::seal_test(fs::File::open(&db)?, key)?)?;
    Ok(())
}

/// When the exports of a test are made: the same for each, so that two
/// exports of the same catalog can be the same bytes.
const MADE_AT: i64 = 1_800_000_000;

/// A backup `t` of the directory `src`, to `destinations`.
struct Backup {
    root: TempRoot,
    cfg: PathBuf,
    src: PathBuf,
    phrase: String,
}

impl Backup {
    /// A backup to the directory `local` of its own root, when one is
    /// named, and to `others`.
    fn new(local: Option<&str>, others: &[String]) -> Result<Self> {
        let root = TempRoot::new()?;
        let cfg = root.path().join("cfg");
        let src = root.path().join("src");
        crate::engine::create::make_config_dir(&cfg)?;
        fs::create_dir(&src)?;
        let mut destinations = Vec::new();
        if let Some(local) = local {
            let path = root.path().join(local);
            destinations.push(path.to_str().context("non-UTF-8 path")?.to_string());
        }
        destinations.extend_from_slice(others);
        let made = created(CreateBackupRequest {
            retention: Vec::new(),
            name: "t".into(),
            config_dir: cfg.clone(),
            directories: vec![src.clone()],
            files: Vec::new(),
            destinations,
        })?;
        Ok(Self {
            phrase: made.recovery_phrase,
            root,
            cfg,
            src,
        })
    }

    fn at(&self, name: &str) -> PathBuf {
        self.root.path().join(name)
    }

    fn export(&self, file: &str, version: Option<i64>, sealing: Sealing) -> Result<Exported> {
        self.export_with(file, version, sealing, |_| Ok(()))
    }

    /// [`Backup::export`], with a key made for it given to `give_key`.
    fn export_with(
        &self,
        file: &str,
        version: Option<i64>,
        sealing: Sealing,
        give_key: impl FnOnce(&ViewKey) -> Result<()>,
    ) -> Result<Exported> {
        export(
            &ExportRequest {
                config_dir: self.cfg.clone(),
                name: "t".into(),
                version,
                file: self.at(file),
                sealing,
                temp_dir: None,
                made_at: MADE_AT,
            },
            give_key,
        )
    }

    fn catalog(&self) -> Result<Connection> {
        Ok(Connection::open_with_flags(
            self.cfg.join("t.db"),
            OpenFlags::SQLITE_OPEN_READ_ONLY,
        )?)
    }

    /// Expire the second of the completed versions, as `prune` does.
    fn prune_second(&self) -> Result<()> {
        let _lock = CatalogLock::try_acquire(&self.cfg, "t")?;
        let scratch = tempfile::NamedTempFile::new_in(&self.cfg)?;
        let catalog = SqliteCatalog::open(&self.cfg.join("t.db"))?;
        let mut seen = 0;
        catalog
            .mark_retention(scratch.path(), |_, _, _| {
                seen += 1;
                Ok(seen != 2)
            })?
            .check_witnesses(|_, _, _| Ok(true))?
            .commit()
    }
}

/// Three versions, the second one pruned: a file that only the second had,
/// a file that changed in it, a link, a directory nobody can list (unless
/// the tests run as root), and a filesystem destination at a path that is
/// told apart by `DESTMARKER`, with others as given.
async fn history(others: &[String]) -> Result<Backup> {
    let backup = Backup::new(Some("dest-DESTMARKER"), others)?;
    let src = &backup.src;
    fs::write(src.join("keep.txt"), b"one")?;
    fs::create_dir(src.join("dir"))?;
    fs::write(src.join("dir/a.txt"), b"a")?;
    symlink("keep.txt", src.join("link"))?;
    fs::create_dir(src.join("locked"))?;
    fs::set_permissions(src.join("locked"), fs::Permissions::from_mode(0o000))?;
    run(&backup.cfg).await?;
    fs::write(src.join("keep.txt"), b"second")?;
    fs::write(src.join("PRUNEDMARK-only.txt"), b"only in the second")?;
    run(&backup.cfg).await?;
    fs::remove_file(src.join("PRUNEDMARK-only.txt"))?;
    fs::write(src.join("dir/b.txt"), b"b")?;
    run(&backup.cfg).await?;
    backup.prune_second()?;
    // Listed again, so that the temporary root can be removed.
    fs::set_permissions(src.join("locked"), fs::Permissions::from_mode(0o700))?;
    Ok(backup)
}

/// A version that prune removed is refused as removed by prune by every
/// command that takes a version (export, view, restore), and a version that
/// never was as none: one lookup for all of them.
#[tokio::test]
async fn a_pruned_version_is_told_removed_by_prune() -> Result<()> {
    let backup = history(&[]).await?;
    let pruned = "Backup \"t\" has no version 2: version 2 was removed by prune.";
    let never = "Backup \"t\" has no version 9.";
    let told = |result: Result<()>| -> Result<String> {
        let Err(err) = result else {
            anyhow::bail!("the version was taken");
        };
        Ok(format!("{err:#}"))
    };
    let exported = |version| {
        told(
            backup
                .export("x.db", Some(version), Sealing::Plain)
                .map(drop),
        )
    };
    assert_eq!(exported(2)?, pruned);
    assert_eq!(exported(9)?, never);
    assert!(!backup.at("x.db").exists());

    let viewed = |version| {
        told(crate::engine::view::open_at_version(&backup.cfg, "t", Some(version)).map(drop))
    };
    assert_eq!(viewed(2)?, pruned);
    assert_eq!(viewed(9)?, never);

    let catalog = SqliteCatalog::open_to_read(&backup.cfg.join("t.db"))?;
    let restored = |version| told(catalog.restore_snapshot("t", Some(version), None).map(drop));
    assert_eq!(restored(2)?, pruned);
    assert_eq!(restored(9)?, never);
    assert_eq!(catalog.completed_version("t", 3)?, 3);
    Ok(())
}

fn export_db(path: &Path) -> Result<Connection> {
    Ok(Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY,
    )?)
}

/// Every row of every table of an export, in key order.
fn listing(conn: &Connection) -> Result<Vec<String>> {
    let mut lines = Vec::new();
    for table in [
        "About",
        "Versions",
        "Dirs",
        "Entries",
        "Unread",
        "Destinations",
        "Holdings",
    ] {
        let mut stmt = conn.prepare(&format!("SELECT * FROM {table} ORDER BY 1, 2, 3"))?;
        let columns = stmt.column_count();
        let mut rows = stmt.query([])?;
        while let Some(row) = rows.next()? {
            let mut line = table.to_string();
            for index in 0..columns {
                let _ = write!(line, " {:?}", row.get_ref(index)?);
            }
            lines.push(line);
        }
    }
    Ok(lines)
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|part| part == needle)
}

/// A value as raw bytes, in hex of both cases, and in base64 and base64url
/// with and without padding.
fn spellings(value: &[u8]) -> Vec<Vec<u8>> {
    vec![
        value.to_vec(),
        hex::encode(value).into_bytes(),
        hex::encode_upper(value).into_bytes(),
        STANDARD.encode(value).into_bytes(),
        STANDARD_NO_PAD.encode(value).into_bytes(),
        URL_SAFE.encode(value).into_bytes(),
        URL_SAFE_NO_PAD.encode(value).into_bytes(),
    ]
}

/// Every value of the first column of `sql`, as bytes.
fn values(conn: &Connection, sql: &str) -> Result<Vec<Vec<u8>>> {
    let mut stmt = conn.prepare(sql)?;
    let mut rows = stmt.query([])?;
    let mut values = Vec::new();
    while let Some(row) = rows.next()? {
        match row.get_ref(0)? {
            ValueRef::Blob(bytes) | ValueRef::Text(bytes) => values.push(bytes.to_vec()),
            ValueRef::Null => {}
            other => anyhow::bail!("{sql}: {other:?}"),
        }
    }
    Ok(values)
}

/// What no export may hold: the keys, the wraps and the public key, what
/// names or reaches a destination, marker identities, and the identities of
/// contents, chunks, packs, encodings and published objects.
fn secrets(backup: &Backup) -> Result<Vec<(String, Vec<u8>)>> {
    let conn = backup.catalog()?;
    let mut secrets = Vec::new();
    let mut must_have = |sql: &str, required: bool| -> Result<()> {
        let found = values(&conn, sql)?;
        anyhow::ensure!(!required || !found.is_empty(), "nothing for {sql}");
        secrets.extend(found.into_iter().map(|value| (sql.to_string(), value)));
        Ok(())
    };
    for (sql, required) in [
        ("SELECT value FROM Config", true),
        ("SELECT public_key FROM Recipients", true),
        ("SELECT wrapped FROM SessionWraps", true),
        ("SELECT enc FROM SessionWraps", true),
        ("SELECT ident FROM Sessions", true),
        ("SELECT ident FROM Keys", true),
        ("SELECT target FROM Destinations", true),
        ("SELECT ident FROM Destinations", true),
        ("SELECT hash FROM Contents WHERE form = 2", true),
        ("SELECT hash FROM Chunks", true),
        ("SELECT hash FROM Packs", true),
        ("SELECT enc_hash FROM Encodings", true),
        ("SELECT head_hash FROM Format1PublicationHeads", true),
        ("SELECT manifest_hash FROM Format1PublicationHeads", true),
        ("SELECT image_commitment FROM Format1Publications", true),
        ("SELECT hash FROM CatalogObjects", true),
        ("SELECT floor_head FROM Destinations", false),
    ] {
        must_have(sql, required)?;
    }
    let catalog = SqliteCatalog::open_to_read(&backup.cfg.join("t.db"))?;
    for destination in catalog.destinations()? {
        secrets.push(("label".into(), destination.label().into_bytes()));
    }
    secrets.push(("backup ID".into(), catalog.backup_id()?.as_bytes().to_vec()));
    let file = KeyFile::load(&wkey::writer_path(&backup.cfg, "t"))?;
    let keys = file.current().backup_keys();
    secrets.push((
        "writer".into(),
        file.current().to_text()?.expose().as_bytes().to_vec(),
    ));
    let [content, chunk] = keys.naming_secrets()?;
    secrets.push(("content id key".into(), content.to_vec()));
    secrets.push(("chunk id key".into(), chunk.to_vec()));
    secrets.push(("words".into(), backup.phrase.as_bytes().to_vec()));
    Ok(secrets)
}

/// Neither a plain export nor a sealed one holds any key, wrap, identity or
/// address of the catalog, in any spelling, nor a path that only a pruned
/// version had; the sealed one opens to the plain one.
#[tokio::test]
async fn no_secret_and_no_pruned_path_is_exported() -> Result<()> {
    let s3 = format!("s3://mock/bucket/t{:016x}", rand::random::<u64>());
    let backup = history(&[s3]).await?;
    // Keep a multi-chunk digest among the secrets alongside the single chunks.
    let bytes = vec![0x96; crate::format1::chunk::MAX_CHUNK_LEN + 1];
    fs::write(backup.src.join("multi.txt"), bytes)?;
    run(&backup.cfg).await?;
    let plain = backup.export("plain.db", None, Sealing::Plain)?;
    assert!(matches!(plain.sealed, Sealed::Plain));
    let mut given = None;
    let sealed = backup.export_with("sealed.bkv", None, Sealing::FreshKey, |key| {
        given = Some(ViewKey::parse(key.text().as_bytes())?);
        Ok(())
    })?;
    assert!(matches!(sealed.sealed, Sealed::FreshKey));
    let key = given.context("no key was given")?;
    let plain_bytes = fs::read(backup.at("plain.db"))?;
    let mut sealed_bytes = fs::read(backup.at("sealed.bkv"))?;
    assert_eq!(open(&sealed_bytes, &key)?, plain_bytes);
    // §5.7 deliberately binds this envelope to its public backup ID. The
    // browse database and the rest of the envelope must remain free of it.
    let catalog = SqliteCatalog::open_to_read(&backup.cfg.join("t.db"))?;
    assert_eq!(
        sealed_bytes.get(10..42),
        Some(catalog.backup_id()?.as_bytes())
    );
    sealed_bytes.drain(10..42);

    let secrets = secrets(&backup)?;
    for (what, value) in &secrets {
        for spelled in spellings(value) {
            for (name, bytes) in [("plain", &plain_bytes), ("sealed", &sealed_bytes)] {
                assert!(
                    !contains(bytes, &spelled),
                    "{name} has {what}: {}",
                    String::from_utf8_lossy(&spelled)
                );
            }
        }
    }
    assert!(!contains(&plain_bytes, b"DESTMARKER"));
    assert!(!contains(&plain_bytes, b"PRUNEDMARK"));
    assert!(contains(&plain_bytes, b"keep.txt"));

    let conn = export_db(&backup.at("plain.db"))?;
    let versions = values(&conn, "SELECT CAST(version AS TEXT) FROM Versions")?;
    assert_eq!(versions, [b"1".to_vec(), b"3".to_vec(), b"4".to_vec()]);
    Ok(())
}

/// The full path of an entry as a viewer shows it: the spelling given, or
/// the bytes read as UTF-8, of the directory and the name.
fn shown_path(
    dir: &[u8],
    dir_shown: Option<String>,
    name: &[u8],
    shown: Option<String>,
) -> Result<String> {
    let dir = match dir_shown {
        Some(shown) => shown,
        None => String::from_utf8(dir.to_vec())?,
    };
    let name = match shown {
        Some(shown) => shown,
        None => String::from_utf8(name.to_vec())?,
    };
    Ok(if name.is_empty() {
        dir
    } else if dir.ends_with('/') {
        format!("{dir}{name}")
    } else {
        format!("{dir}/{name}")
    })
}

/// The files of `version` in an export by the rule of its schema: their ids,
/// their paths as bytes, and as a viewer shows them.
fn files_at(conn: &Connection, version: i64) -> Result<BTreeSet<(i64, PathBuf, String)>> {
    let mut stmt = conn.prepare(
        "SELECT e.id, d.path, d.shown, e.name, e.shown
         FROM Entries AS e JOIN Dirs AS d ON d.dir = e.dir
         WHERE e.kind = 'file' AND e.first_version <= ?1 AND ?1 <= e.last_version
           AND EXISTS (SELECT 1 FROM Versions WHERE version = ?1)",
    )?;
    let mut rows = stmt.query([version])?;
    let mut files = BTreeSet::new();
    while let Some(row) = rows.next()? {
        let dir: Vec<u8> = row.get(1)?;
        let name: Vec<u8> = row.get(3)?;
        let path = PathBuf::from(OsStr::from_bytes(&dir)).join(OsStr::from_bytes(&name));
        let shown = shown_path(&dir, row.get(2)?, &name, row.get(4)?)?;
        files.insert((row.get(0)?, path, shown));
    }
    Ok(files)
}

/// What `view` lists of `version`: ids, paths, and paths as printed.
fn viewed(catalog: &SqliteCatalog, version: i64) -> Result<BTreeSet<(i64, PathBuf, String)>> {
    Ok(catalog
        .view_entries(version, None)?
        .into_iter()
        .map(|entry| {
            let shown = escaped_path(&entry.path);
            (entry.id, entry.path, shown)
        })
        .collect())
}

/// For every version exported, the export lists the files `view` lists,
/// with the same ids, and the holdings `view` tells; one version exported
/// alone is all there is of it, every interval that version alone.
#[tokio::test]
async fn an_export_agrees_with_view() -> Result<()> {
    let backup = history(&[]).await?;
    backup.export("all.db", None, Sealing::Plain)?;
    let catalog = SqliteCatalog::open_to_read(&backup.cfg.join("t.db"))?;
    let conn = export_db(&backup.at("all.db"))?;
    let versions: Vec<i64> = conn
        .prepare("SELECT version FROM Versions ORDER BY version")?
        .query_map([], |row| row.get(0))?
        .collect::<rusqlite::Result<_>>()?;
    assert_eq!(versions, [1, 3]);
    for version in &versions {
        assert_eq!(
            files_at(&conn, *version)?,
            viewed(&catalog, *version)?,
            "{version}"
        );
        let mut holdings = conn.prepare(
            "SELECT dest, held_at, sealed FROM Holdings WHERE version = ?1 ORDER BY dest",
        )?;
        let holdings: Vec<(i64, i64, bool)> = holdings
            .query_map([version], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))?
            .collect::<rusqlite::Result<_>>()?;
        let seals: Vec<(i64, i64, bool)> = catalog
            .version_seals(*version)?
            .into_iter()
            .filter_map(|seal| {
                seal.held_at
                    .map(|held_at| (seal.dest_id, held_at, seal.sealed))
            })
            .collect();
        assert_ne!(seals, []);
        assert_eq!(holdings, seals, "{version}");
    }
    let destinations: Vec<(i64, String)> = conn
        .prepare("SELECT dest, kind FROM Destinations ORDER BY dest")?
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?
        .collect::<rusqlite::Result<_>>()?;
    let configured: Vec<(i64, String)> = catalog
        .destinations()?
        .into_iter()
        .map(|destination| (destination.id, destination.kind.tag().to_string()))
        .collect();
    assert_eq!(destinations, configured);

    // What the scans could not read, as the catalog has it for these versions.
    let unread = values(&conn, "SELECT path FROM Unread ORDER BY version, path")?;
    let recorded = values(
        &backup.catalog()?,
        "SELECT path FROM UnreadRoots WHERE version_id IN (1, 3) ORDER BY version_id, path",
    )?;
    assert_eq!(unread, recorded);
    if !rustix::process::geteuid().is_root() {
        assert_ne!(unread, Vec::<Vec<u8>>::new());
    }

    check_about(&conn)?;

    for version in versions {
        let file = format!("only-{version}.db");
        let one = backup.export(&file, Some(version), Sealing::Plain)?;
        assert_eq!(
            (one.first_version, one.last_version, one.versions),
            (version, version, 1)
        );
        // What only a later version has is not in the export of an earlier one.
        let bytes = fs::read(backup.at(&file))?;
        assert_eq!(contains(&bytes, b"b.txt"), version == 3, "{version}");
        let conn = export_db(&backup.at(&file))?;
        let intervals = values(
            &conn,
            "SELECT DISTINCT CAST(first_version AS TEXT) || '-' || CAST(last_version AS TEXT)
             FROM Entries",
        )?;
        assert_eq!(intervals, [format!("{version}-{version}").into_bytes()]);
        assert_eq!(
            values(&conn, "SELECT CAST(version AS TEXT) FROM Versions")?,
            [version.to_string().into_bytes()]
        );
        assert_eq!(files_at(&conn, version)?, viewed(&catalog, version)?);
    }
    Ok(())
}

/// The export's own marks and its `About` row: format 1, of the catalog's
/// format, made by this release at the time given, versions 1 to 3.
fn check_about(conn: &Connection) -> Result<()> {
    let about: (i64, i64, String, i64, i64, i64) = conn.query_row(
        "SELECT format, catalog_format, tool, made_at, first_version, last_version FROM About",
        [],
        |row| {
            Ok((
                row.get(0)?,
                row.get(1)?,
                row.get(2)?,
                row.get(3)?,
                row.get(4)?,
                row.get(5)?,
            ))
        },
    )?;
    assert_eq!(
        about,
        (
            1,
            CATALOG_FORMAT,
            format!("backup {}", env!("CARGO_PKG_VERSION")),
            MADE_AT,
            1,
            3
        )
    );
    let marks: (i64, i64) = conn.query_row(
        "SELECT (SELECT application_id FROM pragma_application_id),
                (SELECT user_version FROM pragma_user_version)",
        [],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    assert_eq!(marks, (0x6263_6B76, 1));
    Ok(())
}

/// Names and a link target that are not UTF-8, or hold a newline or a
/// backslash, are kept as their bytes, with the spelling a listing gives
/// beside them; a viewer that shows the spelling, or the bytes where there
/// is none, shows what `view` shows.
#[cfg(not(target_os = "macos"))]
#[tokio::test]
async fn names_are_bytes_with_their_spelling() -> Result<()> {
    let backup = Backup::new(Some("dest"), &[])?;
    let names: [&[u8]; 4] = [b"caf\xE9", b"a\nb", b"back\\slash", b"notes.txt"];
    for name in names {
        fs::write(backup.src.join(OsStr::from_bytes(name)), name)?;
    }
    symlink(
        OsStr::from_bytes(b"/nowhere/caf\xE9"),
        backup.src.join("link"),
    )?;
    run(&backup.cfg).await?;
    backup.export("names.db", None, Sealing::Plain)?;
    let conn = export_db(&backup.at("names.db"))?;

    let mut stmt = conn.prepare("SELECT shown FROM Entries WHERE name = ?1")?;
    for name in names {
        let shown: Option<String> = stmt.query_row([name], |row| row.get(0))?;
        let expected =
            (name != b"notes.txt").then(|| escaped_path(Path::new(OsStr::from_bytes(name))));
        assert_eq!(shown, expected, "{name:?}");
    }
    let (link, link_shown): (Vec<u8>, Option<String>) = conn.query_row(
        "SELECT link, link_shown FROM Entries WHERE name = CAST('link' AS BLOB) AND kind = 'symlink'",
        [],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    assert_eq!(link, b"/nowhere/caf\xE9");
    assert_eq!(link_shown.as_deref(), Some("/nowhere/caf\\xE9"));

    let catalog = SqliteCatalog::open_to_read(&backup.cfg.join("t.db"))?;
    let files = files_at(&conn, 1)?;
    assert_eq!(files, viewed(&catalog, 1)?);
    let entries: Vec<crate::db::sqlite::ViewEntry> = files
        .into_iter()
        .map(|(id, path, _)| crate::db::sqlite::ViewEntry {
            id,
            path,
            torn: false,
            state: 0,
            size: 0,
        })
        .collect();
    assert_eq!(
        crate::engine::view::render_lines(&crate::engine::view::build_tree(&entries), 0),
        crate::engine::view::render_lines(
            &crate::engine::view::build_tree(&catalog.view_entries(1, None)?),
            0
        )
    );
    Ok(())
}

/// The queries of `docs/exporting.md` run on the schema of the export format and
/// give what the text says: a name that is not UTF-8 by its spelling, a file
/// a version does not have as `absent`, and no directory among the files.
#[test]
fn the_queries_of_the_page_run_on_an_export() -> Result<()> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let page = fs::read_to_string(root.join("docs/exporting.md"))?;
    let (_, export) = page
        .split_once("SELECT version, datetime(started_at")
        .context("no list of versions in the page")?;
    let export = format!("```sql\nSELECT version, datetime(started_at{export}");
    let queries: Vec<&str> = export
        .split("```sql\n")
        .skip(1)
        .take(3)
        .filter_map(|rest| rest.split("```").next())
        .collect();
    let [versions, files, history] = queries.as_slice() else {
        anyhow::bail!("{} queries in the page", queries.len());
    };
    let conn = Connection::open_in_memory()?;
    conn.execute_batch(&fs::read_to_string(root.join(format!(
        "tests/fixtures/export/schema-{}.sql",
        build::EXPORT_FORMAT
    )))?)?;
    conn.execute_batch(
        "INSERT INTO Versions VALUES (1, 0, 60), (2, 86400, 86460), (3, 172800, 172860),
           (4, 259200, 259260);
         INSERT INTO Dirs VALUES (1, CAST('/home/alice/docs' AS BLOB), NULL);
         INSERT INTO Entries VALUES
           (1, X'', 1, 3, 1, NULL, 'dir', NULL, NULL, NULL, 493, 0, 0, 0),
           (1, X'6E616D652DFF', 2, 3, 2, 'name-\\xFF', 'file', 7, NULL, NULL, 420, 0, 0, 0),
           (1, CAST('later' AS BLOB), 3, 3, 3, NULL, 'file', 9, NULL, NULL, 420, 0, 0, 0),
           (1, CAST('always' AS BLOB), 1, 3, 4, NULL, 'file', 5, NULL, NULL, 420, 0, 0, 0);",
    )?;
    let rows = |query: &str| -> Result<Vec<String>> {
        let mut stmt = conn.prepare(query)?;
        let columns = stmt.column_count();
        let mut found = stmt.query([])?;
        let mut lines = Vec::new();
        while let Some(row) = found.next()? {
            let mut cells = Vec::new();
            for column in 0..columns {
                cells.push(match row.get_ref(column)? {
                    ValueRef::Null => String::from("-"),
                    ValueRef::Integer(number) => number.to_string(),
                    ValueRef::Text(text) => std::str::from_utf8(text)?.to_owned(),
                    other => anyhow::bail!("a cell of type {}", other.data_type()),
                });
            }
            lines.push(cells.join("|"));
        }
        Ok(lines)
    };
    assert_eq!(
        rows(versions)?,
        [
            "1|1970-01-01 00:00:00|1970-01-01 00:01:00",
            "2|1970-01-02 00:00:00|1970-01-02 00:01:00",
            "3|1970-01-03 00:00:00|1970-01-03 00:01:00",
            "4|1970-01-04 00:00:00|1970-01-04 00:01:00",
        ]
    );
    assert_eq!(
        rows(files)?,
        [
            "/home/alice/docs|always|5|4|2F686F6D652F616C6963652F646F6373|616C77617973",
            "/home/alice/docs|name-\\xFF|7|2|2F686F6D652F616C6963652F646F6373|6E616D652DFF"
        ]
    );
    assert_eq!(
        rows(history)?,
        ["1|absent|-|-", "2|file|7|2", "3|file|7|2", "4|absent|-|-"]
    );
    Ok(())
}

/// The output is made new and private, never over what exists; a failure
/// after it was made leaves nothing; an exclusive reader gate is
/// busy (75), a run at work is not in the way.
#[tokio::test]
async fn the_output_is_new_private_and_gone_on_failure() -> Result<()> {
    let backup = Backup::new(Some("dest"), &[])?;
    // No completed version yet.
    let err = backup
        .export("none.db", None, Sealing::Plain)
        .err()
        .context("exported nothing")?;
    assert_eq!(exit::status(&err), exit::FAILURE);
    assert!(!backup.at("none.db").exists());

    fs::write(backup.src.join("notes.txt"), b"notes")?;
    run(&backup.cfg).await?;

    fs::write(backup.at("there.db"), b"keep")?;
    let err = backup
        .export("there.db", None, Sealing::Plain)
        .err()
        .context("replaced a file")?;
    assert_eq!(exit::status(&err), exit::FAILURE);
    assert_eq!(fs::read(backup.at("there.db"))?, b"keep");
    symlink(backup.at("there.db"), backup.at("link.db"))?;
    assert!(backup.export("link.db", None, Sealing::Plain).is_err());
    assert_eq!(fs::read(backup.at("there.db"))?, b"keep");

    for (file, version, sealing) in [
        ("absent.db", Some(99), Sealing::Plain),
        ("open.bkv", None, Sealing::KeyFile(backup.at("open.key"))),
    ] {
        if let Sealing::KeyFile(path) = &sealing {
            fs::write(path, ViewKey::random()?.text().as_bytes())?;
            fs::set_permissions(path, fs::Permissions::from_mode(0o644))?;
        }
        assert!(backup.export(file, version, sealing).is_err(), "{file}");
        assert!(!backup.at(file).exists(), "{file}");
    }

    let key_file = backup.at("view.key");
    let made = backup.export("made.bkv", None, Sealing::KeyFile(key_file.clone()))?;
    assert!(matches!(made.sealed, Sealed::KeyFile { created: true, .. }));
    assert_eq!(fs::metadata(&key_file)?.permissions().mode() & 0o777, 0o600);
    assert_eq!(
        fs::metadata(backup.at("made.bkv"))?.permissions().mode() & 0o777,
        0o600
    );
    let (key, _) = ViewKey::from_file(&key_file)?;
    assert!(open(&fs::read(backup.at("made.bkv"))?, &key).is_ok());
    assert!(made.scratch_left.is_none());
    assert_eq!(
        crate::engine::scratch::existing_scratch(&backup.cfg, |_| {}),
        Vec::<PathBuf>::new()
    );

    {
        let _exclusive = reader_lock(&fs::canonicalize(backup.cfg.join("t.db"))?, true)?;
        let err = backup
            .export("busy.db", None, Sealing::Plain)
            .err()
            .context("exported while the reader gate was held")?;
        assert_eq!(exit::status(&err), exit::BUSY);
        assert!(!backup.at("busy.db").exists());
    }
    let _run = CatalogLock::try_acquire(&backup.cfg, "t")?;
    backup.export("during.db", None, Sealing::Plain)?;
    Ok(())
}

/// An export that fails once it is written (its key cannot be given) is
/// removed; a file that took its name before the removal is left, and the
/// error says so.
#[tokio::test]
async fn a_failed_export_leaves_what_took_its_name() -> Result<()> {
    let backup = Backup::new(Some("dest"), &[])?;
    fs::write(backup.src.join("notes.txt"), b"notes")?;
    run(&backup.cfg).await?;
    let err = backup
        .export_with("gone.bkv", None, Sealing::FreshKey, |_| {
            anyhow::bail!("nowhere to give it")
        })
        .err()
        .context("exported")?;
    assert!(format!("{err:#}").contains("nowhere to give it"), "{err:#}");
    assert!(!backup.at("gone.bkv").exists());

    fs::write(backup.at("other"), b"someone else's")?;
    let err = backup
        .export_with("taken.bkv", None, Sealing::FreshKey, |_| {
            fs::rename(backup.at("other"), backup.at("taken.bkv"))?;
            anyhow::bail!("nowhere to give it")
        })
        .err()
        .context("exported")?;
    assert!(format!("{err:#}").contains("was left in place"), "{err:#}");
    assert_eq!(fs::read(backup.at("taken.bkv"))?, b"someone else's");
    Ok(())
}

/// The number and total length of the pack files below `dest`
/// (`packs/<shard>/<hash>`), as they are on disk.
fn pack_files(dest: &Path) -> Result<(i64, i64)> {
    let (mut count, mut bytes) = (0, 0);
    let mut directories = vec![dest.to_path_buf()];
    while let Some(directory) = directories.pop() {
        for entry in fs::read_dir(&directory)? {
            let entry = entry?;
            let kind = entry.file_type()?;
            if kind.is_dir() {
                directories.push(entry.path());
            } else if kind.is_file()
                && directory.parent().and_then(Path::file_name) == Some(OsStr::new("packs"))
            {
                count += 1;
                bytes += i64::try_from(entry.metadata()?.len())?;
            }
        }
    }
    Ok((count, bytes))
}

/// A full export has, for a destination, the packs on it and their length;
/// an export of one version has neither. Times are exported to the
/// nanosecond.
#[tokio::test]
async fn totals_and_times_are_what_is_on_record() -> Result<()> {
    let backup = Backup::new(Some("dest"), &[])?;
    let source = backup.src.join("timed.txt");
    fs::write(&source, b"timed")?;
    let mtime = std::time::UNIX_EPOCH + std::time::Duration::new(1_700_000_000, 123_456_789);
    fs::File::options()
        .write(true)
        .open(&source)?
        .set_modified(mtime)?;
    run(&backup.cfg).await?;
    fs::write(backup.src.join("second.txt"), b"second")?;
    run(&backup.cfg).await?;

    backup.export("all.db", None, Sealing::Plain)?;
    let conn = export_db(&backup.at("all.db"))?;
    let mtime_exported: (i64, i64) = conn.query_row(
        "SELECT mtime_sec, mtime_nsec FROM Entries WHERE name = CAST('timed.txt' AS BLOB)",
        [],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    assert_eq!(mtime_exported, (1_700_000_000, 123_456_789));
    let on_disk = pack_files(&backup.at("dest"))?;
    assert!(on_disk.0 > 0, "{on_disk:?}");
    let totals: (i64, i64) =
        conn.query_row("SELECT packs, bytes FROM Destinations", [], |row| {
            Ok((row.get(0)?, row.get(1)?))
        })?;
    assert_eq!(totals, on_disk);

    backup.export("one.db", Some(1), Sealing::Plain)?;
    let totals: (i64, i64) = export_db(&backup.at("one.db"))?.query_row(
        "SELECT packs, bytes FROM Destinations",
        [],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    assert_eq!(totals, (0, 0));
    Ok(())
}

/// A sealed export unseals to the very bytes of the plain export of the same
/// request, owner-only; for every version and for one.
#[tokio::test]
async fn unsealing_gives_the_plain_export() -> Result<()> {
    let backup = history(&[]).await?;
    let key_file = backup.at("view.key");
    for (suffix, version) in [("all", None), ("one", Some(3))] {
        let plain = format!("{suffix}.db");
        let sealed = format!("{suffix}.bkv");
        let unsealed = format!("{suffix}-unsealed.db");
        backup.export(&plain, version, Sealing::Plain)?;
        backup.export(&sealed, version, Sealing::KeyFile(key_file.clone()))?;
        let key = ViewKey::in_file(&key_file)?;
        let told = unseal(&backup.at(&sealed), &backup.at(&unsealed), &key)?;
        let plain = fs::read(backup.at(&plain))?;
        assert_eq!(fs::read(backup.at(&unsealed))?, plain, "{suffix}");
        assert_eq!(told.bytes, u64::try_from(plain.len())?);
        assert_eq!(told.format, 1);
        assert_eq!(
            fs::metadata(backup.at(&unsealed))?.permissions().mode() & 0o777,
            0o600
        );
    }
    Ok(())
}

/// Two plain exports of the same catalog at the same time are the same
/// bytes; two sealed ones are not, and open to them.
#[tokio::test]
async fn an_export_is_a_function_of_the_catalog() -> Result<()> {
    let backup = history(&[]).await?;
    backup.export("one.db", None, Sealing::Plain)?;
    backup.export("two.db", None, Sealing::Plain)?;
    let one = fs::read(backup.at("one.db"))?;
    assert_eq!(one, fs::read(backup.at("two.db"))?);
    assert_eq!(
        listing(&export_db(&backup.at("one.db"))?)?,
        listing(&export_db(&backup.at("two.db"))?)?
    );

    let key = backup.at("view.key");
    backup.export("one.bkv", None, Sealing::KeyFile(key.clone()))?;
    backup.export("two.bkv", None, Sealing::KeyFile(key.clone()))?;
    let (key, _) = ViewKey::from_file(&key)?;
    let (sealed_one, sealed_two) = (
        fs::read(backup.at("one.bkv"))?,
        fs::read(backup.at("two.bkv"))?,
    );
    assert_ne!(sealed_one, sealed_two);
    assert_eq!(open(&sealed_one, &key)?, one);
    assert_eq!(open(&sealed_two, &key)?, one);
    Ok(())
}

/// A catalog of a million entries (50,000 directories, 1,000,000 files in
/// version 1 and 100,000 of them changed in version 2, a chunk each, in 1,100
/// packs at two destinations) exports to less than a fifth of its size. Run by hand: it takes minutes in a debug build.
#[test]
#[ignore = "builds a catalog of a million entries"]
fn a_large_catalog_exports_to_a_fifth_of_it() -> Result<()> {
    let root = TempRoot::new()?;
    let cfg = root.path().join("cfg");
    crate::engine::create::make_config_dir(&cfg)?;
    created(CreateBackupRequest {
        retention: Vec::new(),
        name: "t".into(),
        config_dir: cfg.clone(),
        directories: vec![PathBuf::from("/srv/data")],
        files: Vec::new(),
        destinations: Vec::new(),
    })?;
    let db = cfg.join("t.db");
    {
        let conn = Connection::open(&db)?;
        conn.execute_batch(
            "BEGIN;
             INSERT INTO Versions (version_id, started_at, scanned_at, completed_at, created_gen, needs_gen, system)
             VALUES (1, 1700000000, 1700000100, 1700000100, 1, 1, 'linux'), (2, 1700086400, 1700086500, 1700086500, 1, 1, 'linux');
             WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 50000)
             INSERT INTO Paths (path_id, path)
             SELECT i, CAST('/srv/data/project-' || (i / 100) || '/dir-' || i AS BLOB) FROM n;
             WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 1100000)
             INSERT INTO Chunks (chunk_id, hash, size) SELECT i, randomblob(32), 4096 FROM n;
             INSERT INTO Contents (content_id, form, chunk_id, size, chunks, profile)
             SELECT chunk_id, 1, chunk_id, 4096, 1, 1 FROM Chunks;
             WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 1000000)
             INSERT INTO Entries (path_id, name, kind, content_id, first_version, size,
                                  mode, uid, gid, mtime_sec, mtime_nsec, state)
             SELECT (i - 1) % 50000 + 1, CAST('file-' || i || '.txt' AS BLOB), 'file', i, 1,
                    4096, 420, 1000, 1000, 1700000000, 0, 0 FROM n;
             INSERT INTO Ends (entry_id, last_version) SELECT entry_id, 1 FROM Entries WHERE content_id % 10 = 0;
             WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 100000)
             INSERT INTO Entries (path_id, name, kind, content_id, first_version, size,
                                  mode, uid, gid, mtime_sec, mtime_nsec, state)
             SELECT (i * 10 - 1) % 50000 + 1, CAST('file-' || (i * 10) || '.txt' AS BLOB),
                    'file', 1000000 + i, 2, 4096, 420, 1000, 1000, 1700086000, 0, 0 FROM n;
             INSERT INTO SessionIdents (ident) VALUES (randomblob(16));
             INSERT INTO Sessions (session_id, ident, created_at, term, epoch)
             SELECT 1, ident, 1700000000, 1, 1 FROM SessionIdents;
             INSERT INTO Keys (key_id, ident, session_id) VALUES (1, randomblob(16), 1);
             INSERT INTO Encodings (enc_id, chunk_id, key_id, seq, codec, enc_len, enc_hash)
             SELECT chunk_id, chunk_id, 1, chunk_id, 1, 4096, randomblob(32) FROM Chunks;
             WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 1100)
             INSERT INTO Packs (pack_id, hash, len, body_len) SELECT i, randomblob(32), 4096000, 4096000 FROM n;
             INSERT INTO PackEntries (pack_id, offset, enc_id)
             SELECT (enc_id - 1) / 1000 + 1, ((enc_id - 1) % 1000) * 4096, enc_id FROM Encodings;
             INSERT INTO Destinations (dest_id, kind, target, ident)
             VALUES (1, 'filesystem', '/mnt/a', randomblob(16)),
                    (2, 'filesystem', '/mnt/b', randomblob(16));
             INSERT INTO PackCopies (pack_id, dest_id, state, recorded_gen)
             SELECT pack_id, dest_id, 'uploaded', 1 FROM Packs CROSS JOIN Destinations;
             INSERT INTO StatCache (entry_id, size, mtime_ns, ctime_ns, ino, dev, nlink, racy, weak)
             SELECT entry_id, 4096, 0, 0, entry_id, 1, 1, 0, 0 FROM Entries
             WHERE is_active = 1;
             COMMIT;",
        )?;
    }
    let started = std::time::Instant::now();
    let exported = export(
        &ExportRequest {
            config_dir: cfg.clone(),
            name: "t".into(),
            version: None,
            file: root.path().join("large.db"),
            sealing: Sealing::Plain,
            temp_dir: None,
            made_at: MADE_AT,
        },
        |_| Ok(()),
    )?;
    let catalog = fs::metadata(&db)?.len();
    println!(
        "{} entries in {:?}: export {} bytes, catalog {catalog} bytes",
        exported.entries,
        started.elapsed(),
        exported.bytes
    );
    assert_eq!(exported.entries, 1_100_000);
    assert!(
        exported.bytes * 5 < catalog,
        "{} of {catalog}",
        exported.bytes
    );
    Ok(())
}
