//! The export database (export format 1): its schema, and how it is made from
//! one read-only snapshot of the catalog.
//!
//! Every statement reads the catalog through `catalog.` and writes the export
//! through `main.`, on the connection of [`SqliteCatalog::open_work`], in one
//! transaction: the catalog's read snapshot starts at the first read and holds
//! to the end. The entries arrive in the order of the export's primary key and
//! are inserted a row at a time, so memory is the page caches and one row.

use crate::{db::sqlite::SqliteCatalog, utils::format::escaped_path};
use anyhow::Result;
use rusqlite::{Connection, Row, params, types::ToSqlOutput};
use std::{ffi::OsStr, os::unix::ffi::OsStrExt, path::Path};

/// The number of the export format, in `PRAGMA user_version` and in
/// `About.format`. A change of the schema below is another number, with its
/// own fixture (`tests/fixtures/export/schema-<N>.sql`).
pub(crate) const EXPORT_FORMAT: i64 = 1;

/// What marks a database as a browse export, in `PRAGMA application_id`
/// ("bckv"): not the catalog's mark, so no command opens one as a catalog.
pub(crate) const APPLICATION_ID: i64 = 0x6263_6B76;

/// The schema of export format 1.
///
/// An entry is in version `v` when `v` is a row of `Versions` and
/// `first_version <= v <= last_version`. A full path is `Dirs.path` joined
/// with `Entries.name` by `/`; the empty name is the directory itself (a
/// source's own entry). A subtree is a byte range on `Dirs.path`. A version
/// absent from `Holdings` for a destination is not held there. Paths, names
/// and link targets are bytes; each `shown` column is the spelling to show
/// when it differs from those bytes read as UTF-8, and NULL otherwise.
pub(crate) const SCHEMA: &str = "
CREATE TABLE About (
  one            INTEGER PRIMARY KEY CHECK (one = 1),
  format         INTEGER NOT NULL,   -- the export format, as user_version
  catalog_format INTEGER NOT NULL,   -- informational only
  made_at        INTEGER NOT NULL,   -- Unix seconds
  tool           TEXT NOT NULL,      -- the release that made it
  first_version  INTEGER NOT NULL,   -- the range exported
  last_version   INTEGER NOT NULL
) STRICT;

CREATE TABLE Versions (
  version      INTEGER PRIMARY KEY,
  started_at   INTEGER NOT NULL,
  completed_at INTEGER NOT NULL
) STRICT;

CREATE TABLE Dirs (
  dir   INTEGER PRIMARY KEY,
  path  BLOB NOT NULL UNIQUE,   -- the bytes, as in the catalog
  shown TEXT                    -- NULL when path is its own spelling
) STRICT;

CREATE TABLE Entries (
  dir           INTEGER NOT NULL REFERENCES Dirs (dir),
  name          BLOB NOT NULL,           -- empty: a source root's own entry
  first_version INTEGER NOT NULL,
  last_version  INTEGER NOT NULL,        -- clamped; never NULL
  id            INTEGER NOT NULL UNIQUE, -- the file id of view and restore
  shown         TEXT,
  kind          TEXT NOT NULL CHECK (kind IN ('file','dir','symlink','fifo','socket','char','block')),
  size          INTEGER,                 -- files only
  link          BLOB,                    -- symlinks only
  link_shown    TEXT,
  mode          INTEGER NOT NULL,
  mtime_sec     INTEGER NOT NULL,
  mtime_nsec    INTEGER NOT NULL,
  torn          INTEGER NOT NULL CHECK (torn IN (0, 1)),
  PRIMARY KEY (dir, name, first_version),
  CHECK (first_version <= last_version),
  CHECK ((kind = 'file') = (size IS NOT NULL)),
  CHECK ((kind = 'symlink') = (link IS NOT NULL))
) STRICT, WITHOUT ROWID;

CREATE TABLE Unread (
  version INTEGER NOT NULL REFERENCES Versions (version),
  path    BLOB NOT NULL,
  shown   TEXT,
  subtree INTEGER NOT NULL CHECK (subtree IN (0, 1)),
  PRIMARY KEY (version, path)
) STRICT, WITHOUT ROWID;

CREATE TABLE Destinations (
  dest  INTEGER PRIMARY KEY,           -- the catalog's number, destination #N
  kind  TEXT NOT NULL CHECK (kind IN ('filesystem', 's3', 'detached')),
  packs INTEGER NOT NULL,              -- counted copies on record
  bytes INTEGER NOT NULL               -- their total length
) STRICT;

CREATE TABLE Holdings (
  version INTEGER NOT NULL REFERENCES Versions (version),
  dest    INTEGER NOT NULL REFERENCES Destinations (dest),
  held_at INTEGER NOT NULL,
  sealed  INTEGER NOT NULL CHECK (sealed IN (0, 1)),
  PRIMARY KEY (version, dest)
) STRICT, WITHOUT ROWID;
";

/// The completed versions between `?1` and `?2`. A pruned version is never
/// completed (the catalog checks `pruned = 0 OR completed_at IS NULL`).
pub(super) const VERSIONS: &str = "INSERT INTO main.Versions (version, started_at, completed_at)
     SELECT version_id, timestamp, completed_at FROM catalog.Versions
     WHERE version_id BETWEEN ?1 AND ?2 AND completed_at IS NOT NULL
     ORDER BY version_id";

/// The range exported, and how many versions are in it.
pub(super) const RANGE: &str = "SELECT min(version), max(version), count(*) FROM main.Versions";

/// Every entry of the catalog in the order of the export's primary key, its
/// interval clamped to the exported versions: the first one at or above its
/// first version, the last one at or below its last (`?1`, the last version
/// exported, for an entry that has not ended). An entry with no exported
/// version in its interval has NULL for one of them, or a first above its
/// last, and is left out.
pub(super) const ENTRIES: &str = "SELECT e.path_id, e.name, e.entry_id, e.kind, c.size, e.target,
            e.mode, e.mtime_sec, e.mtime_nsec, e.torn,
            (SELECT v.version FROM main.Versions AS v
             WHERE v.version >= e.first_version ORDER BY v.version LIMIT 1),
            (SELECT v.version FROM main.Versions AS v
             WHERE v.version <= coalesce(e.last_version, ?1) ORDER BY v.version DESC LIMIT 1)
     FROM catalog.Entries AS e INDEXED BY idx_entries_path_history
     LEFT JOIN catalog.Contents AS c ON c.content_id = e.content_id
     ORDER BY e.path_id, e.name, e.first_version";

const ADD_ENTRY: &str = "INSERT INTO main.Entries (dir, name, first_version, last_version, id,
         shown, kind, size, link, link_shown, mode, mtime_sec, mtime_nsec, torn)
     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)";

/// The directories that have an exported entry; those only pruned history
/// used stay out.
pub(super) const DIRS: &str = "SELECT p.path_id, p.path FROM catalog.Paths AS p
     WHERE EXISTS (SELECT 1 FROM main.Entries AS e WHERE e.dir = p.path_id)
     ORDER BY p.path_id";

const ADD_DIR: &str = "INSERT INTO main.Dirs (dir, path, shown) VALUES (?1, ?2, ?3)";

/// What each exported version could not read. The reason, free text from an
/// error, stays out.
pub(super) const UNREAD: &str = "SELECT u.version_id, u.path, u.subtree
     FROM main.Versions AS v
     CROSS JOIN catalog.UnreadRoots AS u ON u.version_id = v.version
     ORDER BY v.version, u.path";

const ADD_UNREAD: &str =
    "INSERT INTO main.Unread (version, path, shown, subtree) VALUES (?1, ?2, ?3, ?4)";

/// Every destination on record by number and kind, with the count and total
/// length of its counted pack copies when `?1` is 1 (an export of every
/// version): those of the whole backup now. An export of one version has 0
/// for both: the totals would tell of the history it leaves out (the schema
/// has no NULL for them). Never a destination's target nor anything else of
/// it.
pub(super) const DESTINATIONS: &str = "INSERT INTO main.Destinations (dest, kind, packs, bytes)
     SELECT d.dest_id, d.kind,
            CASE WHEN ?1 THEN
              (SELECT count(*) FROM catalog.PackCopies AS c
               WHERE c.dest_id = d.dest_id AND c.state IN ('uploaded', 'verified'))
            ELSE 0 END,
            CASE WHEN ?1 THEN
              (SELECT coalesce(sum(p.len), 0) FROM catalog.PackCopies AS c
               CROSS JOIN catalog.Packs AS p ON p.pack_id = c.pack_id
               WHERE c.dest_id = d.dest_id AND c.state IN ('uploaded', 'verified'))
            ELSE 0 END
     FROM catalog.Destinations AS d
     ORDER BY d.dest_id";

/// Where each exported version is held, and whether it is sealed there: what
/// `view` says of it (`SqliteCatalog::version_seals`).
pub(super) const HOLDINGS: &str = "INSERT INTO main.Holdings (version, dest, held_at, sealed)
     SELECT h.version_id, h.dest_id, h.held_at,
            EXISTS (SELECT 1 FROM catalog.VersionSeals AS s
                    WHERE s.version_id = h.version_id AND s.dest_id = h.dest_id)
     FROM main.Versions AS v
     CROSS JOIN catalog.HeldVersions AS h ON h.version_id = v.version
     ORDER BY v.version, h.dest_id";

const ABOUT: &str = "INSERT INTO main.About
         (one, format, catalog_format, made_at, tool, first_version, last_version)
     VALUES (1, ?1, ?2, ?3, ?4, ?5, ?6)";

/// The statements of the build that read the catalog, by name: each is
/// checked for its plan.
#[cfg(test)]
pub(super) const READS: &[(&str, &str)] = &[
    ("versions", VERSIONS),
    ("range", RANGE),
    ("entries", ENTRIES),
    ("dirs", DIRS),
    ("unread", UNREAD),
    ("destinations", DESTINATIONS),
    ("holdings", HOLDINGS),
];

/// What a build put in the export.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Built {
    pub first_version: i64,
    pub last_version: i64,
    pub versions: u64,
    pub entries: u64,
}

/// Make the export at `path`, an empty file, from `catalog`: the completed
/// version `only`, or every completed version. `None` when there is none to
/// export: the backup has no completed version, or `only` is not one.
pub(super) fn build(
    catalog: &SqliteCatalog,
    path: &Path,
    only: Option<i64>,
    made_at: i64,
) -> Result<Option<Built>> {
    let conn = catalog.open_work(path)?;
    create(&conn)?;
    // Entries go in before the directories they are in (only those with an
    // exported entry are exported): the references are checked at the commit.
    conn.execute_batch("BEGIN; PRAGMA defer_foreign_keys = ON;")?;
    let (from, to) = only.map_or((i64::MIN, i64::MAX), |version| (version, version));
    conn.execute(VERSIONS, params![from, to])?;
    let (first, last, versions): (Option<i64>, Option<i64>, i64) =
        conn.query_row(RANGE, [], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))?;
    let (Some(first_version), Some(last_version)) = (first, last) else {
        return Ok(None);
    };
    let entries = entries(&conn, last_version)?;
    directories(&conn)?;
    unread(&conn)?;
    conn.execute(DESTINATIONS, [only.is_none()])?;
    conn.execute(HOLDINGS, [])?;
    let catalog_format: i64 =
        conn.query_row("PRAGMA catalog.user_version", [], |row| row.get(0))?;
    conn.execute(
        ABOUT,
        params![
            EXPORT_FORMAT,
            catalog_format,
            made_at,
            format!("backup {}", env!("CARGO_PKG_VERSION")),
            first_version,
            last_version
        ],
    )?;
    conn.execute_batch(&format!(
        "PRAGMA main.application_id = {APPLICATION_ID};
         PRAGMA main.user_version = {EXPORT_FORMAT};
         COMMIT;"
    ))?;
    Ok(Some(Built {
        first_version,
        last_version,
        versions: u64::try_from(versions)?,
        entries,
    }))
}

/// The schema, in pages of 4 KiB: set before the first table makes the file.
pub(super) fn create(conn: &Connection) -> Result<()> {
    conn.execute_batch("PRAGMA main.page_size = 4096;")?;
    conn.execute_batch(SCHEMA)?;
    Ok(())
}

/// The spelling of `bytes` that a message or a listing gives, when it is not
/// the bytes themselves read as UTF-8: they are not UTF-8, or hold a control
/// character or a backslash.
pub(super) fn shown(bytes: &[u8]) -> Option<String> {
    let spelled = escaped_path(Path::new(OsStr::from_bytes(bytes)));
    (spelled.as_bytes() != bytes).then_some(spelled)
}

/// A column of `row`, bound as it is.
fn value<'r>(row: &'r Row<'_>, index: usize) -> rusqlite::Result<ToSqlOutput<'r>> {
    Ok(ToSqlOutput::Borrowed(row.get_ref(index)?))
}

/// The spelling of a column of bytes that may be NULL.
fn shown_of(row: &Row<'_>, index: usize) -> rusqlite::Result<Option<String>> {
    Ok(row.get_ref(index)?.as_blob_or_null()?.and_then(shown))
}

fn entries(conn: &Connection, last_version: i64) -> Result<u64> {
    let mut add = conn.prepare(ADD_ENTRY)?;
    let mut select = conn.prepare(ENTRIES)?;
    let mut rows = select.query([last_version])?;
    let mut count = 0_u64;
    while let Some(row) = rows.next()? {
        let first: Option<i64> = row.get(10)?;
        let last: Option<i64> = row.get(11)?;
        let (Some(first), Some(last)) = (first, last) else {
            continue;
        };
        if first > last {
            continue;
        }
        add.execute(params![
            value(row, 0)?,
            value(row, 1)?,
            first,
            last,
            value(row, 2)?,
            shown_of(row, 1)?,
            value(row, 3)?,
            value(row, 4)?,
            value(row, 5)?,
            shown_of(row, 5)?,
            value(row, 6)?,
            value(row, 7)?,
            value(row, 8)?,
            value(row, 9)?,
        ])?;
        count += 1;
    }
    Ok(count)
}

fn directories(conn: &Connection) -> Result<()> {
    let mut add = conn.prepare(ADD_DIR)?;
    let mut select = conn.prepare(DIRS)?;
    let mut rows = select.query([])?;
    while let Some(row) = rows.next()? {
        add.execute(params![value(row, 0)?, value(row, 1)?, shown_of(row, 1)?])?;
    }
    Ok(())
}

fn unread(conn: &Connection) -> Result<()> {
    let mut add = conn.prepare(ADD_UNREAD)?;
    let mut select = conn.prepare(UNREAD)?;
    let mut rows = select.query([])?;
    while let Some(row) = rows.next()? {
        add.execute(params![
            value(row, 0)?,
            value(row, 1)?,
            shown_of(row, 1)?,
            value(row, 2)?
        ])?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::create::{CreateBackupRequest, created};
    use anyhow::Context;
    use std::{fmt::Write as _, fs, path::PathBuf};

    fn fixture() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join(format!("tests/fixtures/export/schema-{EXPORT_FORMAT}.sql"))
    }

    /// The schema as `sqlite_schema` has it, object by object in the order
    /// they were made, each ended by `;`: what the fixture holds.
    fn schema_text(conn: &Connection) -> Result<String> {
        let mut text = String::new();
        let mut stmt = conn
            .prepare("SELECT sql FROM main.sqlite_schema WHERE sql IS NOT NULL ORDER BY rowid")?;
        let mut rows = stmt.query([])?;
        while let Some(row) = rows.next()? {
            writeln!(text, "{};", row.get::<_, String>(0)?)?;
        }
        Ok(text)
    }

    /// A catalog that `new` made, and a work database on it with the export
    /// schema.
    fn work() -> Result<(tempfile::TempDir, crate::db::sqlite::CatalogConnection)> {
        let dir = tempfile::tempdir()?;
        let cfg = dir.path().join("cfg");
        crate::engine::create::make_config_dir(&cfg)?;
        created(CreateBackupRequest {
            retention: Vec::new(),
            name: "t".into(),
            config_dir: cfg.clone(),
            directories: vec![PathBuf::from("/srv/data")],
            files: Vec::new(),
            destinations: Vec::new(),
        })?;
        let catalog = SqliteCatalog::open_to_read(&cfg.join("t.db"))?;
        let path = dir.path().join("export.db");
        fs::File::create_new(&path)?;
        let conn = catalog.open_work(&path)?;
        create(&conn)?;
        Ok((dir, conn))
    }

    /// The export schema is the fixture of its format: a change to it at the
    /// same format number fails here.
    #[test]
    fn the_schema_is_the_fixture_of_its_format() -> Result<()> {
        let (_dir, conn) = work()?;
        let fixture = fs::read_to_string(fixture())
            .with_context(|| "run the ignored export_write_schema_fixture test")?;
        assert_eq!(schema_text(&conn)?, fixture);
        assert_eq!(
            conn.query_row("PRAGMA main.page_size", [], |row| row.get::<_, i64>(0))?,
            4096
        );
        Ok(())
    }

    /// Writes the schema fixture of the current export format, and refuses
    /// to replace one that differs.
    #[test]
    #[ignore = "writes tests/fixtures/export"]
    fn export_write_schema_fixture() -> Result<()> {
        let (_dir, conn) = work()?;
        let text = schema_text(&conn)?;
        let path = fixture();
        match fs::read_to_string(&path) {
            Ok(old) => anyhow::ensure!(old == text, "Refusing to replace {}", path.display()),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                if let Some(parent) = path.parent() {
                    fs::create_dir_all(parent)?;
                }
                fs::write(&path, text)?;
            }
            Err(err) => return Err(err.into()),
        }
        Ok(())
    }

    /// No statement of the build sorts in a temporary b-tree, and the
    /// entries are read through the index that has them in the export's
    /// order, every other table by a key.
    #[test]
    fn every_read_goes_by_an_index() -> Result<()> {
        let (_dir, conn) = work()?;
        for (name, sql) in READS {
            let mut stmt = conn.prepare(&format!("EXPLAIN QUERY PLAN {sql}"))?;
            let plan = stmt
                .query_map(
                    rusqlite::params_from_iter(std::iter::repeat_n(0, stmt.parameter_count())),
                    |row| row.get::<_, String>(3),
                )?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            assert!(
                plan.iter().all(|step| !step.contains("TEMP B-TREE")),
                "{name}: {plan:?}"
            );
            let scans: Vec<&String> = plan
                .iter()
                .filter(|step| step.starts_with("SCAN"))
                .collect();
            match *name {
                "entries" => {
                    assert_eq!(
                        scans,
                        ["SCAN e USING INDEX idx_entries_path_history"],
                        "{plan:?}"
                    );
                    assert!(
                        plan.iter()
                            .any(|step| step.starts_with("SEARCH c USING INTEGER PRIMARY KEY")),
                        "{plan:?}"
                    );
                }
                // The whole of a small table, each row looked up by a key.
                "dirs" => assert_eq!(scans, ["SCAN p"], "{plan:?}"),
                // With it, the check of the references to a destination made,
                // on the export's Holdings, empty until the next statement.
                "destinations" => assert_eq!(scans, ["SCAN d", "SCAN Holdings"], "{plan:?}"),
                "unread" | "holdings" => assert_eq!(scans, ["SCAN v"], "{plan:?}"),
                // The export's own versions, a row each.
                "range" => assert_eq!(scans, ["SCAN main.Versions"], "{plan:?}"),
                _ => assert!(scans.is_empty(), "{name}: {plan:?}"),
            }
        }
        Ok(())
    }

    /// The spelling is given only where the bytes read as UTF-8 are not it.
    #[test]
    fn a_spelling_is_given_only_where_it_differs() {
        assert_eq!(shown(b"notes.txt"), None);
        assert_eq!(shown("caf\u{e9}".as_bytes()), None);
        assert_eq!(shown(b"caf\xE9").as_deref(), Some("caf\\xE9"));
        assert_eq!(shown(b"a\nb").as_deref(), Some("a\\x0Ab"));
        assert_eq!(shown(b"back\\slash").as_deref(), Some("back\\\\slash"));
    }
}
