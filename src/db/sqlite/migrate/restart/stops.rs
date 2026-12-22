//! Lose the writer at each point of a migration, then restart the ordinary writer.
//!
//! The parent seeds the catalog, so it knows the bytes the child starts from.
//! Until the restart it reads only raw files and an independent playback of
//! copies of them, never the original through SQLite.
use super::{
    CHILD, RELEASE, SPILL, STATE, STEP, enter, entered, interrupt_test, rows, seed, writer,
};
use crate::{
    db::sqlite::{
        CATALOG_FORMAT, format_number,
        migrate::{
            CURRENT_SCHEMA, Formats, Migration, bring_forward, copy, fixture, test_formats,
            tests::format_at,
        },
    },
    engine::{lock::CatalogLock, testing::temp_config},
};
use anyhow::{Context, Result, anyhow, ensure};
use rusqlite::{Connection, OpenFlags};
use std::{ffi::OsString, fs, os::unix::fs::MetadataExt as _, path::Path};

const STOPPED: &str = "db::sqlite::migrate::restart::stops::stopped_writer_process";

/// Two steps to the real current format. The first appends to rows a second
/// run would append to again, so a retry that applied it twice would show.
pub(super) const CHAIN: Formats = Formats {
    oldest: CATALOG_FORMAT - 2,
    current: CATALOG_FORMAT,
    schemas: &[CURRENT_SCHEMA; 3],
    steps: &[ONCE, SPILL],
};
const ONCE: Migration = Migration {
    release: RELEASE,
    apply: |tx, _| {
        enter(tx)?;
        tx.execute_batch("UPDATE Config SET value = value || ':once' WHERE name LIKE 'spill-%'")?;
        Ok(())
    },
};

fn named(formats: &str) -> Result<Formats> {
    match formats {
        "step" => Ok(STEP),
        "chain" => Ok(CHAIN),
        other => Err(anyhow!("Unknown test formats {other}")),
    }
}

/// The real writer lock and migration over the catalog the parent seeded.
/// The state slot of the spawned test names the formats.
#[test]
fn stopped_writer_process() -> Result<()> {
    let Some(dir) = std::env::var_os(CHILD) else {
        return Ok(());
    };
    let dir = Path::new(&dir);
    let lock = CatalogLock::try_acquire_existing(dir, "t")?;
    let _formats = test_formats(named(&std::env::var(STATE)?)?);
    bring_forward(&dir.join("t.db"), &lock)
}

/// The spill catalog at the oldest format, with more than one batch of
/// 1,024 pages so the copy reports `More` before `Done`.
pub(super) fn prepare(dir: &Path, mode: &str, formats: Formats) -> Result<()> {
    seed(dir, mode)?;
    let conn = Connection::open(dir.join("t.db"))?;
    conn.pragma_update(None, "user_version", formats.oldest)?;
    conn.execute(
        "INSERT INTO Config VALUES ('bulk', hex(zeroblob(2200000)))",
        [],
    )?;
    let pages: i64 = conn.query_row(copy::PAGE_COUNT, [], |row| row.get(0))?;
    ensure!(pages > 1024, "Seeded catalog has only {pages} pages");
    Ok(())
}

/// What an uninterrupted migration leaves at each format it commits.
pub(super) struct Oracle {
    oldest: i64,
    before: Vec<u8>,
    at: Vec<(i64, Vec<u8>)>,
    pub(super) expected: Vec<u8>,
}

impl Oracle {
    pub(super) fn new(mode: &str, formats: Formats) -> Result<Self> {
        let mut before = None;
        let mut at = Vec::new();
        let mut expected = None;
        for to in formats.oldest + 1..=formats.current {
            let home = temp_config()?;
            let dir = home.path();
            prepare(dir, mode, formats)?;
            let path = dir.join("t.db");
            before.get_or_insert(rows(&path)?);
            let steps = usize::try_from(to - formats.oldest)?;
            {
                let _formats = test_formats(Formats {
                    current: to,
                    steps: formats.steps.get(..steps).context("Missing steps")?,
                    schemas: formats.schemas.get(..=steps).context("Missing schemas")?,
                    ..formats
                });
                bring_forward(&path, &CatalogLock::try_acquire_existing(dir, "t")?)?;
            }
            at.push((to, rows(&path)?));
            if to == formats.current {
                let _formats = test_formats(formats);
                expected = Some(writer(dir)?);
            }
        }
        Ok(Self {
            oldest: formats.oldest,
            before: before.context("No seeded catalog")?,
            at,
            expected: expected.context("No step to the current format")?,
        })
    }

    pub(super) fn rows_at(&self, format: i64) -> Result<&[u8]> {
        if format == self.oldest {
            return Ok(&self.before);
        }
        self.at
            .iter()
            .find(|(to, _)| *to == format)
            .map(|(_, rows)| rows.as_slice())
            .with_context(|| format!("No rows recorded at format {format}"))
    }
}

pub(super) fn contains(bytes: &[u8], part: &[u8]) -> bool {
    bytes.windows(part.len()).any(|window| window == part)
}

/// Play back copies of the catalog and its sidecars with ordinary SQLite, as
/// the next writer would find them, and give the format, schema and rows.
pub(super) fn played_back(dir: &Path, formats: Formats) -> Result<(i64, Vec<u8>)> {
    let scratch = temp_config()?;
    let db = scratch.path().join("t.db");
    fs::copy(dir.join("t.db"), &db)?;
    for suffix in ["-wal", "-journal"] {
        let side = dir.join(format!("t.db{suffix}"));
        if side.try_exists()? {
            fs::copy(side, scratch.path().join(format!("t.db{suffix}")))?;
        }
    }
    let conn = Connection::open_with_flags(&db, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
    let integrity: String = conn.query_row("PRAGMA integrity_check", [], |row| row.get(0))?;
    ensure!(integrity == "ok", "Played-back catalog: {integrity}");
    let format = format_number(&conn)?;
    formats.schema(format)?.compare(&conn)?;
    let mut listing = Vec::new();
    fixture::write_rows(&conn, &mut listing)?;
    Ok((format, listing))
}

/// Names in the directory that start with the copy's name for `format`.
pub(super) fn copies(dir: &Path, format: i64) -> Result<Vec<OsString>> {
    let prefix = format!("t.db.format-{format}");
    let mut names = Vec::new();
    for entry in fs::read_dir(dir)? {
        let name = entry?.file_name();
        if name.as_encoded_bytes().starts_with(prefix.as_bytes()) {
            names.push(name);
        }
    }
    names.sort();
    Ok(names)
}

/// A complete, standalone copy of the catalog at `format`.
pub(super) fn check_copy(dir: &Path, format: i64, rows_then: &[u8]) -> Result<()> {
    let copy = dir.join(format!("t.db.format-{format}"));
    assert_eq!(fs::read(&copy)?.get(18..20), Some(&[1, 1][..]));
    assert_eq!(format_at(&copy)?, format);
    assert!(
        rows(&copy)? == rows_then,
        "incomplete copy of format {format}"
    );
    for suffix in ["-wal", "-shm", "-journal"] {
        assert!(
            !dir.join(format!("t.db.format-{format}{suffix}"))
                .try_exists()?
        );
    }
    Ok(())
}

/// Each name with its file number and length, its times, and its bytes.
type Kept = Vec<(OsString, [u64; 2], [i64; 4], Vec<u8>)>;

fn kept(dir: &Path, names: &[OsString]) -> Result<Kept> {
    names
        .iter()
        .map(|name| {
            let path = dir.join(name);
            let found = fs::symlink_metadata(&path)?;
            let identity = [found.ino(), found.len()];
            let times = [
                found.mtime(),
                found.mtime_nsec(),
                found.ctime(),
                found.ctime_nsec(),
            ];
            Ok((name.clone(), identity, times, fs::read(path)?))
        })
        .collect()
}

struct Stop {
    point: String,
    /// The format the catalog holds once the stopped transaction is gone.
    committed: i64,
    /// Whether the copy was published before the stop.
    copied: bool,
    /// Whether a transaction of the step was on disk, uncommitted.
    open: bool,
    /// What the last transaction to reach the disk wrote.
    marker: &'static [u8],
}

fn stops(formats: &str) -> Vec<Stop> {
    let stop = |point: &str, committed, copied, open, marker| Stop {
        point: point.to_owned(),
        committed,
        copied,
        open,
        marker,
    };
    let stamped = format!("stamped-{CATALOG_FORMAT}");
    let commit = format!("commit-{CATALOG_FORMAT}");
    let behind = CATALOG_FORMAT - 1;
    if formats == "step" {
        vec![
            stop("more", behind, false, false, b""),
            stop("copy", behind, true, false, b""),
            stop("spill", behind, true, true, b":applied"),
            stop(&stamped, behind, true, true, b":applied"),
            stop(&commit, CATALOG_FORMAT, true, false, b":applied"),
        ]
    } else {
        vec![
            stop(&format!("commit-{behind}"), behind, true, false, b":once"),
            stop("spill", behind, true, true, b":applied"),
            stop(&stamped, behind, true, true, b":applied"),
            stop(&commit, CATALOG_FORMAT, true, false, b":applied"),
        ]
    }
}

#[tokio::test]
async fn migration_restarts_after_every_wal_stop_of_one_step() -> Result<()> {
    restart_after_stops("wal", "step").await
}

#[tokio::test]
async fn migration_restarts_after_every_delete_stop_of_one_step() -> Result<()> {
    restart_after_stops("delete", "step").await
}

#[tokio::test]
async fn migration_restarts_after_wal_stops_between_two_steps() -> Result<()> {
    restart_after_stops("wal", "chain").await
}

#[tokio::test]
async fn migration_restarts_after_delete_stops_between_two_steps() -> Result<()> {
    restart_after_stops("delete", "chain").await
}

async fn restart_after_stops(mode: &str, name: &str) -> Result<()> {
    let formats = named(name)?;
    let oracle = Oracle::new(mode, formats)?;
    let applied = if name == "chain" {
        b"1:once:applied\"".as_slice()
    } else {
        b"1:applied\""
    };
    assert!(contains(&oracle.expected, applied));
    for stop in stops(name) {
        let point = stop.point.as_str();
        let home = temp_config()?;
        let dir = home.path();
        prepare(dir, mode, formats)?;
        let path = dir.join("t.db");
        let seeded = fs::read(&path)?;
        interrupt_test(STOPPED, dir, mode, point, Some(name)).await?;

        let journal = dir.join("t.db-journal");
        let main = fs::read(&path)?;
        if stop.open && mode == "delete" {
            // A hot journal: the spilled pages are in the catalog itself.
            assert!(journal.metadata()?.len() > 0, "{point}");
            assert!(contains(&main, stop.marker), "{point}");
        } else {
            assert!(!journal.try_exists()?, "{point}: journal left");
        }
        if stop.committed == formats.oldest && !stop.open {
            assert!(main == seeded, "{point}: catalog changed");
        } else if mode == "wal" {
            let log = fs::read(dir.join("t.db-wal"))?;
            assert!(contains(&log, stop.marker), "{point}");
        } else {
            assert!(contains(&main, stop.marker), "{point}");
        }
        let (format, listing) = played_back(dir, formats)?;
        assert_eq!(format, stop.committed, "{point}");
        assert!(
            listing == oracle.rows_at(stop.committed)?,
            "{point}: rows differ from format {}",
            stop.committed
        );

        let copy = dir.join(format!("t.db.format-{}", formats.oldest));
        let found = copies(dir, formats.oldest)?;
        let (held, remnants) = if stop.copied {
            assert_eq!(found, [copy.file_name().context("Copy has no name")?]);
            check_copy(dir, formats.oldest, oracle.rows_at(formats.oldest)?)?;
            let held = fs::File::open(&copy)?;
            let saved = fs::read(&copy)?;
            (Some((held.metadata()?.ino(), held, saved)), Vec::new())
        } else {
            // A private remnant may remain, never a final copy.
            assert!(!copy.try_exists()?, "{point}: partial copy published");
            let tmp = format!("t.db.format-{}-tmp-", formats.oldest);
            assert!(!found.is_empty(), "{point}: no copy under way");
            assert!(
                found
                    .iter()
                    .all(|name| name.as_encoded_bytes().starts_with(tmp.as_bytes())),
                "{point}: {found:?}"
            );
            (None, kept(dir, &found)?)
        };

        let _formats = test_formats(formats);
        entered();
        let actual = writer(dir)?;
        assert!(actual == oracle.expected, "{point}: restarted rows differ");
        // Only the steps after the last commit, never one already committed.
        assert_eq!(
            entered(),
            (stop.committed + 1..=formats.current).collect::<Vec<_>>(),
            "{point}: steps entered by the restart"
        );
        if let Some((inode, held, saved)) = held {
            assert_eq!(
                fs::symlink_metadata(&copy)?.ino(),
                inode,
                "{point}: copy replaced"
            );
            assert_ne!(held.metadata()?.nlink(), 0);
            assert!(fs::read(&copy)? == saved, "{point}: saved copy changed");
        }
        check_copy(dir, formats.oldest, oracle.rows_at(formats.oldest)?)?;
        let mut left = copies(dir, formats.oldest)?;
        left.retain(|name| Some(name.as_os_str()) != copy.file_name());
        // The restart neither changed nor removed what the stopped copy left.
        assert!(kept(dir, &left)? == remnants, "{point}: remnants changed");
        // A restart from a committed intermediate format keeps a copy of it too.
        for format in formats.oldest + 1..formats.current {
            let intermediate = dir.join(format!("t.db.format-{format}"));
            if format == stop.committed {
                check_copy(dir, format, oracle.rows_at(format)?)?;
            } else {
                assert!(!intermediate.try_exists()?, "{point}");
            }
        }
    }
    Ok(())
}

/// A copy already in place with the catalog's identity and format, but other
/// rows: the migration keeps it as it is and never migrates from it.
#[test]
fn migration_reuses_a_copy_but_never_migrates_from_it() -> Result<()> {
    for mode in ["wal", "delete"] {
        let oracle = Oracle::new(mode, STEP)?;
        let home = temp_config()?;
        let dir = home.path();
        prepare(dir, mode, STEP)?;
        let copy = dir.join(format!("t.db.format-{}", STEP.oldest));
        fs::copy(dir.join("t.db"), &copy)?;
        {
            let decoy = Connection::open(&copy)?;
            let journal: String =
                decoy.query_row("PRAGMA journal_mode = DELETE", [], |row| row.get(0))?;
            ensure!(journal == "delete", "Decoy copy in {journal} mode");
            decoy.execute(
                "INSERT INTO Config VALUES ('decoy', 'only in the copy')",
                [],
            )?;
            decoy.close().map_err(|(_, err)| err)?;
        }
        fs::set_permissions(&copy, std::os::unix::fs::PermissionsExt::from_mode(0o600))?;
        let names = [copy.file_name().context("Copy has no name")?.to_owned()];
        let before = kept(dir, &names)?;
        assert!(contains(&rows(&copy)?, b"decoy"));

        let _formats = test_formats(STEP);
        entered();
        assert!(
            writer(dir)? == oracle.expected,
            "{mode}: rows of the copy used"
        );
        assert_eq!(entered(), [STEP.current], "{mode}");
        assert_eq!(copies(dir, STEP.oldest)?, names);
        assert!(kept(dir, &names)? == before, "{mode}: copy changed");
    }
    Ok(())
}
