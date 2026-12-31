//! Full pack reads, including hints from a verifier without the writer lock.

use super::{SqliteCatalog, backup_id_in, catalog_file, check_catalog_format};
use crate::{storage::PackHash, utils::format::escaped_path};
use anyhow::{Context as _, Result, ensure};
use rusqlite::{Connection, OpenFlags, TransactionBehavior, params};
use std::{
    collections::BinaryHeap,
    fs::{File, OpenOptions},
    io::{self, Read as _, Seek as _, SeekFrom, Write as _},
    os::unix::fs::{MetadataExt as _, OpenOptionsExt as _},
    path::{Path, PathBuf},
};

pub(super) const SCHEMA: &str = "
CREATE TABLE PackReads (
    dest_id INTEGER NOT NULL REFERENCES Destinations(dest_id) ON DELETE CASCADE,
    pack_id INTEGER NOT NULL REFERENCES Packs(pack_id) ON DELETE CASCADE,
    read_at INTEGER NOT NULL,
    PRIMARY KEY (dest_id, pack_id)
) STRICT, WITHOUT ROWID;
CREATE INDEX idx_packreads_pack ON PackReads(pack_id);
";

const MAX_BYTES: usize = 1024 * 1024;
const MAX_LINE: usize = 128;
const HEADER_LEN: usize = "backup pack reads 1 ".len() + 64 + 1;
const HEADER_STAGE: &str = ".backup-reads-header-";
pub(crate) const QUARANTINE_PREFIX: &str = ".backup-reads-unrecognized-";

pub(crate) fn journal_path(path: &Path) -> PathBuf {
    path.with_extension("reads")
}

#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
pub(crate) struct Reading {
    pub destination: [u8; 16],
    pub pack: PackHash,
    pub at: i64,
}

// Each journal line fits in MAX_LINE bytes. Keep enough candidates to fit
// even when all timestamps use their full signed-decimal width.
const MAX_PENDING: usize = MAX_BYTES / MAX_LINE;

/// Keep one journal's worth of the oldest known read dates across all
/// destinations. A later check after import gives the remaining packs priority.
#[derive(Default)]
pub(crate) struct PendingReads {
    rows: BinaryHeap<(Option<i64>, Reading)>,
    skipped: usize,
}

impl PendingReads {
    pub(crate) fn remember(&mut self, catalog: &SqliteCatalog, dest: i64, rows: &[Reading]) {
        if rows.is_empty() {
            return;
        }
        if let Err(error) = self.select(catalog, dest, rows) {
            tracing::warn!(%error, "Could not look up previous pack reads");
        }
    }

    fn select(&mut self, catalog: &SqliteCatalog, dest: i64, rows: &[Reading]) -> Result<()> {
        self.skipped += rows.len();
        let conn = catalog.pool.get()?;
        let mut previous = conn.prepare_cached(
            "SELECT (SELECT read_at FROM PackReads
             WHERE dest_id = ?1 AND pack_id = (SELECT pack_id FROM Packs WHERE hash = ?2)
               AND read_at <= ?3)",
        )?;
        let now = jiff::Timestamp::now().as_second();
        for &row in rows {
            let at = previous.query_row(params![dest, row.pack.as_bytes(), now], |r| r.get(0))?;
            let candidate = (at, row);
            if self.rows.len() < MAX_PENDING {
                self.rows.push(candidate);
                self.skipped -= 1;
            } else if let Some(mut newest) = self.rows.peek_mut()
                && candidate < *newest
            {
                *newest = candidate;
            }
        }
        Ok(())
    }

    pub(crate) fn append(self, catalog: &SqliteCatalog) -> usize {
        // If another check has already used some space, give the available
        // space to the oldest dates first.
        let rows = self
            .rows
            .into_sorted_vec()
            .into_iter()
            .map(|(_, row)| row)
            .collect::<Vec<_>>();
        self.skipped
            + match catalog.append_pack_reads(&rows) {
                Ok(skipped) => skipped,
                Err(error) => {
                    tracing::warn!(%error, "Could not confirm pack read journal append");
                    rows.len()
                }
            }
    }
}

#[derive(Default)]
struct Ingested {
    invalid: usize,
    gone: usize,
}

fn open(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
}

fn lock(file: &File, path: &Path) -> Result<()> {
    check_file(file, path)?;
    file.lock()?;
    check_file(file, path)?;
    let locked = file.metadata()?;
    let named = std::fs::symlink_metadata(path)?;
    ensure!(
        (locked.dev(), locked.ino()) == (named.dev(), named.ino()),
        "Pack read journal changed while waiting for its lock"
    );
    Ok(())
}

/// The first line names the backup ID the journal belongs to.
fn header(backup: &[u8]) -> String {
    format!("backup pack reads 1 {}\n", hex::encode(backup))
}

fn write_header(file: &mut File, bytes: &[u8]) -> io::Result<()> {
    #[cfg(test)]
    if INTERRUPT_HEADER.replace(false) {
        file.write_all(b"backup pack")?;
        return Err(io::Error::from_raw_os_error(libc::ENOSPC));
    }
    file.write_all(bytes)
}

#[cfg(test)]
thread_local! {
    static INTERRUPT_HEADER: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

fn recognized_header(file: &mut File, expected: &str) -> io::Result<bool> {
    let mut bytes = [0; HEADER_LEN];
    match file.read_exact(&mut bytes) {
        Ok(()) => Ok(bytes == expected.as_bytes()),
        Err(err) if err.kind() == io::ErrorKind::UnexpectedEof => Ok(false),
        Err(err) => Err(err),
    }
}

fn parent(path: &Path) -> &Path {
    path.parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
}

fn check_file(file: &File, path: &Path) -> Result<()> {
    let meta = file.metadata()?;
    ensure!(
        meta.is_file() && meta.uid() == rustix::process::geteuid().as_raw(),
        "Pack read journal must be a regular file owned by the current user"
    );
    if meta.nlink() == 1 {
        return Ok(());
    }
    // A no-replacement install on filesystems without the rename operation
    // links the completed private file before unlinking its temporary name.
    // Accept an interrupted install only if that name accounts for the link.
    let private = meta.mode().trailing_zeros() >= 6; // No group or other permissions.
    if meta.nlink() == 2 && private {
        for entry in std::fs::read_dir(parent(path))? {
            let entry = entry?;
            if entry
                .file_name()
                .as_encoded_bytes()
                .starts_with(HEADER_STAGE.as_bytes())
                && entry.metadata().is_ok_and(|value| {
                    value.is_file() && value.dev() == meta.dev() && value.ino() == meta.ino()
                })
            {
                return Ok(());
            }
        }
    }
    ensure!(
        file.metadata()?.nlink() == 1,
        "Pack read journal has an unexpected link count"
    );
    Ok(())
}

fn open_or_install(path: &Path, expected: &str) -> Result<File> {
    match open(path) {
        Ok(file) => return Ok(file),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    let mut stage = tempfile::Builder::new()
        .prefix(HEADER_STAGE)
        .tempfile_in(parent(path))?;
    write_header(stage.as_file_mut(), expected.as_bytes())?;
    stage.as_file().sync_all()?;
    match stage.persist_noclobber(path) {
        Ok(file) => Ok(file),
        Err(error) if error.error.kind() == io::ErrorKind::AlreadyExists => Ok(open(path)?),
        Err(error) => Err(error.error.into()),
    }
}

impl SqliteCatalog {
    fn append_pack_reads(&self, rows: &[Reading]) -> Result<usize> {
        if rows.is_empty() {
            return Ok(0);
        }
        let expected = header(backup_id_in(&*self.pool.get()?)?.as_bytes());
        let path = journal_path(self.db_path());
        let mut file = open_or_install(&path, &expected)?;
        lock(&file, &path)?;
        file.rewind()?;
        ensure!(
            recognized_header(&mut file, &expected)?,
            "Unrecognized pack read journal {}. The next catalog writer moves it aside.",
            escaped_path(&path)
        );
        let mut end = file.seek(SeekFrom::End(0))?;
        if end != 0 && end < MAX_BYTES as u64 - 1 {
            file.seek(SeekFrom::End(-1))?;
            let mut last = [0; 1];
            file.read_exact(&mut last)?;
            if last != *b"\n" {
                // An interrupted record can end in a valid timestamp prefix.
                file.write_all(b"!\n")?;
                end += 2;
            }
        }
        for (written, row) in rows.iter().enumerate() {
            let line = format!(
                "1 {} {} {}\n",
                hex::encode(row.destination),
                row.pack,
                row.at
            );
            if end + line.len() as u64 > MAX_BYTES as u64 {
                return Ok(rows.len() - written);
            }
            file.write_all(line.as_bytes())?;
            end += line.len() as u64;
        }
        Ok(0)
    }

    /// The caller holds the writer lock. A failed update costs only the date.
    pub(crate) fn record_pack_reads(&self, rows: &[Reading], confirm: bool) -> Result<()> {
        if rows.is_empty() {
            return Ok(());
        }
        let mut conn = self.pool.get()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        insert(
            &tx,
            rows.iter().copied(),
            jiff::Timestamp::now().as_second(),
        )?;
        if confirm
            && tx.query_one("SELECT EXISTS (SELECT 1 FROM LostChunks)", [], |row| {
                row.get(0)
            })?
        {
            confirm_lost_chunks(&tx, rows)?;
        }
        tx.commit()?;
        Ok(())
    }
}

fn confirm_lost_chunks(conn: &Connection, rows: &[Reading]) -> Result<()> {
    use rusqlite::OptionalExtension as _;
    let mut count = conn.prepare_cached(
        "UPDATE PackCopies SET state = 'verified', verified_at = ?3
         WHERE dest_id = (SELECT dest_id FROM Destinations WHERE ident = ?1)
           AND pack_id = (SELECT pack_id FROM Packs WHERE hash = ?2)
           AND state IN ('uploaded', 'verified') AND EXISTS (
               SELECT 1 FROM PackEntries AS pe CROSS JOIN Encodings AS e USING (enc_id)
               CROSS JOIN LostChunks USING (chunk_id) WHERE pe.pack_id = PackCopies.pack_id
           ) RETURNING pack_id",
    )?;
    for row in rows {
        let pack = count
            .query_row(
                params![row.destination, row.pack.as_bytes(), row.at],
                |row| row.get(0),
            )
            .optional()?;
        if let Some(pack) = pack
            && super::contents::clear_confirmed_loss(conn, pack)?
        {
            super::note_copies_changed(conn)?;
        }
    }
    Ok(())
}

fn parse(line: &[u8], now: i64) -> Option<Reading> {
    if line.len() > MAX_LINE {
        return None;
    }
    let mut fields = std::str::from_utf8(line.strip_suffix(b"\n")?)
        .ok()?
        .split(' ');
    let mut destination = [0; 16];
    let mut hash = [0; 32];
    if fields.next()? != "1" {
        return None;
    }
    hex::decode_to_slice(fields.next()?, &mut destination).ok()?;
    hex::decode_to_slice(fields.next()?, &mut hash).ok()?;
    let at = fields.next()?.parse::<i64>().ok()?;
    if fields.next().is_some() || at > now {
        return None;
    }
    Some(Reading {
        destination,
        pack: PackHash::from_bytes(hash),
        at,
    })
}

fn insert(conn: &Connection, reads: impl Iterator<Item = Reading>, now: i64) -> Result<usize> {
    let mut update = conn.prepare_cached(
        "INSERT INTO PackReads (dest_id, pack_id, read_at)
         SELECT d.dest_id, p.pack_id, ?3 FROM Destinations AS d CROSS JOIN Packs AS p
         WHERE d.ident = ?1 AND p.hash = ?2
         ON CONFLICT (dest_id, pack_id) DO UPDATE SET read_at =
           CASE WHEN read_at > ?4 THEN excluded.read_at ELSE max(read_at, excluded.read_at) END",
    )?;
    let mut gone = 0;
    for row in reads.filter(|row| row.at <= now) {
        gone += usize::from(
            update.execute(params![row.destination, row.pack.as_bytes(), row.at, now])? == 0,
        );
    }
    Ok(gone)
}

/// Called under the writer lock, after the catalog has passed admission.
pub(crate) fn ingest(path: &Path) {
    match ingest_once(path, jiff::Timestamp::now().as_second()) {
        Ok(rows) if rows.invalid != 0 || rows.gone != 0 => {
            tracing::warn!(
                invalid = rows.invalid,
                gone = rows.gone,
                "Skipped pack read records"
            );
        }
        Err(error) => tracing::warn!(%error, "Could not import pack read records"),
        _ => (),
    }
}

fn ingest_once(path: &Path, now: i64) -> Result<Ingested> {
    let mut result = Ingested::default();
    let path = catalog_file(path)?;
    let journal = journal_path(&path);
    let mut file = match open(&journal) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(result),
        Err(error) => return Err(error.into()),
    };
    lock(&file, &journal)?;
    let mut conn = Connection::open_with_flags(&path, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
    check_catalog_format(&conn, &path)?;
    if !recognized_header(&mut file, &header(backup_id_in(&conn)?.as_bytes()))? {
        let saved = tempfile::Builder::new()
            .prefix(QUARANTINE_PREFIX)
            .tempdir_in(parent(&journal))?;
        let name = journal
            .file_name()
            .context("Missing pack read journal name")?;
        let preserved = saved.path().join(name);
        std::fs::rename(&journal, &preserved)
            .with_context(|| format!("Cannot move pack read journal {}", escaped_path(&journal)))?;
        let _ = saved.keep();
        tracing::warn!(path = %escaped_path(&preserved), "Unrecognized pack read journal moved aside");
        return Ok(result);
    }
    let mut data = Vec::new();
    std::io::Read::by_ref(&mut file)
        .take((MAX_BYTES - HEADER_LEN) as u64)
        .read_to_end(&mut data)?;
    if data.is_empty() {
        return Ok(result);
    }
    if file.metadata()?.len() > MAX_BYTES as u64 {
        result.invalid += 1;
    }
    let reads = data
        .split_inclusive(|&byte| byte == b'\n')
        .filter_map(|line| {
            let parsed = parse(line, now);
            result.invalid += usize::from(parsed.is_none());
            parsed
        });
    conn.execute_batch(
        "PRAGMA synchronous = FULL; PRAGMA fullfsync = ON; PRAGMA foreign_keys = ON;",
    )?;
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    result.gone = insert(&tx, reads, now)?;
    tx.commit()?;
    // A stop before this point leaves the old lines to be applied again.
    check_file(&file, &journal)?;
    file.set_len(HEADER_LEN as u64)?;
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn initialize(path: &Path) -> Result<SqliteCatalog> {
        let catalog = SqliteCatalog::initialize(path)?;
        super::super::packs::initialize_test_writer(&catalog)?;
        Ok(catalog)
    }

    #[test]
    fn interrupted_header_leaves_the_journal_available_for_retry() -> Result<()> {
        let temp = crate::engine::testing::temp_config()?;
        let path = temp.path().join("demo.db");
        let catalog = initialize(&path)?;
        let conn = catalog.pool.get()?;
        conn.execute_batch(
            "INSERT INTO Destinations (kind, target, ident) VALUES ('filesystem', '/disk', zeroblob(16));
             INSERT INTO Packs (hash, len, body_len) VALUES (zeroblob(32), 37, 37);",
        )?;
        let rows = [Reading {
            destination: [0; 16],
            pack: PackHash::from_bytes([0; 32]),
            at: 1,
        }];
        INTERRUPT_HEADER.set(true);
        assert!(catalog.append_pack_reads(&rows).is_err());
        assert!(!journal_path(&path).try_exists()?);
        assert_eq!(catalog.append_pack_reads(&rows)?, 0);
        ingest_once(&path, 1)?;
        assert_eq!(
            conn.query_one("SELECT read_at FROM PackReads", [], |r| r.get::<_, i64>(0))?,
            1
        );
        Ok(())
    }

    #[test]
    fn interrupted_link_install_keeps_the_completed_journal_usable() -> Result<()> {
        let temp = crate::engine::testing::temp_config()?;
        let path = temp.path().join("demo.db");
        let catalog = initialize(&path)?;
        let journal = journal_path(&path);
        let conn = catalog.pool.get()?;
        conn.execute_batch(
            "INSERT INTO Destinations (kind, target, ident) VALUES ('filesystem', '/disk', zeroblob(16));
             INSERT INTO Packs (hash, len, body_len) VALUES (zeroblob(32), 37, 37);",
        )?;
        let expected = header(catalog.backup_id()?.as_bytes());
        let mut stage = tempfile::Builder::new()
            .prefix(HEADER_STAGE)
            .tempfile_in(temp.path())?;
        stage.write_all(expected.as_bytes())?;
        // Emulate a stop after installing the name on a filesystem that uses
        // a hard link, before dropping the temporary name.
        std::fs::hard_link(stage.path(), &journal)?;
        let rows = [Reading {
            destination: [0; 16],
            pack: PackHash::from_bytes([0; 32]),
            at: 1,
        }];
        assert_eq!(catalog.append_pack_reads(&rows)?, 0);
        ingest_once(&path, 1)?;
        assert_eq!(std::fs::read(&journal)?, expected.as_bytes());
        assert_eq!(
            conn.query_one("SELECT read_at FROM PackReads", [], |r| r.get::<_, i64>(0))?,
            1
        );
        Ok(())
    }

    #[test]
    fn a_damaged_read_journal_is_preserved_and_the_next_check_can_queue_dates() -> Result<()> {
        let temp = crate::engine::testing::temp_config()?;
        let path = temp.path().join("demo.db");
        let catalog = initialize(&path)?;
        let reading = Reading {
            destination: [0; 16],
            pack: PackHash::from_bytes([0; 32]),
            at: 1,
        };
        let conn = catalog.pool.get()?;
        conn.execute_batch(
            "INSERT INTO Destinations (kind, target, ident) VALUES ('filesystem', '/disk', zeroblob(16));
             INSERT INTO Packs (hash, len, body_len) VALUES (zeroblob(32), 37, 37);",
        )?;
        catalog.append_pack_reads(&[reading])?;
        let journal = journal_path(&path);
        let mut damaged = std::fs::read(&journal)?;
        *damaged.first_mut().context("Missing journal header")? = b'x';
        std::fs::write(&journal, &damaged)?;
        assert!(catalog.append_pack_reads(&[reading]).is_err());
        ingest_once(&path, 1)?;
        assert!(!journal.exists());
        let kept = std::fs::read_dir(temp.path())?
            .filter_map(Result::ok)
            .find(|entry| {
                entry
                    .file_name()
                    .as_encoded_bytes()
                    .starts_with(QUARANTINE_PREFIX.as_bytes())
            })
            .context("Missing preserved read journal")?;
        assert_eq!(std::fs::read(kept.path().join("demo.reads"))?, damaged);
        assert_eq!(
            conn.query_one("SELECT count(*) FROM PackReads", [], |r| r.get::<_, i64>(0))?,
            0
        );
        assert_eq!(catalog.append_pack_reads(&[reading])?, 0);
        ingest_once(&path, 1)?;
        assert_eq!(
            conn.query_one("SELECT read_at FROM PackReads", [], |r| r.get::<_, i64>(0))?,
            1
        );
        Ok(())
    }

    #[test]
    fn overflow_reports_omissions_and_later_checks_reach_both_destinations() -> Result<()> {
        let temp = crate::engine::testing::temp_config()?;
        let path = temp.path().join("demo.db");
        let catalog = initialize(&path)?;
        let conn = catalog.pool.get()?;
        conn.execute(
            "INSERT INTO Destinations(kind, target, ident)
             VALUES ('filesystem', '/first', ?1), ('filesystem', '/second', ?2)",
            params![[1_u8; 16], [2_u8; 16]],
        )?;
        let capacity = i64::try_from(MAX_PENDING)?;
        conn.execute(
            "WITH RECURSIVE ids(n) AS (VALUES(1) UNION ALL SELECT n + 1 FROM ids WHERE n < ?1)
             INSERT INTO Packs(hash, len, body_len)
             SELECT CAST(printf('%032d', n) AS BLOB), 37, 37 FROM ids",
            [capacity + 1],
        )?;
        let first = conn
            .prepare("SELECT hash FROM Packs ORDER BY pack_id")?
            .query_map([], |r| r.get::<_, [u8; 32]>(0))?
            .map(|hash| {
                hash.map(|hash| Reading {
                    destination: [1; 16],
                    pack: PackHash::from_bytes(hash),
                    at: 1,
                })
            })
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let last = [Reading {
            destination: [2; 16],
            ..*first.last().context("Missing pack readings")?
        }];
        let run = || {
            let mut pending = PendingReads::default();
            for batch in first.chunks(128) {
                pending.remember(&catalog, 1, batch);
            }
            pending.remember(&catalog, 2, &last);
            pending.append(&catalog)
        };
        assert_eq!(run(), 2);
        assert!(std::fs::metadata(path.with_extension("reads"))?.len() <= MAX_BYTES as u64);
        ingest_once(&path, 1)?;
        let counts = || {
            conn.query_one(
                "SELECT count(*) FILTER (WHERE dest_id = 1), count(*) FILTER (WHERE dest_id = 2)
             FROM PackReads",
                [],
                |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?)),
            )
        };
        assert_eq!(counts()?, (capacity, 0));

        assert_eq!(run(), 2);
        ingest_once(&path, 1)?;
        assert_eq!(counts()?, (capacity + 1, 1));

        // A check can also find that another one has already filled the journal.
        OpenOptions::new()
            .write(true)
            .open(journal_path(&path))?
            .set_len(MAX_BYTES as u64)?;
        assert_eq!(catalog.append_pack_reads(&last)?, 1);
        Ok(())
    }

    #[test]
    fn a_hard_link_is_neither_ingested_nor_appended() -> Result<()> {
        let temp = crate::engine::testing::temp_config()?;
        let path = temp.path().join("demo.db");
        let catalog = initialize(&path)?;
        let sentinel = temp.path().join("sentinel");
        let bytes = header(catalog.backup_id()?.as_bytes());
        let mut other = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&sentinel)?;
        other.write_all(bytes.as_bytes())?;
        std::fs::hard_link(&sentinel, path.with_extension("reads"))?;
        assert!(ingest_once(&path, 1).is_err());
        assert!(
            catalog
                .append_pack_reads(&[Reading {
                    destination: [0; 16],
                    pack: PackHash::from_bytes([0; 32]),
                    at: 1,
                }])
                .is_err()
        );
        assert_eq!(std::fs::read(sentinel)?, bytes.as_bytes());
        Ok(())
    }

    #[test]
    fn an_append_cannot_turn_a_partial_timestamp_into_a_read() -> Result<()> {
        let temp = crate::engine::testing::temp_config()?;
        let path = temp.path().join("demo.db");
        let catalog = initialize(&path)?;
        let conn = catalog.pool.get()?;
        conn.execute(
            "INSERT INTO Destinations(kind, target, ident) VALUES ('filesystem', '/disk', ?1)",
            [[3; 16]],
        )?;
        for hash in [[4; 32], [5; 32]] {
            conn.execute(
                "INSERT INTO Packs (hash, len, body_len) VALUES (?1, 37, 37)",
                [hash],
            )?;
        }
        let broken = PackHash::from_bytes([4; 32]);
        std::fs::write(
            path.with_extension("reads"),
            format!(
                "{}1 {} {broken} 176",
                header(catalog.backup_id()?.as_bytes()),
                hex::encode([3; 16])
            ),
        )?;
        catalog.append_pack_reads(&[Reading {
            destination: [3; 16],
            pack: PackHash::from_bytes([5; 32]),
            at: 1_765_000_000,
        }])?;
        let counts = ingest_once(&path, 1_765_000_001)?;
        assert_eq!((counts.invalid, counts.gone), (1, 0));
        let reads: (i64, i64) = conn.query_one(
            "SELECT count(*), min(read_at) FROM PackReads WHERE pack_id = 2",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
        assert_eq!(reads, (1, 1_765_000_000));
        assert_eq!(
            conn.query_one("SELECT count(*) FROM PackReads", [], |r| r.get::<_, i64>(0))?,
            1
        );
        Ok(())
    }

    #[test]
    fn a_valid_read_replaces_a_timestamp_left_by_a_fast_clock() -> Result<()> {
        let temp = crate::engine::testing::temp_config()?;
        let catalog = SqliteCatalog::initialize(&temp.path().join("demo.db"))?;
        let conn = catalog.pool.get()?;
        conn.execute_batch(
            "INSERT INTO Destinations (kind, target, ident) VALUES ('filesystem', '/disk', zeroblob(16));
             INSERT INTO Packs (hash, len, body_len) VALUES (zeroblob(32), 37, 37);
             INSERT INTO PackCopies VALUES (1, 1, 'uploaded', 1, NULL, NULL, NULL);",
        )?;
        let future = Reading {
            destination: [0; 16],
            pack: PackHash::from_bytes([0; 32]),
            at: i64::MAX,
        };
        let valid = Reading { at: 100, ..future };
        insert(&conn, [future].into_iter(), future.at)?;
        let mut pending = PendingReads::default();
        pending.select(&catalog, 1, &[valid])?;
        assert!(matches!(pending.rows.peek(), Some((None, _))));
        let read_at = || -> Result<Option<i64>> {
            Ok(catalog
                .status_at(100)?
                .destinations
                .first()
                .and_then(|dest| dest.oldest_full_read))
        };
        assert_eq!(read_at()?, None);
        insert(
            &conn,
            [valid, Reading { at: 99, ..valid }, future].into_iter(),
            100,
        )?;
        assert_eq!(read_at()?, Some(100));
        Ok(())
    }

    #[test]
    fn the_read_journal_commits_once_even_when_lines_are_replayed() -> Result<()> {
        let temp = crate::engine::testing::temp_config()?;
        let path = temp.path().join("demo.db");
        let catalog = initialize(&path)?;
        let conn = catalog.pool.get()?;
        conn.execute(
            "INSERT INTO Destinations(kind, target, ident) VALUES ('filesystem', '/disk', ?1)",
            [[3; 16]],
        )?;
        conn.execute(
            "INSERT INTO Packs (hash, len, body_len) VALUES (?1, 37, 37)",
            [[4; 32]],
        )?;
        conn.execute(
            "INSERT INTO PackCopies VALUES (1, 1, 'uploaded', 1, NULL, NULL, NULL)",
            [],
        )?;
        let now = jiff::Timestamp::now().as_second();
        let good = Reading {
            destination: [3; 16],
            pack: PackHash::from_bytes([4; 32]),
            at: now - 4,
        };
        let old = Reading {
            at: now - 6,
            ..good
        };
        let future = Reading {
            at: now + 60,
            ..good
        };
        let gone = Reading {
            pack: PackHash::from_bytes([5; 32]),
            ..good
        };
        let reader = SqliteCatalog::open_to_read(&path)?;
        reader.append_pack_reads(&[good, old, future, gone])?;
        drop(reader);
        let journal = path.with_extension("reads");
        {
            let mut file = OpenOptions::new().append(true).open(&journal)?;
            file.write_all(b"x unknown\n")?;
            file.write_all(&[b'x'; MAX_LINE])?;
            file.write_all(b"\n")?;
        }
        let original = std::fs::read(&journal)?;
        let counts = ingest_once(&path, now)?;
        assert_eq!((counts.invalid, counts.gone), (3, 1));
        assert_eq!(
            std::fs::read(&journal)?,
            header(catalog.backup_id()?.as_bytes()).as_bytes()
        );
        let latest = || {
            conn.query_one("SELECT read_at FROM PackReads", [], |row| {
                row.get::<_, i64>(0)
            })
        };
        assert_eq!(latest()?, good.at);

        // The catalog commit may survive a crash that leaves the file intact.
        std::fs::write(&journal, original)?;
        ingest_once(&path, now)?;
        assert_eq!(latest()?, good.at);
        let status = catalog.status_at(now)?;
        assert_eq!(
            status
                .destinations
                .first()
                .and_then(|site| site.oldest_full_read),
            Some(good.at)
        );
        assert_eq!(
            status
                .destinations
                .first()
                .map(|site| site.packs_never_read),
            Some(0)
        );
        Ok(())
    }
}
