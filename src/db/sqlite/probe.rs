//! Check the rollback journal before a plain read-only catalog probe.

use crate::utils::format::escaped_path;
use anyhow::{Context, Result};
use rusqlite::{Connection, ffi};
use rustix::{
    fd::AsFd,
    fs::{self, AtFlags, FileType, Mode, OFlags},
    io::Errno,
};
use std::path::Path;

pub(super) fn open(path: &Path) -> Result<Connection> {
    // A reader can reach the main file through a link. Its journal is beside
    // the resolved file, not necessarily beside the link.
    let resolved = path.canonicalize()?;
    open_at(fs::CWD, &resolved, &resolved)
}

pub(super) fn open_at(directory: impl AsFd, entry: &Path, path: &Path) -> Result<Connection> {
    let conn = checked_open(directory, entry, path)?;
    if let Some((JournalMode::Wal, format)) = header_format(&conn) {
        format.require_current()?;
    }
    Ok(conn)
}

/// Refuse a recognizable incompatible catalog before touching the writer locks.
/// A hot rollback journal can hide the committed format. Leave that case to
/// the private rollback trial under the existing admission locks.
pub(crate) fn refuse_unsupported_if_known(path: &Path) -> Result<()> {
    let classification = (|| {
        let path = path.canonicalize().ok()?;
        if !std::fs::metadata(&path).ok()?.is_file() {
            return None;
        }
        let conn = checked_open(fs::CWD, &path, &path).ok()?;
        match header_format(&conn)? {
            (JournalMode::Wal, format) => Some(format),
            (
                JournalMode::Delete,
                super::CatalogFormat::TooOld(_) | super::CatalogFormat::Newer(_),
            ) => super::classify(&conn).ok(),
            _ => None,
        }
    })();
    classification.map_or(Ok(()), super::CatalogFormat::require_current)
}

fn checked_open(directory: impl AsFd, entry: &Path, path: &Path) -> Result<Connection> {
    check_journal(directory, entry, path)?;
    Ok(Connection::open_with_flags(path, super::READ_ONLY)?)
}

fn check_journal(directory: impl AsFd, entry: &Path, path: &Path) -> Result<()> {
    let mut journal = entry.as_os_str().to_owned();
    journal.push("-journal");
    let inspect = || {
        format!(
            "Cannot probe {}. Leave the catalog and its sidecars together",
            escaped_path(path)
        )
    };
    match fs::statat(&directory, &journal, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(stat) => {
            let kind = FileType::from_raw_mode(stat.st_mode);
            anyhow::ensure!(
                kind == FileType::RegularFile,
                "{}: rollback journal is not a regular file ({kind:?})",
                inspect()
            );
            if rustix::process::geteuid().is_root() {
                // The Unix VFS applies the main file's UID and GID even to
                // a read-only journal. The chown can also clear set-ID bits.
                let main = fs::statat(&directory, entry, AtFlags::SYMLINK_NOFOLLOW)
                    .with_context(inspect)?;
                let mode = stat.st_mode & 0o7777;
                anyhow::ensure!(
                    stat.st_uid == main.st_uid && stat.st_gid == main.st_gid && mode & 0o6000 == 0,
                    "{}: journal uid {} gid {} mode {mode:04o}; need catalog uid {} gid {} and no set-ID bits",
                    inspect(),
                    stat.st_uid,
                    stat.st_gid,
                    main.st_uid,
                    main.st_gid
                );
            }
        }
        Err(Errno::NOENT) => (),
        // A name longer than the directory allows cannot be a journal there.
        // Any other cause of the same error is still the caller's to see.
        Err(err) if impossible_journal(err, &directory, Path::new(&journal)) => {}
        Err(err) => return Err(err).with_context(inspect),
    }
    Ok(())
}

// SQLite can change shared memory even on a read-only WAL connection.
// Check the main header before the pager runs. The catalog format is set
// at creation and backup never changes it in place. A rollback-mode file
// still needs the pager because its main header may be uncommitted.
enum JournalMode {
    Wal,
    Delete,
}

fn header_format(conn: &Connection) -> Option<(JournalMode, super::CatalogFormat)> {
    const HEADER_LEN: i32 = 72;
    let mut file = std::ptr::null_mut::<ffi::sqlite3_file>();
    // SAFETY: this opcode writes one sqlite3_file pointer into the supplied
    // slot. The file stays owned by this exclusively used connection.
    let result = unsafe {
        ffi::sqlite3_file_control(
            conn.handle(),
            c"main".as_ptr(),
            ffi::SQLITE_FCNTL_FILE_POINTER,
            (&raw mut file).cast(),
        )
    };
    if result != ffi::SQLITE_OK {
        return None;
    }
    let file = std::ptr::NonNull::new(file)?;
    // Read through the VFS handle. Closing our own descriptor for this inode
    // could release POSIX locks that another SQLite connection still holds.
    // SAFETY: the connection keeps the file and methods alive, and xRead
    // has a writable buffer covering every requested byte.
    let mut header = [0_u8; HEADER_LEN as usize];
    let read = unsafe {
        let methods = file.as_ref().pMethods.as_ref()?;
        methods.xRead?(file.as_ptr(), header.as_mut_ptr().cast(), HEADER_LEN, 0)
    };
    if read != ffi::SQLITE_OK {
        return None;
    }
    let version = i64::from(i32::from_be_bytes(header.get(60..64)?.try_into().ok()?));
    let mark = i64::from(i32::from_be_bytes(header.get(68..72)?.try_into().ok()?));
    if !header.starts_with(b"SQLite format 3\0") {
        return None;
    }
    let mode = match header.get(18..20)? {
        [2, 2] => JournalMode::Wal,
        [1, 1] => JournalMode::Delete,
        _ => return None,
    };
    let format = if mark == super::APPLICATION_ID {
        super::CatalogFormat::marked(version)
    } else {
        super::CatalogFormat::Foreign
    };
    Some((mode, format))
}

pub(super) fn impossible_journal(err: Errno, directory: impl AsFd, journal: &Path) -> bool {
    err == Errno::NAMETOOLONG && matches!(exceeds_name_limit(directory, journal), Ok(true))
}

// Indeterminate limits (including -1 without errno) prove nothing.
fn exceeds_name_limit(directory: impl AsFd, journal: &Path) -> Result<bool> {
    use std::os::fd::AsRawFd as _;
    let name = journal.file_name().context("Journal has no name")?;
    let parent = journal
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty());
    let held = parent
        .map(|parent| {
            fs::openat(
                &directory,
                parent,
                crate::engine::walk::search_only() | OFlags::DIRECTORY | OFlags::CLOEXEC,
                Mode::empty(),
            )
        })
        .transpose()?;
    let fd = held.as_ref().map_or_else(|| directory.as_fd(), AsFd::as_fd);
    // SAFETY: fd stays open through this query, which takes no pointers.
    let limit = unsafe { libc::fpathconf(fd.as_raw_fd(), libc::_PC_NAME_MAX) };
    Ok(usize::try_from(limit).is_ok_and(|limit| name.len() > limit))
}

#[cfg(test)]
mod tests {
    use super::*;

    const LONGEST: usize = 248;

    fn catalog(directory: &Path, length: usize) -> Result<std::path::PathBuf> {
        let path = directory.join(format!("{}.db", "c".repeat(length - ".db".len())));
        let short = directory.join("short.db");
        let conn = Connection::open(&short)?;
        conn.execute_batch("CREATE TABLE t(x INTEGER); INSERT INTO t VALUES (7);")?;
        conn.close().map_err(|(_, e)| e)?;
        std::fs::rename(short, &path)?;
        Ok(path)
    }

    fn value(conn: &Connection) -> Result<i64> {
        Ok(conn.query_row("SELECT x FROM t", [], |row| row.get(0))?)
    }

    #[test]
    fn journal_name_over_the_limit_is_no_journal() -> Result<()> {
        let home = crate::engine::testing::temp_config()?;
        let path = catalog(home.path(), LONGEST)?;
        let name = path.file_name().context("name")?;
        assert_eq!(name.len(), LONGEST);
        assert_eq!(value(&open(&path)?)?, 7);

        let directory = fs::open(
            home.path(),
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )?;
        assert_eq!(value(&open_at(&directory, Path::new(name), &path)?)?, 7);
        Ok(())
    }

    #[test]
    fn immutable_reader_with_impossible_journal_name() -> Result<()> {
        use crate::{db::sqlite, engine::testing};
        let home = testing::temp_config()?;
        let short = home.path().join("short.db");
        sqlite::create_metadata_schema(&short)?;
        let conn = Connection::open(&short)?;
        let mode: String = conn.query_row("PRAGMA journal_mode=WAL", [], |row| row.get(0))?;
        assert_eq!(mode, "wal");
        conn.close().map_err(|(_, err)| err)?;
        let path = home.path().join("c".repeat(LONGEST));
        std::fs::rename(short, &path)?;
        let _guard = testing::Unwritable::new(home.path())?;
        if sqlite::directory_unwritable(&path) {
            let (reading, format) = sqlite::read_probe(&path, open, sqlite::format_number)?;
            assert_eq!(
                (reading, format),
                (sqlite::Reading::Unchanging, sqlite::CATALOG_FORMAT)
            );
        } else {
            // Root can write through mode 0555. Exercise the same fallback directly.
            assert!(rustix::process::geteuid().is_root());
            let (_, conn) =
                sqlite::unchanging_connection(&path, anyhow::anyhow!("plain probe refused"))?;
            assert_eq!(sqlite::format_number(&conn)?, sqlite::CATALOG_FORMAT);
        }
        Ok(())
    }

    #[test]
    fn other_journal_errors_are_kept() -> Result<()> {
        let home = crate::engine::testing::temp_config()?;
        let path = catalog(home.path(), LONGEST - "-journal".len())?;
        let mut journal = path.as_os_str().to_owned();
        journal.push("-journal");
        std::fs::create_dir(journal)?;
        let err = open(&path)
            .err()
            .context("opened with a directory journal")?;
        assert!(format!("{err:#}").contains("not a regular file"), "{err:#}");
        Ok(())
    }
}
