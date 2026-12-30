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

pub(super) fn open_identity(path: &Path) -> Result<Connection> {
    let resolved = path.canonicalize()?;
    let conn = checked_open(fs::CWD, &resolved, &resolved)?;
    if release05_mode(&conn) == Some(Release05Mode::Wal) {
        let mut wal = resolved.as_os_str().to_owned();
        wal.push("-wal");
        let no_pending_wal = match std::fs::symlink_metadata(wal) {
            Ok(stat) => stat.is_file() && stat.len() == 0,
            Err(err) => err.kind() == std::io::ErrorKind::NotFound,
        };
        if no_pending_wal {
            return Ok(Connection::open_with_flags(
                super::unchanging(&resolved),
                super::READ_UNCHANGING,
            )?);
        }
    }
    Ok(conn)
}

pub(super) fn open_at(directory: impl AsFd, entry: &Path, path: &Path) -> Result<Connection> {
    let conn = checked_open(directory, entry, path)?;
    if release05_mode(&conn) == Some(Release05Mode::Wal) {
        super::CatalogFormat::Release05.require_current()?;
    }
    Ok(conn)
}

/// Refuse an old catalog before a writer touches its locks. An inconclusive
/// look leaves admission, including a possible private rollback trial, to
/// the writer holding the locks.
pub(crate) fn refuse_release05_if_known(path: &Path) -> Result<()> {
    let mode = (|| {
        let path = path.canonicalize().ok()?;
        if !std::fs::metadata(&path).ok()?.is_file() {
            return None;
        }
        let conn = checked_open(fs::CWD, &path, &path).ok()?;
        match release05_mode(&conn)? {
            Release05Mode::Wal => Some(super::CatalogFormat::Release05),
            Release05Mode::Delete => super::classify(&conn).ok(),
        }
    })();
    if mode == Some(super::CatalogFormat::Release05) {
        super::CatalogFormat::Release05.require_current()?;
    }
    Ok(())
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

// A WAL reader can write shared memory even on a read-only connection.
// A 0.5.x WAL catalog was stamped before it entered WAL mode. There is
// no transition across the release boundary, so refuse its main header
// before SQLite can touch the sidecars. An immutable open reports DELETE
// even for a WAL file and ignores hot journals. A DELETE file still needs
// the pager and possibly a rollback trial because page one may be uncommitted.
#[derive(Debug, PartialEq, Eq)]
enum Release05Mode {
    Wal,
    Delete,
}

fn release05_mode(conn: &Connection) -> Option<Release05Mode> {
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
    if !header.starts_with(b"SQLite format 3\0")
        || mark != super::APPLICATION_ID
        || !super::RELEASE_05_FORMATS.contains(&version)
    {
        return None;
    }
    match header.get(18..20)? {
        [2, 2] => Some(Release05Mode::Wal),
        [1, 1] => Some(Release05Mode::Delete),
        _ => None,
    }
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
    fn immutable_probe_cannot_distinguish_release_05_wal_from_delete() -> Result<()> {
        let home = crate::engine::testing::temp_config()?;
        let path = home.path().join("t.db");
        let plain = || Connection::open_with_flags(&path, super::super::READ_ONLY);
        let immutable = || {
            Connection::open_with_flags(
                super::super::unchanging(&path),
                super::super::READ_UNCHANGING,
            )
        };
        for (bytes, empty) in [(&b""[..], true), (&b"SQLite format 3\0"[..], false)] {
            std::fs::write(&path, bytes)?;
            assert_eq!(release05_mode(&plain()?), None);
            let classification = super::super::classify(&immutable()?);
            if empty {
                assert_eq!(classification?, super::super::CatalogFormat::Foreign);
            } else {
                assert!(classification.is_err());
            }
            assert_eq!(std::fs::read(&path)?, bytes);
            assert_eq!(std::fs::read_dir(home.path())?.count(), 1);
        }
        std::fs::remove_file(&path)?;
        let conn = Connection::open(&path)?;
        conn.execute_batch("CREATE TABLE example(value INTEGER); PRAGMA user_version = 49;")?;
        assert_eq!(release05_mode(&plain()?), None);
        assert_eq!(
            super::super::classify(&immutable()?)?,
            super::super::CatalogFormat::Foreign
        );
        conn.pragma_update(None, "application_id", super::super::APPLICATION_ID)?;
        conn.close().map_err(|(_, err)| err)?;

        for mode in [Release05Mode::Delete, Release05Mode::Wal] {
            if mode == Release05Mode::Wal {
                Connection::open(&path)?.pragma_update(None, "journal_mode", "wal")?;
            }
            let before = std::fs::read(&path)?;
            assert_eq!(release05_mode(&plain()?), Some(mode));
            let conn = immutable()?;
            assert_eq!(
                super::super::classify(&conn)?,
                super::super::CatalogFormat::Release05
            );
            assert_eq!(
                conn.query_row("PRAGMA journal_mode", [], |row| row.get::<_, String>(0))?,
                "delete"
            );
            assert_eq!(std::fs::read(&path)?, before);
            assert_eq!(std::fs::read_dir(home.path())?.count(), 1);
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
