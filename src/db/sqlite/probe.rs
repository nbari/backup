//! Check the rollback journal before a plain read-only catalog probe.

use crate::utils::format::escaped_path;
use anyhow::{Context, Result};
use rusqlite::Connection;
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
                let main = fs::statat(directory, entry, AtFlags::SYMLINK_NOFOLLOW)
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
    Ok(Connection::open_with_flags(path, super::READ_ONLY)?)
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
            let (reading, format) = sqlite::read_probe(&path, sqlite::format_number)?;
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
