//! Check the rollback journal before a plain read-only catalog probe.

use crate::utils::format::escaped_path;
use anyhow::{Context, Result};
use rusqlite::Connection;
use rustix::{
    fd::AsFd,
    fs::{self, AtFlags, FileType},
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
        Err(err) => return Err(err).with_context(inspect),
    }
    Ok(Connection::open_with_flags(path, super::READ_ONLY)?)
}
