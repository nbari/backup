//! Attribute a typed out-of-space error at the boundary that owns the file.

use crate::{storage::spool::ScratchFileError, utils::format::escaped_path};
use anyhow::Error;
use std::{fmt, io, path::Path};

#[derive(Debug)]
struct FullDirectory {
    kind: &'static str,
    path: String,
    sqlite_spill: bool,
    possible: bool,
}

impl fmt::Display for FullDirectory {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.possible {
            return write!(
                f,
                "SQLite could not extend its shared memory file in the {} directory {}. \
                 The disk or quota on this machine may be out of space",
                self.kind, self.path
            );
        }
        if self.sqlite_spill {
            return write!(
                f,
                "The disk or quota on this machine, not at a destination, ran out of space in the {} directory {} \
                 or in SQLite's own temporary directory (SQLITE_TMPDIR or TMPDIR sets it)",
                self.kind, self.path
            );
        }
        write!(
            f,
            "The disk or quota for the {} directory {} is out of space on this machine, not at a destination",
            self.kind, self.path
        )
    }
}

fn sqlite_full(cause: &(dyn std::error::Error + 'static)) -> bool {
    matches!(cause.downcast_ref::<rusqlite::Error>(),
            Some(rusqlite::Error::SqliteFailure(failure, _))
                if failure.code == rusqlite::ErrorCode::DiskFull)
}

fn sqlite_shmsize(cause: &(dyn std::error::Error + 'static)) -> bool {
    matches!(cause.downcast_ref::<rusqlite::Error>(),
            Some(rusqlite::Error::SqliteFailure(failure, _))
                if failure.extended_code.get() == rusqlite::ffi::SQLITE_IOERR_SHMSIZE)
}

fn full(err: &Error) -> bool {
    err.chain().any(|cause| {
        sqlite_full(cause)
            || cause
                .downcast_ref::<io::Error>()
                .is_some_and(|err| matches!(err.raw_os_error(), Some(libc::ENOSPC | libc::EDQUOT)))
            || matches!(
                cause.downcast_ref::<rustix::io::Errno>(),
                Some(&rustix::io::Errno::NOSPC | &rustix::io::Errno::DQUOT)
            )
    })
}

fn in_directory(err: Error, kind: &'static str, directory: &Path, can_spill: bool) -> Error {
    let named_scratch = err.chain().any(|cause| {
        cause
            .downcast_ref::<io::Error>()
            .and_then(io::Error::get_ref)
            .is_some_and(<dyn std::error::Error + Send + Sync>::is::<ScratchFileError>)
    });
    if err.is::<FullDirectory>() || named_scratch {
        return err;
    }
    let definite = full(&err);
    if !definite && !err.chain().any(sqlite_shmsize) {
        return err;
    }
    let sqlite_spill = can_spill && err.chain().any(sqlite_full);
    err.context(FullDirectory {
        kind,
        path: escaped_path(directory),
        sqlite_spill,
        possible: !definite,
    })
}

pub(crate) fn configuration(err: Error, directory: &Path) -> Error {
    in_directory(err, "configuration", directory, false)
}

pub(crate) fn temporary(err: Error, directory: &Path) -> Error {
    in_directory(err, "temporary", directory, false)
}

pub(crate) fn publication_plan(err: Error, directory: &Path) -> Error {
    in_directory(err, "temporary", directory, true)
}

pub(crate) fn unrecorded(err: Error) -> Error {
    if full(&err) {
        return err
            .context("No new version was recorded. The next run can go on once there is space");
    }
    err
}

#[cfg(test)]
mod tests {
    use super::*;
    use rusqlite::{Error::SqliteFailure, ffi};

    #[test]
    fn shared_memory_resize_names_the_directory_and_a_possible_shortage() {
        let directory = Path::new("/local/config");
        let failure = |code| SqliteFailure(ffi::Error::new(code), None).into();
        let error = unrecorded(configuration(failure(ffi::SQLITE_IOERR_SHMSIZE), directory));
        let message = format!("{error:#}");
        assert!(
            message.contains("configuration directory /local/config"),
            "{message}"
        );
        assert!(message.contains("may be out of space"), "{message}");
        assert!(!message.contains("once there is space"), "{message}");
        assert!(message.contains("4874"), "{message}");

        let error = configuration(failure(ffi::SQLITE_IOERR_SHMLOCK), directory);
        assert!(error.downcast_ref::<FullDirectory>().is_none());
        let error = configuration(failure(ffi::SQLITE_FULL), directory);
        assert!(error.to_string().contains("is out of space"));
    }
}
