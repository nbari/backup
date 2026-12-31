//! The process exit status for a command that failed.
//!
//! | Status | Meaning |
//! |--------|---------|
//! | 0 | The command succeeded. |
//! | 1 | The command failed. |
//! | 2 | The command line could not be parsed (reported by the argument parser). |
//! | 3 | A strict run finished with unreadable paths or torn files. |
//! | 4 | A restore left out unreadable stored attributes or files with accepted loss. |
//! | 5 | A restore was complete, but its catalog was admitted by its tag while a signature failed. |
//! | 75 | Another command is at work on the same backup; nothing was changed. |
//!
//! 75 is `EX_TEMPFAIL` of `sysexits.h`: a temporary failure, try again later. A
//! scheduler can tell a run that overlapped the previous one from a run that failed.
//!
//! `status` uses the same statuses for what it finds: 0 when the backup is ok
//! (its latest completed version is sealed at every configured destination,
//! and not older than `--max-age`), 1 when it is not (after the report and its
//! reasons) or when the catalog cannot be read, and 75 while another command
//! holds the catalog's reader lock exclusively.

use crate::engine::lock::CatalogBusy;

/// The command failed.
pub const FAILURE: u8 = 1;

#[derive(Debug)]
pub(crate) struct IncompleteScan;

impl std::fmt::Display for IncompleteScan {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(
            "The version was recorded, but the strict run found unreadable paths or torn files",
        )
    }
}

impl std::error::Error for IncompleteScan {}

#[derive(Debug)]
pub(crate) struct IncompleteRestore(pub String);

impl std::fmt::Display for IncompleteRestore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for IncompleteRestore {}

/// A complete restore from a head whose tag verified and whose signature
/// did not (format 1, section 7 step 3).
#[derive(Debug)]
pub(crate) struct AdmittedByTag;

impl std::fmt::Display for AdmittedByTag {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(
            "The restore is complete, but the catalog was admitted by its tag alone: a signature of its head did not verify",
        )
    }
}

impl std::error::Error for AdmittedByTag {}

/// Another command holds the backup's lock (`EX_TEMPFAIL`).
pub const BUSY: u8 = 75;

/// The exit status that reports `error`.
#[must_use]
pub fn status(error: &anyhow::Error) -> u8 {
    // Looked for along the whole chain: context added on the way up must not
    // turn "already running" into a plain failure.
    if error
        .chain()
        .any(|cause| cause.downcast_ref::<CatalogBusy>().is_some())
    {
        BUSY
    } else if error.is::<IncompleteScan>() {
        3
    } else if error.is::<IncompleteRestore>() {
        4
    } else if error.is::<AdmittedByTag>() {
        5
    } else {
        FAILURE
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::lock::CatalogLock;
    use anyhow::anyhow;

    #[test]
    fn a_held_lock_has_its_own_status() -> anyhow::Result<()> {
        let dir = crate::engine::testing::temp_config()?;
        let _held = CatalogLock::try_acquire(dir.path(), "t")?;

        let Err(busy) = CatalogLock::try_acquire(dir.path(), "t") else {
            return Err(anyhow!("the lock was taken although it is held"));
        };
        assert_eq!(status(&busy), BUSY);
        assert_eq!(status(&busy.context("while starting the run")), BUSY);

        Ok(())
    }

    #[test]
    fn an_incomplete_or_unsigned_result_has_its_own_status() {
        assert_eq!(status(&IncompleteScan.into()), 3);
        assert_eq!(status(&IncompleteRestore("left out".into()).into()), 4);
        assert_eq!(status(&AdmittedByTag.into()), 5);
        let context = anyhow::Error::from(AdmittedByTag).context("while finishing");
        assert_eq!(status(&context), 5);
    }

    #[test]
    fn any_other_error_is_a_failure() {
        assert_eq!(status(&anyhow!("No backup named \"t\" found")), FAILURE);
    }
}
