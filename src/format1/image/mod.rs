//! Admission and streaming reads of authenticated format 1 SQLite images.
//!
//! The caller authenticates the head and manifest, and checks the assembled
//! image commitment before opening these files (§7). Admission verifies each
//! digest again over its own private copy.

mod attributes;
mod content;
mod database;
pub mod liveness;
mod names;
mod read;

pub use attributes::{AttributeIssue, AttributeItem, AttributeItems};
pub use database::{ImageKind, create_empty};
pub(crate) use names::RESOLVED_PATH;
pub use read::{CatalogPiece, Chunk, Content, Entry, Location, ReadQuery, RetainedHead, Version};

use std::{fmt, path::Path, time::Duration};

use rusqlite::{Connection, ErrorCode};
use tempfile::TempDir;

use super::kem::RecipientKey;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Refusal {
    Invalid {
        table: &'static str,
        rule: &'static str,
    },
    Local {
        operation: &'static str,
    },
    IntegrityTimeout,
}

impl fmt::Display for Refusal {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Invalid { table, rule } => write!(out, "{table}, {rule}"),
            Self::Local { operation } => write!(out, "Local image operation failed ({operation})."),
            Self::IntegrityTimeout => out.write_str("Image integrity check timed out."),
        }
    }
}

impl std::error::Error for Refusal {}

pub type Result<T> = std::result::Result<T, Refusal>;

pub(crate) const CHECK_SCRATCH_PREFIX: &str = ".backup-image-check-";

fn refuse(table: &'static str, rule: &'static str) -> Refusal {
    Refusal::Invalid { table, rule }
}

fn checked<T>(value: rusqlite::Result<T>, table: &'static str, rule: &'static str) -> Result<T> {
    value.map_err(|error| {
        if local_sqlite(&error) {
            Refusal::Local { operation: rule }
        } else {
            refuse(table, rule)
        }
    })
}

pub(crate) fn local_sqlite(error: &rusqlite::Error) -> bool {
    matches!(error, rusqlite::Error::InvalidPath(_))
        || matches!(
            error.sqlite_error_code(),
            Some(
                ErrorCode::DiskFull
                    | ErrorCode::SystemIoFailure
                    | ErrorCode::OutOfMemory
                    | ErrorCode::CannotOpen
                    | ErrorCode::PermissionDenied
                    | ErrorCode::ReadOnly
                    | ErrorCode::DatabaseBusy
                    | ErrorCode::DatabaseLocked
                    | ErrorCode::FileLockingProtocolFailed
                    | ErrorCode::NoLargeFileSupport
            )
        )
}

fn local<T, E>(value: std::result::Result<T, E>, operation: &'static str) -> Result<T> {
    value.map_err(|_| Refusal::Local { operation })
}

fn require(condition: bool, table: &'static str, rule: &'static str) -> Result<()> {
    if condition {
        Ok(())
    } else {
        Err(refuse(table, rule))
    }
}

fn reject(db: &Connection, table: &'static str, rule: &'static str, sql: &str) -> Result<()> {
    let mut stmt = checked(database::prepare(db, sql), table, rule)?;
    let mut rows = checked(stmt.query([]), table, rule)?;
    require(checked(rows.next(), table, rule)?.is_none(), table, rule)
}

fn sql<T>(value: rusqlite::Result<T>) -> Result<T> {
    checked(value, "image", "SQLite operation")
}

/// An assembled file and its digest from the authenticated manifest.
#[derive(Clone, Copy)]
pub struct ImageFile<'a> {
    pub path: &'a Path,
    pub digest: [u8; 32],
}

/// A limit for one image's SQLite integrity check. With no override the
/// allowance is five seconds plus one second per MiB of image data.
#[derive(Clone, Copy, Debug, Default)]
pub struct AdmissionOptions {
    pub integrity_timeout: Option<Duration>,
}

/// Fields of the authenticated head visible to a names-only reader.
pub struct HeadBinding {
    pub generation: u64,
    pub version: u64,
    pub parent: [u8; 32],
    pub commitment: [u8; 32],
}

/// An admitted names image. The connection owns indexes and a private,
/// read-only snapshot under the caller's scratch directory.
pub struct NamesImage {
    db: Connection,
    scratch: TempDir,
    pinned: [u8; 32],
}

impl NamesImage {
    /// Admit the names image and bind its publication history to the head.
    ///
    /// # Errors
    /// Refuses malformed or inconsistent images, and inaccessible scratch.
    pub fn open(
        file: ImageFile<'_>,
        scratch: &Path,
        pinned: [u8; 32],
        head: &HeadBinding,
    ) -> Result<Self> {
        Self::open_with_options(file, scratch, pinned, head, AdmissionOptions::default())
    }

    /// Admit the names image with a caller-selected integrity allowance.
    ///
    /// # Errors
    /// Refuses invalid images, inaccessible scratch or an integrity timeout.
    pub fn open_with_options(
        file: ImageFile<'_>,
        scratch: &Path,
        pinned: [u8; 32],
        head: &HeadBinding,
        options: AdmissionOptions,
    ) -> Result<Self> {
        let image = Self::open_input(file.path, Some(file.digest), scratch, pinned, options)?;
        names::check_head(&image.db, head)?;
        Ok(image)
    }

    #[cfg(any(test, fuzzing))]
    fn open_rows(path: &Path, scratch: &Path, pinned: [u8; 32]) -> Result<Self> {
        Self::open_input(path, None, scratch, pinned, AdmissionOptions::default())
    }

    fn open_input(
        path: &Path,
        digest: Option<[u8; 32]>,
        scratch: &Path,
        pinned: [u8; 32],
        options: AdmissionOptions,
    ) -> Result<Self> {
        let scratch = local(
            tempfile::Builder::new()
                .prefix(CHECK_SCRATCH_PREFIX)
                .tempdir_in(scratch),
            "scratch directory",
        )?;
        let mut db = database::scratch(scratch.path())?;
        database::admit(
            &mut db,
            path,
            digest,
            scratch.path(),
            ImageKind::Names,
            &pinned,
            options,
        )?;
        names::check(&db)?;
        Ok(Self {
            db,
            scratch,
            pinned,
        })
    }

    /// Compare allocation floors with an admitted earlier image on the same
    /// line. The caller establishes the ancestry before comparing.
    ///
    /// # Errors
    /// Refuses a changed backup identity or a decreased floor.
    pub fn check_highwater_since(&self, previous: &Self) -> Result<()> {
        use subtle::ConstantTimeEq as _;
        require(
            bool::from(self.pinned.ct_eq(&previous.pinned)),
            "Meta",
            "backup ID",
        )?;
        database::previous_highwater(&self.db, "n.Meta", &previous.db, ImageKind::Names)
    }

    /// Admit the content image and match its recipient rows to the marker and
    /// to the active slots in the authenticated manifest, in manifest order.
    ///
    /// # Errors
    /// Refuses malformed images, inconsistent pairs or mismatched recipients.
    pub fn with_content(
        self,
        file: ImageFile<'_>,
        founder: &RecipientKey,
        slots: &[&[u8]],
    ) -> Result<ImagePair> {
        self.with_content_options(file, founder, slots, AdmissionOptions::default())
    }

    /// Admit the content image with a caller-selected integrity allowance.
    ///
    /// # Errors
    /// Refuses invalid images, inconsistent pairs, mismatched recipients or an
    /// integrity timeout.
    pub fn with_content_options(
        self,
        file: ImageFile<'_>,
        founder: &RecipientKey,
        slots: &[&[u8]],
        options: AdmissionOptions,
    ) -> Result<ImagePair> {
        let pair = self.content_input(file.path, Some(file.digest), options)?;
        content::check_bindings(&pair.names.db, founder, slots)?;
        Ok(pair)
    }

    #[cfg(any(test, fuzzing))]
    fn content_rows(self, path: &Path) -> Result<ImagePair> {
        self.content_input(path, None, AdmissionOptions::default())
    }

    fn content_input(
        mut self,
        path: &Path,
        digest: Option<[u8; 32]>,
        options: AdmissionOptions,
    ) -> Result<ImagePair> {
        database::admit(
            &mut self.db,
            path,
            digest,
            self.scratch.path(),
            ImageKind::Content,
            &self.pinned,
            options,
        )?;
        content::check(&self.db)?;
        Ok(ImagePair { names: self })
    }
}

/// An admitted names and content pair.
pub struct ImagePair {
    names: NamesImage,
}

impl ImagePair {
    /// Compare both sets of allocation floors with an admitted earlier pair
    /// on the same line. The caller establishes ancestry.
    ///
    /// # Errors
    /// Refuses a changed backup identity or a decreased floor.
    pub fn check_highwater_since(&self, previous: &Self) -> Result<()> {
        self.names.check_highwater_since(&previous.names)?;
        database::previous_highwater(
            &self.names.db,
            "c.Meta",
            &previous.names.db,
            ImageKind::Content,
        )
    }

    #[must_use]
    pub const fn names(&self) -> &NamesImage {
        &self.names
    }
}

#[cfg(fuzzing)]
#[doc(hidden)]
pub fn fuzz_image(input: &[u8], names: &[u8], pinned: [u8; 32]) {
    let Some((&kind, bytes)) = input.split_first() else {
        return;
    };
    if bytes.len() > 1024 * 1024 {
        return;
    }
    let Ok(directory) = tempfile::tempdir() else {
        return;
    };
    let path = directory.path().join("input");
    if std::fs::write(&path, bytes).is_err() {
        return;
    }
    if kind == b'C' {
        let original = directory.path().join("names");
        if std::fs::write(&original, names).is_ok()
            && let Ok(base) = NamesImage::open_rows(&original, directory.path(), pinned)
        {
            let _ = base.content_rows(&path);
        }
    } else {
        let _ = NamesImage::open_rows(&path, directory.path(), pinned);
    }
}

#[cfg(test)]
mod tests;

/// Admit committed writer images through the same schema and row checks as
/// recovery. Head and manifest bindings are checked after sealing.
pub(crate) fn check_writer_images(
    names: ImageFile<'_>,
    content: ImageFile<'_>,
    scratch: &Path,
    pinned: [u8; 32],
) -> Result<ImagePair> {
    let options = AdmissionOptions::default();
    NamesImage::open_input(names.path, Some(names.digest), scratch, pinned, options)?.content_input(
        content.path,
        Some(content.digest),
        options,
    )
}

impl ImagePair {
    pub(crate) fn publication_slots(
        &self,
        founder: &crate::format1::kem::RecipientKey,
    ) -> Result<Vec<crate::format1::hpke::Slot>> {
        content::publication_slots(self.checked_rows(), founder)
    }

    pub(crate) const fn checked_rows(&self) -> &Connection {
        &self.names.db
    }

    pub(crate) fn check_writer_highwater(
        &self,
        working: &Connection,
        working_meta: &str,
        kind: ImageKind,
    ) -> Result<()> {
        database::previous_highwater(working, working_meta, self.checked_rows(), kind)
    }
}
