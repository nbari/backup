//! Build and verify the two local format 1 images beside the working catalog.

pub(super) mod expiry;
mod limits;
mod mark;
mod projection;
mod verify;

use std::{
    fmt, fs, io,
    path::{Path, PathBuf},
};

use anyhow::{Result, ensure};
use rusqlite::{Connection, OpenFlags, TransactionBehavior};
use tempfile::TempDir;

use self::{
    mark::{Fingerprint, Mark},
    projection::{KINDS, meta, tables},
};
use super::{SqliteCatalog, catalog_cache, catalog_uri, check_catalog_format};
use crate::{
    engine::lock::CatalogLock,
    format1::image::{CHECK_SCRATCH_PREFIX, ImageKind, Refusal, create_empty},
    utils::durability,
};

pub(super) use mark::SCHEMA;

const DAY: i64 = 86_400;
const STAGING_PREFIX: &str = ".backup-image-stage-";

const BRIDGE: &str = "
    CREATE TEMP TABLE ImageRecipients(
        recipient_id INTEGER PRIMARY KEY,suite INTEGER,public_key BLOB,
        role INTEGER,name TEXT,added_at INTEGER,state TEXT,slot BLOB
    ) STRICT;
    CREATE TEMP TABLE ImageSessions(
        session_id INTEGER PRIMARY KEY,ident BLOB,created_at INTEGER,term INTEGER,epoch INTEGER
    ) STRICT;
    CREATE TEMP TABLE ImageSessionWraps(
        session_id INTEGER,recipient_id INTEGER,enc BLOB,wrapped BLOB,
        PRIMARY KEY(session_id,recipient_id)
    ) STRICT, WITHOUT ROWID;
    CREATE TEMP TABLE ImageKeySessions(key_id INTEGER PRIMARY KEY,session_id INTEGER NOT NULL) STRICT;
    CREATE TEMP TABLE ImagePublications(
        gen INTEGER PRIMARY KEY,image_commitment BLOB,parent BLOB,
        latest_version INTEGER,published_at INTEGER,term INTEGER,epoch INTEGER
    ) STRICT;";

/// Format 1 state supplied beside the working catalog until its native
/// session, recipient and acknowledged-ancestor tables are available.
pub trait FormatRows {
    /// Fill the five private TEMP bridge tables from the same pinned working
    /// state. The bridge has `ImageRecipients`, `ImageSessions`, `ImageSessionWraps`,
    /// `ImageKeySessions` and `ImagePublications`, with their format 1 columns
    /// (`ImageKeySessions` has just `key_id` and `session_id`).
    ///
    /// # Errors
    /// Returns an error if the format state cannot be read or staged.
    fn stage(&self, snapshot: &Connection) -> Result<()>;

    /// Return the allocation floor for Recipients or Sessions, including IDs
    /// no longer present. Working keys take their floor from `sqlite_sequence`.
    ///
    /// # Errors
    /// Returns an error if the floor is unavailable.
    fn floor(&self, table: &str) -> Result<i64>;
}

/// Shared archive metadata. Each profile is its three big-endian u32 sizes.
pub struct Metadata<'a> {
    pub backup_id: &'a [u8; 32],
    pub created_at: i64,
    pub minimum_release: &'a str,
    pub profiles: &'a [(i64, [u8; 12])],
}

/// A verified local image. A rebuilt image must be sealed entirely afresh.
#[derive(Debug)]
pub struct BuiltImage {
    pub path: PathBuf,
    pub length: u64,
    pub digest: [u8; 32],
    pub rebuilt: bool,
}

/// A verified local pair at one working image revision.
#[derive(Debug)]
pub struct BuiltPair {
    pub names: BuiltImage,
    pub content: BuiltImage,
    pub revision: i64,
}

impl SqliteCatalog {
    /// Build the local images under the backup's writer lock. The directory
    /// is private to this backup and reserved for the image builder. Keep
    /// holding the lock through any use that requires this working revision.
    /// Use `compact` for explicit compact and explicit version removal.
    ///
    /// # Errors
    /// The caller must refrain from publication and pruning on any error.
    /// The error describes a stage or a table without archival row data.
    pub fn build_images(
        &self,
        lock: &CatalogLock,
        directory: &Path,
        metadata: &Metadata<'_>,
        rows: &impl FormatRows,
        now: i64,
        compact: bool,
    ) -> Result<BuiltPair> {
        let covered = self
            .db_path
            .parent()
            .zip(self.db_path.file_stem().and_then(std::ffi::OsStr::to_str));
        ensure!(
            covered.is_some_and(|(parent, name)| lock.ensure_covers(parent, name).is_ok()),
            "Image build needs the backup's writer lock."
        );
        self.build_images_with(directory, metadata, rows, now, compact, &mut |_, _, _| {
            Ok(())
        })
    }

    fn build_images_with(
        &self,
        directory: &Path,
        input: &Metadata<'_>,
        rows: &impl FormatRows,
        now: i64,
        compact: bool,
        fault: &mut impl FnMut(Boundary, &Files, &Connection) -> Result<()>,
    ) -> Result<BuiltPair> {
        {
            let probe =
                super::probe::open(&self.db_path).map_err(|_| failure("probe working catalog"))?;
            check_catalog_format(&probe, &self.db_path)
                .map_err(|_| failure("admit working catalog"))?;
        }
        let (parent, name) = self
            .db_path
            .parent()
            .zip(self.db_path.file_name())
            .ok_or_else(|| failure("resolve working catalog"))?;
        let path = parent
            .canonicalize()
            .map_err(|_| failure("resolve working catalog"))?
            .join(name);
        let mut db = Connection::open_with_flags(
            &path,
            OpenFlags::SQLITE_OPEN_READ_WRITE
                | OpenFlags::SQLITE_OPEN_URI
                | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )
        .map_err(|_| failure("open working catalog"))?;
        catalog_cache(&db).map_err(|_| failure("configure working catalog"))?;
        db.execute_batch("PRAGMA synchronous=FULL; PRAGMA fullfsync=ON; PRAGMA foreign_keys=ON;")
            .map_err(|_| failure("configure working catalog"))?;
        let files = Files::new(directory).map_err(|_| failure("open image directory"))?;
        ensure!(
            KINDS.into_iter().all(|kind| files.path(kind) != path),
            "Image files must have their own directory."
        );
        files.remove_scratch()?;
        let version = data_version(&db)?;
        let mark = Mark::begin(&mut db, input.backup_id, |tx| {
            fault(Boundary::BeforeUnchecked, &files, tx)
        })
        .map_err(|_| failure("sync unchecked mark"))?;
        fault(Boundary::Unchecked, &files, &db)?;

        db.execute_batch(BRIDGE)
            .map_err(|_| failure("stage format rows"))?;
        let floors = projection::prepare(&db, input, rows)
            .map_err(|_| failure("project working catalog"))?;
        Mark::check_floors(&db, &floors).map_err(|_| failure("check allocation floors"))?;
        let known = files.reusable(&mark);
        let carry = known && !compact;
        // Matching checked digests tie the pair to the floors in the mark.
        // Otherwise a readable pair can still prove that the catalog went back.
        if !known {
            verify::previous_floors(&db, &files, input.backup_id)?;
        }
        let mut build = Build {
            db: &mut db,
            files: &files,
            input,
            now,
            fault,
        };
        let (fingerprints, rebuilt) = match build.attempt(carry) {
            Ok(checked) => checked,
            Err(error) => {
                log_retry(&error);
                files.discard()?;
                build.attempt(false).inspect_err(|_| {
                    let _ = files.discard();
                })?
            }
        };
        let tx = db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| failure("lock checked revision"))?;
        ensure!(
            data_version(&tx)? == version,
            "The working catalog changed during the image build."
        );
        fault(Boundary::BeforeCurrent, &files, &tx)?;
        expiry::retain(&tx).map_err(|_| failure("save expiry evidence"))?;
        mark.finish(&tx, now, &floors, &fingerprints)
            .map_err(|_| failure("write current mark"))?;
        tx.commit().map_err(|_| failure("sync current mark"))?;
        fault(Boundary::Current, &files, &db)?;
        let [names, content] = fingerprints;
        let [names_rebuilt, content_rebuilt] = rebuilt;
        Ok(BuiltPair {
            names: files.built(ImageKind::Names, names, names_rebuilt),
            content: files.built(ImageKind::Content, content, content_rebuilt),
            revision: mark.revision,
        })
    }
}

fn data_version(db: &Connection) -> Result<i64> {
    db.pragma_query_value(Some("main"), "data_version", |r| r.get(0))
        .map_err(|_| failure("read working revision"))
}

fn failure(stage: &'static str) -> anyhow::Error {
    BuildFailure {
        stage,
        table: "",
        detail: "",
    }
    .into()
}

#[derive(Debug)]
struct BuildFailure {
    stage: &'static str,
    table: &'static str,
    detail: &'static str,
}

impl fmt::Display for BuildFailure {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(out, "Image build failed ({}", self.stage)?;
        if !self.table.is_empty() {
            write!(out, " {}", self.table)?;
        }
        if !self.detail.is_empty() {
            write!(out, ", {}", self.detail)?;
        }
        out.write_str(").")
    }
}

impl std::error::Error for BuildFailure {}

fn log_retry(error: &anyhow::Error) {
    let (stage, table) = if let Some(error) = error.downcast_ref::<BuildFailure>() {
        (error.stage, error.table)
    } else {
        match error.downcast_ref::<Refusal>() {
            Some(Refusal::Invalid { table, .. }) => ("check image", *table),
            Some(Refusal::Local { operation }) => (*operation, ""),
            Some(Refusal::IntegrityTimeout) => ("check image integrity", ""),
            None => ("build image", ""),
        }
    };
    tracing::debug!(stage, table, "Retrying image build");
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Boundary {
    BeforeUnchecked,
    Unchecked,
    Rows(ImageKind),
    Committed(ImageKind),
    Synced(ImageKind),
    Replaced(ImageKind),
    DirectorySynced,
    BeforeCheck,
    BeforeCurrent,
    Current,
}

struct Build<'a, F> {
    db: &'a mut Connection,
    files: &'a Files,
    input: &'a Metadata<'a>,
    now: i64,
    fault: &'a mut F,
}

impl<F: FnMut(Boundary, &Files, &Connection) -> Result<()>> Build<'_, F> {
    fn attempt(&mut self, append: bool) -> Result<([Fingerprint; 2], [bool; 2])> {
        for kind in KINDS {
            self.write(kind, append)?;
        }
        self.boundary(Boundary::DirectorySynced)?;
        let (fingerprints, expiry) = self.check()?;
        if !append {
            ensure!(
                expiry.iter().all(|x| x.expired == 0),
                failure("check rebuilt image expiry")
            );
            return Ok((fingerprints, [true; 2]));
        }

        let mut rebuilt = [false; 2];
        let mut changed = false;
        for ((kind, stats), rebuilt) in KINDS.into_iter().zip(expiry).zip(&mut rebuilt) {
            let oldest = stats.oldest;
            if stats.expired > stats.rows / 4
                || (kind == ImageKind::Names
                    && oldest.is_some_and(|t| self.now.saturating_sub(t) >= 30 * DAY))
            {
                self.write(kind, false)?;
                *rebuilt = true;
                changed = true;
            } else if oldest != stats.stored {
                self.set_expiry(kind, oldest)?;
                changed = true;
            }
        }
        if changed {
            self.boundary(Boundary::DirectorySynced)?;
            let (checked, expiry) = self.check()?;
            ensure!(
                expiry.iter().all(|stats| stats.oldest == stats.stored),
                BuildFailure {
                    stage: "check expiry",
                    table: "Meta",
                    detail: "expiry changed during the build"
                }
            );
            return Ok((checked, rebuilt));
        }
        Ok((fingerprints, rebuilt))
    }

    fn boundary(&mut self, boundary: Boundary) -> Result<()> {
        (self.fault)(boundary, self.files, self.db)
    }

    fn check(&mut self) -> Result<([Fingerprint; 2], [verify::Expiry; 2])> {
        self.boundary(Boundary::BeforeCheck)?;
        let [names, content] = self
            .files
            .fingerprints()
            .map_err(|_| failure("hash committed images"))?;
        let expiry = verify::pair(
            self.db,
            self.files,
            self.input.backup_id,
            [names, content],
            self.now,
        )?;
        Ok(([names, content], expiry))
    }

    fn write(&mut self, kind: ImageKind, append: bool) -> Result<()> {
        let kept = self.files.path(kind);
        let staging = if append {
            None
        } else {
            Some(self.files.staging()?)
        };
        let path = staging
            .as_ref()
            .map_or_else(|| kept.clone(), |d| d.path().join("image"));
        if !append {
            create_empty(&path, kind)?;
        }
        self.attached(&path, |build| {
            if append {
                build.db.execute(&format!(
                    "INSERT INTO temp.{} SELECT name,value FROM image.Meta WHERE name='oldest_expired_at'
                     ON CONFLICT(name) DO UPDATE SET value=excluded.value", meta(kind)), [])?;
            } else {
                build.set_expected_expiry(kind, None)?;
            }
            for table in tables(kind) {
                table.write(build.db, kind, append)
                    .map_err(|_| BuildFailure { stage: "write", table: table.name, detail: "" })?;
            }
            Ok(())
        }, kind)?;
        if staging.is_some() {
            self.files.remove_sidecars(kind)?;
            fs::rename(&path, &kept).map_err(|_| failure("replace image"))?;
            self.boundary(Boundary::Replaced(kind))?;
        }
        self.files.sync_directory()
    }

    fn set_expected_expiry(&self, kind: ImageKind, oldest: Option<i64>) -> Result<()> {
        let table = meta(kind);
        self.db.execute(
            &format!("DELETE FROM temp.{table} WHERE name='oldest_expired_at'"),
            [],
        )?;
        if let Some(t) = oldest {
            self.db.execute(
                &format!("INSERT INTO temp.{table} VALUES ('oldest_expired_at',?)"),
                [t],
            )?;
        }
        Ok(())
    }

    fn set_expiry(&mut self, kind: ImageKind, oldest: Option<i64>) -> Result<()> {
        self.attached(
            &self.files.path(kind),
            |build| {
                build.set_expected_expiry(kind, oldest)?;
                tables(kind)
                    .first()
                    .ok_or_else(|| failure("Meta projection"))?
                    .write(build.db, kind, true)
            },
            kind,
        )?;
        self.files.sync_directory()
    }

    fn attached(
        &mut self,
        path: &Path,
        write: impl FnOnce(&mut Self) -> Result<()>,
        kind: ImageKind,
    ) -> Result<()> {
        self.db
            .execute(
                "ATTACH DATABASE ? AS image",
                [catalog_uri(path, "?mode=rw")],
            )
            .map_err(|_| failure("open image writer"))?;
        let result = self.write_attached(write, kind);
        if result.is_err() && !self.db.is_autocommit() {
            self.db
                .execute_batch("ROLLBACK")
                .map_err(|_| failure("roll back image"))?;
        }
        self.db
            .execute_batch("DETACH DATABASE image")
            .map_err(|_| failure("close image writer"))?;
        result?;
        let file = fs::File::open(path).map_err(|_| failure("open image for sync"))?;
        durability::sync(file).map_err(|_| failure("sync image file"))?;
        self.boundary(Boundary::Synced(kind))
    }

    fn write_attached(
        &mut self,
        write: impl FnOnce(&mut Self) -> Result<()>,
        kind: ImageKind,
    ) -> Result<()> {
        let mode: String = self
            .db
            .query_one("PRAGMA image.journal_mode=DELETE", [], |r| r.get(0))
            .map_err(|_| failure("check image journal mode"))?;
        ensure!(
            mode.eq_ignore_ascii_case("delete"),
            failure("check image journal mode")
        );
        self.db
            .execute_batch(
                "PRAGMA image.secure_delete=ON; PRAGMA image.cache_size=-8192;
             PRAGMA image.synchronous=FULL; BEGIN;",
            )
            .map_err(|_| failure("configure image writer"))?;
        write(self).map_err(|e| {
            if e.is::<rusqlite::Error>() {
                failure("write image")
            } else {
                e
            }
        })?;
        self.boundary(Boundary::Rows(kind))?;
        self.db
            .execute_batch("COMMIT")
            .map_err(|_| failure("commit image"))?;
        self.boundary(Boundary::Committed(kind))
    }
}

struct Files(PathBuf);

impl Files {
    fn new(directory: &Path) -> io::Result<Self> {
        Ok(Self(directory.canonicalize()?))
    }

    fn path(&self, kind: ImageKind) -> PathBuf {
        self.0.join(match kind {
            ImageKind::Names => "names.db",
            ImageKind::Content => "content.db",
        })
    }

    fn built(&self, kind: ImageKind, file: Fingerprint, rebuilt: bool) -> BuiltImage {
        BuiltImage {
            path: self.path(kind),
            length: file.length.unsigned_abs(),
            digest: file.digest,
            rebuilt,
        }
    }

    fn staging(&self) -> Result<TempDir> {
        tempfile::Builder::new()
            .prefix(STAGING_PREFIX)
            .tempdir_in(&self.0)
            .map_err(|_| failure("create private image scratch"))
    }

    fn remove_scratch(&self) -> Result<()> {
        let remove = || -> io::Result<bool> {
            let mut removed = false;
            for entry in fs::read_dir(&self.0)? {
                let entry = entry?;
                let name = entry.file_name();
                let name = name.as_encoded_bytes();
                if [STAGING_PREFIX, CHECK_SCRATCH_PREFIX]
                    .iter()
                    .any(|prefix| name.starts_with(prefix.as_bytes()))
                    && entry.file_type()?.is_dir()
                {
                    fs::remove_dir_all(entry.path())?;
                    removed = true;
                }
            }
            Ok(removed)
        };
        if remove().map_err(|_| failure("remove abandoned image scratch"))? {
            self.sync_directory()?;
        }
        Ok(())
    }

    fn fingerprints(&self) -> io::Result<[Fingerprint; 2]> {
        let [n, c] = KINDS;
        Ok([
            mark::fingerprint(&self.path(n))?,
            mark::fingerprint(&self.path(c))?,
        ])
    }

    fn sidecars(&self, kind: ImageKind) -> [PathBuf; 3] {
        let path = self.path(kind);
        ["-journal", "-wal", "-shm"].map(|suffix| {
            let mut name = path.as_os_str().to_owned();
            name.push(suffix);
            PathBuf::from(name)
        })
    }

    fn reusable(&self, mark: &Mark) -> bool {
        let Some(expected) = mark.files else {
            return false;
        };
        KINDS
            .into_iter()
            .flat_map(|kind| self.sidecars(kind))
            .all(|path| {
                fs::symlink_metadata(path)
                    .is_err_and(|error| error.kind() == io::ErrorKind::NotFound)
            })
            && self.fingerprints().is_ok_and(|files| files == expected)
    }

    fn remove_sidecars(&self, kind: ImageKind) -> Result<()> {
        for sidecar in self.sidecars(kind) {
            remove(&sidecar)?;
        }
        Ok(())
    }

    fn discard(&self) -> Result<()> {
        for kind in KINDS {
            remove(&self.path(kind))?;
            self.remove_sidecars(kind)?;
        }
        self.sync_directory()
    }

    fn sync_directory(&self) -> Result<()> {
        let fd = fs::File::open(&self.0).map_err(|_| failure("open image directory"))?;
        durability::sync_directory(fd).map_err(|_| failure("sync image directory"))
    }
}

fn remove(path: &Path) -> Result<()> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(_) => Err(failure("remove abandoned image file")),
    }
}

#[cfg(test)]
mod tests;
