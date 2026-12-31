//! Build and verify the two local format 1 images beside the working catalog.

pub(super) mod expiry;
mod limits;
mod mark;
mod projection;
mod publication;
mod rebuild;
mod verify;

use std::{
    fmt, fs, io,
    path::{Path, PathBuf},
};

use anyhow::{Result, ensure};
use rusqlite::{Connection, OpenFlags, TransactionBehavior};
use tempfile::TempDir;

use self::{
    mark::{Fingerprint, Mark, Revision},
    projection::{KINDS, meta, tables},
};
use super::{SqliteCatalog, catalog_cache, catalog_uri, check_catalog_format};
use crate::{
    engine::lock::CatalogLock,
    format1::image::{CHECK_SCRATCH_PREFIX, ImageKind, Refusal, create_empty, local_sqlite},
    utils::durability,
};

pub(crate) use rebuild::{open_staged, rebuild};

pub(super) use mark::SCHEMA;
#[cfg(test)]
pub(crate) use publication::SEALING_FAILS;
pub use publication::{
    Baseline, BaselineBinding, BaselineData, BaselineExport, CheckedPublication,
    PublicationRequest, StagedPiece,
};

const DAY: i64 = 86_400;
const STAGING_PREFIX: &str = ".backup-image-stage-";

#[cfg(test)]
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
    CREATE TEMP TABLE ImageKeySessions(key_id INTEGER PRIMARY KEY,session_id INTEGER NOT NULL) STRICT;";

/// Synthetic rows for the image tests that exercise projection and expiry.
#[cfg(test)]
trait FormatRows {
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

#[cfg(test)]
const PUBLICATIONS: &str = "
    CREATE TEMP TABLE ImagePublications(
        gen INTEGER PRIMARY KEY,image_commitment BLOB,parent BLOB,
        latest_version INTEGER,published_at INTEGER,term INTEGER,epoch INTEGER
    ) STRICT;";

const WORKING_ROWS: &str = "
    CREATE TEMP VIEW ImageRecipients AS SELECT recipient_id,suite,public_key,role,
        name,added_at,state,slot FROM main.Recipients WHERE suite=1;
    CREATE TEMP VIEW ImageSessions AS SELECT * FROM main.Sessions;
    CREATE TEMP VIEW ImageSessionWraps AS SELECT * FROM main.SessionWraps;
    CREATE TEMP VIEW ImageKeySessions AS SELECT key_id,session_id FROM main.Keys;";

fn stage_working(db: &Connection, backup: &[u8; 32]) -> Result<super::format1::State> {
    let state = super::format1::State::require(db)?;
    ensure!(
        state.backup.as_bytes() == backup,
        "Image backup ID differs from the catalog"
    );
    db.execute_batch(WORKING_ROWS)?;
    db.execute_batch(
        "CREATE TEMP VIEW ImagePublications AS
         SELECT gen,image_commitment,parent,latest_version,published_at,term,epoch
         FROM main.Format1Publications WHERE acknowledged",
    )?;
    Ok(state)
}

#[cfg(test)]
fn stage_fixture(db: &Connection, rows: &dyn FormatRows) -> Result<()> {
    db.execute_batch(BRIDGE)?;
    db.execute_batch(PUBLICATIONS)?;
    rows.stage(db)?;
    db.execute_batch("CREATE TEMP TABLE ImageTestFloors(name TEXT PRIMARY KEY, seq INTEGER)")?;
    for name in ["Sessions", "Recipients"] {
        db.execute(
            "INSERT INTO ImageTestFloors VALUES(?1,?2)",
            rusqlite::params![name, rows.floor(name)?],
        )?;
    }
    Ok(())
}

// Apply the same durable rebuild barrier as an interrupted image build.
// Keep the revision and allocation floors in the mark.
pub(super) fn invalidate_grants(db: &Connection) -> Result<()> {
    db.execute(
        "UPDATE ImageMark SET checked_at=NULL,checked_hash=NULL,
         names_len=NULL,names_digest=NULL,content_len=NULL,content_digest=NULL,
         names_private_expired_at=NULL,content_private_expired_at=NULL WHERE one=1",
        [],
    )?;
    Ok(())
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
        now: i64,
        compact: bool,
    ) -> Result<BuiltPair> {
        self.ensure_writer_lock(lock)?;
        self.build_images_checked(
            directory,
            metadata,
            (now, compact),
            |db| stage_working(db, metadata.backup_id).map(|_| ()),
            &mut |_, _, _| Ok(()),
            |_, _, _, _| Ok(()),
        )
        .map(|(pair, ())| pair)
    }

    /// Build the pair, check it again from staged pieces and seal both maps
    /// under the backup's writer lock. Hold the lock through publication.
    ///
    /// # Errors
    /// The caller must refrain from publication and pruning on any error.
    pub fn build_image_publication(
        &self,
        lock: &CatalogLock,
        directory: &Path,
        metadata: &Metadata<'_>,
        request: &PublicationRequest<'_>,
    ) -> Result<(BuiltPair, CheckedPublication)> {
        let writer = self.format1_writer(lock)?;
        writer.credential()?;
        ensure!(
            request
                .writer
                .backup()
                .matches(request.marker.identity().backup())
                && request.writer.backup().as_bytes() == metadata.backup_id,
            "Image publication needs a writer and marker for this backup."
        );
        self.build_images_checked(
            directory,
            metadata,
            (request.now, request.compact),
            |db| {
                let state = stage_working(db, metadata.backup_id)?.require_ready()?;
                ensure!(
                    state.matches(request.writer)
                        && state.epoch == request.epoch
                        && request.generation >= state.first,
                    "Image publication needs the catalog's current term and epoch"
                );
                super::format1::check(db)?;
                super::format1::check_founder(db, request.writer)
            },
            &mut |_, _, _| Ok(()),
            |db, files, fingerprints, revision| {
                publication::seal(db, files, fingerprints, revision, request)
            },
        )
    }

    #[cfg(test)]
    fn build_images_with(
        &self,
        directory: &Path,
        input: &Metadata<'_>,
        rows: &impl FormatRows,
        now: i64,
        compact: bool,
        fault: &mut impl FnMut(Boundary, &Files, &Connection) -> Result<()>,
    ) -> Result<BuiltPair> {
        self.build_images_checked(
            directory,
            input,
            (now, compact),
            |db| stage_fixture(db, rows),
            fault,
            |_, _, _, _| Ok(()),
        )
        .map(|(pair, ())| pair)
    }

    fn build_images_checked<T>(
        &self,
        directory: &Path,
        input: &Metadata<'_>,
        (now, compact): (i64, bool),
        stage: impl FnOnce(&Connection) -> Result<()>,
        fault: &mut impl FnMut(Boundary, &Files, &Connection) -> Result<()>,
        mut check: impl FnMut(&Connection, &Files, [Fingerprint; 2], Revision) -> Result<T>,
    ) -> Result<(BuiltPair, T)> {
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
        let files = Files::new(directory).map_err(|_| local_failure("open image directory"))?;
        ensure!(
            KINDS.into_iter().all(|kind| files.path(kind) != path),
            "Image files must have their own directory."
        );
        let version = data_version(&db)?;
        stage(&db)?;
        files.remove_scratch()?;
        let mark = Mark::begin(&mut db, input.backup_id, |tx| {
            fault(Boundary::BeforeUnchecked, &files, tx)
        })
        .map_err(|_| failure("sync unchecked mark"))?;
        fault(Boundary::Unchecked, &files, &db)?;

        let floors =
            projection::prepare(&db, input).map_err(|_| failure("project working catalog"))?;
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
        let attempt = |append| {
            let Attempt {
                fingerprints,
                rebuilt,
                private_expiry,
            } = build.attempt(append, mark.private_expiry())?;
            let revision = mark.checked_revision(rebuilt, private_expiry)?;
            // The images were checked. A local failure of what follows (no
            // space to seal them) says nothing against them: they stay
            // current, for the next destination and the next run.
            let checked = match check(build.db, &files, fingerprints, revision) {
                Err(error) if !local_error(&error) => return Err(error),
                checked => checked,
            };
            Ok((fingerprints, rebuilt, revision, checked))
        };
        let (fingerprints, rebuilt, revision, checked) = retry_mismatch(&files, carry, attempt)?;
        let tx = db
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| failure("lock checked revision"))?;
        ensure!(
            data_version(&tx)? == version,
            "The working catalog changed during the image build."
        );
        fault(Boundary::BeforeCurrent, &files, &tx)?;
        expiry::retain(&tx).map_err(|_| failure("save expiry evidence"))?;
        mark.finish(&tx, input.backup_id, now, &floors, fingerprints, revision)
            .map_err(|_| failure("write current mark"))?;
        tx.commit().map_err(|_| failure("sync current mark"))?;
        fault(Boundary::Current, &files, &db)?;
        let [names, content] = fingerprints;
        let [names_rebuilt, content_rebuilt] = rebuilt;
        let pair = BuiltPair {
            names: files.built(ImageKind::Names, names, names_rebuilt),
            content: files.built(ImageKind::Content, content, content_rebuilt),
            revision: revision.number,
        };
        Ok((pair, checked?))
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

fn retry_mismatch<T>(
    files: &Files,
    carry: bool,
    mut attempt: impl FnMut(bool) -> Result<T>,
) -> Result<T> {
    let error = match attempt(carry) {
        Ok(checked) => return Ok(checked),
        Err(error) if local_error(&error) => return Err(error),
        Err(error) => error,
    };
    log_retry(&error);
    files.discard()?;
    attempt(false).inspect_err(|error| {
        if !local_error(error) {
            let _ = files.discard();
        }
    })
}

fn local_error(error: &anyhow::Error) -> bool {
    // A check that ran out of time proves nothing against the images.
    matches!(
        error.downcast_ref::<Refusal>(),
        Some(Refusal::Local { .. } | Refusal::IntegrityTimeout)
    ) || error.is::<std::collections::TryReserveError>()
        || error
            .downcast_ref::<rusqlite::Error>()
            .is_some_and(local_sqlite)
        || error.downcast_ref::<io::Error>().is_some_and(|error| {
            !matches!(
                error.kind(),
                io::ErrorKind::InvalidData | io::ErrorKind::UnexpectedEof
            )
        })
}

fn sqlite_failure(
    error: &rusqlite::Error,
    stage: &'static str,
    table: &'static str,
) -> anyhow::Error {
    if local_sqlite(error) {
        Refusal::Local { operation: stage }.into()
    } else {
        BuildFailure {
            stage,
            table,
            detail: "",
        }
        .into()
    }
}

fn check_failure(error: &anyhow::Error, stage: &'static str) -> anyhow::Error {
    if local_error(error) {
        local_failure(stage)
    } else {
        failure(stage)
    }
}

fn local_failure(operation: &'static str) -> anyhow::Error {
    Refusal::Local { operation }.into()
}

fn log_retry(error: &anyhow::Error) {
    let (stage, table) = if let Some(error) = error.downcast_ref::<BuildFailure>() {
        (error.stage, error.table)
    } else {
        match error.downcast_ref::<Refusal>() {
            Some(Refusal::Invalid { table, .. }) => ("check image", *table),
            _ => ("build image", ""),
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

struct Attempt {
    fingerprints: [Fingerprint; 2],
    rebuilt: [bool; 2],
    private_expiry: [Option<i64>; 2],
}

impl<F: FnMut(Boundary, &Files, &Connection) -> Result<()>> Build<'_, F> {
    fn attempt(&mut self, append: bool, mut private_expiry: [Option<i64>; 2]) -> Result<Attempt> {
        // Small-table deletions can survive in a piece even after secure_delete
        // has cleared the local pages. Rebuild both images to end inheritance.
        let append = append && !private_expiry.iter().flatten().any(|&t| self.expiry_due(t));
        for (kind, oldest) in KINDS.into_iter().zip(&mut private_expiry) {
            *oldest = oldest.map(|t| t.min(self.now));
            self.write(kind, append, oldest)?;
        }
        self.boundary(Boundary::DirectorySynced)?;
        let (fingerprints, expiry) = self.check()?;
        if !append {
            ensure!(
                expiry.iter().all(|x| x.expired == 0),
                failure("check rebuilt image expiry")
            );
            return Ok(Attempt {
                fingerprints,
                rebuilt: [true; 2],
                private_expiry,
            });
        }

        let mut rebuilt = [false; 2];
        let mut changed = false;
        for (((kind, stats), rebuilt), private) in KINDS
            .into_iter()
            .zip(expiry)
            .zip(&mut rebuilt)
            .zip(&mut private_expiry)
        {
            let oldest = stats.oldest;
            if stats.expired > stats.rows / 4
                || (kind == ImageKind::Names && oldest.is_some_and(|t| self.expiry_due(t)))
            {
                self.write(kind, false, private)?;
                *rebuilt = true;
                changed = true;
            } else if oldest != stats.stored {
                self.set_expiry(kind, oldest)?;
                changed = true;
            }
        }
        // A new identity seals both images afresh, whichever was rebuilt.
        if rebuilt.contains(&true) {
            private_expiry = [None; 2];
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
            return Ok(Attempt {
                fingerprints: checked,
                rebuilt,
                private_expiry,
            });
        }
        Ok(Attempt {
            fingerprints,
            rebuilt,
            private_expiry,
        })
    }

    fn expiry_due(&self, oldest: i64) -> bool {
        self.now.saturating_sub(oldest) >= 30 * DAY
    }

    fn boundary(&mut self, boundary: Boundary) -> Result<()> {
        (self.fault)(boundary, self.files, self.db)
    }

    fn check(&mut self) -> Result<([Fingerprint; 2], [verify::Expiry; 2])> {
        self.boundary(Boundary::BeforeCheck)?;
        let [names, content] = self.files.fingerprints().map_err(|error| {
            if matches!(
                error.kind(),
                io::ErrorKind::InvalidData | io::ErrorKind::NotFound
            ) {
                failure("hash committed images")
            } else {
                local_failure("hash committed images")
            }
        })?;
        let (expiry, _) = verify::pair(
            self.db,
            self.files,
            self.input.backup_id,
            [names, content],
            self.now,
        )?;
        Ok(([names, content], expiry))
    }

    fn write(&mut self, kind: ImageKind, append: bool, private: &mut Option<i64>) -> Result<()> {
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
                *private = None;
            }
            for table in tables(kind) {
                let removed = table.write(build.db, kind, append, private.is_none())
                    .map_err(|error| {
                        error.downcast_ref::<rusqlite::Error>().map_or_else(
                            || BuildFailure { stage: "write", table: table.name, detail: "" }.into(),
                            |error| sqlite_failure(error, "write", table.name),
                        )
                    })?;
                if removed {
                    *private = Some(build.now);
                }
            }
            Ok(())
        }, kind)?;
        if staging.is_some() {
            self.files.remove_sidecars(kind)?;
            fs::rename(&path, &kept).map_err(|_| local_failure("replace image"))?;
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
                    .write(build.db, kind, true, false)
                    .map(|_| ())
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
            .map_err(|error| sqlite_failure(&error, "open image writer", ""))?;
        let result = self.write_attached(write, kind);
        if result.is_err() && !self.db.is_autocommit() {
            self.db
                .execute_batch("ROLLBACK")
                .map_err(|error| sqlite_failure(&error, "roll back image", ""))?;
        }
        self.db
            .execute_batch("DETACH DATABASE image")
            .map_err(|error| sqlite_failure(&error, "close image writer", ""))?;
        result?;
        let file = fs::File::open(path).map_err(|_| local_failure("open image for sync"))?;
        durability::sync(file).map_err(|_| local_failure("sync image file"))?;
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
            .map_err(|error| sqlite_failure(&error, "check image journal mode", ""))?;
        ensure!(
            mode.eq_ignore_ascii_case("delete"),
            failure("check image journal mode")
        );
        self.db
            .execute_batch(
                "PRAGMA image.secure_delete=ON; PRAGMA image.cache_size=-8192;
             PRAGMA image.synchronous=FULL; BEGIN;",
            )
            .map_err(|error| sqlite_failure(&error, "configure image writer", ""))?;
        write(self).map_err(|e| match e.downcast_ref::<rusqlite::Error>() {
            Some(error) => sqlite_failure(error, "write image", ""),
            None => e,
        })?;
        self.boundary(Boundary::Rows(kind))?;
        self.db
            .execute_batch("COMMIT")
            .map_err(|error| sqlite_failure(&error, "commit image", ""))?;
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
            .map_err(|_| local_failure("create private image scratch"))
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
        if remove().map_err(|_| local_failure("remove abandoned image scratch"))? {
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
        let Some(expected) = mark.files() else {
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
        let fd = fs::File::open(&self.0).map_err(|_| local_failure("open image directory"))?;
        durability::sync_directory(fd).map_err(|_| local_failure("sync image directory"))
    }
}

fn remove(path: &Path) -> Result<()> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(_) => Err(local_failure("remove abandoned image file")),
    }
}

/// Displace only the image files and their sidecars, never the directory or
/// other entries. Called under the named recovery's writer lock.
pub(crate) fn discard_displaced(directory: &Path) -> Result<()> {
    match directory.symlink_metadata() {
        Ok(metadata) => {
            ensure!(
                metadata.is_dir(),
                "The displaced image directory is not a directory"
            );
            Files::new(directory)?.discard()
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.into()),
    }
}

#[cfg(test)]
mod tests;
