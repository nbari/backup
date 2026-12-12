use crate::{
    storage::DestinationKind,
    utils::{
        crypto::{content_key_aad, encrypt, generate_file_key},
        format::escaped_path,
        hash::{BlobDigest, ContentId},
        stat::{Attributes, Observed, Signature, Special, Unchecked, from_stored, to_stored},
    },
};
use anyhow::{Result, anyhow, ensure};
use base64::{Engine as _, engine::general_purpose};
use r2d2::Pool;
use r2d2_sqlite::SqliteConnectionManager;
use rusqlite::{
    Connection, OpenFlags, OptionalExtension, Transaction, TransactionBehavior, params,
    types::{FromSql, FromSqlError, FromSqlResult, ToSql, ToSqlOutput, ValueRef},
};
use scheduled_thread_pool::{OnPoolDropBehavior, ScheduledThreadPool};
use std::{
    cmp,
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    ffi::{OsStr, OsString},
    os::unix::ffi::{OsStrExt, OsStringExt},
    path::{Path, PathBuf},
    sync::Arc,
};
use x25519_dalek::PublicKey;

mod check;
mod contents;
mod holding;
mod pack_supply;
mod packs;
use contents::layout_in;
pub use contents::{Layout, ManifestChunk, Recorded};
pub(crate) use pack_supply::{PackSource, RepairWork};
pub(crate) use packs::{EncodingSource, PackToCheck};
pub use packs::{PackEntry, PackIntent, PackProposal};

/// The catalog format, kept in `PRAGMA user_version`. A catalog with any
/// other number is refused: there are no migrations yet, and a format this
/// binary does not know must not be written to.
///
/// Every change to the schema gets a new number, however small: format 1 had the
/// same columns in tables that were not `STRICT`, format 2 knew which content
/// a backup holds but not which destination stores it, format 4 could record
/// blobs of version 1, which are no longer read (they can only be opened whole
/// in memory), and format 5 (the same tables as this one) kept a random naming
/// key, sealed to the public key, where it is now derived from the recovery
/// phrase: the content ids of such a catalog are not those of its phrase.
/// Format 6 (the same tables as this one) recorded copies at the top of a
/// destination's directory, where they are now under the backup's namespace.
/// Format 7 sealed a version at a destination once the destination held its
/// blobs, without the catalog that opens them. Format 8 (never released) had
/// no bound on a generation and let credit go above the floor, and format 9
/// (never released either) could hold a backup that `new` had not finished.
/// Format 10 (never released) had no attempt number for an intended write,
/// nor an index of file names by content, and format 11 (never released) did
/// not count the copies recorded lost. Formats 12 and 13 (0.4.0 and 0.4.1, the
/// same tables as this one) were one format in two numbers: a catalog took 13
/// when it enrolled its first S3 destination, so that 0.4.0, which knew no
/// S3, could not open it. Format 14 kept a content id as 64 hexadecimal
/// characters of text, format 15 had no attributes of an entry and no
/// stat cache, format 16 recorded regular files only, and format 17 kept the
/// modification time of an entry in nanoseconds, which do not reach past 2262.
/// Format 23 had no fields left out of a cache row and no volume identity of
/// a mount point. Format 24 had no pack maps or pack write records.
/// Format 25 did not keep retired pack key identifiers.
/// Format 26 had no content manifests or layout row.
/// Format 27 had no per-destination seal generation for versions.
/// Format 29 did not track which pack maps need to be checked before reclaiming.
/// Format 30 still created whole-file blob catalogs by default.
pub(crate) const CATALOG_FORMAT: i64 = 31;

/// The highest generation a catalog allocates. A threshold one above it
/// (`needs_gen`, `rekey_gen`, `copies_changed_gen`) is never reached by any
/// credit, and is still a number SQLite keeps as an integer. A destination
/// whose heads go past it is not one this catalog published to.
pub const GENERATION_MAX: i64 = 1 << 62;

/// What marks a database as a backup catalog, kept in `PRAGMA application_id`
/// ("bckp"). The format number alone says nothing about whose database it is.
const APPLICATION_ID: i64 = 0x6263_6B70;

/// How a database is opened to look at it without changing it.
const READ_ONLY: OpenFlags =
    OpenFlags::SQLITE_OPEN_READ_ONLY.union(OpenFlags::SQLITE_OPEN_NO_MUTEX);

/// The table 0.1.x recorded versions in. It knew neither mark; its catalogs are
/// recognised by this table, and because the table is called `Versions` now, a
/// 0.1.x binary fails when it opens a current catalog instead of writing to it.
const EARLIER_VERSIONS_TABLE: &str = "BackupVersions";

/// A source file as a scan found it: its path, and the id of its content (the
/// keyed hash of its bytes).
/// What the stat cache has of the files of one directory that a scan may
/// trust ([`SqliteCatalog::cached_directory`]), by name.
#[derive(Debug, Default)]
pub struct CachedFiles {
    files: HashMap<OsString, (ContentId, Signature)>,
    /// The fields the observation of a file was not checked on, for the
    /// files that have any (`StatCache.weak`): apart, and empty unless a run
    /// left a field out, so that a file costs no more memory without them.
    weak: HashMap<OsString, Unchecked>,
}

impl CachedFiles {
    /// The content on record of the file `name`, when the cache has it seen
    /// with `signature`, the fields of `unchecked` left out: the file is the
    /// one that was read, and is not read again. With it, the fields the
    /// new observation was not checked on: those of the row, and those of
    /// `unchecked` that differ now. A row that was not checked on a field
    /// compared now is no evidence of it: the file is read.
    #[must_use]
    pub fn unchanged(
        &self,
        name: &OsStr,
        signature: &Signature,
        unchecked: Unchecked,
    ) -> Option<(ContentId, Unchecked)> {
        let (id, cached) = self.files.get(name)?;
        let weak = if self.weak.is_empty() {
            Unchecked::NONE
        } else {
            self.weak.get(name).copied().unwrap_or(Unchecked::NONE)
        };
        (unchecked.has(weak) && signature.matches_but(cached, unchecked))
            .then(|| (*id, weak.with(signature.differing(cached, unchecked))))
    }
}

/// An entry a scan found that is not a regular file: a directory, a link, a
/// pipe, a socket or a device. It has no content.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ScannedEntry {
    pub path: PathBuf,
    pub special: Special,
    pub attributes: Attributes,
}

#[derive(Clone, Debug)]
pub struct ScannedFile {
    pub path: PathBuf,
    pub hash: ContentId,
    /// The file as it was when its content was read, or found unchanged.
    pub observed: Observed,
    /// Whether the next scan has to read it whatever it finds.
    pub racy: bool,
    /// Whether it changed while it was read.
    pub torn: bool,
    /// The fields its content was not checked on (`StatCache.weak`): found
    /// unchanged with them left out, and different from the row before.
    pub weak: Unchecked,
}

impl ScannedFile {
    /// A file a test records: nothing observed, and to be read again.
    #[cfg(test)]
    #[must_use]
    pub fn of(path: impl Into<PathBuf>, hash: ContentId) -> Self {
        Self {
            path: path.into(),
            hash,
            observed: Observed::default(),
            racy: true,
            torn: false,
            weak: Unchecked::NONE,
        }
    }
}

/// A content id is bound and read as its 32 bytes, the one place the catalog
/// converts it; a value of another length is refused.
impl ToSql for ContentId {
    fn to_sql(&self) -> rusqlite::Result<ToSqlOutput<'_>> {
        Ok(ToSqlOutput::Borrowed(ValueRef::Blob(self.as_bytes())))
    }
}

impl FromSql for ContentId {
    fn column_result(value: ValueRef<'_>) -> FromSqlResult<Self> {
        let bytes = value.as_blob()?;
        <[u8; 32]>::try_from(bytes)
            .map(Self::from_bytes)
            .map_err(|_| FromSqlError::InvalidBlobSize {
                expected_size: 32,
                blob_size: bytes.len(),
            })
    }
}

/// A place the backup's blobs are stored in (a `Destinations` row).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Destination {
    pub id: i64,
    pub kind: DestinationKind,
    /// The target as it is stored: never printed (see [`Destination::label`]).
    pub target: String,
    /// The identity in the marker it was enrolled with; every local
    /// destination has one.
    pub ident: Option<[u8; 16]>,
    /// What is on record of the heads there.
    pub heads: KnownHeads,
}

impl Destination {
    /// What the destination is called in a message (see
    /// [`crate::storage::label`]).
    #[must_use]
    pub fn label(&self) -> String {
        crate::storage::label(self.kind, self.id, &self.target)
    }
}

impl DestinationSeal {
    /// What the destination is called in a message (see
    /// [`crate::storage::label`]).
    #[must_use]
    pub fn label(&self) -> String {
        crate::storage::label(self.kind, self.dest_id, &self.target)
    }
}

/// What a catalog knows of the heads at a destination.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct KnownHeads {
    /// The last generation whose catalog and head are confirmed there (0:
    /// none): the credit of the destination.
    pub acked_gen: i64,
    /// The newest authenticated head known to be there, and the BLAKE3 of its
    /// bytes: what the destination may never go below. A confirmation raises
    /// it with the credit; a recovered catalog knows it of its source before
    /// any credit.
    pub floor: Option<(u64, [u8; 32])>,
}

/// The identities of destinations that are added, by target: those that
/// enrollment gave them.
pub type Idents = BTreeMap<String, [u8; 16]>;

/// What a catalog knows of one generation that a destination may hold.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct HeadEvidence {
    /// The BLAKE3 of the head this catalog made for the destination, if it
    /// made one.
    pub ours: Option<[u8; 32]>,
    /// The BLAKE3 of the sealed catalog of the generation, if this catalog
    /// published it.
    pub catalog: Option<[u8; 32]>,
}

/// What a recovery took from the destination it recovers from, once it was
/// authenticated: the head it recovers by, and where the destination is now
/// ([`SqliteCatalog::adopt_recovered`]).
#[derive(Clone, Copy, Debug)]
pub struct RecoveredFrom<'a> {
    /// The identity in the destination's marker, which the head binds.
    pub ident: [u8; 16],
    /// Where the destination is now.
    pub target: &'a str,
    /// The other targets on record that lead to the directory where it is
    /// now (another spelling of it, a link to it): they are detached too.
    pub aliases: &'a [String],
    /// The generation of the head.
    pub generation: u64,
    /// The BLAKE3 of the head's bytes.
    pub head_digest: [u8; 32],
    /// The length and the BLAKE3 of the sealed catalog the head names.
    pub catalog: BlobDigest,
    /// The latest completed version the head says its catalog holds.
    pub latest_version: u64,
}

/// What a recovery changed of the destinations on record.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Rebound {
    /// Where the destination recovered from was on record, when it is now
    /// somewhere else.
    pub moved_from: Option<String>,
    /// The destinations that were on record where it is now, detached: the
    /// target of each as it was, and as it is now.
    pub detached: Vec<(String, String)>,
    /// The latest version the destination recovered from holds in full (every
    /// blob of it on record there), if it holds one.
    pub held: Option<u64>,
    /// The S3 destinations on record where it is now that were never
    /// enrolled, removed (by their labels): nothing was on record of them.
    pub removed: Vec<String>,
}

/// The publication a destination has the credit of
/// ([`SqliteCatalog::credited_publications`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CreditedPublication {
    pub dest_id: i64,
    pub generation: u64,
    /// The BLAKE3 of the head made for the destination.
    pub head: [u8; 32],
    /// The digest of the sealed catalog.
    pub catalog: BlobDigest,
}

/// A publication of the catalog that is not confirmed everywhere it was
/// meant for yet: what it is, and where it is still to be confirmed.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PendingPublication {
    pub generation: u64,
    /// The length and the BLAKE3 of the sealed catalog, as it is stored.
    pub catalog: BlobDigest,
    /// The latest completed version that it has.
    pub latest_version: u64,
    /// The destinations it is still to be confirmed at, and the BLAKE3 of the
    /// head made for each.
    pub heads: Vec<(i64, [u8; 32])>,
}

/// What one destination holds of a version.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DestinationSeal {
    pub dest_id: i64,
    pub kind: DestinationKind,
    /// The target as it is stored: never printed (see
    /// [`DestinationSeal::label`]).
    pub target: String,
    /// When the destination came to hold every blob of the version (Unix
    /// seconds); `None` while a blob is missing there.
    pub held_at: Option<i64>,
    /// Whether the version is sealed there: the destination holds every blob
    /// of it, and a catalog that has the version and the keys of those blobs
    /// is published there, so the version can be recovered from that
    /// destination alone.
    pub sealed: bool,
}

/// What became of one blob copy, as `verify` found or left it, or as a run
/// made it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CopyState {
    /// Written to the destination now.
    Uploaded,
    /// Recorded as stored, and found in place.
    Verified,
    /// Not at the destination, and not restored there.
    Lost,
}

/// What is recorded of a blob that was sealed now (see
/// [`SqliteCatalog::propose`]): the key it was sealed under, wrapped,
/// and the digest that tells its copies from anything else.
#[derive(Clone, Copy, Debug)]
pub struct SealedKey<'a> {
    /// The content key, wrapped to the backup's public key.
    pub wrapped: &'a [u8],
    /// The ephemeral public key the content key was wrapped with.
    pub eph: &'a [u8; 32],
    /// The digest of the sealed blob.
    pub digest: BlobDigest,
}

/// A write of a blob that may have left an object at a destination (see
/// [`SqliteCatalog::intend_write`]), as reconciliation finds it on record.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WriteIntent {
    /// The content id.
    pub hash: ContentId,
    /// Where the blob was to be written.
    pub dest_id: i64,
    /// The digest of the blob that was to be written.
    pub digest: BlobDigest,
    /// Which write it is: what is found or done of it counts only for it.
    pub attempt: i64,
    /// The object found there was another blob: it is left as it is, and
    /// nothing is written there in its place.
    pub conflict: bool,
}

/// A write or a new encoding that the catalog does not allow now, and why
/// (see [`SqliteCatalog::propose`] and [`SqliteCatalog::intend_write`]): the
/// content cannot be stored there in this command, which is not a failure of
/// the catalog.
#[derive(Debug)]
pub struct Refused(pub String);

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Refused {}

/// What reconciliation found where a write was intended, when it was not
/// the blob of the intent (that is recorded as a copy, with
/// [`SqliteCatalog::record_written_copy`]).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IntentFound {
    /// No object at the name of the blob.
    Absent,
    /// Another object at its name: another length, or other bytes.
    Foreign,
}

/// One scan to record as a version (see [`SqliteCatalog::record_scan`]).
pub struct ScanRecord<'a> {
    /// Wraps the key that is made up for content that was stored nowhere: its
    /// row needs one, and a run that stores the content later replaces it.
    pub public_key: PublicKey,
    pub version: i64,
    pub scanned_files: &'a [ScannedFile],
    /// The entries that are not regular files.
    pub others: &'a [ScannedEntry],
    /// What the scan could not read. An entry the scan did not find ends
    /// only where it was confirmed absent: unless one of these covers it,
    /// its entry is carried into the version as it was.
    pub unread: &'a [UnreadRoot],
    /// The mount points the scan found, with the device and the file number
    /// of the root of what is mounted on each. Those of the version before that the scan carries (they
    /// were not found as they are under what it could not read, or nothing
    /// is mounted there now) stay mount points of the version.
    pub mounts: &'a [MountPoint],
    /// The mount points of the version before let go in this run: never
    /// carried, whatever covers them.
    pub let_go: &'a [PathBuf],
    /// Files whose entries the next scan reads whatever it finds: the run
    /// left them out of the version (a read of them did not give the content
    /// they were scanned with, or failed), so what is kept of them is not to
    /// be trusted.
    pub read_again: &'a [PathBuf],
    /// The destinations whose records the run took as they are (admitted):
    /// only there does a version come to be held. A destination that was
    /// refused keeps what it held, and no more, until it is admitted again.
    /// `None`: every destination (a catalog that is tested alone).
    pub admitted: Option<&'a [i64]>,
}

/// A directory a volume is mounted on, as a scan found it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MountPoint {
    pub path: PathBuf,
    /// The device and the file number of the root of what is mounted there.
    pub dev: u64,
    pub ino: u64,
    /// The identity of the volume (`walk::Volume::id`): a scan that finds
    /// another one there does not trust the stat cache of its files, nor,
    /// where a change time is no evidence (`--ignore-ctime`, FAT and
    /// exFAT), one that finds none to compare. `None`: not told.
    pub volume_id: Option<u64>,
}

/// A path a scan could not read, nor tell absent: a file it could not read,
/// or a directory it could not list or go through (`subtree`: then also
/// everything below it). What a version had there is carried into the next
/// one as it was.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UnreadRoot {
    pub path: PathBuf,
    pub subtree: bool,
    pub reason: String,
}

impl UnreadRoot {
    /// Whether the entry at `path` is among what was not read.
    #[must_use]
    pub fn covers(&self, path: &Path) -> bool {
        path == self.path || (self.subtree && path.starts_with(&self.path))
    }
}

/// What a scan carries of the version before it: the entries that its
/// unread roots cover, unless the scan found a path above one to be
/// something other than a directory (then nothing can be below it). Whether
/// the scan saw the entry itself is asked apart.
#[derive(Debug, Default)]
pub struct Carried {
    exact: HashSet<PathBuf>,
    subtrees: HashSet<PathBuf>,
    /// The paths the scan found to be something other than a directory.
    not_directories: HashSet<PathBuf>,
}

impl Carried {
    /// Whether something at or below `path` was not read.
    fn unread_at_or_below(&self, path: &Path) -> bool {
        self.exact
            .iter()
            .chain(&self.subtrees)
            .any(|root| root.starts_with(path))
    }

    /// What `unread` covers, given what the scan saw: its regular files,
    /// and its other entries.
    pub fn new<'a>(
        unread: impl IntoIterator<Item = &'a UnreadRoot>,
        files: &[ScannedFile],
        others: &[ScannedEntry],
    ) -> Self {
        let mut carried = Self::default();
        for root in unread {
            let roots = if root.subtree {
                &mut carried.subtrees
            } else {
                &mut carried.exact
            };
            roots.insert(root.path.clone());
        }
        if !carried.is_empty() {
            carried.not_directories = files
                .iter()
                .map(|file| file.path.clone())
                .chain(
                    others
                        .iter()
                        .filter(|other| other.special != Special::Directory)
                        .map(|other| other.path.clone()),
                )
                .collect();
        }
        carried
    }

    /// Whether nothing is carried.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.exact.is_empty() && self.subtrees.is_empty()
    }

    /// Whether the entry at `path`, if the scan did not see it, is carried.
    #[must_use]
    pub fn carries(&self, path: &Path) -> bool {
        if path
            .ancestors()
            .skip(1)
            .any(|above| self.not_directories.contains(above))
        {
            return false;
        }
        self.exact.contains(path) || path.ancestors().any(|at| self.subtrees.contains(at))
    }
}

/// A content as a check goes through it ([`SqliteCatalog::contents_page`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContentToCheck {
    pub file_id: i64,
    /// Its content id.
    pub id: ContentId,
    /// The destinations recorded as holding its blob.
    pub holders: Vec<i64>,
    /// Whether a version has it, so that every destination is to hold its
    /// blob.
    pub owed: bool,
    /// The digest of the blob on record, if one was stored.
    pub digest: Option<BlobDigest>,
    /// The paths of its files in the version the sources were asked for.
    pub sources: Vec<PathBuf>,
}

/// A regular file of a version: its path, its content and what a restore
/// applies to it besides.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct RestoreEntry {
    pub path: PathBuf,
    pub hash: ContentId,
    pub attributes: Attributes,
    /// The set of names of one file (hard links) it is in, in its version.
    pub link_group: Option<i64>,
}

/// A file entry for browsing: its stable id (`Entries.entry_id`) and full path.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct ViewEntry {
    pub id: i64,
    pub path: PathBuf,
}

#[derive(Clone)]
pub struct SqliteCatalog {
    db_path: PathBuf,
    pool: Arc<Pool<SqliteConnectionManager>>,
}

impl SqliteCatalog {
    /// Initialize a metadata catalog database.
    ///
    /// # Errors
    /// Returns an error if the database cannot be initialized.
    pub fn initialize(db_path: &Path) -> Result<Self> {
        Self::initialize_with_layout(db_path, Layout::Packs)
    }

    pub(crate) fn initialize_with_layout(db_path: &Path, layout: Layout) -> Result<Self> {
        create_schema_with_layout(db_path, layout)?;
        Self::open(db_path)
    }

    /// Open an existing metadata catalog database.
    ///
    /// # Errors
    /// Returns an error if the connection pool cannot be created, or if the
    /// catalog is not in the format this version supports.
    pub fn open(db_path: &Path) -> Result<Self> {
        let db_path = &catalog_file(db_path)?;
        // Look before touching anything: the pool switches the database to WAL,
        // and a database that is not a catalog in this format stays as it is.
        {
            let conn = Connection::open_with_flags(db_path, READ_ONLY)?;
            check_catalog_format(&conn)?;
        }
        let pool = create_connection_pool(db_path)?;
        Ok(Self {
            db_path: db_path.clone(),
            pool,
        })
    }

    /// Open an existing catalog to read it, for a command that changes nothing.
    ///
    /// The database is opened read-only and left in the journal mode it has, so
    /// a catalog that cannot be written (its file, or the volume it is on) can
    /// be read. What another command commits meanwhile is seen. A method that
    /// writes fails on a catalog opened this way.
    ///
    /// Nothing in the catalog changes. Beside it, where the directory can be
    /// written, `SQLite` makes the two files through which readers and writers
    /// of a write-ahead log share a database (`-shm`, and an empty `-wal`), if
    /// they are not there: that is what keeps a reader right while a run
    /// writes.
    ///
    /// A catalog in a directory that cannot be written is read as the file it
    /// is, on the understanding that nobody writes to it meanwhile: `SQLite`
    /// cannot share it with a writer there. It is refused when changes are
    /// waiting in its write-ahead log, which a reader of the file alone would
    /// not see, or when its rollback journal has a change to take back.
    ///
    /// # Errors
    /// Returns an error if the catalog cannot be read, or if it is not in the
    /// format this version supports.
    pub fn open_to_read(db_path: &Path) -> Result<Self> {
        let db_path = &catalog_file(db_path)?;
        let reading = how_to_read(db_path)?;
        let pool = create_reading_pool(db_path, reading)?;
        Ok(Self {
            db_path: db_path.clone(),
            pool,
        })
    }

    #[must_use]
    pub fn db_path(&self) -> &Path {
        &self.db_path
    }

    /// Read the backup public key.
    ///
    /// # Errors
    /// Returns an error if the public key cannot be read or decoded.
    pub fn public_key(&self) -> Result<PublicKey> {
        public_key_in(&*self.pool.get()?)
    }

    /// Save the backup public key.
    ///
    /// # Errors
    /// Returns an error if the key cannot be stored.
    pub fn save_public_key(&self, public_key: &PublicKey) -> Result<()> {
        let mut conn = self.pool.get()?;
        let tx = conn.transaction()?;
        save_public_key_in(&tx, public_key)?;
        tx.commit()?;
        Ok(())
    }

    /// Save the definition of a new backup in one transaction: its public
    /// key, directories, files and destinations (see [`Self::save_files`] and
    /// [`Self::save_destinations`]). A catalog has all of it or none.
    ///
    /// # Errors
    /// Returns an error if the definition cannot be written.
    pub fn save_definition(
        &self,
        public_key: &PublicKey,
        directories: &[PathBuf],
        files: &[PathBuf],
        destinations: &[String],
        idents: &Idents,
    ) -> Result<()> {
        let mut conn = self.pool.get()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        save_public_key_in(&tx, public_key)?;
        save_directories_in(&tx, directories)?;
        save_files_in(&tx, files)?;
        for target in destinations {
            add_destination(&tx, target, idents.get(target))?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Save configured backup directories.
    ///
    /// # Errors
    /// Returns an error if any directory cannot be stored.
    pub fn save_directories(&self, dirs: &[PathBuf]) -> Result<()> {
        let mut conn = self.pool.get()?;
        let tx = conn.transaction()?;
        save_directories_in(&tx, dirs)?;
        tx.commit()?;

        Ok(())
    }

    /// Save configured backup files.
    ///
    /// # Errors
    /// Returns an error if any file path cannot be stored.
    pub fn save_files(&self, files: &[PathBuf]) -> Result<()> {
        let mut conn = self.pool.get()?;
        let tx = conn.transaction()?;
        save_files_in(&tx, files)?;
        tx.commit()?;

        Ok(())
    }

    /// Replace the configured directories with the given set.
    ///
    /// # Errors
    /// Returns an error if the directories cannot be stored.
    pub fn set_directories(&self, dirs: &[PathBuf]) -> Result<()> {
        let mut conn = self.pool.get()?;
        let tx = conn.transaction()?;
        set_paths_in(&tx, "config_directories", dirs)?;
        tx.commit()?;
        Ok(())
    }

    /// Replace the configured directories, files and destinations at once
    /// (see [`Self::set_destinations`]): an edit is saved whole or not at
    /// all, so a destination that is refused leaves the sources as they
    /// were.
    ///
    /// # Errors
    /// Returns an error if any of them cannot be stored: nothing is changed
    /// then.
    pub fn set_definition(
        &self,
        dirs: &[PathBuf],
        files: &[PathBuf],
        destinations: &[String],
        idents: &Idents,
    ) -> Result<Vec<(String, String)>> {
        let mut conn = self.pool.get()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        set_paths_in(&tx, "config_directories", dirs)?;
        set_paths_in(&tx, "config_files", files)?;
        let reattached = set_destinations_in(&tx, destinations, idents)?;
        tx.commit()?;
        Ok(reattached)
    }

    /// Replace the configured files with the given set (stored verbatim).
    ///
    /// # Errors
    /// Returns an error if the files cannot be stored.
    pub fn set_files(&self, files: &[PathBuf]) -> Result<()> {
        let mut conn = self.pool.get()?;
        let tx = conn.transaction()?;
        set_paths_in(&tx, "config_files", files)?;
        tx.commit()?;
        Ok(())
    }

    /// Return configured backup directories.
    ///
    /// # Errors
    /// Returns an error if the directories cannot be read.
    pub fn configured_directories(&self) -> Result<Vec<PathBuf>> {
        let conn = self.pool.get()?;
        configured_directories(&conn)
    }

    /// Return configured backup files.
    ///
    /// # Errors
    /// Returns an error if the files cannot be read.
    pub fn configured_files(&self) -> Result<Vec<PathBuf>> {
        let conn = self.pool.get()?;
        configured_files(&conn)
    }

    /// Whether this content has a blob-layout row in the catalog.
    /// The row can exist before any destination has a copy.
    ///
    /// # Errors
    /// Returns an error if the catalog cannot be queried.
    pub fn is_stored(&self, hash: &ContentId) -> Result<bool> {
        let conn = self.pool.get()?;
        Ok(conn
            .prepare_cached(
                "SELECT EXISTS (SELECT 1 FROM Files WHERE hash = ?1 AND chunks IS NULL)",
            )?
            .query_row([hash], |row| row.get(0))?)
    }

    /// Return the wrapped content key (`encrypted_key`, `ephemeral_public_key`)
    /// for a content id — what restore needs to unwrap and decrypt the blob.
    ///
    /// # Errors
    /// Returns an error if the catalog cannot be queried or the stored key is malformed.
    pub fn wrapped_content_key(&self, hash: &ContentId) -> Result<Option<(Vec<u8>, [u8; 32])>> {
        let conn = self.pool.get()?;

        let row = conn
            .query_row(
                "SELECT encrypted_key, ephemeral_public_key FROM Files WHERE hash = ?1 AND chunks IS NULL",
                params![hash],
                |row| Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, Vec<u8>>(1)?)),
            )
            .optional()?;

        match row {
            Some((wrapped, eph)) => {
                let eph: [u8; 32] = eph
                    .try_into()
                    .map_err(|_| anyhow!("stored ephemeral public key has wrong length"))?;
                Ok(Some((wrapped, eph)))
            }
            None => Ok(None),
        }
    }

    /// A page of the contents a check goes through, in the order of their
    /// file ids: of at most `limit` contents with a file id above `after`,
    /// those that a version has or that have a copy on record. With
    /// `sources_at`, each comes with the paths of its files in that version.
    /// Gives the page, and the file id to go on after (none at the end).
    ///
    /// A check goes through a backup of any size in pages, so what it holds
    /// does not grow with the number of contents. A page is read in one
    /// transaction: it is the catalog as it was at one time. The sources of a
    /// content come in the order of their paths.
    ///
    /// # Errors
    /// Returns an error if the catalog cannot be read.
    pub fn contents_page(
        &self,
        after: i64,
        limit: usize,
        sources_at: Option<i64>,
    ) -> Result<(Vec<ContentToCheck>, Option<i64>)> {
        let mut conn = self.pool.get()?;
        // Deferred: a read, also of a catalog opened only to be read.
        let conn = conn.transaction()?;
        let mut page: BTreeMap<i64, ContentToCheck> = BTreeMap::new();
        {
            let mut stmt = conn.prepare_cached(
                "SELECT file_id, hash, blob_len, blob_hash,
                        EXISTS (SELECT 1 FROM Entries WHERE Entries.file_id = Files.file_id)
                 FROM Files
                 WHERE file_id > ?1
                 ORDER BY file_id
                 LIMIT ?2",
            )?;
            let mut rows = stmt.query(params![after, i64::try_from(limit)?])?;
            while let Some(row) = rows.next()? {
                let file_id: i64 = row.get(0)?;
                page.insert(
                    file_id,
                    ContentToCheck {
                        file_id,
                        id: row.get(1)?,
                        holders: Vec::new(),
                        owed: row.get(4)?,
                        digest: blob_digest_of(row.get(2)?, row.get(3)?)?,
                        sources: Vec::new(),
                    },
                );
            }
        }
        let (Some(&first), Some(&last)) = (page.keys().next(), page.keys().next_back()) else {
            return Ok((Vec::new(), None));
        };
        {
            let mut stmt = conn.prepare_cached(
                "SELECT file_id, dest_id
                 FROM BlobCopies
                 WHERE file_id BETWEEN ?1 AND ?2
                   AND state IN ('uploaded', 'verified')
                 ORDER BY file_id, dest_id",
            )?;
            let mut rows = stmt.query(params![first, last])?;
            while let Some(row) = rows.next()? {
                if let Some(content) = page.get_mut(&row.get(0)?) {
                    content.holders.push(row.get(1)?);
                }
            }
        }
        if let Some(version) = sources_at {
            let mut stmt = conn.prepare_cached(
                "SELECT Entries.file_id, Paths.path, Entries.name
                 FROM Entries
                 JOIN Paths ON Paths.path_id = Entries.path_id
                 WHERE Entries.file_id BETWEEN ?1 AND ?2
                   AND Entries.first_version <= ?3
                   AND (Entries.last_version IS NULL OR Entries.last_version >= ?3)",
            )?;
            let mut rows = stmt.query(params![first, last, version])?;
            while let Some(row) = rows.next()? {
                if let Some(content) = page.get_mut(&row.get(0)?) {
                    content.sources.push(joined_path(row.get(1)?, row.get(2)?));
                }
            }
        }
        conn.finish()?;
        let next = (page.len() == limit).then_some(last);
        Ok((
            page.into_values()
                .filter(|content| content.owed || !content.holders.is_empty())
                .map(|mut content| {
                    content.sources.sort();
                    content
                })
                .collect(),
            next,
        ))
    }

    /// The digest of the blob on record for one content id, if it has one.
    ///
    /// # Errors
    /// Returns an error if the catalog cannot be queried or the digest is malformed.
    pub fn blob_digest(&self, hash: &ContentId) -> Result<Option<BlobDigest>> {
        let conn = self.pool.get()?;
        let row: Option<(Option<i64>, Option<Vec<u8>>)> = conn
            .query_row(
                "SELECT blob_len, blob_hash FROM Files WHERE hash = ?1 AND chunks IS NULL",
                params![hash],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;

        match row {
            Some((len, hash)) => blob_digest_of(len, hash),
            None => Ok(None),
        }
    }

    /// For every content id the catalog knows, the destinations that are
    /// recorded as holding its blob. Content that was never stored anywhere is
    /// listed with no destination: its key is recorded, a blob under it is not.
    ///
    /// This includes the content that a run stored and no version has (yet): a
    /// run that was stopped before it recorded its version, or whose file was
    /// gone by then. A later run that finds the content again uses those copies.
    ///
    /// # Errors
    /// Returns an error if the catalog cannot be queried.
    pub fn recorded_copies(&self) -> Result<HashMap<ContentId, Vec<i64>>> {
        let conn = self.pool.get()?;
        recorded_copies(&conn, false)
    }

    /// Like [`Self::recorded_copies`], for the content of the versions only:
    /// what a restore of some version needs. Content that no version has is
    /// owed to nobody, so nothing is missing where a destination lacks it.
    ///
    /// # Errors
    /// Returns an error if the catalog cannot be queried.
    pub fn recorded_copies_of_versions(&self) -> Result<HashMap<ContentId, Vec<i64>>> {
        let conn = self.pool.get()?;
        recorded_copies(&conn, true)
    }

    /// Record what became of blob copies: what `verify` found and what a
    /// repair did, and the copy that a run made of a blob that another
    /// destination holds (under the key on record; a blob that was sealed now
    /// is recorded by [`Self::record_written_copy`]).
    ///
    /// A destination that lost one of the blobs of a version stops holding
    /// the version here, at once, and with that the version loses its seal
    /// there. What a destination comes to hold is not worked out here: that
    /// reads the file names of the versions, so it is done once for many
    /// copies, by [`Self::hold_complete_versions`] at the end of a repair and
    /// by [`Self::record_scan`] at the end of a run. Until then a version that
    /// the destination holds in full is merely not shown as such.
    ///
    /// A copy written or lost changes what the next published catalog says,
    /// so it is owed to every destination (`copies_changed_gen`).
    ///
    /// # Errors
    /// Returns an error if a content id is not in the catalog or the update fails.
    pub fn record_copy_states(&self, changes: &[(ContentId, i64, CopyState)]) -> Result<()> {
        let mut conn = self.pool.get()?;
        // The write lock from the start: a transaction that reads first and
        // then finds another writer in its way fails instead of waiting.
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

        for (hash, dest_id, state) in changes {
            holds_records(&tx, *dest_id)?;
            let file_id = get_blob_file_id(&tx, hash)?
                .ok_or_else(|| anyhow!("No content {hash} in the catalog"))?;
            match state {
                CopyState::Uploaded => {
                    record_uploaded_copy(&tx, file_id, hash, *dest_id)?;
                    note_copies_changed(&tx)?;
                }
                // Only a copy that counts is confirmed: one that is not on
                // record (any more) becomes a copy by being written.
                CopyState::Verified => {
                    tx.execute(
                        "UPDATE BlobCopies
                         SET state = 'verified', verified_at = unixepoch()
                         WHERE file_id = ?1 AND dest_id = ?2
                           AND state IN ('uploaded', 'verified')",
                        params![file_id, dest_id],
                    )?;
                }
                CopyState::Lost => {
                    tx.execute(
                        "UPDATE Generations SET losses = losses + 1
                         WHERE EXISTS (
                             SELECT 1 FROM BlobCopies
                             WHERE file_id = ?1 AND dest_id = ?2
                               AND state IN ('uploaded', 'verified')
                         )",
                        params![file_id, dest_id],
                    )?;
                    tx.execute(
                        "INSERT INTO BlobCopies (file_id, dest_id, state)
                         VALUES (?1, ?2, 'pending')
                         ON CONFLICT (file_id, dest_id) DO UPDATE
                         SET state = 'pending', uploaded_at = NULL, verified_at = NULL",
                        params![file_id, dest_id],
                    )?;
                    release_versions_with(&tx, file_id, *dest_id)?;
                    note_copies_changed(&tx)?;
                }
            }
        }

        tx.commit()?;

        Ok(())
    }

    /// Adopt this catalog, which a recovery took from the destination
    /// `from` (see DESIGN §8), in one transaction: its latest version must be
    /// the one the head names. The destination with the identity of the head
    /// is where it is now (one that was on record there is detached: its disk
    /// is at no path until `edit` points it at one). The publication of the
    /// head, which the catalog it seals could not hold, is on record, the
    /// head at that destination is acknowledged and is its floor, and its
    /// credit is none: what it seals is published there again before it is
    /// sealed there. No generation up to the head's is allocated again.
    ///
    /// # Errors
    /// Returns an error if the catalog is not the one the head names (another
    /// latest version, no destination of that identity, a publication of that
    /// generation on record already), or cannot be written.
    pub fn adopt_recovered(&self, from: &RecoveredFrom<'_>) -> Result<Rebound> {
        let mut conn = self.pool.get()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let generation = i64::try_from(from.generation)?;
        let latest_version = i64::try_from(from.latest_version)?;

        let latest: Option<i64> = tx.query_row(
            "SELECT MAX(version_id) FROM Versions WHERE completed_at IS NOT NULL",
            [],
            |row| row.get(0),
        )?;
        if latest != Some(latest_version) {
            return Err(anyhow!(
                "the catalog holds {} as its latest version, and its head names version \
                 {latest_version}",
                latest.map_or_else(|| "no version".to_string(), |latest| latest.to_string())
            ));
        }
        let layout = DestinationKind::of_target(from.target);
        let (dest_id, kind, target) = destination_of_identity(&tx, &from.ident, layout)?;

        let mut rebound = Rebound::default();
        let mut at_its_place: Vec<&str> = from.aliases.iter().map(String::as_str).collect();
        if target != from.target {
            at_its_place.push(from.target);
        }
        for there in at_its_place {
            give_up_place(&tx, there, dest_id, &mut rebound)?;
        }
        if target != from.target {
            tx.execute(
                "UPDATE Destinations SET kind = ?3, target = ?2 WHERE dest_id = ?1",
                params![dest_id, from.target, layout.tag()],
            )?;
            rebound.moved_from = Some(crate::storage::label(kind, dest_id, &target));
        }
        let held: Option<i64> = tx.query_row(
            "SELECT MAX(version_id) FROM HeldVersions WHERE dest_id = ?1",
            params![dest_id],
            |row| row.get(0),
        )?;
        rebound.held = held.map(u64::try_from).transpose()?;

        tx.execute(
            "INSERT INTO Publications (gen, catalog_len, catalog_digest, latest_version, state)
             VALUES (?1, ?2, ?3, ?4, 'published')",
            params![
                generation,
                stored_len(&from.catalog)?,
                from.catalog.hash.as_slice(),
                latest_version
            ],
        )
        .map_err(|err| anyhow!("the publication of generation {generation}: {err}"))?;
        tx.execute(
            "INSERT INTO PublicationHeads (gen, dest_id, head_digest, state)
             VALUES (?1, ?2, ?3, 'acknowledged')",
            params![generation, dest_id, from.head_digest.as_slice()],
        )?;
        tx.execute(
            "UPDATE Destinations SET acked_gen = 0, floor_gen = ?2, floor_head = ?3
             WHERE dest_id = ?1",
            params![dest_id, generation, from.head_digest.as_slice()],
        )?;
        tx.execute(
            "UPDATE Generations SET catalog_gen = MAX(catalog_gen, ?1)",
            params![generation],
        )?;
        // The next catalog says where the destinations are now, as after an
        // `edit`: every destination is owed it.
        if rebound.moved_from.is_some() || !rebound.detached.is_empty() {
            note_copies_changed(&tx)?;
        }

        tx.commit()?;
        Ok(rebound)
    }

    /// How many copies that counted were recorded lost, ever: a number that
    /// only grows.
    ///
    /// # Errors
    /// Returns an error if the catalog cannot be read.
    pub fn losses(&self) -> Result<i64> {
        let conn = self.pool.get()?;
        Ok(conn.query_row("SELECT losses FROM Generations", [], |row| row.get(0))?)
    }

    /// Record completed versions newly held at these destinations.
    ///
    /// # Errors
    /// Returns an error if the records cannot be written.
    pub fn hold_complete_versions(&self, destinations: &[i64]) -> Result<()> {
        let mut conn = self.pool.get()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

        match layout_in(&tx)? {
            Layout::Blobs => hold_versions(&tx, Some(destinations))?,
            Layout::Packs => holding::hold_checked(&tx, destinations)?,
        }

        tx.commit()?;

        Ok(())
    }

    /// What a writer does to store a blob that was sealed now at `stored_at`
    /// (see `engine::write`): propose its key when it is not the content's
    /// already, intend the write, and record the copy.
    ///
    /// # Errors
    /// Returns the error of the first step that fails.
    #[cfg(test)]
    pub fn record_sealed_copy(
        &self,
        hash: &ContentId,
        sealed: &SealedKey<'_>,
        stored_at: i64,
    ) -> Result<()> {
        let active = {
            let conn = self.pool.get()?;
            match get_file_id(&conn, hash)? {
                Some(file_id) => active_digest(&conn, file_id)?,
                None => None,
            }
        };
        if active != Some(sealed.digest) {
            self.propose(hash, sealed)?;
        }
        let attempt = self.intend_write(hash, stored_at, sealed.digest)?;
        self.record_written_copy(hash, stored_at, sealed.digest, attempt)
    }

    /// Propose a new encoding of a content: the key a blob of it was sealed
    /// under now, wrapped, and the digest of that blob, recorded before the
    /// blob is written anywhere. The encoding on record is left as it is until
    /// a copy of the proposed blob is recorded
    /// ([`Self::record_written_copy`]), which makes the proposal the
    /// encoding of the content. Content new to the catalog gets its row.
    ///
    /// A content keeps the encoding that a copy, or a write that may have left
    /// one, needs: a proposal is refused while a copy is on record at any
    /// destination (one that cannot be reached included), or a write of the
    /// content is intended that was not reconciled. An earlier proposal that
    /// no write intends any more gives way to this one.
    ///
    /// # Errors
    /// Returns an error if the encoding on record is still needed, or the
    /// update fails.
    pub fn propose(&self, hash: &ContentId, sealed: &SealedKey<'_>) -> Result<()> {
        let mut conn = self.pool.get()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

        let file_id = match get_blob_file_id(&tx, hash)? {
            Some(file_id) => file_id,
            None => insert_file(&tx, hash, sealed.wrapped, sealed.eph, None)?,
        };
        ensure_encoding_free(&tx, file_id, hash, None)?;
        tx.execute("DELETE FROM Proposals WHERE file_id = ?1", params![file_id])?;
        tx.execute(
            "INSERT INTO Proposals
                 (file_id, encrypted_key, ephemeral_public_key, blob_len, blob_hash)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                file_id,
                sealed.wrapped,
                sealed.eph.as_slice(),
                stored_len(&sealed.digest)?,
                sealed.digest.hash.as_slice()
            ],
        )?;

        tx.commit()?;

        Ok(())
    }

    /// Record that the blob of `hash` with `digest`, of the encoding on record
    /// or of its proposal, is about to be written at `dest_id`: committed
    /// before the write, so that whatever the write leaves there is known for
    /// this catalog's own, and the key that opens it stays on record until the
    /// write is reconciled.
    ///
    /// While an encoding is proposed, only its blob is written.
    ///
    /// # Errors
    /// Returns an error, and records nothing, if the blob is not the one on
    /// record (or, while there is one, the proposed one), if a copy of the content is on record there already,
    /// if another write there was not reconciled, or if another blob was found
    /// at its name there (that is never written over).
    pub fn intend_write(&self, hash: &ContentId, dest_id: i64, digest: BlobDigest) -> Result<i64> {
        let mut conn = self.pool.get()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

        holds_records(&tx, dest_id)?;
        let file_id = get_blob_file_id(&tx, hash)?
            .ok_or_else(|| anyhow!("No content {hash} in the catalog"))?;
        // While an encoding is proposed, only its blob is written: the one on
        // record is on its way out. A proposal that no write intends any more
        // gives way to a write of the blob on record.
        let active = active_digest(&tx, file_id)?;
        let mut proposed = proposed_digest(&tx, file_id)?;
        if proposed.is_some() && proposed != Some(digest) && active == Some(digest) {
            drop_unintended_proposal(&tx, file_id)?;
            proposed = proposed_digest(&tx, file_id)?;
        }
        let Some(writable) = proposed.or(active) else {
            return Err(Refused(format!(
                "Cannot write {hash}: no blob of it is on record or proposed"
            ))
            .into());
        };
        if writable != digest {
            return Err(Refused(format!(
                "Cannot write {hash}: the blob is not the one on record or proposed"
            ))
            .into());
        }
        let counted: bool = tx.query_row(
            "SELECT EXISTS (
                 SELECT 1 FROM BlobCopies
                 WHERE file_id = ?1 AND dest_id = ?2 AND state IN ('uploaded', 'verified')
             )",
            params![file_id, dest_id],
            |row| row.get(0),
        )?;
        if counted {
            return Err(Refused(format!(
                "Cannot write {hash}: a copy of it is on record there already"
            ))
            .into());
        }
        let attempt = match intent_at(&tx, file_id, dest_id)? {
            // The same write, taken up again: what it left is this one's.
            Some((intended, false, attempt)) if intended == digest => attempt,
            Some((_, true, _)) => {
                return Err(Refused(format!(
                    "Cannot write {hash}: another blob is at its name there, and is left as it is"
                ))
                .into());
            }
            Some(_) => {
                return Err(Refused(format!(
                    "Cannot write {hash}: an earlier write of it there was not reconciled"
                ))
                .into());
            }
            None => {
                let attempt = rand::random::<i64>() & i64::MAX;
                tx.execute(
                    "INSERT INTO WriteIntents
                         (file_id, dest_id, blob_len, blob_hash, state, attempt)
                     VALUES (?1, ?2, ?3, ?4, 'intended', ?5)",
                    params![
                        file_id,
                        dest_id,
                        stored_len(&digest)?,
                        digest.hash.as_slice(),
                        attempt
                    ],
                )?;
                attempt
            }
        };

        tx.commit()?;

        Ok(attempt)
    }

    /// Record the copy at `dest_id` of the blob of `hash` with `digest`, which
    /// was intended there ([`Self::intend_write`]) and is now in place there,
    /// whole and on disk, by the write `attempt` that [`Self::intend_write`]
    /// gave. The intent is consumed by it.
    ///
    /// A copy of the proposed encoding makes the proposal the encoding of the
    /// content, in the same transaction: its key takes the place of the one on
    /// record (which no copy and no unreconciled write may need any more:
    /// that is checked again here), and if a blob was on record under the old
    /// one, every seal goes (`rekey_gen`), as the catalogs published so far
    /// hold the old key. The writes of the proposed blob intended at other
    /// destinations stay, and need the new key from then on.
    ///
    /// No version is recorded as held here: [`Self::record_scan`] and
    /// [`Self::hold_complete_versions`] do that.
    ///
    /// # Errors
    /// Returns an error, and records nothing, if that write was not intended
    /// there, if the digest is that of no encoding of the content, if the
    /// encoding on record is still needed, or if the update fails.
    pub fn record_written_copy(
        &self,
        hash: &ContentId,
        dest_id: i64,
        digest: BlobDigest,
        attempt: i64,
    ) -> Result<()> {
        let mut conn = self.pool.get()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

        let file_id = get_blob_file_id(&tx, hash)?
            .ok_or_else(|| anyhow!("No content {hash} in the catalog"))?;
        if intent_at(&tx, file_id, dest_id)? != Some((digest, false, attempt)) {
            return Err(anyhow!(
                "Cannot record a copy of {hash}: no write of that blob was intended there"
            ));
        }
        if active_digest(&tx, file_id)? != Some(digest) {
            if proposed_digest(&tx, file_id)? != Some(digest) {
                return Err(anyhow!(
                    "Cannot record a copy of {hash}: no encoding of it on record has the digest \
                     of that blob"
                ));
            }
            promote(&tx, file_id, hash, digest)?;
        }
        record_uploaded_copy(&tx, file_id, hash, dest_id)?;
        tx.execute(
            "DELETE FROM WriteIntents WHERE file_id = ?1 AND dest_id = ?2",
            params![file_id, dest_id],
        )?;
        note_copies_changed(&tx)?;

        tx.commit()?;

        Ok(())
    }

    /// The writes on record at the destinations `at` that are not reconciled
    /// yet, and the conflicts found there: of every content, also one that no
    /// version has.
    ///
    /// # Errors
    /// Returns an error if the catalog cannot be read.
    pub fn write_intents(&self, at: &[i64]) -> Result<Vec<WriteIntent>> {
        let conn = self.pool.get()?;
        let mut stmt = conn.prepare_cached(
            "SELECT Files.hash, WriteIntents.blob_len, WriteIntents.blob_hash,
                    WriteIntents.state = 'conflict', WriteIntents.attempt
             FROM WriteIntents
             JOIN Files ON Files.file_id = WriteIntents.file_id
             WHERE WriteIntents.dest_id = ?1
             ORDER BY Files.hash",
        )?;
        let mut intents = Vec::new();
        for dest_id in at {
            let rows = stmt.query_map(params![dest_id], |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                ))
            })?;
            for row in rows {
                let (hash, len, blob_hash, conflict, attempt): (
                    ContentId,
                    i64,
                    Vec<u8>,
                    bool,
                    i64,
                ) = row?;
                let digest = blob_digest_of(Some(len), Some(blob_hash))?
                    .ok_or_else(|| anyhow!("A write of {hash} has no digest"))?;
                intents.push(WriteIntent {
                    hash,
                    dest_id: *dest_id,
                    digest,
                    attempt,
                    conflict,
                });
            }
        }
        Ok(intents)
    }

    /// Record what was found where the write `intent` was intended, when it
    /// was not its blob: nothing (the write is given up), or another blob (a
    /// conflict: it is left as it is). A proposal that no write intends any
    /// more stays on record, and does nothing: the next proposal, or a write
    /// of the blob on record, takes its place.
    ///
    /// # Errors
    /// Returns an error if the intent is not on record as it was given, or
    /// the update fails.
    pub fn resolve_intent(&self, intent: &WriteIntent, found: IntentFound) -> Result<()> {
        let mut conn = self.pool.get()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

        let hash = &intent.hash;
        let file_id = get_blob_file_id(&tx, hash)?
            .ok_or_else(|| anyhow!("No content {hash} in the catalog"))?;
        if intent_at(&tx, file_id, intent.dest_id)?
            != Some((intent.digest, intent.conflict, intent.attempt))
        {
            return Err(anyhow!(
                "The write of {hash} is not on record as it was found"
            ));
        }
        match found {
            IntentFound::Absent => tx.execute(
                "DELETE FROM WriteIntents WHERE file_id = ?1 AND dest_id = ?2",
                params![file_id, intent.dest_id],
            )?,
            IntentFound::Foreign => tx.execute(
                "UPDATE WriteIntents SET state = 'conflict' WHERE file_id = ?1 AND dest_id = ?2",
                params![file_id, intent.dest_id],
            )?,
        };
        tx.commit()?;

        Ok(())
    }

    /// Save backup destinations (filesystem paths and/or S3 targets), each
    /// local one with the identity that enrollment gave it in `idents`.
    ///
    /// # Errors
    /// Returns an error if any destination cannot be stored, or a local one
    /// that is added has no identity.
    pub fn save_destinations(&self, destinations: &[String], idents: &Idents) -> Result<()> {
        let mut conn = self.pool.get()?;
        let tx = conn.transaction()?;

        for target in destinations {
            add_destination(&tx, target, idents.get(target))?;
        }

        tx.commit()?;

        Ok(())
    }

    /// Make the configured destinations the given set, and give the detached
    /// destinations that are pointed at their disks again: for each, its
    /// target before and its path now.
    ///
    /// A destination that stays keeps its row, and with it the record of the
    /// blobs it holds and the versions sealed there. One that is dropped takes
    /// that record with it: added again later, it starts as an empty destination.
    ///
    /// A local destination that is added comes with the identity that
    /// enrollment gave it in `idents`. One with the identity of a detached
    /// destination that stays is that destination, at its disk again: it takes
    /// its row, with its records and the head it may not go below, and the
    /// detached target goes.
    ///
    /// # Errors
    /// Returns an error if the destinations cannot be stored, or a local one
    /// that is added has no identity.
    pub fn set_destinations(
        &self,
        destinations: &[String],
        idents: &Idents,
    ) -> Result<Vec<(String, String)>> {
        let mut conn = self.pool.get()?;
        let tx = conn.transaction()?;
        let reattached = set_destinations_in(&tx, destinations, idents)?;
        tx.commit()?;

        Ok(reattached)
    }

    /// What this catalog knows of generation `generation` at the destination
    /// `dest_id`.
    ///
    /// # Errors
    /// Returns an error if the catalog cannot be read.
    pub fn head_evidence(&self, dest_id: i64, generation: u64) -> Result<HeadEvidence> {
        let conn = self.pool.get()?;
        let generation = i64::try_from(generation)?;
        let ours: Option<Vec<u8>> = conn
            .query_row(
                "SELECT head_digest FROM PublicationHeads WHERE gen = ?1 AND dest_id = ?2",
                params![generation, dest_id],
                |row| row.get(0),
            )
            .optional()?;
        // An abandoned publication is this catalog's too: its sealed catalog
        // is gone from here, not what it was.
        let catalog: Option<Vec<u8>> = conn
            .query_row(
                "SELECT catalog_digest FROM Publications WHERE gen = ?1",
                params![generation],
                |row| row.get(0),
            )
            .optional()?;

        Ok(HeadEvidence {
            ours: ours.map(digest_of).transpose()?,
            catalog: catalog.map(digest_of).transpose()?,
        })
    }

    /// Fold the write-ahead log of the catalog at `db_path`, which nothing has
    /// open, into the file and leave the log: the file is then the whole
    /// catalog, to be moved as it is. A pool that was dropped can close its
    /// last connection a moment later (on a thread of its own): this waits for
    /// that, up to a limit.
    ///
    /// # Errors
    /// Returns an error if the catalog stays open elsewhere, or cannot be
    /// written.
    pub fn fold_into_file(db_path: &Path) -> Result<()> {
        let db_path = &catalog_file(db_path)?;
        // Looked at first, as `open` does: a database that is not a catalog in
        // this format is not changed, its journal mode included.
        {
            let conn = Connection::open_with_flags(db_path, READ_ONLY)?;
            check_catalog_format(&conn)?;
        }
        let beside = |suffix: &str| {
            let mut path = db_path.as_os_str().to_owned();
            path.push(suffix);
            PathBuf::from(path)
        };
        let until = std::time::Instant::now() + std::time::Duration::from_secs(30);
        loop {
            // Never made here: only a catalog that is there is folded. A
            // connection that is still closing holds it: that is waited for.
            let fold = || -> rusqlite::Result<String> {
                let conn = Connection::open_with_flags(
                    db_path,
                    OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
                )?;
                conn.execute_batch("PRAGMA synchronous = FULL; PRAGMA fullfsync = ON;")?;
                conn.query_row("PRAGMA journal_mode = DELETE", [], |row| row.get(0))
            };
            let folded = match fold() {
                Ok(mode) => {
                    mode.eq_ignore_ascii_case("delete")
                        && ["-wal", "-shm", "-journal"]
                            .iter()
                            .all(|suffix| !beside(suffix).exists())
                }
                Err(rusqlite::Error::SqliteFailure(err, _))
                    if matches!(
                        err.code,
                        rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked
                    ) =>
                {
                    false
                }
                Err(err) => return Err(err.into()),
            };
            if folded {
                return Ok(());
            }
            if std::time::Instant::now() > until {
                return Err(anyhow!(
                    "The catalog {} could not be made one file (it is open elsewhere)",
                    escaped_path(db_path)
                ));
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
    }

    /// Raise the floor of the destination `dest_id` to the head `generation`,
    /// whose bytes have the BLAKE3 `head`: a head that was authenticated
    /// there and taken as this catalog's. The floor never goes down, and
    /// credit is not touched: it needs the catalog confirmed there as well.
    ///
    /// # Errors
    /// Returns an error if the catalog cannot be written, or the generation is
    /// past [`GENERATION_MAX`].
    pub fn raise_floor(&self, dest_id: i64, generation: u64, head: &[u8; 32]) -> Result<()> {
        let generation = i64::try_from(generation)?;
        self.pool.get()?.execute(
            "UPDATE Destinations SET floor_gen = ?1, floor_head = ?2
             WHERE dest_id = ?3 AND floor_gen < ?1",
            params![generation, head.as_slice(), dest_id],
        )?;
        Ok(())
    }

    /// Settle the publications that nothing is waiting for any more: a head
    /// still to be confirmed at a destination where a newer publication was
    /// made is given up (that one is confirmed instead), and a publication
    /// with no head left to confirm is done. Gives the generations of the
    /// publications that are done now, whose kept catalogs can go.
    ///
    /// # Errors
    /// Returns an error if the catalog cannot be written.
    pub fn settle_publications(&self) -> Result<Vec<u64>> {
        let mut conn = self.pool.get()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "DELETE FROM PublicationHeads
             WHERE state = 'pending'
               AND EXISTS (
                   SELECT 1 FROM PublicationHeads AS newer
                   WHERE newer.dest_id = PublicationHeads.dest_id
                     AND newer.gen > PublicationHeads.gen
               )",
            [],
        )?;
        let done = tx
            .prepare(
                "UPDATE Publications SET state = 'published'
                 WHERE state = 'pending'
                   AND NOT EXISTS (
                       SELECT 1 FROM PublicationHeads
                       WHERE PublicationHeads.gen = Publications.gen
                         AND PublicationHeads.state = 'pending'
                   )
                 RETURNING gen",
            )?
            .query_map([], |row| row.get::<_, i64>(0))?
            .map(|generation| Ok(u64::try_from(generation?)?))
            .collect::<Result<Vec<_>>>()?;
        tx.commit()?;
        Ok(done)
    }

    /// The publications that are pending, oldest first, each with the heads it
    /// is still to be confirmed with.
    ///
    /// # Errors
    /// Returns an error if the catalog cannot be read.
    pub fn pending_publications(&self) -> Result<Vec<PendingPublication>> {
        let conn = self.pool.get()?;
        let mut publications = conn
            .prepare(
                "SELECT gen, catalog_len, catalog_digest, latest_version
                 FROM Publications WHERE state = 'pending' ORDER BY gen",
            )?
            .query_map([], |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, Vec<u8>>(2)?,
                    row.get::<_, i64>(3)?,
                ))
            })?
            .map(|row| {
                let (generation, len, digest, latest_version) = row?;
                let catalog = blob_digest_of(Some(len), Some(digest))?
                    .ok_or_else(|| anyhow!("A publication on record has no digest"))?;
                Ok(PendingPublication {
                    generation: u64::try_from(generation)?,
                    catalog,
                    latest_version: u64::try_from(latest_version)?,
                    heads: Vec::new(),
                })
            })
            .collect::<Result<Vec<_>>>()?;
        let mut heads = conn.prepare(
            "SELECT dest_id, head_digest FROM PublicationHeads
             WHERE gen = ?1 AND state = 'pending' ORDER BY dest_id",
        )?;
        for publication in &mut publications {
            publication.heads = heads
                .query_map(params![i64::try_from(publication.generation)?], |row| {
                    Ok((row.get::<_, i64>(0)?, row.get::<_, Vec<u8>>(1)?))
                })?
                .map(|row| {
                    let (dest_id, digest) = row?;
                    Ok((dest_id, digest_of(digest)?))
                })
                .collect::<Result<Vec<_>>>()?;
        }
        Ok(publications)
    }

    /// Give up the pending publication `generation`, whose sealed catalog is
    /// lost before it was confirmed everywhere: its heads still to be
    /// confirmed go, and its generation is never used again. The destinations
    /// that did not confirm it are owed a new one.
    ///
    /// # Errors
    /// Returns an error if the catalog cannot be written.
    pub fn abandon_publication(&self, generation: u64) -> Result<()> {
        let generation = i64::try_from(generation)?;
        let mut conn = self.pool.get()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "DELETE FROM PublicationHeads WHERE gen = ?1 AND state = 'pending'",
            params![generation],
        )?;
        tx.execute(
            "UPDATE Publications SET state = 'abandoned' WHERE gen = ?1 AND state = 'pending'",
            params![generation],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Record that the catalog and the head of the publication `generation`
    /// are confirmed at the destination `dest_id`, the head being the one
    /// made for it (whose bytes have the BLAKE3 `head`): the head is the floor
    /// of the destination if it is the newest there, and the destination has
    /// the credit of the generation, which seals there what it holds of the
    /// versions the catalog has.
    ///
    /// # Errors
    /// Returns an error if no such head is pending, the destination is known
    /// to have another head of that generation, or the catalog cannot be
    /// written.
    pub fn acknowledge(&self, generation: u64, dest_id: i64, head: &[u8; 32]) -> Result<()> {
        let generation = i64::try_from(generation)?;
        let mut conn = self.pool.get()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let confirmed = tx.execute(
            "UPDATE PublicationHeads SET state = 'acknowledged'
             WHERE gen = ?1 AND dest_id = ?2 AND state = 'pending' AND head_digest = ?3",
            params![generation, dest_id, head.as_slice()],
        )?;
        if confirmed != 1 {
            return Err(anyhow!(
                "Cannot confirm generation {generation} of the catalog at a destination it was \
                 not to be published at"
            ));
        }
        tx.execute(
            "UPDATE Destinations SET floor_gen = ?1, floor_head = ?2
             WHERE dest_id = ?3 AND floor_gen < ?1",
            params![generation, head.as_slice(), dest_id],
        )?;
        let other: bool = tx.query_row(
            "SELECT floor_gen = ?1 AND floor_head != ?2 FROM Destinations WHERE dest_id = ?3",
            params![generation, head.as_slice(), dest_id],
            |row| row.get(0),
        )?;
        if other {
            return Err(anyhow!(
                "Cannot confirm generation {generation} of the catalog at a destination: \
                 another head of that generation is on record there"
            ));
        }
        tx.execute(
            "UPDATE Destinations SET acked_gen = max(acked_gen, ?1) WHERE dest_id = ?2",
            params![generation, dest_id],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// The publication each destination has the credit of (its catalog and
    /// head are to be there for the versions it seals to be recoverable from
    /// it alone): its destination, its generation, the BLAKE3 of the head
    /// made for the destination, and the digest of the sealed catalog.
    ///
    /// # Errors
    /// Returns an error if the catalog cannot be read.
    pub fn credited_publications(&self) -> Result<Vec<CreditedPublication>> {
        let conn = self.pool.get()?;
        let mut stmt = conn.prepare(
            "SELECT d.dest_id, h.gen, h.head_digest, p.catalog_len, p.catalog_digest
             FROM Destinations d
             JOIN PublicationHeads h
               ON h.dest_id = d.dest_id AND h.gen = d.acked_gen AND h.state = 'acknowledged'
             JOIN Publications p ON p.gen = h.gen
             ORDER BY d.dest_id",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, Vec<u8>>(2)?,
                row.get::<_, i64>(3)?,
                row.get::<_, Vec<u8>>(4)?,
            ))
        })?;
        rows.map(|row| {
            let (dest_id, generation, head, len, hash) = row?;
            Ok(CreditedPublication {
                dest_id,
                generation: u64::try_from(generation)?,
                head: digest_of(head)?,
                catalog: BlobDigest {
                    len: u64::try_from(len)?,
                    hash: digest_of(hash)?,
                },
            })
        })
        .collect()
    }

    /// Take the credit of the publication `generation` from the destination
    /// `dest_id`, whose catalog or head was found gone or damaged there: the
    /// versions it sealed there are not sealed any more, and the destination
    /// is owed a new publication. Its floor stays where it is.
    ///
    /// # Errors
    /// Returns an error if the catalog cannot be written.
    pub fn withdraw_credit(&self, dest_id: i64, generation: u64) -> Result<()> {
        let conn = self.pool.get()?;
        conn.execute(
            "UPDATE Destinations SET acked_gen = 0 WHERE dest_id = ?1 AND acked_gen = ?2",
            params![dest_id, i64::try_from(generation)?],
        )?;
        Ok(())
    }

    /// Which destinations lack catalog credit for the latest completed version.
    /// Where held, the version requires the same credit as
    /// [`Self::version_seals`]. Where unheld, credit need only cover the
    /// version's metadata and the current keys.
    ///
    /// # Errors
    /// Returns an error if the catalog cannot be read.
    pub fn without_latest_catalog(&self, dest_ids: &[i64]) -> Result<Vec<i64>> {
        let conn = self.pool.get()?;
        let mut stmt = conn.prepare_cached(
            "WITH latest AS (
                 SELECT version_id, needs_gen FROM Versions
                 WHERE completed_at IS NOT NULL ORDER BY version_id DESC LIMIT 1
             )
             SELECT d.dest_id FROM latest
             CROSS JOIN Generations AS g
             CROSS JOIN Destinations AS d
             LEFT JOIN HeldVersions AS h
               ON h.version_id = latest.version_id AND h.dest_id = d.dest_id
             WHERE d.acked_gen < max(coalesce(h.seal_gen, latest.needs_gen), g.rekey_gen)
             ORDER BY d.dest_id",
        )?;
        let mut behind = Vec::new();
        let mut rows = stmt.query([])?;
        while let Some(row) = rows.next()? {
            let dest_id = row.get(0)?;
            if dest_ids.contains(&dest_id) {
                behind.push(dest_id);
            }
        }
        Ok(behind)
    }

    /// Which of the destinations `dest_ids` are owed a catalog: one that has
    /// a completed version this catalog has, and whose credit is below what a
    /// catalog published now would give them (a version they have no catalog
    /// of, a key replaced, or a copy recorded written or lost since).
    ///
    /// # Errors
    /// Returns an error if the catalog cannot be read.
    pub fn owed_publication(&self, dest_ids: &[i64]) -> Result<Vec<i64>> {
        let conn = self.pool.get()?;
        let owed: Option<i64> = conn
            .query_row(
                "SELECT max(
                 rekey_gen,
                 copies_changed_gen,
                 (SELECT max(needs_gen) FROM Versions WHERE completed_at IS NOT NULL)
             )
             FROM Generations
             WHERE EXISTS (SELECT 1 FROM Versions WHERE completed_at IS NOT NULL)",
                [],
                |row| row.get(0),
            )
            .optional()?
            .flatten();
        let Some(owed) = owed else {
            return Ok(Vec::new());
        };
        Ok(configured_destinations(&conn)?
            .into_iter()
            .filter(|destination| {
                dest_ids.contains(&destination.id) && destination.heads.acked_gen < owed
            })
            .map(|destination| destination.id)
            .collect())
    }

    /// The generation a new publication takes: above every one this catalog
    /// allocated, and above `seen`, the highest one found at the destinations
    /// it goes to. `None` when that is past [`GENERATION_MAX`].
    ///
    /// # Errors
    /// Returns an error if the catalog cannot be read.
    pub fn next_generation(&self, seen: u64) -> Result<Option<u64>> {
        let conn = self.pool.get()?;
        let allocated: i64 =
            conn.query_row("SELECT catalog_gen FROM Generations", [], |row| row.get(0))?;
        let next = u64::try_from(allocated)?.max(seen).saturating_add(1);
        Ok((next <= GENERATION_MAX.unsigned_abs()).then_some(next))
    }

    /// Copy the catalog, as it is now and whole, into a new SQLite file at
    /// `path`, in one file (no log beside it): what a publication seals.
    ///
    /// # Errors
    /// Returns an error if the file cannot be made, or the catalog read.
    pub fn snapshot_into(&self, path: &Path) -> Result<()> {
        let conn = self.pool.get()?;
        let mut snapshot = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_WRITE
                | OpenFlags::SQLITE_OPEN_CREATE
                | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        {
            let backup = rusqlite::backup::Backup::new(&conn, &mut snapshot)?;
            backup.run_to_completion(1024, std::time::Duration::ZERO, None)?;
        }
        snapshot.execute_batch("PRAGMA synchronous = FULL; PRAGMA fullfsync = ON;")?;
        let mode: String =
            snapshot.query_row("PRAGMA journal_mode = DELETE", [], |row| row.get(0))?;
        if !mode.eq_ignore_ascii_case("delete") {
            return Err(anyhow!("The copy of the catalog cannot be made one file"));
        }
        // What is sealed opens as a catalog: one that a recovery would refuse
        // is never published.
        check_catalog_format(&snapshot)?;
        check::catalog(&snapshot)?;
        snapshot
            .close()
            .map_err(|(_, err)| anyhow!("The copy of the catalog cannot be closed: {err}"))?;
        Ok(())
    }

    /// Record the publication `generation` of the sealed catalog `catalog`,
    /// which has the versions up to `latest_version`, before anything of it
    /// is written anywhere: pending, with the BLAKE3 of the head made for
    /// each destination in `heads`. The generation is allocated with it, and
    /// is never used again.
    ///
    /// # Errors
    /// Returns an error if the generation is not above every one allocated,
    /// or the catalog cannot be written.
    pub fn record_publication(
        &self,
        generation: u64,
        catalog: BlobDigest,
        latest_version: u64,
        heads: &[(i64, [u8; 32])],
    ) -> Result<()> {
        let generation = i64::try_from(generation)?;
        let mut conn = self.pool.get()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let allocated: i64 =
            tx.query_row("SELECT catalog_gen FROM Generations", [], |row| row.get(0))?;
        if generation <= allocated {
            return Err(anyhow!(
                "Generation {generation} of the catalog was allocated already"
            ));
        }
        tx.execute(
            "INSERT INTO Publications (gen, catalog_len, catalog_digest, latest_version, state)
             VALUES (?1, ?2, ?3, ?4, 'pending')",
            params![
                generation,
                stored_len(&catalog)?,
                catalog.hash.as_slice(),
                i64::try_from(latest_version)?
            ],
        )?;
        for (dest_id, head) in heads {
            tx.execute(
                "INSERT INTO PublicationHeads (gen, dest_id, head_digest, state)
                 VALUES (?1, ?2, ?3, 'pending')",
                params![generation, dest_id, head.as_slice()],
            )?;
        }
        tx.execute(
            "UPDATE Generations SET catalog_gen = ?1",
            params![generation],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Return the targets of the configured backup destinations.
    ///
    /// # Errors
    /// Returns an error if the destinations cannot be read.
    pub fn configured_destinations(&self) -> Result<Vec<String>> {
        Ok(self
            .destinations()?
            .into_iter()
            .map(|destination| destination.target)
            .collect())
    }

    /// Return the configured backup destinations, in the order they were added.
    ///
    /// # Errors
    /// Returns an error if the destinations cannot be read.
    pub fn destinations(&self) -> Result<Vec<Destination>> {
        let conn = self.pool.get()?;
        configured_destinations(&conn)
    }

    /// For each configured destination, whether it holds `version` in full,
    /// and whether the version is sealed there (see [`DestinationSeal`]).
    ///
    /// # Errors
    /// Returns an error if the catalog cannot be queried.
    pub fn version_seals(&self, version: i64) -> Result<Vec<DestinationSeal>> {
        let conn = self.pool.get()?;
        let seals = conn
            .prepare(
                "SELECT Destinations.dest_id, Destinations.kind, Destinations.target,
                        HeldVersions.held_at,
                        EXISTS (
                            SELECT 1
                            FROM VersionSeals
                            WHERE VersionSeals.version_id = ?1
                              AND VersionSeals.dest_id = Destinations.dest_id
                        )
                 FROM Destinations
                 LEFT JOIN HeldVersions
                   ON HeldVersions.dest_id = Destinations.dest_id
                  AND HeldVersions.version_id = ?1
                 ORDER BY Destinations.dest_id",
            )?
            .query_map(params![version], |row| {
                let kind: String = row.get(1)?;
                Ok(DestinationSeal {
                    dest_id: row.get(0)?,
                    kind: DestinationKind::from_tag(&kind).unwrap_or(DestinationKind::S3),
                    target: row.get(2)?,
                    held_at: row.get(3)?,
                    sealed: row.get(4)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;

        Ok(seals)
    }

    /// Create a backup version.
    ///
    /// The version needs the first catalog that is published after it
    /// (`needs_gen`, one above the generations allocated so far): an earlier
    /// one does not have it.
    ///
    /// # Errors
    /// Returns an error if the version cannot be stored.
    pub fn create_version(&self) -> Result<i64> {
        let conn = self.pool.get()?;

        conn.execute(
            "INSERT INTO Versions (timestamp, needs_gen)
             SELECT unixepoch(), catalog_gen + 1 FROM Generations",
            [],
        )?;

        Ok(conn.last_insert_rowid())
    }

    /// Record the files of a completed scan and which admitted destinations
    /// hold their data. The copies are already on record when the scan ends.
    ///
    /// Pack catalogs use the preceding version to prove coverage of unchanged
    /// entries. Both layouts record earlier versions newly held in full.
    /// A seal requires publication of a catalog that can restore the version
    /// from that destination.
    ///
    /// # Errors
    /// Returns an error if the scan cannot be written atomically.
    pub fn record_scan(
        &self,
        record: &ScanRecord<'_>,
        progress: Option<&dyn Fn(usize)>,
    ) -> Result<()> {
        let ScanRecord {
            public_key,
            version,
            scanned_files,
            others,
            unread,
            mounts,
            let_go,
            read_again,
            admitted,
        } = *record;
        let mut conn = self.pool.get()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

        check_open_scan_version(&tx, version)?;

        let scanned_file_count = scanned_files.len();
        // A file left out of the version was not read either.
        let left_out: Vec<UnreadRoot> = read_again
            .iter()
            .map(|path| UnreadRoot {
                path: path.clone(),
                subtree: false,
                reason: "left out: it was not the content scanned".to_string(),
            })
            .collect();
        let carried = Carried::new(unread.iter().chain(&left_out), scanned_files, others);
        // The directories the scan was given: each one's own entry is keyed
        // by its own path (see [`entry_key`]).
        let roots: HashSet<PathBuf> = configured_directories(&tx)?.into_iter().collect();
        let found = found_entries(scanned_files, others, &roots)?;
        let groups = link_groups(&tx, version, &found, &carried)?;

        // One directory at a time: what is active in it, and what was seen of
        // each of its names, is read once, and only what differs is written.
        let mut recording = Recording {
            conn: &tx,
            version,
            public_key,
            groups,
            carried: &carried,
            // Read only where something is carried (see [`Recording::end`]).
            others: if carried.is_empty() {
                HashSet::new()
            } else {
                others.iter().map(|other| other.path.as_path()).collect()
            },
            visited: HashSet::new(),
            written: 0,
            files: scanned_file_count,
            progress,
        };
        recording.scan(&found)?;
        recording.close_unvisited()?;
        record_mounts(&tx, version, mounts, let_go, &carried)?;
        record_unread(&tx, version, unread.iter().chain(&left_out))?;
        for path in read_again {
            let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
                continue;
            };
            tx.prepare_cached(
                "UPDATE StatCache SET racy = 1
                 WHERE entry_id = (
                     SELECT Entries.entry_id FROM Entries
                     JOIN Paths ON Paths.path_id = Entries.path_id
                     WHERE Paths.path = ?1 AND Entries.name = ?2
                       AND Entries.last_version IS NULL
                 )",
            )?
            .execute(params![path_bytes(parent), name.as_bytes()])?;
        }

        // Mark the version complete in the same transaction as its metadata:
        // "complete" means the file set is committed. Holding and sealing
        // are tracked for each destination. Interrupted runs never reach here.
        tx.execute(
            "UPDATE Versions SET completed_at = unixepoch() WHERE version_id = ?1",
            params![version],
        )?;

        match layout_in(&tx)? {
            Layout::Packs => holding::hold_version_by_chunks(&tx, version, admitted)?,
            // Blob runs can also pick up older versions completed by copies
            // written during a run that stopped.
            Layout::Blobs => hold_versions(&tx, admitted)?,
        }

        tx.commit()?;

        Ok(())
    }

    /// The mount points of the latest completed version, with the device
    /// and the file number of the root of what was mounted on each.
    ///
    /// # Errors
    /// Returns an error if the catalog cannot be read.
    pub fn mount_points(&self) -> Result<HashMap<PathBuf, (u64, u64)>> {
        let conn = self.pool.get()?;
        let mut statement = conn.prepare(
            "SELECT path, dev, ino FROM MountPoints
             WHERE version_id = (
                 SELECT MAX(version_id) FROM Versions WHERE completed_at IS NOT NULL
             )",
        )?;
        let mounts = statement
            .query_map([], |row| {
                let path: Vec<u8> = row.get(0)?;
                let (dev, ino): (i64, i64) = (row.get(1)?, row.get(2)?);
                Ok((
                    PathBuf::from(OsString::from_vec(path)),
                    (
                        u64::from_ne_bytes(dev.to_ne_bytes()),
                        u64::from_ne_bytes(ino.to_ne_bytes()),
                    ),
                ))
            })?
            .collect::<rusqlite::Result<_>>()?;
        Ok(mounts)
    }

    /// The identities of the volumes on record with the mount points of the
    /// latest completed version (those that have one, see
    /// [`MountPoint::volume_id`]).
    ///
    /// # Errors
    /// Returns an error if the catalog cannot be read.
    pub fn volume_ids(&self) -> Result<HashMap<PathBuf, u64>> {
        let conn = self.pool.get()?;
        let mut statement = conn.prepare(
            "SELECT path, volume_id FROM MountPoints
             WHERE volume_id IS NOT NULL AND version_id = (
                 SELECT MAX(version_id) FROM Versions WHERE completed_at IS NOT NULL
             )",
        )?;
        let ids = statement
            .query_map([], |row| {
                let path: Vec<u8> = row.get(0)?;
                Ok((
                    PathBuf::from(OsString::from_vec(path)),
                    from_stored(row.get(1)?),
                ))
            })?
            .collect::<rusqlite::Result<_>>()?;
        Ok(ids)
    }

    /// What the scan of `version` could not read.
    ///
    /// # Errors
    /// Returns an error if the catalog cannot be read.
    pub fn unread_roots(&self, version: i64) -> Result<Vec<UnreadRoot>> {
        let conn = self.pool.get()?;
        let mut statement = conn.prepare(
            "SELECT path, subtree, reason FROM UnreadRoots
             WHERE version_id = ?1 ORDER BY path",
        )?;
        let roots = statement
            .query_map(params![version], |row| {
                let path: Vec<u8> = row.get(0)?;
                Ok(UnreadRoot {
                    path: PathBuf::from(OsString::from_vec(path)),
                    subtree: row.get(1)?,
                    reason: row.get(2)?,
                })
            })?
            .collect::<rusqlite::Result<_>>()?;
        Ok(roots)
    }

    /// The content on record of the file at `path`, when the stat cache has it
    /// seen with `signature` (see [`CachedFiles::unchanged`]).
    ///
    /// # Errors
    /// Returns an error if the catalog cannot be read.
    pub fn unchanged_content(
        &self,
        path: &Path,
        signature: &Signature,
    ) -> Result<Option<ContentId>> {
        let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
            return Ok(None);
        };
        Ok(self
            .cached_directory(parent)?
            .unchanged(name, signature, Unchecked::NONE)
            .map(|(id, _)| id))
    }

    /// What the stat cache has of the files of `directory` that the next
    /// scan may trust: the active entries that are not torn, whose
    /// observation is not racy, with their content and the fields their
    /// observation was not checked on. One query for a whole
    /// directory: a scan looks its files up in memory, not each in a read
    /// transaction of its own (those contend for the database's shared
    /// lock, and cost more than hashing a small file).
    ///
    /// # Errors
    /// Returns an error if the catalog cannot be read.
    pub fn cached_directory(&self, directory: &Path) -> Result<CachedFiles> {
        let conn = self.pool.get()?;
        let mut stmt = conn.prepare_cached(
            "SELECT Entries.name, Files.hash, StatCache.size, StatCache.mtime_ns,
                    StatCache.ctime_ns, StatCache.ino, StatCache.dev, StatCache.nlink,
                    StatCache.weak
             FROM Paths
             JOIN Entries ON Entries.path_id = Paths.path_id
             JOIN StatCache ON StatCache.entry_id = Entries.entry_id
             JOIN Files ON Files.file_id = Entries.file_id
             WHERE Paths.path = ?1
               AND Entries.last_version IS NULL
               AND Entries.torn = 0 AND StatCache.racy = 0",
        )?;
        let rows = stmt.query_map(params![path_bytes(directory)], |row| {
            Ok((
                OsString::from_vec(row.get(0)?),
                row.get(1)?,
                Signature {
                    size: from_stored(row.get(2)?),
                    mtime_ns: row.get(3)?,
                    ctime_ns: row.get(4)?,
                    ino: from_stored(row.get(5)?),
                    dev: from_stored(row.get(6)?),
                    nlink: from_stored(row.get(7)?),
                },
                Unchecked::from_bits(row.get(8)?),
            ))
        })?;
        let mut cached = CachedFiles::default();
        for row in rows {
            let (name, id, signature, weak) = row?;
            if weak != Unchecked::NONE {
                cached.weak.insert(name.clone(), weak);
            }
            cached.files.insert(name, (id, signature));
        }
        Ok(cached)
    }

    /// Query restorable path/hash entries for a version.
    ///
    /// # Errors
    /// Returns an error if restore metadata cannot be read.
    pub fn restore_entries(&self, version: i64) -> Result<Vec<RestoreEntry>> {
        let conn = self.pool.get()?;
        restore_entries(&conn, version)
    }

    /// The entries of `version` that are not regular files, sorted by path.
    ///
    /// # Errors
    /// Returns an error if the catalog cannot be read, or holds an entry it
    /// cannot have written.
    pub fn other_entries(&self, version: i64) -> Result<Vec<ScannedEntry>> {
        let conn = self.pool.get()?;
        let mut stmt = conn.prepare(
            "SELECT Paths.path, Entries.name, Entries.kind, Entries.target,
                    Entries.rdev_major, Entries.rdev_minor,
                    Entries.mode, Entries.uid, Entries.gid,
                    Entries.mtime_sec, Entries.mtime_nsec
             FROM Entries
             JOIN Paths ON Paths.path_id = Entries.path_id
             WHERE Entries.kind <> 'file'
               AND Entries.first_version <= ?1
               AND (Entries.last_version IS NULL OR Entries.last_version >= ?1)",
        )?;
        let mut entries = stmt
            .query_map(params![version], |row| {
                let kind: String = row.get(2)?;
                let target: Option<Vec<u8>> = row.get(3)?;
                let device: Option<(u32, u32)> = match (row.get(4)?, row.get(5)?) {
                    (Some(major), Some(minor)) => Some((major, minor)),
                    _ => None,
                };
                let special = match (kind.as_str(), target, device) {
                    ("dir", None, None) => Special::Directory,
                    ("symlink", Some(target), None) => {
                        Special::Symlink(PathBuf::from(OsString::from_vec(target)))
                    }
                    ("fifo", None, None) => Special::Fifo,
                    ("socket", None, None) => Special::Socket,
                    ("char", None, Some((major, minor))) => Special::CharDevice { major, minor },
                    ("block", None, Some((major, minor))) => Special::BlockDevice { major, minor },
                    _ => {
                        return Err(rusqlite::Error::FromSqlConversionFailure(
                            2,
                            rusqlite::types::Type::Text,
                            format!("an entry of kind {kind:?} as no catalog records one").into(),
                        ));
                    }
                };
                Ok(ScannedEntry {
                    path: joined_path(row.get(0)?, row.get(1)?),
                    special,
                    attributes: Attributes {
                        mode: row.get(6)?,
                        uid: row.get(7)?,
                        gid: row.get(8)?,
                        mtime_sec: row.get(9)?,
                        mtime_nsec: row.get(10)?,
                    },
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        entries.sort_by(|a, b| a.path.cmp(&b.path));
        Ok(entries)
    }

    /// List browsable file entries active at a version, optionally scoped to a
    /// directory subtree.
    ///
    /// # Errors
    /// Returns an error if the metadata cannot be read.
    pub fn view_entries(&self, version: i64, root: Option<&Path>) -> Result<Vec<ViewEntry>> {
        let conn = self.pool.get()?;
        view_entries(&conn, version, root)
    }

    /// Resolve a file id (`Entries.entry_id`) to its full path, if it is active
    /// at the given version.
    ///
    /// # Errors
    /// Returns an error if the metadata cannot be read.
    pub fn file_path_at_version(&self, entry_id: i64, version: i64) -> Result<Option<PathBuf>> {
        let conn = self.pool.get()?;

        let row = conn
            .query_row(
                "SELECT Paths.path, Entries.name
                 FROM Entries
                 JOIN Paths ON Paths.path_id = Entries.path_id
                 WHERE Entries.entry_id = ?1
                   AND Entries.kind = 'file'
                   AND Entries.first_version <= ?2
                   AND (Entries.last_version IS NULL OR Entries.last_version >= ?2)",
                params![entry_id, version],
                |row| Ok(joined_path(row.get(0)?, row.get(1)?)),
            )
            .optional()?;

        Ok(row)
    }

    /// Return the most recent backup version, or `None` if no runs are recorded.
    ///
    /// # Errors
    /// Returns an error if the version metadata cannot be read.
    pub fn latest_version(&self) -> Result<Option<i64>> {
        let conn = self.pool.get()?;

        Ok(conn.query_row(
            "SELECT MAX(version_id) FROM Versions WHERE completed_at IS NOT NULL",
            [],
            |row| row.get::<_, Option<i64>>(0),
        )?)
    }

    /// Whether `version` is a version that a run completed.
    ///
    /// # Errors
    /// Returns an error if the version metadata cannot be read.
    pub fn is_completed_version(&self, version: i64) -> Result<bool> {
        let conn = self.pool.get()?;

        Ok(conn.query_row(
            "SELECT EXISTS (
                 SELECT 1 FROM Versions WHERE version_id = ?1 AND completed_at IS NOT NULL
             )",
            params![version],
            |row| row.get(0),
        )?)
    }

    /// Return the unix timestamp (seconds) a version was recorded.
    ///
    /// # Errors
    /// Returns an error if the version metadata cannot be read.
    pub fn version_timestamp(&self, version: i64) -> Result<Option<i64>> {
        let conn = self.pool.get()?;

        let timestamp = conn
            .query_row(
                "SELECT timestamp FROM Versions WHERE version_id = ?1",
                params![version],
                |row| row.get::<_, Option<i64>>(0),
            )
            .optional()?
            .flatten();

        Ok(timestamp)
    }

    /// Count rows in a table.
    ///
    /// # Errors
    /// Returns an error if the table cannot be queried.
    #[cfg(test)]
    pub(crate) fn count_rows(&self, table: &str) -> Result<i64> {
        if !matches!(table, "Files" | "Entries" | "StatCache" | "Chunks") {
            return Err(anyhow!("Unsupported count table"));
        }

        let conn = self.pool.get()?;
        let mut stmt = conn.prepare(&format!("SELECT COUNT(*) FROM {table}"))?;

        Ok(stmt.query_row([], |row| row.get(0))?)
    }

    /// Count distinct file hashes.
    ///
    /// # Errors
    /// Returns an error if file metadata cannot be queried.
    #[cfg(test)]
    pub(crate) fn count_unique_hashes(&self) -> Result<i64> {
        let conn = self.pool.get()?;

        Ok(
            conn.query_row("SELECT COUNT(DISTINCT hash) FROM Files", [], |row| {
                row.get(0)
            })?,
        )
    }

    /// Count the entries of regular files, of every version.
    ///
    /// # Errors
    /// Returns an error if the catalog cannot be read.
    #[cfg(test)]
    pub(crate) fn count_file_entries(&self) -> Result<i64> {
        let conn = self.pool.get()?;
        Ok(conn.query_row(
            "SELECT COUNT(*) FROM Entries WHERE kind = 'file'",
            [],
            |row| row.get(0),
        )?)
    }

    /// Count active filename rows.
    ///
    /// # Errors
    /// Returns an error if filename metadata cannot be queried.
    #[cfg(test)]
    pub(crate) fn count_active_file_names(&self) -> Result<i64> {
        let conn = self.pool.get()?;

        Ok(conn.query_row(
            "SELECT COUNT(*) FROM Entries WHERE last_version IS NULL AND kind = 'file'",
            [],
            |row| row.get(0),
        )?)
    }

    /// Ensure private recovery material is not persisted.
    ///
    /// # Errors
    /// Returns an error if the config table cannot be queried.
    #[cfg(test)]
    pub(crate) fn recovery_secret_count(&self) -> Result<i64> {
        let conn = self.pool.get()?;

        Ok(conn.query_row(
            "SELECT COUNT(*)
             FROM Config
             WHERE name IN ('mnemonic', 'password', 'private_key', 'naming_key',
                            'sealed_naming_key', 'catalog_key')",
            [],
            |row| row.get(0),
        )?)
    }
}

/// The stat cache: the latest observation of each file the latest version has.
const STAT_CACHE_SCHEMA: &str = "
        -- The latest observation of the file an entry that no version has
        -- ended names: what the next scan compares to tell whether it has
        -- to read the file. Unsigned values (size, ino, dev, nlink) are kept
        -- with their bits. racy: the next scan reads the file whatever it
        -- finds (it changed too close to when it was seen, or while it was
        -- read). weak: the fields the observation was not checked on, by a
        -- run that left them out (1: the inode, 2: the change time); a
        -- scan that compares one of them reads the file.
        CREATE TABLE StatCache (
            entry_id INTEGER PRIMARY KEY REFERENCES Entries(entry_id),
            size INTEGER NOT NULL,
            mtime_ns INTEGER NOT NULL,
            ctime_ns INTEGER NOT NULL,
            ino INTEGER NOT NULL,
            dev INTEGER NOT NULL,
            nlink INTEGER NOT NULL,
            racy INTEGER NOT NULL CHECK (racy IN (0, 1)),
            weak INTEGER NOT NULL CHECK (weak BETWEEN 0 AND 3)
        ) STRICT;";

/// What the scan of each version could not read.
/// A number for the names of one file, given once and never again: in any
/// version it names one set of names, of one file (`Entries.link_group`).
/// The ways `Entries` is looked up.
const ENTRY_INDEXES: &str = "
    CREATE INDEX idx_files_version
        ON Entries(first_version, last_version);

    CREATE UNIQUE INDEX idx_entries_one_active
        ON Entries(path_id, name)
        WHERE last_version IS NULL;

    CREATE INDEX idx_entries_path_history
        ON Entries(path_id, name, first_version, last_version);

    -- Whether a content is in any version, asked when its first blob is
    -- recorded.
    CREATE INDEX idx_entries_file
        ON Entries(file_id);

    CREATE INDEX idx_entries_active_file
        ON Entries(file_id) WHERE last_version IS NULL AND file_id IS NOT NULL;
";

const LINK_SCHEMA: &str = "
    CREATE TABLE LinkGroups (
        link_group INTEGER PRIMARY KEY AUTOINCREMENT,
        first_version INTEGER NOT NULL
    ) STRICT;

    -- The names a set has now, asked for each set a scan finds.
    CREATE INDEX idx_entries_link_group
        ON Entries(link_group)
        WHERE link_group IS NOT NULL AND last_version IS NULL;
";

const UNREAD_SCHEMA: &str = "
        -- What the scan of a version could not read, nor tell absent: a
        -- file, or a directory (subtree: and all that is below it). What
        -- the version before had there is carried into the version.
        CREATE TABLE UnreadRoots (
            version_id INTEGER NOT NULL REFERENCES Versions(version_id),
            path BLOB NOT NULL,
            subtree INTEGER NOT NULL CHECK (subtree IN (0, 1)),
            reason TEXT NOT NULL,
            PRIMARY KEY (version_id, path)
        ) STRICT;

        -- The mount points of a version: the directories that a volume
        -- was mounted on, with the device and the file number of the root
        -- of what was mounted there, their bits kept; and the identity of
        -- the volume (f_fsid, its bits kept) where a change time is no
        -- evidence, NULL where it was not looked at or is unknown.
        CREATE TABLE MountPoints (
            version_id INTEGER NOT NULL REFERENCES Versions(version_id),
            path BLOB NOT NULL,
            dev INTEGER NOT NULL,
            ino INTEGER NOT NULL,
            volume_id INTEGER,
            PRIMARY KEY (version_id, path)
        ) STRICT;";

/// The tables that say where the blobs and the catalogs are: the
/// destinations, the copy of each blob that a destination holds, the versions
/// a destination holds in full and those it has sealed, the catalogs published
/// at them, and the blob writes that may have left something there.
const DESTINATION_SCHEMA: &str = "
    -- Where the blobs are stored. `target` is a path or an `s3://` URL.
    -- Credentials are never kept here: `credential_ref` only names where a
    -- backend finds them. created_at is Unix seconds.
    --
    -- `ident` is the identity written in the destination's marker when it
    -- was enrolled. `acked_gen` is the last generation whose catalog and head
    -- are confirmed there (0: none): the credit a seal needs. `floor_gen` and
    -- `floor_head` are the newest authenticated head known to be there (the
    -- digest of its bytes), which the destination may never go below: a
    -- confirmation raises both, and a recovered catalog knows the floor of
    -- its source before any credit. Generations go up to GENERATION_MAX.
    -- pack_hold_dirty marks a new destination or a pack copy added since
    -- completed versions were checked for holding there.
    CREATE TABLE Destinations (
        dest_id INTEGER PRIMARY KEY,
        kind TEXT NOT NULL CHECK (kind IN ('filesystem', 's3', 'detached')),
        target TEXT NOT NULL UNIQUE,
        endpoint TEXT,
        region TEXT,
        credential_ref TEXT,
        created_at INTEGER NOT NULL DEFAULT (unixepoch()),
        ident BLOB UNIQUE CHECK (length(ident) = 16),
        acked_gen INTEGER NOT NULL DEFAULT 0
            CHECK (acked_gen BETWEEN 0 AND 4611686018427387904),
        floor_gen INTEGER NOT NULL DEFAULT 0
            CHECK (floor_gen BETWEEN 0 AND 4611686018427387904),
        floor_head BLOB CHECK (length(floor_head) = 32),
        pack_hold_dirty INTEGER NOT NULL DEFAULT 1 CHECK (pack_hold_dirty IN (0, 1)),

        CHECK ((floor_gen = 0) = (floor_head IS NULL)),
        -- Credit is had only where a head was confirmed: never above the floor.
        CHECK (acked_gen <= floor_gen),
        CHECK (floor_gen = 0 OR ident IS NOT NULL),
        -- Only a bucket, which is not enrolled yet, is without one.
        CHECK (kind = 's3' OR ident IS NOT NULL)
    ) STRICT;

    -- The generations of the catalog, in one row. `catalog_gen` is the
    -- highest generation allocated (0: none). The others say from which
    -- generation on a catalog is owed to every destination: `rekey_gen` since
    -- a content key was replaced (a catalog before it holds the old key),
    -- `copies_changed_gen` since a copy was recorded written or lost.
    -- `losses` counts the copies that counted and were recorded lost: a check,
    -- which takes no lock, tells by it whether one was while it went on.
    CREATE TABLE Generations (
        one INTEGER PRIMARY KEY CHECK (one = 1),
        catalog_gen INTEGER NOT NULL DEFAULT 0
            CHECK (catalog_gen BETWEEN 0 AND 4611686018427387904),
        rekey_gen INTEGER NOT NULL DEFAULT 0
            CHECK (rekey_gen BETWEEN 0 AND 4611686018427387905),
        copies_changed_gen INTEGER NOT NULL DEFAULT 0
            CHECK (copies_changed_gen BETWEEN 0 AND 4611686018427387905),
        losses INTEGER NOT NULL DEFAULT 0 CHECK (losses >= 0)
    ) STRICT;
    INSERT INTO Generations (one) VALUES (1);

    -- Which destination holds the blob of which content. A blob is at a
    -- destination when its row says 'uploaded' or 'verified'; no row, or
    -- 'pending', means it is not (yet) there. Timestamps are Unix seconds.
    CREATE TABLE BlobCopies (
        file_id INTEGER NOT NULL,
        dest_id INTEGER NOT NULL,
        state TEXT NOT NULL CHECK (state IN ('pending', 'uploaded', 'verified')),
        uploaded_at INTEGER,
        verified_at INTEGER,

        PRIMARY KEY (file_id, dest_id),
        FOREIGN KEY (file_id) REFERENCES Files(file_id),
        FOREIGN KEY (dest_id) REFERENCES Destinations(dest_id) ON DELETE CASCADE
    ) STRICT, WITHOUT ROWID;

    -- A completed version is held at a destination once every blob of the
    -- version has a copy on record there, or every chunk for a pack catalog.
    CREATE TABLE HeldVersions (
        version_id INTEGER NOT NULL,
        dest_id INTEGER NOT NULL,
        held_at INTEGER NOT NULL DEFAULT (unixepoch()),
        seal_gen INTEGER NOT NULL CHECK (seal_gen BETWEEN 1 AND 4611686018427387905),

        PRIMARY KEY (version_id, dest_id),
        FOREIGN KEY (version_id) REFERENCES Versions(version_id),
        FOREIGN KEY (dest_id) REFERENCES Destinations(dest_id) ON DELETE CASCADE
    ) STRICT, WITHOUT ROWID;

    -- The one rule of a seal: a version is sealed at a destination when the
    -- destination holds it and has the credit of a catalog that describes its
    -- entries and copies (`seal_gen`) and current blob keys (`rekey_gen`).
    -- Such a version can be recovered from that destination alone.
    CREATE VIEW VersionSeals AS
        SELECT HeldVersions.version_id, HeldVersions.dest_id
        FROM HeldVersions
        JOIN Destinations ON Destinations.dest_id = HeldVersions.dest_id
        JOIN Generations
        WHERE Destinations.acked_gen >= max(HeldVersions.seal_gen, Generations.rekey_gen);

    -- A catalog sealed to be published: generation `gen` of it, the length
    -- and the BLAKE3 of the object, and the latest completed version it has.
    -- 'pending' until every destination it was meant for has it confirmed or
    -- is no longer configured; 'abandoned' when its object was lost before
    -- that (its generation is never used again).
    CREATE TABLE Publications (
        gen INTEGER PRIMARY KEY CHECK (gen BETWEEN 1 AND 4611686018427387904),
        catalog_len INTEGER NOT NULL CHECK (catalog_len > 0),
        catalog_digest BLOB NOT NULL CHECK (length(catalog_digest) = 32),
        latest_version INTEGER NOT NULL CHECK (latest_version >= 1),
        state TEXT NOT NULL CHECK (state IN ('pending', 'published', 'abandoned'))
    ) STRICT;

    -- The head of a publication at one destination (it binds the
    -- destination's ident): the BLAKE3 of its bytes, recorded before it is
    -- written; 'acknowledged' once the catalog and the head are confirmed
    -- there.
    CREATE TABLE PublicationHeads (
        gen INTEGER NOT NULL,
        dest_id INTEGER NOT NULL,
        head_digest BLOB NOT NULL CHECK (length(head_digest) = 32),
        state TEXT NOT NULL CHECK (state IN ('pending', 'acknowledged')),

        PRIMARY KEY (gen, dest_id),
        FOREIGN KEY (gen) REFERENCES Publications(gen),
        FOREIGN KEY (dest_id) REFERENCES Destinations(dest_id) ON DELETE CASCADE
    ) STRICT, WITHOUT ROWID;

    -- A new encoding of a content (its key, wrapped, and the digest of the
    -- blob sealed under it), recorded before the blob is written anywhere.
    -- It becomes the content's encoding in `Files` once a copy of it is
    -- confirmed; until then the encoding in `Files` is left as it is.
    CREATE TABLE Proposals (
        file_id INTEGER PRIMARY KEY,
        encrypted_key BLOB NOT NULL,
        ephemeral_public_key BLOB NOT NULL CHECK (length(ephemeral_public_key) = 32),
        blob_len INTEGER NOT NULL CHECK (blob_len >= 0),
        blob_hash BLOB NOT NULL CHECK (length(blob_hash) = 32),
        created_at INTEGER NOT NULL DEFAULT (unixepoch()),

        FOREIGN KEY (file_id) REFERENCES Files(file_id)
    ) STRICT;

    -- A blob write that may have left an object at a destination, recorded
    -- before the write: the digest of the blob it writes (that of the
    -- content's encoding or of its proposal). 'intended' until the object is
    -- found to be that blob (a copy), found absent, or found to be another
    -- ('conflict': it is left as it is). An intended write keeps the key of
    -- its blob on record.
    CREATE TABLE WriteIntents (
        file_id INTEGER NOT NULL,
        dest_id INTEGER NOT NULL,
        blob_len INTEGER NOT NULL CHECK (blob_len >= 0),
        blob_hash BLOB NOT NULL CHECK (length(blob_hash) = 32),
        state TEXT NOT NULL CHECK (state IN ('intended', 'conflict')),
        -- Which write this is: what is found or done of it counts only for it.
        attempt INTEGER NOT NULL,
        created_at INTEGER NOT NULL DEFAULT (unixepoch()),

        PRIMARY KEY (file_id, dest_id),
        FOREIGN KEY (file_id) REFERENCES Files(file_id),
        FOREIGN KEY (dest_id) REFERENCES Destinations(dest_id) ON DELETE CASCADE
    ) STRICT, WITHOUT ROWID;

    CREATE INDEX idx_blobcopies_destination
        ON BlobCopies(dest_id, file_id);

    CREATE INDEX idx_heldversions_destination
        ON HeldVersions(dest_id, version_id);

    CREATE INDEX idx_publicationheads_destination
        ON PublicationHeads(dest_id, gen);

    CREATE INDEX idx_writeintents_destination
        ON WriteIntents(dest_id, file_id);
";

/// Create the metadata schema used by backup databases.
///
/// Every table is `STRICT`: a column holds the type it declares and nothing else.
/// Every file system path and name is a BLOB holding its bytes exactly as the
/// file system gave them, so text cannot be stored in its place: a name is never
/// decoded, one that is not valid UTF-8 is stored and restored as it is, and two
/// different names can never become the same row. Text is produced only for
/// display.
///
/// # Errors
/// Returns an error if the database cannot be opened, already holds something
/// else than a catalog in the current format, or a schema statement fails.
pub fn create_metadata_schema(db_path: &Path) -> Result<()> {
    create_schema_with_layout(db_path, Layout::Packs)
}

fn create_schema_with_layout(db_path: &Path, layout: Layout) -> Result<()> {
    let db_path = &catalog_file(db_path)?;
    // A file with something in it is only looked at: it must already be a
    // catalog in this format, and a writable connection would change it (it
    // checkpoints a write-ahead log, for one).
    if std::fs::metadata(db_path).is_ok_and(|metadata| metadata.len() > 0) {
        let conn = Connection::open_with_flags(db_path, READ_ONLY)?;
        return check_catalog_format(&conn);
    }

    let mut conn = Connection::open(db_path)?;
    // Decide and create under one write lock: only a database with nothing in it
    // and no mark of its own is initialized.
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let objects: i64 = tx.query_row("SELECT COUNT(*) FROM sqlite_master", [], |row| row.get(0))?;
    if objects != 0 || format_number(&tx)? != 0 || application_id(&tx)? != 0 {
        return check_catalog_format(&tx);
    }

    tx.execute_batch(METADATA_SCHEMA)?;
    tx.execute_batch(&[ENTRY_INDEXES, STAT_CACHE_SCHEMA, LINK_SCHEMA, UNREAD_SCHEMA].concat())?;
    tx.execute_batch(DESTINATION_SCHEMA)?;
    tx.execute_batch(packs::SCHEMA)?;
    tx.execute_batch(contents::SCHEMA)?;
    tx.execute(
        "INSERT INTO Config (name, value) VALUES ('layout', ?1)",
        [layout.as_str()],
    )?;
    tx.pragma_update(None, "application_id", APPLICATION_ID)?;
    tx.pragma_update(None, "user_version", CATALOG_FORMAT)?;
    tx.commit()?;

    Ok(())
}

const METADATA_SCHEMA: &str = "CREATE TABLE Config (
            name TEXT PRIMARY KEY,
            value TEXT NOT NULL,
            CHECK (name <> 'layout' OR value IN ('blobs', 'packs'))
        ) STRICT;

        -- blob_len and blob_hash are the length and the plain BLAKE3 of the
        -- blob that was sealed under the key: what a copy is checked against.
        -- Both are NULL while no blob was stored under the key.
        CREATE TABLE Files (
            file_id INTEGER PRIMARY KEY,
            hash BLOB NOT NULL UNIQUE CHECK (length(hash) = 32),
            size INTEGER CHECK (size >= 0),
            chunks INTEGER CHECK (chunks >= 0),
            encrypted_key BLOB,
            ephemeral_public_key BLOB,
            blob_len INTEGER CHECK (blob_len >= 0),
            blob_hash BLOB CHECK (length(blob_hash) = 32),

            CHECK ((encrypted_key IS NULL) = (chunks IS NOT NULL)),
            CHECK ((encrypted_key IS NULL) = (ephemeral_public_key IS NULL)),
            CHECK ((blob_len IS NULL) = (blob_hash IS NULL)),
            CHECK (chunks IS NULL OR (
                size IS NOT NULL AND (size = 0) = (chunks = 0) AND blob_len IS NULL
            ))
        ) STRICT;

        CREATE TABLE Paths (
            path_id INTEGER PRIMARY KEY,
            path BLOB NOT NULL UNIQUE
        ) STRICT;

        -- A name in a directory over the versions that have it as it is:
        -- its kind, its content (a regular file's), the bytes of a link,
        -- the numbers of a device, and what a restore applies besides
        -- (permission bits, owner, mtime in nanoseconds). torn: a file that
        -- changed while it was read. link_group: the names of one file
        -- (hard links) in the version, which a restore makes one file again.
        -- A source root is keyed by its own path and the empty name: `/`,
        -- which has no directory nor name, has a key too.
        CREATE TABLE Entries (
            entry_id INTEGER PRIMARY KEY,
            path_id INTEGER NOT NULL,
            name BLOB NOT NULL,
            kind TEXT NOT NULL
                CHECK (kind IN ('file', 'dir', 'symlink', 'fifo', 'socket', 'char', 'block')),
            file_id INTEGER,
            target BLOB,
            rdev_major INTEGER,
            rdev_minor INTEGER,
            first_version INTEGER NOT NULL,
            last_version INTEGER,
            mode INTEGER NOT NULL CHECK (mode BETWEEN 0 AND 4095),
            uid INTEGER NOT NULL,
            gid INTEGER NOT NULL,
            mtime_sec INTEGER NOT NULL,
            mtime_nsec INTEGER NOT NULL CHECK (mtime_nsec BETWEEN 0 AND 999999999),
            torn INTEGER NOT NULL CHECK (torn IN (0, 1)),
            link_group INTEGER,

            FOREIGN KEY (path_id) REFERENCES Paths(path_id),
            FOREIGN KEY (file_id) REFERENCES Files(file_id),
            FOREIGN KEY (link_group) REFERENCES LinkGroups(link_group),
            CHECK(last_version IS NULL OR last_version >= first_version),
            CHECK ((kind = 'file') = (file_id IS NOT NULL)),
            CHECK ((kind = 'symlink') = (target IS NOT NULL)),
            CHECK ((kind IN ('char', 'block')) = (rdev_major IS NOT NULL)),
            CHECK ((rdev_major IS NULL) = (rdev_minor IS NULL)),
            CHECK (torn = 0 OR kind = 'file'),
            CHECK (link_group IS NULL OR kind = 'file'),
            CHECK (name <> x'' OR kind = 'dir'),

            UNIQUE(path_id, name, first_version)
        ) STRICT;

        -- timestamp and completed_at are Unix seconds. needs_gen is the
        -- first generation of the catalog that has the version.
        CREATE TABLE Versions (
            version_id INTEGER PRIMARY KEY,
            timestamp INTEGER NOT NULL DEFAULT (unixepoch()),
            completed_at INTEGER,
            needs_gen INTEGER NOT NULL
                CHECK (needs_gen BETWEEN 1 AND 4611686018427387905)
        ) STRICT;

        CREATE TABLE config_directories (
            id INTEGER PRIMARY KEY,
            path BLOB NOT NULL UNIQUE
        ) STRICT;

        CREATE TABLE config_files (
            id INTEGER PRIMARY KEY,
            path BLOB NOT NULL UNIQUE
        ) STRICT;
";

/// The path a catalog is opened by: the absolute form of the one given.
///
/// `SQLite` reads a name that starts with `file:` as a URI, and a relative path
/// can start that way; it would then open another file than the one the file
/// system is asked about. An absolute path is never read as a URI.
fn catalog_file(db_path: &Path) -> Result<PathBuf> {
    Ok(std::path::absolute(db_path)?)
}

fn format_number(conn: &Connection) -> Result<i64> {
    Ok(conn.query_row("PRAGMA user_version", [], |row| row.get(0))?)
}

fn application_id(conn: &Connection) -> Result<i64> {
    Ok(conn.query_row("PRAGMA application_id", [], |row| row.get(0))?)
}

fn has_table(conn: &Connection, table: &str) -> Result<bool> {
    Ok(conn.query_row(
        "SELECT EXISTS (SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?1)",
        params![table],
        |row| row.get(0),
    )?)
}

/// Refuse a database that is not a catalog in the format this version supports:
/// it must carry the catalog mark and this format number.
///
/// # Errors
/// Returns an error that says what the database is instead; it is not modified.
fn check_catalog_format(conn: &Connection) -> Result<()> {
    let format = format_number(conn)?;

    if application_id(conn)? == APPLICATION_ID {
        if format == CATALOG_FORMAT {
            return Ok(());
        }
        return Err(anyhow!(
            "Catalog format {format} is not supported by this version of backup, which \
             uses format {CATALOG_FORMAT}"
        ));
    }
    if has_table(conn, EARLIER_VERSIONS_TABLE)? {
        return Err(anyhow!(
            "This backup was created by an earlier version of backup, whose catalog \
             format is no longer supported. Create the backup again."
        ));
    }
    Err(anyhow!("Not a backup catalog"))
}

/// Read the backup public key from a `SQLite` database.
/// # Errors
/// Returns an error if the database cannot be read or the stored key is invalid.
pub fn get_public_key(db_path: &Path) -> Result<PublicKey> {
    let db_path = &catalog_file(db_path)?;
    let conn = Connection::open_with_flags(db_path, READ_ONLY)?;
    check_catalog_format(&conn)?;

    public_key_in(&conn)
}

/// The public key that a catalog holds.
fn public_key_in(conn: &Connection) -> Result<PublicKey> {
    let mut stmt = conn.prepare("SELECT value FROM Config WHERE name='public_key'")?;

    let key: String = stmt.query_row([], |row| row.get(0))?;

    let key = general_purpose::STANDARD.decode(key)?;

    if key.len() != 32 {
        return Err(anyhow!("Invalid public key length"));
    }

    // Convert Vec<u8> to [u8; 32]
    let key_array: [u8; 32] = key
        .try_into()
        .map_err(|_| anyhow!("Failed to convert key to 32-byte array"))?;

    Ok(PublicKey::from(key_array))
}

fn create_connection_pool(db_file: &Path) -> Result<Arc<Pool<SqliteConnectionManager>>> {
    // A commit is on disk when it returns (`synchronous = FULL`): what a command
    // does next relies on it. A repair overwrites a blob only after the record
    // of its loss is committed, and a blob counts only by the commit that
    // records its copy and its key; a commit that a power failure could take
    // back would leave a blob that the catalog's key does not open on record.
    // On macOS a sync reaches the disk only with `fullfsync` (elsewhere the
    // setting does nothing).
    let manager = SqliteConnectionManager::file(db_file).with_init(|conn| {
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = FULL;
             PRAGMA fullfsync = ON;
             PRAGMA foreign_keys = ON;",
        )
    });

    pool_of(manager, Arc::new(pool_threads()))
}

/// A pool of connections that `manager` opens, kept supplied by `threads`,
/// which the pool keeps for as long as it lives and no longer.
fn pool_of(
    manager: SqliteConnectionManager,
    threads: Arc<ScheduledThreadPool>,
) -> Result<Arc<Pool<SqliteConnectionManager>>> {
    // One connection per logical CPU (falling back to 1), capped at 32. SQLite
    // serializes writers under WAL, so a larger pool mainly helps concurrent reads.
    let logical = std::thread::available_parallelism().map_or(1, std::num::NonZeroUsize::get);
    let pool_size = u32::try_from(cmp::min(logical, 32))?;

    Ok(Arc::new(
        Pool::builder()
            .max_size(pool_size)
            .thread_pool(threads)
            .build(manager)?,
    ))
}

/// How a catalog that is only read is opened.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Reading {
    /// Along with whoever writes to it: what is committed meanwhile is seen.
    Shared,
    /// As a file that nobody changes, without the files `SQLite` keeps beside a
    /// database to share it. This is the only way to read a catalog in a
    /// directory that cannot be written.
    Unchanging,
}

/// What `SQLite` keeps beside a database that is part of what the database
/// holds: the file with this after the database's name, and what is in it.
const BESIDE_A_DATABASE: [(&str, &str); 2] = [
    (
        "-wal",
        "changes waiting in its write-ahead log, which cannot be read where the catalog's \
         directory cannot be written",
    ),
    (
        "-journal",
        "a change to take back in its rollback journal, which a command that only reads \
         cannot do",
    ),
];

/// Decide how the catalog at `db_path` can be read, and check on the way that
/// it is a catalog in the format this version supports.
fn how_to_read(db_path: &Path) -> Result<Reading> {
    let refused = {
        let conn = Connection::open_with_flags(db_path, READ_ONLY)?;
        match check_catalog_format(&conn) {
            Ok(()) => return Ok(Reading::Shared),
            Err(err) if wants_to_write(&err) => err,
            Err(err) => return Err(err),
        }
    };

    // The database can only be shared with a writer through files beside it,
    // and they can neither be made nor written here. Without changes waiting
    // in one of them, the file is the whole catalog. They are beside the file
    // itself, wherever a link has led to it.
    let file = std::fs::canonicalize(db_path)?;
    for (suffix, waiting) in BESIDE_A_DATABASE {
        let mut beside = file.clone().into_os_string();
        beside.push(suffix);
        let pending = match std::fs::metadata(&beside) {
            Ok(metadata) => metadata.len() > 0,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => false,
            Err(err) => {
                return Err(refused.context(format!(
                    "Cannot tell whether the catalog {} has {waiting}: {err}",
                    escaped_path(db_path)
                )));
            }
        };
        if pending {
            return Err(refused.context(format!(
                "The catalog {} has {waiting}",
                escaped_path(db_path)
            )));
        }
    }

    // Whatever else it would take to bring the database up to date: a file
    // that is read as it is has to be up to date as it is.
    if wants_to_recover(&refused) {
        return Err(refused.context(format!(
            "The catalog {} has to be recovered first, which cannot be done where it cannot \
             be written",
            escaped_path(db_path)
        )));
    }

    let conn = Connection::open_with_flags(unchanging(db_path), READ_UNCHANGING)?;
    check_catalog_format(&conn)?;
    Ok(Reading::Unchanging)
}

/// Whether `err` is `SQLite` saying that it has to write, or to make a file,
/// to read the database.
fn wants_to_write(err: &anyhow::Error) -> bool {
    matches!(
        err.downcast_ref::<rusqlite::Error>(),
        Some(rusqlite::Error::SqliteFailure(failure, _))
            if matches!(
                failure.code,
                rusqlite::ErrorCode::ReadOnly | rusqlite::ErrorCode::CannotOpen
            )
    )
}

/// Whether `err` is `SQLite` saying that the database is not up to date as it
/// is: a change has to be taken back, or a log has to be read in.
fn wants_to_recover(err: &anyhow::Error) -> bool {
    matches!(
        err.downcast_ref::<rusqlite::Error>(),
        Some(rusqlite::Error::SqliteFailure(failure, _))
            if matches!(
                failure.extended_code,
                rusqlite::ffi::SQLITE_READONLY_ROLLBACK | rusqlite::ffi::SQLITE_READONLY_RECOVERY
            )
    )
}

/// How a database is opened as a file that nobody changes.
const READ_UNCHANGING: OpenFlags = READ_ONLY.union(OpenFlags::SQLITE_OPEN_URI);

/// The name under which `SQLite` opens the database at `db_path`, which is
/// absolute, as a file that nobody changes: a URI of the path, byte for byte.
/// It names no host, so that a path that begins with two slashes is not read
/// as one.
fn unchanging(db_path: &Path) -> String {
    let mut uri = String::from("file://");
    for byte in path_bytes(db_path) {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'/' | b'-' | b'.' | b'_' | b'~') {
            uri.push(char::from(*byte));
        } else {
            uri.push('%');
            for digit in [byte >> 4, byte & 0x0F] {
                uri.extend(char::from_digit(u32::from(digit), 16).map(|c| c.to_ascii_uppercase()));
            }
        }
    }
    uri.push_str("?immutable=1");
    uri
}

/// The connections of a catalog that is only read: read-only, and the database
/// keeps the journal mode it has.
fn create_reading_pool(
    db_file: &Path,
    reading: Reading,
) -> Result<Arc<Pool<SqliteConnectionManager>>> {
    let manager = match reading {
        Reading::Shared => SqliteConnectionManager::file(db_file).with_flags(READ_ONLY),
        Reading::Unchanging => {
            SqliteConnectionManager::file(unchanging(db_file)).with_flags(READ_UNCHANGING)
        }
    };
    pool_of(manager, Arc::new(pool_threads()))
}

/// How many threads keep a connection pool supplied, as the pool has by
/// default.
const POOL_THREADS: usize = 3;

/// The threads that keep a connection pool supplied with connections. They end
/// with the pool. Left to itself a pool keeps them until its next upkeep is
/// due, half a minute after it is dropped: a process that opens many catalogs
/// one after the other (the tests do) would pile them up until the system
/// gives it no more threads.
fn pool_threads() -> ScheduledThreadPool {
    ScheduledThreadPool::builder()
        .num_threads(POOL_THREADS)
        .thread_name_pattern("catalog-pool-{}")
        .on_drop_behavior(OnPoolDropBehavior::DiscardPendingScheduled)
        .build()
}

/// A path as the catalog stores it: its bytes, exactly as the file system gave
/// them.
fn path_bytes(path: &Path) -> &[u8] {
    path.as_os_str().as_bytes()
}

/// The path that stored bytes stand for.
fn path_from_bytes(bytes: Vec<u8>) -> PathBuf {
    PathBuf::from(OsString::from_vec(bytes))
}

/// The full path of an entry from its stored directory and name: the
/// directory itself for the empty name, the entry of a source root.
fn joined_path(directory: Vec<u8>, name: Vec<u8>) -> PathBuf {
    if name.is_empty() {
        return path_from_bytes(directory);
    }
    path_from_bytes(directory).join(OsString::from_vec(name))
}

/// The key of the entry at `path` in `Entries`: the directory it is in and
/// its name; for a source root (one of `roots`), its own path and the empty
/// name, so that `/`, which has no directory nor name, has one, and a
/// source's own entry is apart from those of the directory it is in.
/// `None` for any other path without a name.
fn entry_key<'a>(path: &'a Path, roots: &HashSet<PathBuf>) -> Option<(&'a [u8], &'a [u8])> {
    if roots.contains(path) {
        return Some((path_bytes(path), b""));
    }
    Some((path_bytes(path.parent()?), path.file_name()?.as_bytes()))
}

fn configured_directories(conn: &Connection) -> Result<Vec<PathBuf>> {
    let directories: Vec<Vec<u8>> = conn
        .prepare("SELECT path FROM config_directories")?
        .query_map([], |row| row.get(0))?
        .collect::<Result<_, _>>()?;

    Ok(directories.into_iter().map(path_from_bytes).collect())
}

fn configured_files(conn: &Connection) -> Result<Vec<PathBuf>> {
    let files: Vec<Vec<u8>> = conn
        .prepare("SELECT path FROM config_files")?
        .query_map([], |row| row.get(0))?
        .collect::<Result<_, _>>()?;

    Ok(files.into_iter().map(path_from_bytes).collect())
}

/// A row of `Destinations`, as it is read.
struct DestinationRow {
    id: i64,
    kind: String,
    target: String,
    ident: Option<Vec<u8>>,
    acked_gen: i64,
    floor_gen: i64,
    floor_head: Option<Vec<u8>>,
}

fn configured_destinations(conn: &Connection) -> Result<Vec<Destination>> {
    let rows: Vec<DestinationRow> = conn
        .prepare(
            "SELECT dest_id, kind, target, ident, acked_gen, floor_gen, floor_head
             FROM Destinations
             ORDER BY dest_id",
        )?
        .query_map([], |row| {
            Ok(DestinationRow {
                id: row.get(0)?,
                kind: row.get(1)?,
                target: row.get(2)?,
                ident: row.get(3)?,
                acked_gen: row.get(4)?,
                floor_gen: row.get(5)?,
                floor_head: row.get(6)?,
            })
        })?
        .collect::<rusqlite::Result<_>>()?;

    rows.into_iter()
        .map(|row| {
            let ident = row
                .ident
                .map(|ident| {
                    <[u8; 16]>::try_from(ident.as_slice())
                        .map_err(|_| anyhow!("A destination identity in the catalog is damaged"))
                })
                .transpose()?;
            Ok(Destination {
                id: row.id,
                kind: DestinationKind::from_tag(&row.kind).ok_or_else(|| {
                    anyhow!("Unknown destination kind in the catalog: {}", row.kind)
                })?,
                target: row.target,
                ident,
                heads: KnownHeads {
                    acked_gen: row.acked_gen,
                    floor: match (row.floor_gen, row.floor_head) {
                        (0, None) => None,
                        (generation, Some(head)) => {
                            Some((u64::try_from(generation)?, digest_of(head)?))
                        }
                        (_, None) => {
                            return Err(anyhow!("A destination floor in the catalog is damaged"));
                        }
                    },
                },
            })
        })
        .collect()
}

/// A BLAKE3 digest as the catalog keeps it.
fn digest_of(bytes: Vec<u8>) -> Result<[u8; 32]> {
    bytes
        .try_into()
        .map_err(|_| anyhow!("A digest in the catalog is damaged"))
}

fn save_public_key_in(conn: &Transaction<'_>, public_key: &PublicKey) -> Result<()> {
    // Pack keys are wrapped to the backup public key while there is one recipient.
    let public_key_b64 = general_purpose::STANDARD.encode(public_key.as_bytes());
    conn.execute(
        "INSERT INTO Config (name, value) VALUES ('public_key', ?1)",
        params![public_key_b64],
    )?;
    conn.execute(
        "INSERT INTO Recipients (public_key) VALUES (?1)",
        [public_key.as_bytes().as_slice()],
    )?;
    Ok(())
}

fn save_directories_in(conn: &Connection, dirs: &[PathBuf]) -> Result<()> {
    let mut stmt = conn.prepare("INSERT OR IGNORE INTO config_directories (path) VALUES (?1)")?;
    for dir in dirs {
        stmt.execute(params![path_bytes(dir)])?;
    }
    Ok(())
}

/// Save the files that no configured directory has.
fn save_files_in(conn: &Connection, files: &[PathBuf]) -> Result<()> {
    let directories = configured_directories(conn)?;
    let mut stmt = conn.prepare("INSERT OR IGNORE INTO config_files (path) VALUES (?1)")?;
    for file in files {
        if !directories.iter().any(|dir| file.starts_with(dir)) {
            stmt.execute(params![path_bytes(file)])?;
        }
    }
    Ok(())
}

/// Add a destination, unless one with this target is configured already: a
/// local one with the identity that enrollment gave it. Whether it was added.
///
/// A new destination holds nothing, which is all that a version without files
/// needs: those versions are held there at once.
fn add_destination(conn: &Connection, target: &str, ident: Option<&[u8; 16]>) -> Result<bool> {
    let kind = DestinationKind::of_target(target);
    let configured: bool = conn.query_row(
        "SELECT EXISTS (SELECT 1 FROM Destinations WHERE target = ?1)",
        params![target],
        |row| row.get(0),
    )?;
    if configured {
        return Ok(false);
    }
    if kind == DestinationKind::Detached {
        return Err(anyhow!(
            "Cannot add {target}: a destination is detached only by a recovery"
        ));
    }
    if kind == DestinationKind::Filesystem && ident.is_none() {
        return Err(anyhow!(
            "Cannot add the destination {target}: it was not enrolled (it has no marker)"
        ));
    }
    let added = conn.execute(
        "INSERT INTO Destinations (kind, target, ident) VALUES (?1, ?2, ?3)",
        params![kind.tag(), target, ident.map(<[u8; 16]>::as_slice)],
    )?;
    if layout_in(conn)? == Layout::Blobs {
        hold_versions(conn, Some(&[conn.last_insert_rowid()]))?;
    }

    Ok(added == 1)
}

/// For every content id (only those that a version has, with `in_versions`),
/// the destinations recorded as holding its blob.
fn recorded_copies(conn: &Connection, in_versions: bool) -> Result<HashMap<ContentId, Vec<i64>>> {
    // A file name is recorded only with the version it belongs to, so content
    // that has one is content that a completed version has.
    let scope_sql = if in_versions {
        "WHERE EXISTS (SELECT 1 FROM Entries WHERE Entries.file_id = Files.file_id)"
    } else {
        ""
    };
    let mut stmt = conn.prepare(&format!(
        "SELECT Files.hash, BlobCopies.dest_id
         FROM Files
         LEFT JOIN BlobCopies
           ON BlobCopies.file_id = Files.file_id
          AND BlobCopies.state IN ('uploaded', 'verified')
         {scope_sql}"
    ))?;
    let mut rows = stmt.query([])?;

    let mut copies: HashMap<ContentId, Vec<i64>> = HashMap::new();
    while let Some(row) = rows.next()? {
        let destinations = copies.entry(row.get(0)?).or_default();
        if let Some(dest_id) = row.get::<_, Option<i64>>(1)? {
            destinations.push(dest_id);
        }
    }

    Ok(copies)
}

/// The digest of the encoding on record of a content, if a blob was stored
/// under its key.
fn active_digest(conn: &Connection, file_id: i64) -> Result<Option<BlobDigest>> {
    let (len, hash) = conn.query_row(
        "SELECT blob_len, blob_hash FROM Files WHERE file_id = ?1",
        params![file_id],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    blob_digest_of(len, hash)
}

/// The digest of the proposed encoding of a content, if there is one.
fn proposed_digest(conn: &Connection, file_id: i64) -> Result<Option<BlobDigest>> {
    let recorded: Option<(i64, Vec<u8>)> = conn
        .query_row(
            "SELECT blob_len, blob_hash FROM Proposals WHERE file_id = ?1",
            params![file_id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?;
    recorded.map_or(Ok(None), |(len, hash)| {
        blob_digest_of(Some(len), Some(hash))
    })
}

/// The write of a content on record at a destination: the digest of its
/// blob, whether another blob was found there (a conflict), and its attempt.
fn intent_at(
    conn: &Connection,
    file_id: i64,
    dest_id: i64,
) -> Result<Option<(BlobDigest, bool, i64)>> {
    let recorded: Option<(i64, Vec<u8>, bool, i64)> = conn
        .query_row(
            "SELECT blob_len, blob_hash, state = 'conflict', attempt
             FROM WriteIntents WHERE file_id = ?1 AND dest_id = ?2",
            params![file_id, dest_id],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
        )
        .optional()?;
    let Some((len, hash, conflict, attempt)) = recorded else {
        return Ok(None);
    };
    let digest = blob_digest_of(Some(len), Some(hash))?
        .ok_or_else(|| anyhow!("A write on record has no digest"))?;
    Ok(Some((digest, conflict, attempt)))
}

/// Drop the proposal of a content that no write intends any more: its blob
/// is nowhere this catalog wrote it.
fn drop_unintended_proposal(conn: &Connection, file_id: i64) -> Result<()> {
    conn.execute(
        "DELETE FROM Proposals
         WHERE file_id = ?1
           AND NOT EXISTS (
               SELECT 1 FROM WriteIntents
               WHERE WriteIntents.file_id = Proposals.file_id
                 AND WriteIntents.state = 'intended'
                 AND WriteIntents.blob_len = Proposals.blob_len
                 AND WriteIntents.blob_hash = Proposals.blob_hash
           )",
        params![file_id],
    )?;
    Ok(())
}

/// Refuse to give a content another encoding while the one on record is
/// needed: by a copy on record at any destination (one that cannot be
/// reached included), or by a write that may have left a blob of it and was
/// not reconciled (other than one of the blob of `incoming`, which needs the
/// new encoding).
fn ensure_encoding_free(
    conn: &Connection,
    file_id: i64,
    hash: &ContentId,
    incoming: Option<BlobDigest>,
) -> Result<()> {
    let (held, intended): (bool, bool) = conn.query_row(
        "SELECT EXISTS (
                    SELECT 1
                    FROM BlobCopies
                    WHERE file_id = ?1 AND state IN ('uploaded', 'verified')
                ),
                EXISTS (
                    SELECT 1
                    FROM WriteIntents
                    WHERE file_id = ?1 AND state = 'intended'
                      AND NOT (blob_len IS ?2 AND blob_hash IS ?3)
                )",
        params![
            file_id,
            incoming.as_ref().map(stored_len).transpose()?,
            incoming.as_ref().map(|digest| digest.hash.to_vec())
        ],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    if held {
        return Err(Refused(format!(
            "Cannot seal {hash} again: a copy made under the recorded key is on record"
        ))
        .into());
    }
    if intended {
        return Err(Refused(format!(
            "Cannot seal {hash} again: a write of a blob sealed under the recorded key may have \
             left it at a destination"
        ))
        .into());
    }
    Ok(())
}

/// Make the proposed encoding of a content, whose blob has `digest`, the
/// encoding on record (see [`SqliteCatalog::record_written_copy`]).
fn promote(conn: &Connection, file_id: i64, hash: &ContentId, digest: BlobDigest) -> Result<()> {
    ensure_encoding_free(conn, file_id, hash, Some(digest))?;
    // A content that a recorded version has may be in a catalog published
    // without a key for it (it was stored nowhere then): such a catalog is
    // no seal for the version, any more than one with an older key.
    let in_a_version: bool = conn.query_row(
        "SELECT EXISTS (SELECT 1 FROM Entries WHERE file_id = ?1)",
        params![file_id],
        |row| row.get(0),
    )?;
    let replaced = in_a_version || active_digest(conn, file_id)?.is_some();
    conn.execute(
        "UPDATE Files
         SET (encrypted_key, ephemeral_public_key, blob_len, blob_hash) = (
             SELECT encrypted_key, ephemeral_public_key, blob_len, blob_hash
             FROM Proposals WHERE file_id = ?1
         )
         WHERE file_id = ?1",
        params![file_id],
    )?;
    conn.execute("DELETE FROM Proposals WHERE file_id = ?1", params![file_id])?;
    // The catalogs published so far hold the old key (or none), which opens
    // no blob sealed under the new one. A content new to this catalog is in
    // none of them.
    if replaced {
        conn.execute("UPDATE Generations SET rekey_gen = catalog_gen + 1", [])?;
    }
    Ok(())
}

/// The digest in a `Files` row, if a blob was stored under the row's key.
fn blob_digest_of(len: Option<i64>, hash: Option<Vec<u8>>) -> Result<Option<BlobDigest>> {
    let (Some(len), Some(hash)) = (len, hash) else {
        return Ok(None);
    };

    Ok(Some(BlobDigest {
        len: u64::try_from(len).map_err(|_| anyhow!("stored blob length is negative"))?,
        hash: hash
            .try_into()
            .map_err(|_| anyhow!("stored blob hash has wrong length"))?,
    }))
}

/// A blob length as the catalog stores it.
fn stored_len(digest: &BlobDigest) -> Result<i64> {
    i64::try_from(digest.len).map_err(|_| anyhow!("blob length {} is out of range", digest.len))
}

/// Record that a copy was written or lost: the catalog published next says
/// so, and it is owed to every destination.
fn note_copies_changed(conn: &Connection) -> Result<()> {
    conn.prepare_cached("UPDATE Generations SET copies_changed_gen = catalog_gen + 1")?
        .execute([])?;

    Ok(())
}

/// Record that a blob was written to a destination now. A copy is a copy of
/// the blob on record: content that has none (its key was never used) cannot
/// have one.
/// Replace the rows of `table` (configured directories or files) with
/// `paths`, in `tx`.
fn set_paths_in(tx: &Connection, table: &str, paths: &[PathBuf]) -> Result<()> {
    tx.execute(&format!("DELETE FROM {table}"), [])?;
    let mut stmt = tx.prepare(&format!("INSERT OR IGNORE INTO {table} (path) VALUES (?1)"))?;
    for path in paths {
        stmt.execute(params![path_bytes(path)])?;
    }
    Ok(())
}

/// Whether any of `destinations` is not on record as it is: the edit adds
/// a destination (a new one, or one taken back from detached).
fn adds_any(tx: &Connection, destinations: &[String]) -> Result<bool> {
    let on_record: Vec<String> = configured_destinations(tx)?
        .into_iter()
        .map(|row| row.target)
        .collect();
    Ok(destinations
        .iter()
        .any(|target| !on_record.contains(target)))
}

/// Refuse to give up a disk on record at a path that cannot be used (an
/// earlier release took it; it may name S3) that holds records of any kind
/// (a copy, a held version, a write intended, a publication, a floor or a
/// credit), in an edit that adds a destination (`adding`, as it was asked,
/// before any row changed): it moves only to a path added where its marker
/// is, and the move `edit --rm-id N --to <path>` to any other path would
/// lose its records. Given up in an edit that adds nothing, it goes with its
/// records.
fn unmoved_disk(tx: &Connection, destinations: &[&String], adding: bool) -> Result<()> {
    if !adding {
        return Ok(());
    }
    for row in configured_destinations(tx)? {
        if row.kind != DestinationKind::Filesystem
            || destinations.contains(&&row.target)
            || !DestinationKind::may_name_s3(row.target.as_bytes())
        {
            continue;
        }
        let records: bool = tx.query_row(
            "SELECT floor_gen > 0 OR acked_gen > 0
                 OR EXISTS (SELECT 1 FROM BlobCopies WHERE dest_id = ?1)
                 OR EXISTS (SELECT 1 FROM PackCopies WHERE dest_id = ?1)
                 OR EXISTS (SELECT 1 FROM PackIntents WHERE dest_id = ?1)
                 OR EXISTS (SELECT 1 FROM HeldVersions WHERE dest_id = ?1)
                 OR EXISTS (SELECT 1 FROM WriteIntents WHERE dest_id = ?1)
                 OR EXISTS (SELECT 1 FROM PublicationHeads WHERE dest_id = ?1)
             FROM Destinations WHERE dest_id = ?1",
            params![row.id],
            |found| found.get(0),
        )?;
        if records {
            return Err(anyhow!(
                "Cannot give up the destination {} while a destination is added: no path \
                 added has its marker, so none is where its disk is, and its records would \
                 be lost. Add the path where its disk is, or give it up in an edit that adds \
                 nothing to let its records go",
                row.label()
            ));
        }
    }
    Ok(())
}

/// [`SqliteCatalog::set_destinations`], in `tx`.
fn set_destinations_in(
    tx: &Transaction<'_>,
    destinations: &[String],
    idents: &Idents,
) -> Result<Vec<(String, String)>> {
    let adding = adds_any(tx, destinations)?;
    let mut reattached = Vec::new();
    for detached in configured_destinations(tx)? {
        let found = detached.ident.filter(|_| {
            detached.kind == DestinationKind::Detached && destinations.contains(&detached.target)
        });
        let Some(ident) = found else {
            continue;
        };
        let at = idents
            .iter()
            .find(|(target, known)| **known == ident && destinations.contains(target));
        if let Some((target, _)) = at {
            // Its records name objects in the layout of what it was: it
            // is taken back only at a place of that kind (DESIGN §8).
            let kind = DestinationKind::of_target(target);
            if DestinationKind::detached_layout(&detached.target) != Some(kind) {
                return Err(anyhow!(
                    "Cannot add the destination {}: it has the marker of the detached \
                     destination {}, which was {}; its records are not of this place",
                    crate::storage::label(kind, 0, target),
                    detached.target,
                    if kind == DestinationKind::S3 {
                        "a disk"
                    } else {
                        "an S3 destination"
                    }
                ));
            }
            tx.execute(
                "UPDATE Destinations SET kind = ?3, target = ?2 WHERE dest_id = ?1",
                params![detached.id, target, kind.tag()],
            )?;
            reattached.push((detached.target, target.clone()));
        }
    }
    let destinations: Vec<&String> = destinations
        .iter()
        .filter(|target| !reattached.iter().any(|(detached, _)| detached == *target))
        .collect();

    // A destination given up while a place of its kind that is added has its
    // marker is that destination where it is now (a disk mounted at another
    // path, or out of a path that cannot be used): it moves there, with its
    // records.
    let mut moved = false;
    for row in configured_destinations(tx)? {
        let Some(ident) = row.ident else {
            continue;
        };
        if row.kind == DestinationKind::Detached || destinations.contains(&&row.target) {
            continue;
        }
        let to = destinations.iter().find(|target| {
            idents.get(target.as_str()) == Some(&ident)
                && DestinationKind::of_target(target) == row.kind
        });
        let Some(to) = to else {
            continue;
        };
        let taken: bool = tx.query_row(
            "SELECT EXISTS (SELECT 1 FROM Destinations WHERE target = ?1)",
            params![to],
            |found| found.get(0),
        )?;
        if !taken {
            tx.execute(
                "UPDATE Destinations SET target = ?2 WHERE dest_id = ?1",
                params![row.id, to],
            )?;
            moved = true;
        }
    }

    unmoved_disk(tx, &destinations, adding)?;

    let mut changed = !reattached.is_empty() || moved;
    for destination in configured_destinations(tx)? {
        if !destinations.contains(&&destination.target) {
            packs::delete_destination(tx, destination.id)?;
            changed = true;
        }
    }
    for target in destinations {
        changed |= add_destination(tx, target, idents.get(target))?;
    }
    // The next catalog says which destinations there are and what each
    // holds: a destination given up is owed to the others like a copy
    // that is lost.
    if changed {
        note_copies_changed(tx)?;
    }

    Ok(reattached)
}

/// The destination on record with the identity `ident` of the destination
/// a recovery is from, which is of the kind `layout`: its id, kind and
/// target. One on record of another kind (an S3 destination for a disk, or
/// the other way, detached or not) is not it: its records name objects in
/// another layout (DESIGN §8).
fn destination_of_identity(
    conn: &Connection,
    ident: &[u8; 16],
    layout: DestinationKind,
) -> Result<(i64, DestinationKind, String)> {
    let (dest_id, kind, target): (i64, String, String) = conn
        .query_row(
            "SELECT dest_id, kind, target FROM Destinations WHERE ident = ?1",
            params![ident.as_slice()],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .optional()?
        .ok_or_else(|| anyhow!("the catalog has no destination of the head's identity"))?;
    let kind = DestinationKind::from_tag(&kind)
        .ok_or_else(|| anyhow!("the destination of the head's identity has no kind"))?;
    let was = match kind {
        DestinationKind::Detached => DestinationKind::detached_layout(&target),
        other => Some(other),
    };
    if was != Some(layout) {
        let name = |kind| {
            if kind == DestinationKind::S3 {
                "an S3 destination"
            } else {
                "a disk"
            }
        };
        return Err(anyhow!(
            "the destination of the head's identity is on record as {}, and this one is {}",
            was.map_or("neither", name),
            name(layout)
        ));
    }
    Ok((dest_id, kind, target))
}

/// Give the place `there` up for the destination `dest_id` a recovery is
/// from: another destination on record at it is detached (its records kept,
/// its target the detached one of its kind), and an S3 destination there
/// that was never enrolled is removed (nothing is on record of it).
fn give_up_place(
    tx: &Transaction<'_>,
    there: &str,
    dest_id: i64,
    rebound: &mut Rebound,
) -> Result<()> {
    let found: Option<(i64, String, Option<Vec<u8>>)> = tx
        .query_row(
            "SELECT dest_id, kind, ident FROM Destinations WHERE target = ?1 AND dest_id != ?2",
            params![there, dest_id],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .optional()?;
    let Some((other, other_kind, ident)) = found else {
        return Ok(());
    };
    let other_kind = DestinationKind::from_tag(&other_kind).unwrap_or(DestinationKind::S3);
    let shown = crate::storage::label(other_kind, other, there);
    let Some(ident) = ident
        .as_deref()
        .and_then(|ident| <[u8; 16]>::try_from(ident).ok())
    else {
        if other_kind == DestinationKind::S3 {
            packs::delete_destination(tx, other)?;
            rebound.removed.push(shown);
            return Ok(());
        }
        return Err(anyhow!("{shown} is on record without an identity"));
    };
    let detached = DestinationKind::detached_target_of(other_kind, &ident);
    tx.execute(
        "UPDATE Destinations SET kind = 'detached', target = ?2 WHERE dest_id = ?1",
        params![other, detached],
    )?;
    rebound.detached.push((shown, detached));
    Ok(())
}

/// Refuse records at an S3 destination that was never enrolled: nothing is
/// written there, so nothing is on record of it.
fn holds_records(conn: &Connection, dest_id: i64) -> Result<()> {
    let placeholder: bool = conn
        .query_row(
            "SELECT kind = 's3' AND ident IS NULL FROM Destinations WHERE dest_id = ?1",
            params![dest_id],
            |row| row.get(0),
        )
        .optional()?
        .unwrap_or(false);
    if placeholder {
        return Err(anyhow!(
            "S3 destination #{dest_id} was never enrolled: nothing is on record of it"
        ));
    }
    Ok(())
}

fn record_uploaded_copy(
    conn: &Connection,
    file_id: i64,
    hash: &ContentId,
    dest_id: i64,
) -> Result<()> {
    holds_records(conn, dest_id)?;
    let sealed: bool = conn.query_row(
        "SELECT blob_hash IS NOT NULL FROM Files WHERE file_id = ?1",
        params![file_id],
        |row| row.get(0),
    )?;
    if !sealed {
        return Err(anyhow!(
            "Cannot record a copy of {hash}: no blob is on record for it"
        ));
    }
    conn.execute(
        "INSERT INTO BlobCopies (file_id, dest_id, state, uploaded_at)
         VALUES (?1, ?2, 'uploaded', unixepoch())
         ON CONFLICT (file_id, dest_id) DO UPDATE
         SET state = 'uploaded', uploaded_at = unixepoch(), verified_at = NULL",
        params![file_id, dest_id],
    )?;

    Ok(())
}

/// Record the completed versions that a destination holds in full and that are
/// not on record as held there yet: at the destinations `at`, or at every one
/// without it. One destination at a time: what is held meanwhile is the
/// versions that wait at one destination.
///
/// A version is held in full when every file name that is in it has a copy of
/// its blob at the destination. So each name that lacks its copy rules out the
/// versions it is in, and what is left of the unheld versions is held. That
/// reads the names once for a destination, however many versions wait there: a
/// destination that was added late keeps old versions it will never hold, and
/// they are looked at again by every run.
fn hold_versions(conn: &Connection, at: Option<&[i64]>) -> Result<()> {
    let destinations: Vec<i64> = match at {
        Some(at) => at.to_vec(),
        None => conn
            .prepare("SELECT dest_id FROM Destinations")?
            .query_map([], |row| row.get(0))?
            .collect::<rusqlite::Result<_>>()?,
    };
    let mut unheld = conn.prepare(
        "SELECT Versions.version_id
         FROM Versions
         WHERE Versions.completed_at IS NOT NULL
           AND EXISTS (SELECT 1 FROM Destinations WHERE dest_id = ?1)
           AND NOT EXISTS (
               SELECT 1
               FROM HeldVersions
               WHERE HeldVersions.version_id = Versions.version_id
                 AND HeldVersions.dest_id = ?1
           )",
    )?;
    let mut lacking = conn.prepare(
        "SELECT Entries.first_version, Entries.last_version
         FROM Entries
         WHERE Entries.first_version <= ?2
           AND (Entries.last_version IS NULL OR Entries.last_version >= ?1)
           AND Entries.file_id IS NOT NULL
           AND NOT EXISTS (
               SELECT 1
               FROM BlobCopies
               WHERE BlobCopies.file_id = Entries.file_id
                 AND BlobCopies.dest_id = ?3
                 AND BlobCopies.state IN ('uploaded', 'verified')
           )",
    )?;
    let mut hold = conn.prepare(
        "INSERT INTO HeldVersions (version_id, dest_id, seal_gen)
         SELECT version_id, ?2, needs_gen FROM Versions WHERE version_id = ?1",
    )?;

    for dest_id in destinations {
        let mut complete: BTreeSet<i64> = unheld
            .query_map(params![dest_id], |row| row.get(0))?
            .collect::<rusqlite::Result<_>>()?;
        let (Some(oldest), Some(newest)) = (complete.first().copied(), complete.last().copied())
        else {
            continue;
        };
        let mut rows = lacking.query(params![oldest, newest, dest_id])?;
        while !complete.is_empty()
            && let Some(row) = rows.next()?
        {
            let first: i64 = row.get(0)?;
            // A name that is still there is in every version from its first.
            let last = row.get::<_, Option<i64>>(1)?.unwrap_or(i64::MAX);
            // The catalog holds no name that ends before it begins, and a
            // range that ran backwards would not be one to look up.
            if first > last {
                continue;
            }
            let incomplete: Vec<i64> = complete.range(first..=last).copied().collect();
            for version in incomplete {
                complete.remove(&version);
            }
        }
        drop(rows);
        for version in complete {
            hold.execute(params![version, dest_id])?;
        }
    }

    Ok(())
}

/// Take every version that has a file with this content off what a destination
/// holds, and with that its seal there: without the blob the version cannot be
/// restored from there.
///
/// The versions are those of the content's file names, which are read once
/// (rather than once for each version). Content that no version has takes
/// nothing off, and where nothing is held nothing is read: a destination that
/// lost every blob holds nothing after the first few of them.
fn release_versions_with(conn: &Connection, file_id: i64, dest_id: i64) -> Result<()> {
    let held: bool = conn.query_row(
        "SELECT EXISTS (SELECT 1 FROM HeldVersions WHERE dest_id = ?1)",
        params![dest_id],
        |row| row.get(0),
    )?;
    if !held {
        return Ok(());
    }

    // Many names can have the content over the same versions: each stretch of
    // versions once.
    let versions = conn
        .prepare_cached("SELECT first_version, last_version FROM Entries WHERE file_id = ?1")?
        .query_map(params![file_id], |row| Ok((row.get(0)?, row.get(1)?)))?
        .collect::<rusqlite::Result<BTreeSet<(i64, Option<i64>)>>>()?;
    // Both ends are bounds of one search in what the destination holds.
    let mut release = conn.prepare_cached(
        "DELETE FROM HeldVersions
         WHERE dest_id = ?3
           AND version_id >= ?1
           AND version_id <= ?2",
    )?;
    for (first, last) in versions {
        // A name that is still there is in every version from its first.
        release.execute(params![first, last.unwrap_or(i64::MAX), dest_id])?;
    }

    Ok(())
}

/// How `view` tells the names of `version` among all the names on record, as
/// a condition on `Entries`: the names that no version has ended, which the
/// partial index `idx_entries_one_active` holds, when it is the latest
/// completed version (a version's names are recorded in the transaction that
/// completes it, so these are its names), else the names whose versions span
/// it, bound as `?1`.
///
/// To be asked in the read that lists them, so that both see one catalog.
fn names_of(conn: &Connection, version: i64) -> Result<NamesOf> {
    let latest: Option<i64> = conn.query_row(
        "SELECT MAX(version_id) FROM Versions WHERE completed_at IS NOT NULL",
        [],
        |row| row.get(0),
    )?;
    Ok(if latest == Some(version) {
        NamesOf::Latest
    } else {
        NamesOf::At(version)
    })
}

/// Which names a listing takes (see [`names_of`]).
#[derive(Clone, Copy)]
enum NamesOf {
    /// Those no version has ended: the names of the latest completed version.
    Latest,
    /// Those of an older version, whose versions span it.
    At(i64),
}

impl NamesOf {
    /// The condition on `Entries`; [`NamesOf::At`] binds its version as `?1`.
    const fn condition(self) -> &'static str {
        match self {
            Self::Latest => "Entries.last_version IS NULL",
            Self::At(_) => {
                "Entries.first_version <= ?1
                 AND (Entries.last_version IS NULL OR Entries.last_version >= ?1)"
            }
        }
    }

    /// The table to read names from: for the latest version through the index
    /// of the names no version has ended, which the condition implies; a
    /// planner without statistics would take the index of every name's
    /// history for a directory, which reads all of it.
    const fn table(self) -> &'static str {
        match self {
            Self::Latest => "Entries INDEXED BY idx_entries_one_active",
            Self::At(_) => "Entries",
        }
    }

    /// The version to bind as `?1`, if the condition has it.
    const fn version(self) -> Option<i64> {
        match self {
            Self::Latest => None,
            Self::At(version) => Some(version),
        }
    }
}

/// The files of `version`, sorted, with their content ids. Through the
/// versions that span it, for the latest one too: the names no version has
/// ended are held by an index in path order, and reading the content of each
/// through it costs more than reading the history in the order it was written
/// (measured with `listing_a_long_history`).
fn restore_entries(conn: &Connection, version: i64) -> Result<Vec<RestoreEntry>> {
    let mut stmt = conn.prepare(
        "SELECT Paths.path, Entries.name, Files.hash,
                Entries.mode, Entries.uid, Entries.gid, Entries.mtime_sec, Entries.mtime_nsec,
                Entries.link_group
         FROM Entries
         JOIN Paths ON Paths.path_id = Entries.path_id
         JOIN Files ON Files.file_id = Entries.file_id
         WHERE Entries.first_version <= ?1
           AND (
               Entries.last_version IS NULL
               OR Entries.last_version >= ?1
           )
         ORDER BY Paths.path, Entries.name",
    )?;

    let mut entries = stmt
        .query_map(params![version], |row| {
            Ok(RestoreEntry {
                path: joined_path(row.get(0)?, row.get(1)?),
                hash: row.get(2)?,
                attributes: Attributes {
                    mode: row.get(3)?,
                    uid: row.get(4)?,
                    gid: row.get(5)?,
                    mtime_sec: row.get(6)?,
                    mtime_nsec: row.get(7)?,
                },
                link_group: row.get(8)?,
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;

    entries.sort();

    Ok(entries)
}

fn view_entries(conn: &Connection, version: i64, root: Option<&Path>) -> Result<Vec<ViewEntry>> {
    let read = conn.unchecked_transaction()?;
    let names = names_of(&read, version)?;
    let entries = view_listing(&read, names, root)?;
    read.finish()?;
    Ok(entries)
}

/// The query of [`view_listing`], below a directory (bound as `?2` to `?4`)
/// when `scoped`.
fn view_sql(names: NamesOf, scoped: bool) -> String {
    // Optional subtree scope: the directory itself, and a range over Paths.path
    // (served by its unique index) for everything below it.
    let scope_sql = if scoped {
        "AND (Paths.path = ?2 OR (Paths.path >= ?3 AND Paths.path < ?4))"
    } else {
        ""
    };
    format!(
        "SELECT Entries.entry_id, Paths.path, Entries.name
         FROM {}
         JOIN Paths ON Paths.path_id = Entries.path_id
         WHERE {}
           AND Entries.kind = 'file'
           {scope_sql}
         ORDER BY Paths.path, Entries.name",
        names.table(),
        names.condition()
    )
}

/// The files of `names`, below `root` if one is given, sorted, with their ids.
fn view_listing(conn: &Connection, names: NamesOf, root: Option<&Path>) -> Result<Vec<ViewEntry>> {
    let mut stmt = conn.prepare(&view_sql(names, root.is_some()))?;

    let map_row = |row: &rusqlite::Row| {
        Ok(ViewEntry {
            id: row.get(0)?,
            path: joined_path(row.get(1)?, row.get(2)?),
        })
    };

    // `?1` is bound when the condition has it: the scope's parameters keep
    // their numbers either way (a statement takes as many as its highest).
    let mut entries = match (root, names.version()) {
        (Some(root), version) => {
            let (directory, first, end) = subtree_bounds(root);
            stmt.query_map(params![version, directory, first, end], map_row)?
                .collect::<rusqlite::Result<Vec<_>>>()?
        }
        (None, Some(version)) => stmt
            .query_map(params![version], map_row)?
            .collect::<rusqlite::Result<Vec<_>>>()?,
        (None, None) => stmt
            .query_map([], map_row)?
            .collect::<rusqlite::Result<Vec<_>>>()?,
    };

    entries.sort();

    Ok(entries)
}

/// The stored form of a directory, and the half-open range of stored paths that
/// lie below it: `[root/, root0)`, because `0` is the byte after `/`. Trailing
/// slashes are dropped first, and the file system root covers every absolute path.
fn subtree_bounds(root: &Path) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let mut directory = path_bytes(root).to_vec();
    while directory.last() == Some(&b'/') {
        directory.pop();
    }

    let mut first = directory.clone();
    first.push(b'/');
    let mut end = directory.clone();
    end.push(b'0');

    if directory.is_empty() {
        directory.push(b'/');
    }

    (directory, first, end)
}

/// One name a scan saw, and the key of its entry in `Entries`: the directory
/// it is in and its name there ([`entry_key`]). What a scan saw is compared
/// with the catalog one directory at a time (see [`Recording`]).
struct Found<'a> {
    directory: &'a [u8],
    name: &'a [u8],
    entry: FoundEntry<'a>,
}

/// What a scan saw at one name.
#[derive(Clone, Copy)]
enum FoundEntry<'a> {
    /// A regular file, with the content it was scanned with.
    File(&'a ScannedFile),
    /// An entry of another kind, which has no content.
    Other(&'a ScannedEntry),
}

/// What the scan saw, one name each, sorted by the key of its entry. One name
/// cannot hold two entries: a scan that saw it twice is refused.
fn found_entries<'a>(
    files: &'a [ScannedFile],
    others: &'a [ScannedEntry],
    roots: &HashSet<PathBuf>,
) -> Result<Vec<Found<'a>>> {
    let mut found = Vec::with_capacity(files.len() + others.len());
    for file in files {
        let parent = file
            .path
            .parent()
            .ok_or_else(|| anyhow!("Invalid file path"))?;
        let name = file
            .path
            .file_name()
            .ok_or_else(|| anyhow!("Invalid file name"))?;
        found.push(Found {
            directory: path_bytes(parent),
            name: name.as_bytes(),
            entry: FoundEntry::File(file),
        });
    }
    for other in others {
        let Some((directory, name)) = entry_key(&other.path, roots) else {
            return Err(anyhow!("{} names no entry", escaped_path(&other.path)));
        };
        found.push(Found {
            directory,
            name,
            entry: FoundEntry::Other(other),
        });
    }
    found.sort_by(|a, b| (a.directory, a.name).cmp(&(b.directory, b.name)));

    let mut kept: Vec<Found<'a>> = Vec::with_capacity(found.len());
    for entry in found {
        if let Some(previous) = kept.last()
            && (previous.directory, previous.name) == (entry.directory, entry.name)
        {
            return Err(anyhow!(
                "{} is held by two entries of one scan",
                escaped_path(&joined_path(entry.directory.to_vec(), entry.name.to_vec()))
            ));
        }
        kept.push(entry);
    }
    Ok(kept)
}

/// What one version's recording holds while it compares what a scan saw with
/// the catalog one directory at a time: the active entries of a directory and
/// their cache rows are read once, and only what differs is written.
struct Recording<'a> {
    conn: &'a Connection,
    version: i64,
    public_key: PublicKey,
    /// The set of names each file of more than one name is in.
    groups: HashMap<&'a Path, i64>,
    carried: &'a Carried,
    /// The paths of the entries that are not regular files the scan saw: one
    /// it saw under a key other than the one it is carried under is not kept
    /// under that key too (see [`Recording::end`]).
    others: HashSet<&'a Path>,
    /// The directories the scan named, by their id in `Paths`.
    visited: HashSet<i64>,
    /// How many files were recorded, and how many the scan had.
    written: usize,
    files: usize,
    progress: Option<&'a dyn Fn(usize)>,
}

impl Recording<'_> {
    /// Record what the scan saw, one directory at a time, in the order of the
    /// keys of its names.
    fn scan(&mut self, found: &[Found<'_>]) -> Result<()> {
        let mut rest = found;
        while let Some((first, tail)) = rest.split_first() {
            let names = tail.partition_point(|entry| entry.directory == first.directory) + 1;
            let (here, next) = rest.split_at(names);
            self.directory(first.directory, here)?;
            rest = next;
        }
        Ok(())
    }

    /// Record one directory: what the scan saw there against what is active
    /// there, and what is left as confirmed absent.
    fn directory(&mut self, directory: &[u8], names: &[Found<'_>]) -> Result<()> {
        let there = active_entries(self.conn, directory)?;
        let mut path_id = there.first().map(|row| row.path_id);
        let mut rows = there.iter();
        let mut row = rows.next();
        for entry in names {
            // A name that comes before this one is not there any more.
            while let Some(active) = row {
                if active.name.as_slice() >= entry.name {
                    break;
                }
                self.end(directory, &active.name, active.entry_id)?;
                row = rows.next();
            }
            match row {
                Some(active) if active.name.as_slice() == entry.name => {
                    self.seen(&mut path_id, active, entry)?;
                    row = rows.next();
                }
                _ => self.unseen(&mut path_id, entry)?,
            }
        }
        while let Some(active) = row {
            self.end(directory, &active.name, active.entry_id)?;
            row = rows.next();
        }
        if let Some(path_id) = path_id {
            self.visited.insert(path_id);
        }
        Ok(())
    }

    /// The name the scan saw is active already: its entry goes on while it is
    /// the same entry, and a change starts a new one where it was.
    fn seen(
        &mut self,
        path_id: &mut Option<i64>,
        active: &Active,
        entry: &Found<'_>,
    ) -> Result<()> {
        match entry.entry {
            FoundEntry::File(file) => {
                let group = self.groups.get(file.path.as_path()).copied();
                if active.same_file(file, group) {
                    // A file seen as it was: its cache row is written only
                    // when what was seen of it changed.
                    let cache = CacheRow::of(file);
                    if active.cache != Some(cache) {
                        observe(self.conn, active.entry_id, cache)?;
                    }
                } else {
                    self.close(active.entry_id)?;
                    self.start_file(path_id, entry, file, group)?;
                }
                self.recorded();
            }
            FoundEntry::Other(other) => {
                if !active.same_other(other) {
                    self.close(active.entry_id)?;
                    self.start_other(path_id, entry, other)?;
                }
            }
        }
        Ok(())
    }

    /// A name the scan saw that is not active starts an entry.
    fn unseen(&mut self, path_id: &mut Option<i64>, entry: &Found<'_>) -> Result<()> {
        match entry.entry {
            FoundEntry::File(file) => {
                let group = self.groups.get(file.path.as_path()).copied();
                self.start_file(path_id, entry, file, group)?;
                self.recorded();
            }
            FoundEntry::Other(other) => self.start_other(path_id, entry, other)?,
        }
        Ok(())
    }

    /// Start the entry of the file the scan saw at `entry`: its content is on
    /// record already (it was stored when it was read, or it is of a version
    /// that has it), and the entry starts with what was seen of it.
    fn start_file(
        &self,
        path_id: &mut Option<i64>,
        entry: &Found<'_>,
        file: &ScannedFile,
        group: Option<i64>,
    ) -> Result<()> {
        let path_id = directory_id(self.conn, path_id, entry.directory)?;
        let file_id = get_or_insert_file(self.conn, &file.hash, self.public_key)?;
        let entry_id = insert_entry(
            self.conn,
            path_id,
            entry.name,
            (file_id, group),
            self.version,
            file,
        )?;
        observe(self.conn, entry_id, CacheRow::of(file))
    }

    /// Start the entry of what the scan saw at `entry` that is not a regular
    /// file.
    fn start_other(
        &self,
        path_id: &mut Option<i64>,
        entry: &Found<'_>,
        other: &ScannedEntry,
    ) -> Result<()> {
        let path_id = directory_id(self.conn, path_id, entry.directory)?;
        let attributes = other.attributes;
        self.conn
            .prepare_cached(
                "INSERT INTO Entries
                 (path_id, name, kind, target, rdev_major, rdev_minor, first_version,
                  mode, uid, gid, mtime_sec, mtime_nsec, torn)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, 0)",
            )?
            .execute(params![
                path_id,
                entry.name,
                other.special.kind(),
                link_target(&other.special),
                device_numbers(&other.special).map(|(major, _)| major),
                device_numbers(&other.special).map(|(_, minor)| minor),
                self.version,
                attributes.mode,
                attributes.uid,
                attributes.gid,
                attributes.mtime_sec,
                attributes.mtime_nsec,
            ])?;
        Ok(())
    }

    /// End the entry of a name that is not there any more: it takes its cache
    /// row with it.
    fn close(&self, entry_id: i64) -> Result<()> {
        self.conn
            .prepare_cached("UPDATE Entries SET last_version = ?1 - 1 WHERE entry_id = ?2")?
            .execute(params![self.version, entry_id])?;
        self.conn
            .prepare_cached("DELETE FROM StatCache WHERE entry_id = ?1")?
            .execute(params![entry_id])?;
        Ok(())
    }

    /// End what the scan did not find in a directory: its name was confirmed
    /// absent, unless it is carried and was not seen under another key.
    fn end(&self, directory: &[u8], name: &[u8], entry_id: i64) -> Result<()> {
        if !self.carried.is_empty() {
            // A source root's own entry is at its directory's path.
            let path = joined_path(directory.to_vec(), name.to_vec());
            if self.carried.carries(&path) && !self.others.contains(path.as_path()) {
                return Ok(());
            }
        }
        self.close(entry_id)
    }

    /// End what is active in a directory the scan did not name: what is at or
    /// below a directory that is gone is confirmed absent.
    fn close_unvisited(&self) -> Result<()> {
        // Collected before anything is ended: the walk reads the index that
        // ending an entry changes. Only the ids of the directories the scan
        // did not name are kept.
        let unvisited: Vec<i64> = active_directories(self.conn)?
            .into_iter()
            .filter(|path_id| !self.visited.contains(path_id))
            .collect();
        for path_id in unvisited {
            let path: Vec<u8> = self
                .conn
                .prepare_cached("SELECT path FROM Paths WHERE path_id = ?1")?
                .query_row(params![path_id], |row| row.get(0))?;
            for active in active_entries(self.conn, &path)? {
                self.end(&path, &active.name, active.entry_id)?;
            }
        }
        Ok(())
    }

    /// Count a file recorded, and tell the progress every hundred of them and
    /// at the last one.
    fn recorded(&mut self) {
        self.written += 1;
        if let Some(progress) = self.progress
            && (self.written.is_multiple_of(100) || self.written == self.files)
        {
            progress(self.written);
        }
    }
}

/// An active entry as one directory is read: what it is, what content it
/// holds (a regular file's), what a restore applies to it, and what was seen
/// of it (its cache row).
struct Active {
    path_id: i64,
    entry_id: i64,
    name: Vec<u8>,
    kind: String,
    hash: Option<ContentId>,
    target: Option<Vec<u8>>,
    device: Option<(u32, u32)>,
    attributes: Attributes,
    torn: bool,
    link_group: Option<i64>,
    cache: Option<CacheRow>,
}

impl Active {
    /// Whether the entry is the file the scan saw at its name: its content,
    /// what a restore applies to it, and its other names are the same.
    fn same_file(&self, file: &ScannedFile, group: Option<i64>) -> bool {
        self.kind == "file"
            && self.hash == Some(file.hash)
            && self.attributes == file.observed.attributes
            && self.torn == file.torn
            && self.link_group == group
    }

    /// Whether the entry is what the scan saw at its name that is not a
    /// regular file: its kind, the bytes of a link or the numbers of a
    /// device, and what a restore applies to it are the same.
    fn same_other(&self, scanned: &ScannedEntry) -> bool {
        self.kind == scanned.special.kind()
            && self.target.as_deref() == link_target(&scanned.special)
            && self.device == device_numbers(&scanned.special)
            && self.attributes == scanned.attributes
    }
}

/// The bytes a link holds (`Entries.target`), and the numbers of a device
/// (`Entries.rdev_major`, `Entries.rdev_minor`); neither for any other kind.
fn link_target(special: &Special) -> Option<&[u8]> {
    match special {
        Special::Symlink(target) => Some(target.as_os_str().as_bytes()),
        _ => None,
    }
}

fn device_numbers(special: &Special) -> Option<(u32, u32)> {
    match *special {
        Special::CharDevice { major, minor } | Special::BlockDevice { major, minor } => {
            Some((major, minor))
        }
        _ => None,
    }
}

/// What was seen of a file, as the catalog keeps it for the next scan to
/// compare (`StatCache`).
#[derive(Clone, Copy, Eq, PartialEq)]
struct CacheRow {
    size: u64,
    mtime_ns: i64,
    ctime_ns: i64,
    ino: u64,
    dev: u64,
    nlink: u64,
    racy: bool,
    weak: u8,
}

impl CacheRow {
    /// What the scan saw of `file`.
    fn of(file: &ScannedFile) -> Self {
        let seen = file.observed.signature;
        Self {
            size: seen.size,
            mtime_ns: seen.mtime_ns,
            ctime_ns: seen.ctime_ns,
            ino: seen.ino,
            dev: seen.dev,
            nlink: seen.nlink,
            racy: file.racy || file.torn,
            weak: file.weak.bits(),
        }
    }
}

/// The active entries of one directory, with what is cached of each, in name
/// order: one query for a whole directory.
fn active_entries(conn: &Connection, directory: &[u8]) -> Result<Vec<Active>> {
    let mut stmt = conn.prepare_cached(
        "SELECT Entries.path_id, Entries.entry_id, Entries.name, Entries.kind,
                Files.hash, Entries.target, Entries.rdev_major, Entries.rdev_minor,
                Entries.mode, Entries.uid, Entries.gid, Entries.mtime_sec,
                Entries.mtime_nsec, Entries.torn, Entries.link_group, StatCache.entry_id,
                StatCache.size, StatCache.mtime_ns, StatCache.ctime_ns, StatCache.ino,
                StatCache.dev, StatCache.nlink, StatCache.racy, StatCache.weak
         FROM Paths
         JOIN Entries ON Entries.path_id = Paths.path_id
         LEFT JOIN Files ON Files.file_id = Entries.file_id
         LEFT JOIN StatCache ON StatCache.entry_id = Entries.entry_id
         WHERE Paths.path = ?1 AND Entries.last_version IS NULL
         ORDER BY Entries.name",
    )?;
    let rows = stmt.query_map(params![directory], |row| {
        let major: Option<u32> = row.get(6)?;
        let minor: Option<u32> = row.get(7)?;
        let cached: Option<i64> = row.get(15)?;
        let cache = if cached.is_some() {
            Some(CacheRow {
                size: from_stored(row.get(16)?),
                mtime_ns: row.get(17)?,
                ctime_ns: row.get(18)?,
                ino: from_stored(row.get(19)?),
                dev: from_stored(row.get(20)?),
                nlink: from_stored(row.get(21)?),
                racy: row.get(22)?,
                weak: row.get(23)?,
            })
        } else {
            None
        };
        Ok(Active {
            path_id: row.get(0)?,
            entry_id: row.get(1)?,
            name: row.get(2)?,
            kind: row.get(3)?,
            hash: row.get(4)?,
            target: row.get(5)?,
            device: match (major, minor) {
                (Some(major), Some(minor)) => Some((major, minor)),
                _ => None,
            },
            attributes: Attributes {
                mode: row.get(8)?,
                uid: row.get(9)?,
                gid: row.get(10)?,
                mtime_sec: row.get(11)?,
                mtime_nsec: row.get(12)?,
            },
            torn: row.get(13)?,
            link_group: row.get(14)?,
            cache,
        })
    })?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

/// The id of every directory that has an active entry: what is active in one
/// the scan did not name is what the version before had there (see
/// [`Recording::close_unvisited`]).
fn active_directories(conn: &Connection) -> Result<Vec<i64>> {
    let mut stmt = conn.prepare_cached(
        "WITH RECURSIVE directories(path_id) AS (
             SELECT MIN(path_id) FROM Entries WHERE last_version IS NULL
             UNION ALL
             SELECT (
                 SELECT MIN(path_id) FROM Entries
                 WHERE last_version IS NULL AND path_id > directories.path_id
             )
             FROM directories
             WHERE directories.path_id IS NOT NULL
         )
         SELECT path_id FROM directories WHERE path_id IS NOT NULL",
    )?;
    let rows = stmt.query_map([], |row| row.get(0))?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

/// The id in `Paths` of the directory whose entries are being written: taken
/// from the entries read there, or made for a directory that has none.
fn directory_id(conn: &Connection, path_id: &mut Option<i64>, directory: &[u8]) -> Result<i64> {
    if let Some(id) = *path_id {
        return Ok(id);
    }
    let id = get_or_insert_path(conn, directory)?;
    *path_id = Some(id);
    Ok(id)
}

/// Keep what the scan saw of the file of `entry_id` for the next scan to
/// compare. It is called only when the row differs from what is there, or
/// when there is none.
fn observe(conn: &Connection, entry_id: i64, seen: CacheRow) -> Result<()> {
    conn.prepare_cached(
        "INSERT INTO StatCache (entry_id, size, mtime_ns, ctime_ns, ino, dev, nlink, racy, weak)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
         ON CONFLICT (entry_id) DO UPDATE SET
             size = excluded.size, mtime_ns = excluded.mtime_ns,
             ctime_ns = excluded.ctime_ns, ino = excluded.ino, dev = excluded.dev,
             nlink = excluded.nlink, racy = excluded.racy, weak = excluded.weak",
    )?
    .execute(params![
        entry_id,
        to_stored(seen.size),
        seen.mtime_ns,
        seen.ctime_ns,
        to_stored(seen.ino),
        to_stored(seen.dev),
        to_stored(seen.nlink),
        seen.racy,
        seen.weak,
    ])?;

    Ok(())
}

fn get_or_insert_path(conn: &Connection, path: &[u8]) -> Result<i64> {
    conn.execute(
        "INSERT OR IGNORE INTO Paths (path) VALUES (?1)",
        params![path],
    )?;

    let mut stmt = conn.prepare("SELECT path_id FROM Paths WHERE path = ?1")?;

    Ok(stmt.query_row(params![path], |row| row.get(0))?)
}

/// The id of the `Files` row of a content id, inserting the row if it is new.
fn get_or_insert_file(conn: &Connection, hash: &ContentId, public_key: PublicKey) -> Result<i64> {
    if let Some(file_id) = get_file_id(conn, hash)? {
        return Ok(file_id);
    }

    // Content whose blob was stored has its row since then, with the key the
    // blob was sealed under. This content was stored nowhere (a run without a
    // destination, or one whose destinations all failed): its row gets a key of
    // its own, which the run that stores the content replaces.
    let (wrapped, e_public) = encrypted_file_key(public_key, hash)?;

    insert_file(conn, hash, &wrapped, &e_public, None)
}

/// Insert the `Files` row of a content id that is new, and return its id.
/// `digest` is that of the blob sealed under the key, when one was stored.
fn insert_file(
    conn: &Connection,
    hash: &ContentId,
    wrapped: &[u8],
    eph: &[u8; 32],
    digest: Option<&BlobDigest>,
) -> Result<i64> {
    ensure!(
        layout_in(conn)? == Layout::Blobs,
        "Blob rows require a blob catalog"
    );
    conn.execute(
        "INSERT INTO Files (hash, encrypted_key, ephemeral_public_key, blob_len, blob_hash)
         VALUES (?1, ?2, ?3, ?4, ?5)",
        params![
            hash,
            wrapped,
            eph.as_slice(),
            digest.map(stored_len).transpose()?,
            digest.map(|digest| digest.hash.as_slice())
        ],
    )?;

    get_file_id(conn, hash)?.ok_or_else(|| anyhow!("Failed to get inserted file id"))
}

fn get_file_id(conn: &Connection, hash: &ContentId) -> Result<Option<i64>> {
    let mut stmt = conn.prepare("SELECT file_id FROM Files WHERE hash = ?1")?;
    let mut rows = stmt.query(params![hash])?;

    rows.next()?.map_or(Ok(None), |row| Ok(Some(row.get(0)?)))
}

/// Find a blob row without allowing a manifest into the blob write path.
fn get_blob_file_id(conn: &Connection, hash: &ContentId) -> Result<Option<i64>> {
    let row = conn
        .prepare_cached("SELECT file_id, chunks IS NOT NULL FROM Files WHERE hash = ?1")?
        .query_row([hash], |row| Ok((row.get(0)?, row.get::<_, bool>(1)?)))
        .optional()?;
    match row {
        Some((_, true)) => Err(Refused(format!("Content {hash} is chunked")).into()),
        Some((id, false)) => Ok(Some(id)),
        None => Ok(None),
    }
}

fn encrypted_file_key(public_key: PublicKey, hash: &ContentId) -> Result<(Vec<u8>, [u8; 32])> {
    let file_key = generate_file_key();
    encrypt(&file_key, &public_key, &content_key_aad(&hash.to_hex()))
}

fn insert_entry(
    conn: &Connection,
    path_id: i64,
    file_name: &[u8],
    (file_id, group): (i64, Option<i64>),
    version: i64,
    scanned_file: &ScannedFile,
) -> Result<i64> {
    let attributes = scanned_file.observed.attributes;
    conn.prepare_cached(
        "INSERT INTO Entries
             (path_id, name, kind, file_id, first_version, mode, uid, gid, mtime_sec,
              mtime_nsec, torn, link_group)
         VALUES (?1, ?2, 'file', ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
    )?
    .execute(params![
        path_id,
        file_name,
        file_id,
        version,
        attributes.mode,
        attributes.uid,
        attributes.gid,
        attributes.mtime_sec,
        attributes.mtime_nsec,
        scanned_file.torn,
        group,
    ])?;

    Ok(conn.last_insert_rowid())
}

/// The names of the files in `found` that are names of one file, by the
/// number of the set they are in: those with one device and file number and
/// more than one link, read with the same content and attributes and not
/// torn. Names of one file read otherwise (on either side of a change, or a
/// number given to another file during the scan) are split into sets that
/// agree. A set needs two names in the version: two read, or one read and one
/// `carried` that was last seen as that file.
///
/// A set takes a number its names had in the version before, the one most
/// of them had, unless a set before it in path order took it, or a carried
/// name still has it that was last seen as another file: so the rows of a
/// set that is as it was do not change. Any other set gets a new number.
fn link_groups<'a>(
    conn: &Connection,
    version: i64,
    found: &[Found<'a>],
    carried: &Carried,
) -> Result<HashMap<&'a Path, i64>> {
    type Key = (u64, u64, ContentId, Attributes);
    let mut sets: HashMap<Key, Vec<&'a Path>> = HashMap::new();
    for entry in found {
        if let FoundEntry::File(file) = entry.entry {
            let signature = file.observed.signature;
            if signature.nlink > 1 && !file.torn {
                let key = (
                    signature.dev,
                    signature.ino,
                    file.hash,
                    file.observed.attributes,
                );
                sets.entry(key).or_default().push(file.path.as_path());
            }
        }
    }
    let mut sets: Vec<((u64, u64), Vec<&Path>)> = sets
        .into_iter()
        .map(|((dev, ino, ..), mut set)| {
            set.sort_unstable();
            ((dev, ino), set)
        })
        .collect();
    sets.sort_unstable_by(|a, b| a.1.cmp(&b.1));

    let mut groups = HashMap::new();
    let mut taken = HashSet::new();
    for (file, set) in sets {
        let mut had: Vec<(usize, i64)> = previous_groups(conn, &set)?
            .into_iter()
            .filter(|(_, group)| !taken.contains(group))
            .collect();
        had.sort_unstable_by_key(|&(votes, group)| (std::cmp::Reverse(votes), group));
        let mut kept = None;
        for (_, group) in had {
            // None: a carried name of another file has it.
            if let Some(carried) = carried_names(conn, group, file, found, carried)?
                && set.len() + carried > 1
            {
                kept = Some(group);
                break;
            }
        }
        let group = match kept {
            Some(group) => group,
            None if set.len() > 1 => {
                conn.prepare_cached("INSERT INTO LinkGroups (first_version) VALUES (?1)")?
                    .execute(params![version])?;
                conn.last_insert_rowid()
            }
            // One name alone, read: no set.
            None => continue,
        };
        taken.insert(group);
        groups.extend(set.into_iter().map(|path| (path, group)));
    }
    Ok(groups)
}

/// The numbers the names `set` had in the version before, each with how
/// many of them had it.
fn previous_groups(conn: &Connection, set: &[&Path]) -> Result<Vec<(usize, i64)>> {
    let mut votes: HashMap<i64, usize> = HashMap::new();
    for path in set {
        let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
            continue;
        };
        let group: Option<i64> = conn
            .prepare_cached(
                "SELECT Entries.link_group FROM Entries
                 JOIN Paths ON Paths.path_id = Entries.path_id
                 WHERE Paths.path = ?1 AND Entries.name = ?2
                   AND Entries.last_version IS NULL",
            )?
            .query_row(params![path_bytes(parent), name.as_bytes()], |row| {
                row.get(0)
            })
            .optional()?
            .flatten();
        if let Some(group) = group {
            *votes.entry(group).or_default() += 1;
        }
    }
    Ok(votes
        .into_iter()
        .map(|(group, count)| (count, group))
        .collect())
}

/// Whether the scan saw the name at `directory` and `name` as a regular
/// file: it was read then, so it is not among what is carried.
fn saw_file(found: &[Found<'_>], directory: &[u8], name: &[u8]) -> bool {
    found
        .binary_search_by(|entry| (entry.directory, entry.name).cmp(&(directory, name)))
        .ok()
        .and_then(|at| found.get(at))
        .is_some_and(|entry| matches!(entry.entry, FoundEntry::File(_)))
}

/// How many names that are `carried` have the number `group` and were last
/// seen as `file` (its device and file number); `None` when one of them was
/// last seen as another file, or cannot be told: the number is not given
/// to the set of `file` then. A name that was read is not counted (it is in a set of
/// its own, or none), nor one that ends.
fn carried_names(
    conn: &Connection,
    group: i64,
    file: (u64, u64),
    found: &[Found<'_>],
    carried: &Carried,
) -> Result<Option<usize>> {
    // Where each name is, and the device and file number it was last seen as.
    type Seen = (Vec<u8>, Vec<u8>, Option<i64>, Option<i64>);
    let names: Vec<Seen> = conn
        .prepare_cached(
            "SELECT Paths.path, Entries.name, StatCache.dev, StatCache.ino
             FROM Entries
             JOIN Paths ON Paths.path_id = Entries.path_id
             LEFT JOIN StatCache ON StatCache.entry_id = Entries.entry_id
             WHERE Entries.link_group = ?1 AND Entries.last_version IS NULL",
        )?
        .query_map(params![group], |row| {
            Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
        })?
        .collect::<rusqlite::Result<_>>()?;
    let mut count = 0;
    for (parent, name, dev, ino) in names {
        // The names of `set` were read as well.
        if saw_file(found, &parent, &name) {
            continue;
        }
        let path = Path::new(OsStr::from_bytes(&parent)).join(OsStr::from_bytes(&name));
        if !carried.carries(&path) {
            continue;
        }
        match (dev, ino) {
            (Some(dev), Some(ino)) if (from_stored(dev), from_stored(ino)) == file => count += 1,
            _ => return Ok(None),
        }
    }
    Ok(Some(count))
}

/// The live entries belong to the latest completed version. A scan can
/// record only a begun version newer than it.
fn check_open_scan_version(conn: &Connection, version: i64) -> Result<()> {
    let open: bool = conn.query_row(
        "SELECT EXISTS (
             SELECT 1 FROM Versions
             WHERE version_id = ?1
               AND completed_at IS NULL
               AND version_id > (
                   SELECT COALESCE(MAX(version_id), 0) FROM Versions
                   WHERE completed_at IS NOT NULL
               )
         )",
        params![version],
        |row| row.get(0),
    )?;
    if !open {
        return Err(anyhow!(
            "Version {version} cannot be recorded: it was not begun, is complete, or is \
             older than the latest complete version"
        ));
    }
    Ok(())
}

/// Keep the mount points the scan of `version` found, with the identity it
/// told of each (none is carried: the device and file number of a root say
/// nothing of which volume it is), and those of the version before that it
/// carries, as they were.
fn record_mounts(
    conn: &Connection,
    version: i64,
    mounts: &[MountPoint],
    let_go: &[PathBuf],
    carried: &Carried,
) -> Result<()> {
    let before: HashMap<PathBuf, MountPoint> = conn
        .prepare_cached(
            "SELECT path, dev, ino, volume_id FROM MountPoints
             WHERE version_id = (
                 SELECT MAX(version_id) FROM Versions
                 WHERE completed_at IS NOT NULL AND version_id < ?1
             )",
        )?
        .query_map(params![version], |row| {
            let path = PathBuf::from(OsString::from_vec(row.get(0)?));
            let volume_id: Option<i64> = row.get(3)?;
            Ok((
                path.clone(),
                MountPoint {
                    path,
                    dev: from_stored(row.get(1)?),
                    ino: from_stored(row.get(2)?),
                    volume_id: volume_id.map(from_stored),
                },
            ))
        })?
        .collect::<rusqlite::Result<_>>()?;
    let found: HashSet<&Path> = mounts.iter().map(|mount| mount.path.as_path()).collect();
    let kept = before.values().filter(|mount| {
        let path = &mount.path;
        // Carried, or above what was not read: what may be on it is not
        // told by this run (a volume that went away as it was looked at).
        let kept = carried.carries(path) || carried.unread_at_or_below(path);
        !found.contains(path.as_path()) && !let_go.contains(path) && kept
    });
    for mount in mounts.iter().chain(kept) {
        conn.prepare_cached(
            "INSERT OR REPLACE INTO MountPoints (version_id, path, dev, ino, volume_id)
             VALUES (?1, ?2, ?3, ?4, ?5)",
        )?
        .execute(params![
            version,
            path_bytes(&mount.path),
            to_stored(mount.dev),
            to_stored(mount.ino),
            mount.volume_id.map(to_stored),
        ])?;
    }
    Ok(())
}

/// Keep what the scan of `version` could not read, with the version.
fn record_unread<'a>(
    conn: &Connection,
    version: i64,
    unread: impl Iterator<Item = &'a UnreadRoot>,
) -> Result<()> {
    for root in unread {
        conn.prepare_cached(
            "INSERT INTO UnreadRoots (version_id, path, subtree, reason)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT (version_id, path) DO UPDATE
             SET subtree = MAX(subtree, excluded.subtree)",
        )?
        .execute(params![
            version,
            path_bytes(&root.path),
            root.subtree,
            root.reason
        ])?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsStr;
    use x25519_dalek::StaticSecret;

    type Open = fn(&Path) -> Result<SqliteCatalog>;

    /// The content a test calls `label`.
    pub(super) fn id(label: &str) -> ContentId {
        ContentId::named(label)
    }

    pub(super) fn public_key() -> PublicKey {
        PublicKey::from(&StaticSecret::from([7u8; 32]))
    }

    /// An identity for each destination among `targets` that is at a place
    /// (local or S3), as enrollment gives them: one of its own for each.
    pub(super) fn idents_of(targets: &[String]) -> Idents {
        targets
            .iter()
            .filter(|target| DestinationKind::of_target(target) != DestinationKind::Detached)
            .map(|target| {
                let hash = blake3::hash(target.as_bytes());
                let ident = hash.as_bytes().first_chunk::<16>().copied();
                (target.clone(), ident.unwrap_or_default())
            })
            .collect()
    }

    fn catalog() -> Result<(tempfile::TempDir, SqliteCatalog)> {
        let dir = tempfile::tempdir()?;
        let catalog =
            SqliteCatalog::initialize_with_layout(&dir.path().join("t.db"), Layout::Blobs)?;
        Ok((dir, catalog))
    }

    fn raw(bytes: &[u8]) -> PathBuf {
        PathBuf::from(OsStr::from_bytes(bytes))
    }

    /// A key as it is recorded with the blob sealed under it. The digest goes
    /// with the key: one key seals one blob.
    pub(super) fn sealed_key<'a>(wrapped: &'a [u8], eph: &'a [u8; 32]) -> SealedKey<'a> {
        SealedKey {
            wrapped,
            eph,
            digest: BlobDigest::of(wrapped),
        }
    }

    /// Record a full scan of `files` (path bytes and content id) as a new version.
    pub(super) fn scan(catalog: &SqliteCatalog, files: &[(&[u8], &str)]) -> Result<i64> {
        scan_storing(catalog, files, &[])
    }

    /// Record a full scan of `files` as a new version, after the blob `copies`
    /// (content id and destination) that were written for it, as a run does.
    fn scan_storing(
        catalog: &SqliteCatalog,
        files: &[(&[u8], &str)],
        copies: &[(&str, i64)],
    ) -> Result<i64> {
        let version = catalog.create_version()?;
        // The blob of content that had none comes with the key it was sealed
        // under; a further copy of a blob is one under the key on record.
        for (label, dest_id) in copies {
            let hash = &id(label);
            if catalog.blob_digest(hash)?.is_some() {
                let uploaded = (*hash, *dest_id, CopyState::Uploaded);
                catalog.record_copy_states(&[uploaded])?;
            } else {
                catalog.record_sealed_copy(hash, &sealed_key(&[1], &[2; 32]), *dest_id)?;
            }
        }
        finish_scan(catalog, version, files)?;
        Ok(version)
    }

    pub(super) fn finish_scan(
        catalog: &SqliteCatalog,
        version: i64,
        files: &[(&[u8], &str)],
    ) -> Result<()> {
        let scanned: Vec<ScannedFile> = files
            .iter()
            .map(|(path, label)| ScannedFile::of(raw(path), id(label)))
            .collect();
        catalog.record_scan(
            &ScanRecord {
                public_key: public_key(),
                version,
                scanned_files: &scanned,
                others: &[],
                unread: &[],
                mounts: &[],
                let_go: &[],
                read_again: &[],
                admitted: None,
            },
            None,
        )
    }

    /// A catalog with two destinations, and their ids.
    fn catalog_with_destinations() -> Result<(tempfile::TempDir, SqliteCatalog, i64, i64)> {
        catalog_with(&["/mnt/a", "s3://bucket/b"])
    }

    /// A catalog with these two destinations, enrolled where they are local.
    pub(super) fn catalog_with(
        targets: &[&str; 2],
    ) -> Result<(tempfile::TempDir, SqliteCatalog, i64, i64)> {
        catalog_with_layout(targets, Layout::Blobs)
    }

    pub(super) fn catalog_with_layout(
        targets: &[&str; 2],
        layout: Layout,
    ) -> Result<(tempfile::TempDir, SqliteCatalog, i64, i64)> {
        let dir = tempfile::tempdir()?;
        let catalog = SqliteCatalog::initialize_with_layout(&dir.path().join("t.db"), layout)?;
        let targets = targets.map(str::to_string);
        catalog.save_destinations(&targets, &idents_of(&targets))?;
        let ids: Vec<i64> = catalog
            .destinations()?
            .iter()
            .map(|destination| destination.id)
            .collect();
        let [a, b] = ids.as_slice() else {
            return Err(anyhow!("expected two destinations"));
        };
        Ok((dir, catalog, *a, *b))
    }

    /// For each destination, whether it holds every blob of `version`.
    fn held(catalog: &SqliteCatalog, version: i64) -> Result<Vec<bool>> {
        Ok(catalog
            .version_seals(version)?
            .into_iter()
            .map(|seal| seal.held_at.is_some())
            .collect())
    }

    /// The destinations recorded as holding the blob of `hash`, sorted.
    /// Every content a check goes through, taken a page of one at a time.
    fn contents(catalog: &SqliteCatalog, sources_at: Option<i64>) -> Result<Vec<ContentToCheck>> {
        let mut all = Vec::new();
        let mut after = i64::MIN;
        loop {
            let (page, next) = catalog.contents_page(after, 1, sources_at)?;
            all.extend(page);
            match next {
                Some(last) => after = last,
                None => return Ok(all),
            }
        }
    }

    /// Of every content a check goes through: whether a version has it, and
    /// the destinations recorded as holding its blob.
    fn owed(catalog: &SqliteCatalog) -> Result<Vec<(ContentId, bool, Vec<i64>)>> {
        Ok(contents(catalog, None)?
            .into_iter()
            .map(|content| (content.id, content.owed, content.holders))
            .collect())
    }

    fn holders(catalog: &SqliteCatalog, hash: &ContentId) -> Result<Vec<i64>> {
        let mut holders = catalog
            .recorded_copies()?
            .remove(hash)
            .ok_or_else(|| anyhow!("no content {hash}"))?;
        holders.sort_unstable();
        Ok(holders)
    }

    /// The digest of a blob is recorded with the key the blob was sealed
    /// under, and replaced with it. Content whose key was never used has no
    /// blob, so no copy of one can be put on record for it.
    #[test]
    fn the_digest_of_a_blob_is_recorded_with_its_key() -> Result<()> {
        let (_dir, catalog, a, b) = catalog_with_destinations()?;
        let uploaded = |dest_id| (id("h1"), dest_id, CopyState::Uploaded);
        let lost = |dest_id| (id("h1"), dest_id, CopyState::Lost);

        // Recorded without a blob anywhere: a key, and nothing sealed under it.
        scan(&catalog, &[(b"/b/x", "h1")])?;
        assert_eq!(catalog.blob_digest(&id("h1"))?, None);
        assert!(
            contents(&catalog, None)?
                .iter()
                .all(|content| content.digest.is_none())
        );
        let error = catalog
            .record_copy_states(&[uploaded(a)])
            .err()
            .ok_or_else(|| anyhow!("a copy of no blob was recorded"))?;
        assert!(
            error.to_string().contains("no blob is on record"),
            "{error}"
        );
        assert_eq!(holders(&catalog, &id("h1"))?, Vec::<i64>::new());

        // The first copy brings the key and the digest; a further copy of the
        // same blob is one under them.
        let first = sealed_key(&[5; 61], &[4; 32]);
        catalog.record_sealed_copy(&id("h1"), &first, a)?;
        assert_eq!(catalog.blob_digest(&id("h1"))?, Some(first.digest));
        catalog.record_sealed_copy(&id("h1"), &first, b)?;
        assert_eq!(holders(&catalog, &id("h1"))?, vec![a, b]);

        // Sealed again once no copy is on record: the digest goes with the key.
        catalog.record_copy_states(&[lost(a), lost(b)])?;
        let second = sealed_key(&[6; 61], &[4; 32]);
        catalog.record_sealed_copy(&id("h1"), &second, b)?;
        assert_ne!(first.digest, second.digest);
        let digests: Vec<(ContentId, Option<BlobDigest>)> = contents(&catalog, None)?
            .into_iter()
            .map(|content| (content.id, content.digest))
            .collect();
        assert_eq!(digests, vec![(id("h1"), Some(second.digest))]);
        assert_eq!(catalog.blob_digest(&id("unknown"))?, None);

        Ok(())
    }

    #[test]
    fn destinations_keep_their_kind_and_order() -> Result<()> {
        let (_dir, catalog, a, b) = catalog_with_destinations()?;

        assert_eq!(
            catalog.destinations()?,
            vec![
                Destination {
                    id: a,
                    kind: DestinationKind::Filesystem,
                    target: "/mnt/a".to_string(),
                    ident: idents_of(&["/mnt/a".to_string()]).get("/mnt/a").copied(),
                    heads: KnownHeads::default(),
                },
                Destination {
                    id: b,
                    kind: DestinationKind::S3,
                    target: "s3://bucket/b".to_string(),
                    ident: idents_of(&["s3://bucket/b".to_string()])
                        .get("s3://bucket/b")
                        .copied(),
                    heads: KnownHeads::default(),
                },
            ]
        );
        // Saving one again changes nothing.
        catalog.save_destinations(&["/mnt/a".to_string()], &idents_of(&["/mnt/a".to_string()]))?;
        assert_eq!(catalog.destinations()?.len(), 2);

        Ok(())
    }

    /// A version is held at a destination once all its blobs are there, and
    /// not before; blobs that arrive later complete the earlier versions they
    /// are missing from.
    #[test]
    fn a_version_is_held_where_all_its_blobs_are() -> Result<()> {
        let (_dir, catalog, a, b) = catalog_with_destinations()?;
        let files: &[(&[u8], &str)] = &[(b"/b/x", "h1"), (b"/b/y", "h2")];

        // Recorded without a blob anywhere: sealed nowhere.
        let v1 = scan(&catalog, files)?;
        assert_eq!(held(&catalog, v1)?, vec![false, false]);
        assert_eq!(holders(&catalog, &id("h1"))?, Vec::<i64>::new());

        // One destination gets both blobs, the other only one.
        let v2 = scan_storing(&catalog, files, &[("h1", a), ("h2", a), ("h1", b)])?;
        assert_eq!(held(&catalog, v2)?, vec![true, false]);
        assert_eq!(held(&catalog, v1)?, vec![true, false]);
        assert_eq!(holders(&catalog, &id("h1"))?, vec![a, b]);
        assert_eq!(holders(&catalog, &id("h2"))?, vec![a]);

        // A version with another file is not complete where that file is not.
        let v3 = scan_storing(
            &catalog,
            &[(b"/b/x", "h1"), (b"/b/y", "h2"), (b"/b/z", "h3")],
            &[("h3", b), ("h2", b)],
        )?;
        assert_eq!(held(&catalog, v3)?, vec![false, true]);
        // What it brought completed the earlier versions there.
        assert_eq!(held(&catalog, v2)?, vec![true, true]);
        assert_eq!(held(&catalog, v1)?, vec![true, true]);

        // A version that was started and never completed is sealed nowhere.
        let unfinished = catalog.create_version()?;
        assert_eq!(held(&catalog, unfinished)?, vec![false, false]);

        Ok(())
    }

    /// A blob is on record, with the key it was sealed under, from the moment
    /// it is written: before its version is, and also if that never comes.
    /// Only a copy that counted is a loss when it is recorded lost: one that
    /// was lost already, or never made, is not counted again.
    #[test]
    fn a_loss_is_counted_once() -> Result<()> {
        let (_dir, catalog, a, b) = catalog_with_destinations()?;
        scan(&catalog, &[(b"/b/x", "h1")])?;
        catalog.record_sealed_copy(&id("h1"), &sealed_key(&[5; 61], &[4; 32]), a)?;
        assert_eq!(catalog.losses()?, 0);
        let lost = |dest_id| (id("h1"), dest_id, CopyState::Lost);
        catalog.record_copy_states(&[lost(a)])?;
        assert_eq!(catalog.losses()?, 1);
        catalog.record_copy_states(&[lost(a), lost(b)])?;
        assert_eq!(catalog.losses()?, 1);
        Ok(())
    }

    /// The files of a content come in the order of their paths, whatever the
    /// order they were recorded in: a repair tries them in that order.
    #[test]
    fn the_sources_of_a_content_come_in_order() -> Result<()> {
        let (_dir, catalog, _, _) = catalog_with_destinations()?;
        let version = scan(
            &catalog,
            &[(b"/b/z", "h1"), (b"/b/a\xff", "h1"), (b"/a/m", "h1")],
        )?;
        let sources: Vec<Vec<PathBuf>> = contents(&catalog, Some(version))?
            .into_iter()
            .map(|content| content.sources)
            .collect();
        assert_eq!(
            sources,
            vec![vec![
                PathBuf::from("/a/m"),
                PathBuf::from(std::ffi::OsStr::from_bytes(b"/b/a\xff")),
                PathBuf::from("/b/z"),
            ]]
        );
        Ok(())
    }

    #[test]
    fn a_blob_is_on_record_with_its_key_before_its_version() -> Result<()> {
        let (_dir, catalog, a, b) = catalog_with_destinations()?;
        let key = Some((vec![5; 61], [4; 32]));

        // What a run leaves when it is stopped after two blobs.
        catalog.create_version()?;
        catalog.record_sealed_copy(&id("h1"), &sealed_key(&[5; 61], &[4; 32]), a)?;
        catalog.record_sealed_copy(&id("gone"), &sealed_key(&[3; 61], &[2; 32]), a)?;
        assert_eq!(catalog.latest_version()?, None);
        assert_eq!(catalog.wrapped_content_key(&id("h1"))?, key);
        assert_eq!(holders(&catalog, &id("h1"))?, vec![a]);

        // The next run finds one of the two again and has nothing to store for
        // it: the version it records is complete where the blob already is,
        // under the key the blob was sealed with.
        let v2 = scan(&catalog, &[(b"/b/x", "h1")])?;
        assert_eq!(catalog.wrapped_content_key(&id("h1"))?, key);
        assert_eq!(held(&catalog, v2)?, vec![true, false]);

        // The other is content that no version has. A run still knows where it
        // is; nobody is owed it, so a check looks only at its copy.
        assert_eq!(catalog.recorded_copies()?.get(&id("gone")), Some(&vec![a]));
        assert_eq!(
            owed(&catalog)?,
            vec![(id("h1"), true, vec![a]), (id("gone"), false, vec![a])]
        );

        // Content of an earlier version only is still owed, and its files
        // are those of that version.
        let v3 = scan(&catalog, &[(b"/b/y", "h2")])?;
        assert_eq!(
            owed(&catalog)?,
            vec![
                (id("h1"), true, vec![a]),
                (id("gone"), false, vec![a]),
                (id("h2"), true, Vec::new())
            ]
        );
        let sources = |version| -> Result<Vec<(ContentId, Vec<PathBuf>)>> {
            Ok(contents(&catalog, Some(version))?
                .into_iter()
                .map(|content| (content.id, content.sources))
                .collect())
        };
        assert_eq!(
            sources(v2)?,
            vec![
                (id("h1"), vec![PathBuf::from("/b/x")]),
                (id("gone"), Vec::new()),
                (id("h2"), Vec::new())
            ]
        );
        assert_eq!(
            sources(v3)?,
            vec![
                (id("h1"), Vec::new()),
                (id("gone"), Vec::new()),
                (id("h2"), vec![PathBuf::from("/b/y")])
            ]
        );

        // A further copy of the same blob comes with the same key.
        catalog.record_sealed_copy(&id("h1"), &sealed_key(&[5; 61], &[4; 32]), b)?;
        assert_eq!(holders(&catalog, &id("h1"))?, vec![a, b]);
        assert_eq!(catalog.wrapped_content_key(&id("h1"))?, key);

        Ok(())
    }

    /// A version is sealed at a destination by the scan that finds it complete
    /// there, whichever run wrote the copies: a run that was stopped after it
    /// had written them left the seals to the next one, which writes nothing.
    #[test]
    fn a_scan_seals_what_an_earlier_run_completed() -> Result<()> {
        let (_dir, catalog, a, b) = catalog_with_destinations()?;
        let files: &[(&[u8], &str)] = &[(b"/b/x", "h1")];
        let v1 = scan_storing(&catalog, files, &[("h1", a)])?;
        let v2 = scan_storing(&catalog, &[(b"/b/x", "h2")], &[("h2", a), ("h2", b)])?;
        assert_eq!(held(&catalog, v1)?, vec![true, false]);
        assert_eq!(held(&catalog, v2)?, vec![true, true]);

        // A run copies the missing blob to the other destination and is stopped.
        catalog.create_version()?;
        catalog.record_copy_states(&[(id("h1"), b, CopyState::Uploaded)])?;
        assert_eq!(held(&catalog, v1)?, vec![true, false]);

        let v4 = scan(&catalog, &[(b"/b/x", "h2")])?;
        assert_eq!(held(&catalog, v4)?, vec![true, true]);
        assert_eq!(held(&catalog, v1)?, vec![true, true]);

        Ok(())
    }

    /// A commit is on disk when it returns, on every connection of the pool: a
    /// repair relies on the record of a loss being there before it overwrites
    /// a blob.
    #[test]
    fn every_connection_syncs_its_commits() -> Result<()> {
        let (_dir, catalog) = catalog()?;
        // All of them at once, so that each is a different connection.
        let connections = (0..catalog.pool.max_size())
            .map(|_| catalog.pool.get())
            .collect::<std::result::Result<Vec<_>, _>>()?;
        assert_ne!(connections.len(), 0);
        for conn in &connections {
            let setting = |pragma: &str| conn.query_row(pragma, [], |row| row.get::<_, i64>(0));
            // 2 is FULL.
            assert_eq!(setting("PRAGMA synchronous")?, 2);
            assert_eq!(setting("PRAGMA fullfsync")?, 1);
        }

        Ok(())
    }

    /// Verification marks copies, and a lost one takes exactly the versions
    /// that have the content off what the destination that lost it holds.
    #[test]
    fn copy_states_move_what_is_held() -> Result<()> {
        let (_dir, catalog, a, b) = catalog_with_destinations()?;
        let everywhere = [("h1", a), ("h1", b), ("h2", a), ("h2", b)];
        let v1 = scan_storing(&catalog, &[(b"/b/x", "h1")], &everywhere[..2])?;
        let v2 = scan_storing(&catalog, &[(b"/b/y", "h2")], &everywhere[2..])?;
        assert_eq!(held(&catalog, v1)?, vec![true, true]);

        let change = |hash: &ContentId, dest_id, state| (*hash, dest_id, state);
        catalog.record_copy_states(&[
            change(&id("h1"), a, CopyState::Verified),
            change(&id("h1"), b, CopyState::Lost),
        ])?;
        assert_eq!(holders(&catalog, &id("h1"))?, vec![a]);
        assert_eq!(held(&catalog, v1)?, vec![true, false]);
        assert_eq!(held(&catalog, v2)?, vec![true, true]);

        // Written again: the copy counts, and the version is complete there
        // again once the seals are worked out.
        catalog.record_copy_states(&[change(&id("h1"), b, CopyState::Uploaded)])?;
        assert_eq!(holders(&catalog, &id("h1"))?, vec![a, b]);
        assert_eq!(held(&catalog, v1)?, vec![true, false]);
        catalog.hold_complete_versions(&[a])?;
        assert_eq!(held(&catalog, v1)?, vec![true, false]);
        catalog.hold_complete_versions(&[b])?;
        assert_eq!(held(&catalog, v1)?, vec![true, true]);

        // Finding a blob in place does not make a copy of one that stopped
        // counting: that takes writing it.
        catalog.record_copy_states(&[
            change(&id("h2"), b, CopyState::Lost),
            change(&id("h2"), b, CopyState::Verified),
        ])?;
        assert_eq!(holders(&catalog, &id("h2"))?, vec![a]);
        catalog.hold_complete_versions(&[b])?;
        assert_eq!(held(&catalog, v2)?, vec![true, false]);
        catalog.record_copy_states(&[change(&id("h2"), b, CopyState::Uploaded)])?;
        catalog.hold_complete_versions(&[b])?;
        assert_eq!(held(&catalog, v2)?, vec![true, true]);

        // A state for content the catalog does not have changes nothing.
        assert!(
            catalog
                .record_copy_states(&[
                    change(&id("h2"), a, CopyState::Lost),
                    change(&id("unknown"), a, CopyState::Verified),
                ])
                .is_err()
        );
        assert_eq!(held(&catalog, v2)?, vec![true, true]);

        Ok(())
    }

    /// A version without files needs nothing from a destination: it is sealed at
    /// one from the moment the destination is added.
    #[test]
    fn a_version_without_files_is_sealed_at_a_new_destination() -> Result<()> {
        let (_dir, catalog) = catalog()?;
        let empty = scan(&catalog, &[])?;
        let with_a_file = scan(&catalog, &[(b"/b/x", "h1")])?;

        catalog.save_destinations(&["/mnt/a".to_string()], &idents_of(&["/mnt/a".to_string()]))?;
        catalog.set_destinations(
            &["/mnt/a".to_string(), "/mnt/b".to_string()],
            &idents_of(&["/mnt/a".to_string(), "/mnt/b".to_string()]),
        )?;

        assert_eq!(held(&catalog, empty)?, vec![true, true]);
        assert_eq!(held(&catalog, with_a_file)?, vec![false, false]);

        Ok(())
    }

    /// A new key opens none of the copies made under the old one, so a key is
    /// replaced only when no copy is recorded under it, and together with the
    /// copy made under the new one.
    #[test]
    fn a_key_is_replaced_only_when_no_copy_needs_it() -> Result<()> {
        let (_dir, catalog, a, b) = catalog_with_destinations()?;
        let v1 = scan_storing(&catalog, &[(b"/b/x", "h1")], &[("h1", a), ("h1", b)])?;
        let old_key = catalog.wrapped_content_key(&id("h1"))?;
        let lost = |dest_id| (id("h1"), dest_id, CopyState::Lost);

        // A recorded copy needs the key.
        assert!(
            catalog
                .record_sealed_copy(&id("h1"), &sealed_key(&[9; 61], &[8; 32]), a)
                .is_err()
        );
        catalog.record_copy_states(&[lost(a)])?;
        assert!(
            catalog
                .record_sealed_copy(&id("h1"), &sealed_key(&[9; 61], &[8; 32]), a)
                .is_err()
        );
        assert_eq!(catalog.wrapped_content_key(&id("h1"))?, old_key);
        assert_eq!(holders(&catalog, &id("h1"))?, vec![b]);

        // Lost everywhere, sealed again and stored at one destination.
        catalog.record_copy_states(&[lost(b)])?;
        catalog.record_sealed_copy(&id("h1"), &sealed_key(&[9; 61], &[8; 32]), a)?;
        let new_key = Some((vec![9; 61], [8; 32]));
        assert_eq!(catalog.wrapped_content_key(&id("h1"))?, new_key);
        assert_eq!(holders(&catalog, &id("h1"))?, vec![a]);
        catalog.hold_complete_versions(&[a, b])?;
        assert_eq!(held(&catalog, v1)?, vec![true, false]);

        // Another blob is not written while the copy at a needs the key.
        assert!(
            catalog
                .record_sealed_copy(&id("h1"), &sealed_key(&[1; 61], &[8; 32]), b)
                .is_err()
        );
        assert_eq!(holders(&catalog, &id("h1"))?, vec![a]);
        catalog.record_sealed_copy(&id("h1"), &sealed_key(&[9; 61], &[8; 32]), b)?;
        assert_eq!(holders(&catalog, &id("h1"))?, vec![a, b]);
        assert_eq!(catalog.wrapped_content_key(&id("h1"))?, new_key);

        Ok(())
    }

    /// The versions and destinations that a statement gives, in order.
    fn pairs(conn: &Connection, sql: &str, bound: &[i64]) -> Result<Vec<(i64, i64)>> {
        Ok(conn
            .prepare(sql)?
            .query_map(rusqlite::params_from_iter(bound), |row| {
                Ok((row.get(0)?, row.get(1)?))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?)
    }

    const HELD: &str = "SELECT version_id, dest_id FROM HeldVersions ORDER BY 1, 2";

    /// Fill a catalog at random, the same for the same seed: versions, some of
    /// them begun and never completed; names that are still there and names
    /// that ended; copies that count and copies that do not. Returns the number
    /// of contents (file ids 1 to that).
    fn fill_at_random(conn: &Connection, seed: u64, destinations: &[Destination]) -> Result<i64> {
        let mut state = seed;
        let mut pick = |below: i64| -> Result<i64> {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            Ok(i64::try_from(state >> 33)? % below)
        };

        for version in 1..=8 {
            let completed = (pick(5)? != 0).then_some(1);
            conn.execute(
                "INSERT INTO Versions (version_id, timestamp, completed_at, needs_gen)
                 VALUES (?1, 1, ?2, 1)",
                params![version, completed],
            )?;
        }
        conn.execute("INSERT INTO Paths (path_id, path) VALUES (1, x'2f62')", [])?;
        let files = pick(6)?;
        for file in 1..=files {
            conn.execute(
                "INSERT INTO Files (file_id, hash, encrypted_key, ephemeral_public_key)
                 VALUES (?1, ?2, x'01', x'02')",
                params![file, id(&file.to_string())],
            )?;
            // Some contents have two names, some none.
            for name in 0..pick(3)? {
                let first = 1 + pick(8)?;
                let last = (pick(3)? != 0).then_some(first + pick(4)?);
                conn.execute(
                    "INSERT INTO Entries (path_id, name, kind, file_id, first_version, last_version,
                                          mode, uid, gid, mtime_sec, mtime_nsec, torn)
                     VALUES (1, ?1, 'file', ?2, ?3, ?4, 0, 0, 0, 0, 0, 0)",
                    params![format!("{file}.{name}").into_bytes(), file, first, last],
                )?;
            }
            for destination in destinations {
                let state = match pick(8)? {
                    0 => continue,
                    1 => "pending",
                    2 => "uploaded",
                    _ => "verified",
                };
                conn.execute(
                    "INSERT INTO BlobCopies (file_id, dest_id, state) VALUES (?1, ?2, ?3)",
                    params![file, destination.id, state],
                )?;
            }
        }

        Ok(files)
    }

    /// The versions that are held are those the definition gives, whatever
    /// the catalog looks like: a completed version is held at a destination
    /// when every name in it has a copy of its blob there.
    #[test]
    fn holding_agrees_with_the_definition() -> Result<()> {
        // The definition in one statement. It looks at every name of a version
        // for every version, which is why holding does not run it.
        const DEFINITION: &str = "
            SELECT Versions.version_id, Destinations.dest_id
            FROM Versions, Destinations
            WHERE Versions.completed_at IS NOT NULL
              AND NOT EXISTS (
                  SELECT 1
                  FROM Entries
                  WHERE Entries.first_version <= Versions.version_id
                    AND (
                        Entries.last_version IS NULL
                        OR Entries.last_version >= Versions.version_id
                    )
                    AND Entries.file_id IS NOT NULL
                    AND NOT EXISTS (
                        SELECT 1
                        FROM BlobCopies
                        WHERE BlobCopies.file_id = Entries.file_id
                          AND BlobCopies.dest_id = Destinations.dest_id
                          AND BlobCopies.state IN ('uploaded', 'verified')
                    )
              )
            ORDER BY 1, 2";
        let (mut held, mut left_open) = (0, 0);

        let (_dir, catalog) = catalog()?;
        catalog.save_destinations(
            &["/a".to_string(), "/b".to_string(), "/c".to_string()],
            &idents_of(&["/a".to_string(), "/b".to_string(), "/c".to_string()]),
        )?;
        let destinations = catalog.destinations()?;
        let mut conn = catalog.pool.get()?;

        for seed in 0..60_u64 {
            // Each catalog is made in a transaction that is not committed.
            let conn = conn.transaction()?;
            fill_at_random(&conn, seed, &destinations)?;

            let expected = pairs(&conn, DEFINITION, &[])?;
            hold_versions(&conn, None)?;
            assert_eq!(pairs(&conn, HELD, &[])?, expected, "seed {seed}");
            // What is held is not recorded again.
            hold_versions(&conn, None)?;
            assert_eq!(pairs(&conn, HELD, &[])?, expected, "seed {seed}");

            // One destination at a time comes to the same, and so do all of
            // them named.
            conn.execute("DELETE FROM HeldVersions", [])?;
            for destination in &destinations {
                hold_versions(&conn, Some(&[destination.id]))?;
            }
            assert_eq!(pairs(&conn, HELD, &[])?, expected, "seed {seed}");
            conn.execute("DELETE FROM HeldVersions", [])?;
            let ids: Vec<i64> = destinations.iter().map(|d| d.id).collect();
            hold_versions(&conn, Some(&ids))?;
            assert_eq!(pairs(&conn, HELD, &[])?, expected, "seed {seed}");
            // None named, none held.
            conn.execute("DELETE FROM HeldVersions", [])?;
            hold_versions(&conn, Some(&[]))?;
            assert_eq!(pairs(&conn, HELD, &[])?, Vec::new(), "seed {seed}");
            hold_versions(&conn, None)?;

            let completed: i64 = conn.query_row(
                "SELECT COUNT(*) FROM Versions WHERE completed_at IS NOT NULL",
                [],
                |row| row.get(0),
            )?;
            held += expected.len();
            left_open += usize::try_from(completed)? * 3 - expected.len();
        }
        // The catalogs had both kinds.
        assert!(held > 100 && left_open > 100, "{held} / {left_open}");

        Ok(())
    }

    /// A blob that is lost takes the versions that have its content off what
    /// its destination holds, and no other, whatever the catalog looks like;
    /// content that no version has takes none off.
    #[test]
    fn releasing_agrees_with_the_definition() -> Result<()> {
        // What stays held: at another destination, or a version that none of
        // the content's names is in.
        const KEPT: &str = "
            SELECT version_id, dest_id
            FROM HeldVersions
            WHERE dest_id <> ?2
               OR NOT EXISTS (
                   SELECT 1
                   FROM Entries
                   WHERE Entries.file_id = ?1
                     AND Entries.first_version <= HeldVersions.version_id
                     AND (
                         Entries.last_version IS NULL
                         OR Entries.last_version >= HeldVersions.version_id
                     )
               )
            ORDER BY 1, 2";
        let (mut taken, mut kept) = (0, 0);

        let (_dir, catalog) = catalog()?;
        catalog.save_destinations(
            &["/a".to_string(), "/b".to_string()],
            &idents_of(&["/a".to_string(), "/b".to_string()]),
        )?;
        let destinations = catalog.destinations()?;
        let mut conn = catalog.pool.get()?;

        for seed in 0..60_u64 {
            let conn = conn.transaction()?;
            let files = fill_at_random(&conn, seed, &destinations)?;
            // Held everywhere, so that every record a loss must take is there.
            conn.execute(
                "INSERT INTO HeldVersions (version_id, dest_id, seal_gen)
                 SELECT version_id, dest_id, needs_gen FROM Versions, Destinations",
                [],
            )?;

            for file in 1..=files {
                for destination in &destinations {
                    let before = pairs(&conn, HELD, &[])?;
                    let expected = pairs(&conn, KEPT, &[file, destination.id])?;
                    release_versions_with(&conn, file, destination.id)?;
                    assert_eq!(pairs(&conn, HELD, &[])?, expected, "seed {seed}");
                    taken += before.len() - expected.len();
                    kept += expected.len();
                }
            }
        }
        assert!(taken > 100 && kept > 100, "{taken} / {kept}");

        Ok(())
    }

    /// For each destination, whether `version` is sealed there.
    fn sealed(catalog: &SqliteCatalog, version: i64) -> Result<Vec<bool>> {
        Ok(catalog
            .version_seals(version)?
            .into_iter()
            .map(|seal| seal.sealed)
            .collect())
    }

    /// Credit a destination with generation `generation`, as the
    /// confirmation of a publication there does: with its head as the floor.
    /// Credit for a destination that is not enrolled is refused.
    fn credit(catalog: &SqliteCatalog, dest_id: i64, generation: i64) -> Result<()> {
        let conn = catalog.pool.get()?;
        conn.execute(
            "UPDATE Generations SET catalog_gen = max(catalog_gen, ?1)",
            params![generation],
        )?;
        conn.execute(
            "UPDATE Destinations
             SET floor_gen = ?1, floor_head = randomblob(32), acked_gen = ?1
             WHERE dest_id = ?2",
            params![generation, dest_id],
        )?;
        Ok(())
    }

    /// `catalog_gen`, `rekey_gen` and `copies_changed_gen`.
    pub(super) fn generations(catalog: &SqliteCatalog) -> Result<(i64, i64, i64)> {
        Ok(catalog.pool.get()?.query_row(
            "SELECT catalog_gen, rekey_gen, copies_changed_gen FROM Generations",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )?)
    }

    /// A version held at a destination is sealed there only once the
    /// destination has the credit of a catalog that has the version: a catalog
    /// published before the version was made does not.
    #[test]
    fn a_version_is_sealed_with_the_credit_of_a_catalog_that_has_it() -> Result<()> {
        let (_dir, catalog, a, b) = catalog_with(&["/mnt/a", "/mnt/b"])?;

        let v1 = scan_storing(&catalog, &[(b"/b/x", "h")], &[("h", a)])?;
        assert_eq!(held(&catalog, v1)?, vec![true, false]);
        // No credit anywhere: nothing is sealed.
        assert_eq!(sealed(&catalog, v1)?, vec![false, false]);

        credit(&catalog, a, 1)?;
        credit(&catalog, b, 1)?;
        // Credit without the blobs seals nothing either.
        assert_eq!(sealed(&catalog, v1)?, vec![true, false]);

        // A version made after generation 1 needs generation 2.
        let v2 = scan(&catalog, &[(b"/b/x", "h")])?;
        assert_eq!(held(&catalog, v2)?, vec![true, false]);
        assert_eq!(sealed(&catalog, v2)?, vec![false, false]);
        assert_eq!(sealed(&catalog, v1)?, vec![true, false]);
        credit(&catalog, a, 2)?;
        assert_eq!(sealed(&catalog, v2)?, vec![true, false]);

        Ok(())
    }

    /// A version without files is held at every destination, also one added
    /// later, and is sealed nowhere without credit. A bucket, which is not
    /// enrolled, cannot have credit.
    #[test]
    fn a_version_without_files_is_sealed_with_credit_only() -> Result<()> {
        let (_dir, catalog, a, b) = catalog_with_destinations()?;

        let v1 = scan(&catalog, &[])?;
        assert_eq!(held(&catalog, v1)?, vec![true, true]);
        assert_eq!(sealed(&catalog, v1)?, vec![false, false]);
        credit(&catalog, a, 1)?;
        assert_eq!(sealed(&catalog, v1)?, vec![true, false]);
        credit(&catalog, b, 1)?;
        assert_eq!(sealed(&catalog, v1)?, vec![true, true]);

        catalog.set_destinations(
            &[
                "/mnt/a".to_string(),
                "s3://bucket/b".to_string(),
                "/mnt/c".to_string(),
            ],
            &idents_of(&[
                "/mnt/a".to_string(),
                "s3://bucket/b".to_string(),
                "/mnt/c".to_string(),
            ]),
        )?;
        assert_eq!(held(&catalog, v1)?, vec![true, true, true]);
        assert_eq!(sealed(&catalog, v1)?, vec![true, true, false]);

        Ok(())
    }

    /// The digest of the encoding on record of `hash`, and of its proposal.
    fn encodings(
        catalog: &SqliteCatalog,
        hash: &ContentId,
    ) -> Result<(Option<BlobDigest>, Option<BlobDigest>)> {
        let conn = catalog.pool.get()?;
        let Some(file_id) = get_file_id(&conn, hash)? else {
            return Ok((None, None));
        };
        Ok((
            active_digest(&conn, file_id)?,
            proposed_digest(&conn, file_id)?,
        ))
    }

    /// Write the blob of `sealed` at `dest_id` as a writer does: intended
    /// first, recorded once it is in place.
    fn write(catalog: &SqliteCatalog, dest_id: i64, sealed: &SealedKey<'_>) -> Result<()> {
        let attempt = catalog.intend_write(&id("h"), dest_id, sealed.digest)?;
        catalog.record_written_copy(&id("h"), dest_id, sealed.digest, attempt)
    }

    /// The one write on record at `dest_id`.
    fn only_intent(catalog: &SqliteCatalog, dest_id: i64) -> Result<WriteIntent> {
        let [intent] = <[WriteIntent; 1]>::try_from(catalog.write_intents(&[dest_id])?)
            .map_err(|_| anyhow!("not one write at {dest_id}"))?;
        Ok(intent)
    }

    /// A catalog with three local destinations.
    fn catalog_with_three() -> Result<(tempfile::TempDir, SqliteCatalog, [i64; 3])> {
        let (dir, catalog, a, b) = catalog_with(&["/mnt/a", "/mnt/b"])?;
        let all = ["/mnt/a", "/mnt/b", "/mnt/c"].map(str::to_string);
        catalog.set_destinations(&all, &idents_of(&all))?;
        let c = catalog
            .destinations()?
            .iter()
            .map(|destination| destination.id)
            .find(|id| ![a, b].contains(id))
            .ok_or_else(|| anyhow!("no third destination"))?;
        Ok((dir, catalog, [a, b, c]))
    }

    /// The blob of a new content is proposed before it is written, and its
    /// encoding becomes the one on record with its first copy, in one
    /// transaction. A write at another destination whose end is not known
    /// keeps the key, also once the first copy is lost (review 95: the bytes
    /// it may have left must not become a foreign blob).
    #[test]
    fn a_proposal_becomes_the_encoding_with_its_first_copy() -> Result<()> {
        let (_dir, catalog, a, b) = catalog_with(&["/mnt/a", "/mnt/b"])?;
        let first = sealed_key(&[1], &[1; 32]);
        let second = sealed_key(&[2], &[2; 32]);

        catalog.propose(&id("h"), &first)?;
        assert_eq!(encodings(&catalog, &id("h"))?, (None, Some(first.digest)));
        let at_a = catalog.intend_write(&id("h"), a, first.digest)?;
        let at_b = catalog.intend_write(&id("h"), b, first.digest)?;
        // Taken up again, a write is the same one.
        assert_eq!(catalog.intend_write(&id("h"), b, first.digest)?, at_b);
        // Stopped after the write at a and before its record: nothing changed
        // but what is intended.
        assert_eq!(encodings(&catalog, &id("h"))?, (None, Some(first.digest)));
        assert_eq!(holders(&catalog, &id("h"))?, Vec::<i64>::new());

        catalog.record_written_copy(&id("h"), a, first.digest, at_a)?;
        assert_eq!(encodings(&catalog, &id("h"))?, (Some(first.digest), None));
        assert_eq!(holders(&catalog, &id("h"))?, vec![a]);
        // No blob was on record before: no seal depended on a key.
        assert_eq!(generations(&catalog)?.1, 0);
        let left = catalog.write_intents(&[a, b])?;
        assert_eq!(
            left,
            vec![WriteIntent {
                hash: id("h"),
                dest_id: b,
                digest: first.digest,
                attempt: at_b,
                conflict: false,
            }]
        );

        // The write at b ended in an error after the blob may have been put in
        // place, and the copy at a is lost: b's write still needs the key.
        catalog.record_copy_states(&[(id("h"), a, CopyState::Lost)])?;
        let Err(err) = catalog.propose(&id("h"), &second) else {
            return Err(anyhow!("proposed while a write may have left the blob"));
        };
        assert!(err.to_string().contains("may have left it"), "{err:#}");
        assert_eq!(encodings(&catalog, &id("h"))?, (Some(first.digest), None));

        // Reconciled: the blob is at b, whole. It counts there.
        catalog.record_written_copy(&id("h"), b, first.digest, at_b)?;
        assert_eq!(holders(&catalog, &id("h"))?, vec![b]);
        assert_eq!(catalog.write_intents(&[a, b])?, Vec::new());

        Ok(())
    }

    /// A content that no copy and no write needs any more is sealed again: the
    /// new encoding is proposed, the old one stays on record until a copy of
    /// the new blob is, and then every seal goes with the old key.
    #[test]
    fn a_proposal_replaces_an_encoding_that_nothing_needs() -> Result<()> {
        let (_dir, catalog, a, b) = catalog_with(&["/mnt/a", "/mnt/b"])?;
        let old = sealed_key(&[1], &[1; 32]);
        let new = sealed_key(&[2], &[2; 32]);

        catalog.propose(&id("h"), &old)?;
        write(&catalog, a, &old)?;
        catalog.record_copy_states(&[(id("h"), a, CopyState::Lost)])?;

        catalog.propose(&id("h"), &new)?;
        assert_eq!(
            encodings(&catalog, &id("h"))?,
            (Some(old.digest), Some(new.digest))
        );
        // While it is proposed and its write intended, only the new blob is
        // written.
        let attempt = catalog.intend_write(&id("h"), b, new.digest)?;
        let Err(err) = catalog.intend_write(&id("h"), a, old.digest) else {
            return Err(anyhow!("intended a write of the outgoing blob"));
        };
        assert!(err.to_string().contains("not the one"), "{err:#}");
        assert_eq!(generations(&catalog)?.1, 0);

        catalog.record_written_copy(&id("h"), b, new.digest, attempt)?;
        assert_eq!(encodings(&catalog, &id("h"))?, (Some(new.digest), None));
        assert_eq!(
            catalog.wrapped_content_key(&id("h"))?,
            Some((vec![2], [2; 32]))
        );
        assert_eq!(generations(&catalog)?.1, 1);
        assert_eq!(holders(&catalog, &id("h"))?, vec![b]);

        Ok(())
    }

    /// An encoding that a copy (at any destination) or a write that was not
    /// reconciled may need is not replaced; one that nothing needs any more
    /// is. A proposal that no write intends any more is dropped.
    #[test]
    fn an_encoding_is_kept_while_anything_may_need_it() -> Result<()> {
        let (_dir, catalog, [a, b, c]) = catalog_with_three()?;
        let old = sealed_key(&[1], &[1; 32]);
        let new = sealed_key(&[2], &[2; 32]);

        catalog.propose(&id("h"), &old)?;
        write(&catalog, b, &old)?;
        // A copy at b, which may be out of reach: the key stays.
        let Err(err) = catalog.propose(&id("h"), &new) else {
            return Err(anyhow!("proposed while a copy needs the key"));
        };
        assert!(err.to_string().contains("copy made under"), "{err:#}");

        // The copy is lost, and a write of the old blob at a was begun.
        catalog.record_copy_states(&[(id("h"), b, CopyState::Lost)])?;
        catalog.intend_write(&id("h"), a, old.digest)?;
        let Err(err) = catalog.propose(&id("h"), &new) else {
            return Err(anyhow!("proposed while a write may have left the old blob"));
        };
        assert!(err.to_string().contains("may have left it"), "{err:#}");

        // Nothing is at a: the write is given up, and the key is free.
        catalog.resolve_intent(&only_intent(&catalog, a)?, IntentFound::Absent)?;
        catalog.propose(&id("h"), &new)?;
        catalog.intend_write(&id("h"), c, new.digest)?;

        // Nothing is at c either: the proposal stays, and does nothing. The
        // encoding on record is the old one, as it was.
        catalog.resolve_intent(&only_intent(&catalog, c)?, IntentFound::Absent)?;
        assert_eq!(
            encodings(&catalog, &id("h"))?,
            (Some(old.digest), Some(new.digest))
        );
        assert_eq!(generations(&catalog)?.1, 0);

        // A proposal that no write intends gives way to the next one, and to a
        // write of the blob on record (one found where it is, to be taken).
        let third = sealed_key(&[3], &[3; 32]);
        catalog.propose(&id("h"), &third)?;
        assert_eq!(encodings(&catalog, &id("h"))?.1, Some(third.digest));
        write(&catalog, a, &old)?;
        assert_eq!(encodings(&catalog, &id("h"))?, (Some(old.digest), None));
        assert_eq!(holders(&catalog, &id("h"))?, vec![a]);

        Ok(())
    }

    /// Another blob found where a write was intended is left as it is: a
    /// conflict there, which no write passes and which needs no key. Once it is
    /// gone, the destination can be written again.
    #[test]
    fn a_foreign_object_is_never_written_over() -> Result<()> {
        let (_dir, catalog, a, b) = catalog_with(&["/mnt/a", "/mnt/b"])?;
        let first = sealed_key(&[1], &[1; 32]);
        let second = sealed_key(&[2], &[2; 32]);

        catalog.propose(&id("h"), &first)?;
        catalog.intend_write(&id("h"), a, first.digest)?;
        catalog.resolve_intent(&only_intent(&catalog, a)?, IntentFound::Foreign)?;
        assert_eq!(encodings(&catalog, &id("h"))?, (None, Some(first.digest)));
        let conflict = only_intent(&catalog, a)?;
        assert!(conflict.conflict);
        // The proposal is still there for the next destination.
        write(&catalog, b, &first)?;
        assert_eq!(encodings(&catalog, &id("h"))?, (Some(first.digest), None));
        catalog.record_copy_states(&[(id("h"), b, CopyState::Lost)])?;

        // The conflict needs no key, and keeps every write away from a.
        catalog.propose(&id("h"), &second)?;
        let Err(err) = catalog.intend_write(&id("h"), a, second.digest) else {
            return Err(anyhow!("intended a write over another blob"));
        };
        assert!(err.to_string().contains("left as it is"), "{err:#}");
        write(&catalog, b, &second)?;
        assert_eq!(encodings(&catalog, &id("h"))?, (Some(second.digest), None));

        // The other blob is gone from a: a can be written.
        catalog.resolve_intent(&conflict, IntentFound::Absent)?;
        write(&catalog, a, &second)?;
        assert_eq!(holders(&catalog, &id("h"))?, vec![a, b]);

        Ok(())
    }

    /// A content that a recorded version has, and that was stored nowhere
    /// (its row has a key of its own and no blob), may be in a catalog that
    /// was published without a key for it: its first blob takes every seal
    /// off, like a key that replaces another.
    #[test]
    fn the_first_blob_of_content_in_a_version_takes_the_seals_off() -> Result<()> {
        let (_dir, catalog, a, _b) = catalog_with(&["/mnt/a", "/mnt/b"])?;
        scan(&catalog, &[(b"/src/f", "h")])?;
        assert_eq!(encodings(&catalog, &id("h"))?, (None, None));
        let before = generations(&catalog)?;

        let first = sealed_key(&[1], &[1; 32]);
        catalog.propose(&id("h"), &first)?;
        write(&catalog, a, &first)?;
        assert_eq!(generations(&catalog)?.1, before.0 + 1);

        Ok(())
    }

    /// A copy is recorded only as it was intended, and only once; what is not
    /// on record as it was found is not resolved; a destination given up takes
    /// its writes with it.
    #[test]
    fn a_copy_is_recorded_only_as_it_was_intended() -> Result<()> {
        let (_dir, catalog, a, b) = catalog_with(&["/mnt/a", "/mnt/b"])?;
        let first = sealed_key(&[1], &[1; 32]);

        catalog.propose(&id("h"), &first)?;
        let Err(err) = catalog.record_written_copy(&id("h"), a, first.digest, 1) else {
            return Err(anyhow!("recorded a copy that was not intended"));
        };
        assert!(err.to_string().contains("no write of that blob"), "{err:#}");
        assert_eq!(encodings(&catalog, &id("h"))?, (None, Some(first.digest)));

        write(&catalog, a, &first)?;
        let Err(err) = catalog.intend_write(&id("h"), a, first.digest) else {
            return Err(anyhow!("intended a write over a counted copy"));
        };
        assert!(
            err.to_string().contains("on record there already"),
            "{err:#}"
        );

        // What was found of an earlier write does not count for a later one
        // of the same blob, nor for another blob.
        let earlier = catalog.intend_write(&id("h"), b, first.digest)?;
        catalog.resolve_intent(&only_intent(&catalog, b)?, IntentFound::Absent)?;
        let later = catalog.intend_write(&id("h"), b, first.digest)?;
        assert_ne!(later, earlier);
        let stale = WriteIntent {
            hash: id("h"),
            dest_id: b,
            digest: first.digest,
            attempt: earlier,
            conflict: false,
        };
        assert!(catalog.resolve_intent(&stale, IntentFound::Absent).is_err());
        assert!(
            catalog
                .record_written_copy(&id("h"), b, first.digest, earlier)
                .is_err()
        );
        let other = WriteIntent {
            digest: sealed_key(&[9], &[9; 32]).digest,
            attempt: later,
            ..stale
        };
        assert!(catalog.resolve_intent(&other, IntentFound::Absent).is_err());
        assert_eq!(catalog.write_intents(&[b])?.len(), 1);

        catalog.set_destinations(&["/mnt/a".to_string()], &idents_of(&["/mnt/a".to_string()]))?;
        assert_eq!(catalog.write_intents(&[b])?, Vec::new());

        Ok(())
    }

    /// A destination given up is owed to the others, like a copy that is lost:
    /// the next catalog says it is gone. An edit that changes nothing owes
    /// nothing.
    #[test]
    fn a_destination_given_up_is_owed_to_the_others() -> Result<()> {
        let (_dir, catalog, a, b) = catalog_with(&["/mnt/a", "/mnt/b"])?;
        scan_storing(&catalog, &[(b"/b/x", "h")], &[("h", a), ("h", b)])?;
        credit(&catalog, a, 2)?;
        credit(&catalog, b, 2)?;
        assert_eq!(generations(&catalog)?, (2, 0, 1));

        let both = ["/mnt/a".to_string(), "/mnt/b".to_string()];
        catalog.set_destinations(&both, &Idents::new())?;
        assert_eq!(generations(&catalog)?, (2, 0, 1));

        let kept = ["/mnt/b".to_string()];
        catalog.set_destinations(&kept, &Idents::new())?;
        assert_eq!(generations(&catalog)?, (2, 0, 3));

        Ok(())
    }

    /// Every row of the destinations and of what they hold, as text.
    fn rows(raw: &Connection) -> Result<Vec<String>> {
        use std::fmt::Write as _;
        let mut all = Vec::new();
        for table in [
            "Destinations",
            "BlobCopies",
            "HeldVersions",
            "WriteIntents",
            "PublicationHeads",
        ] {
            let mut statement = raw.prepare(&format!("SELECT * FROM {table}"))?;
            let width = statement.column_count();
            let mut found = statement.query([])?;
            while let Some(row) = found.next()? {
                let mut line = table.to_string();
                for column in 0..width {
                    write!(line, " {:?}", row.get_ref(column)?)?;
                }
                all.push(line);
            }
        }
        all.sort();
        Ok(all)
    }

    /// A disk on record at a path that cannot be used, with records of any
    /// one kind, is not given up in an edit that adds a destination, unless
    /// one added has its marker: not for a new disk, nor for another disk
    /// taken back from detached. An edit that adds nothing lets it go.
    #[test]
    fn a_disk_with_any_record_moves_only_to_its_marker() -> Result<()> {
        let records = [
            "UPDATE Destinations SET floor_gen = 1, floor_head = zeroblob(32) WHERE dest_id = ?1",
            "INSERT INTO BlobCopies (file_id, dest_id, state) VALUES (1, ?1, 'verified')",
            "INSERT INTO HeldVersions (version_id, dest_id, seal_gen) VALUES (1, ?1, 1)",
            "INSERT INTO WriteIntents (file_id, dest_id, blob_len, blob_hash, state, attempt)
             VALUES (1, ?1, 1, zeroblob(32), 'intended', 1)",
            "INSERT INTO PublicationHeads (gen, dest_id, head_digest, state)
             VALUES (1, ?1, zeroblob(32), 'pending')",
        ];
        for record in records {
            let (dir, catalog) = catalog()?;
            let raw = Connection::open(dir.path().join("t.db"))?;
            // A record alone, without the rows it names.
            raw.pragma_update(None, "foreign_keys", false)?;
            let legacy = "S3:legacy".to_string();
            let detached =
                DestinationKind::detached_target_of(DestinationKind::Filesystem, &[2; 16]);
            raw.execute(
                "INSERT INTO Destinations (kind, target, ident) VALUES ('filesystem', ?1, ?2)",
                params![legacy, [1_u8; 16].as_slice()],
            )?;
            let id = raw.last_insert_rowid();
            raw.execute(
                "INSERT INTO Destinations (kind, target, ident) VALUES ('detached', ?1, ?2)",
                params![detached, [2_u8; 16].as_slice()],
            )?;
            raw.execute(record, params![id])?;
            let before = rows(&raw)?;

            let other = "/mnt/other".to_string();
            let new = "/mnt/new".to_string();
            for (targets, idents) in [
                (
                    vec![detached.clone(), other.clone()],
                    Idents::from([(other.clone(), [2; 16])]),
                ),
                (
                    vec![detached.clone(), new.clone()],
                    Idents::from([(new.clone(), [9; 16])]),
                ),
            ] {
                let Err(refused) = catalog.set_destinations(&targets, &idents) else {
                    return Err(anyhow!("{record}: the disk was given up with its records"));
                };
                assert!(
                    format!("{refused:#}").contains("its records would be lost"),
                    "{record}: {refused:#}"
                );
                let kept: bool = raw.query_row(
                    "SELECT EXISTS (SELECT 1 FROM Destinations WHERE dest_id = ?1 AND target = ?2)",
                    params![id, legacy],
                    |row| row.get(0),
                )?;
                assert!(kept, "{record}");
            }
            assert_eq!(before, rows(&raw)?, "{record}");

            catalog.set_destinations(std::slice::from_ref(&detached), &Idents::new())?;
            let gone: bool = raw.query_row(
                "SELECT NOT EXISTS (SELECT 1 FROM Destinations WHERE dest_id = ?1)",
                params![id],
                |row| row.get(0),
            )?;
            assert!(gone, "{record}");
        }
        Ok(())
    }

    /// Only a disk at a path that may name S3 is kept from an edit that adds
    /// a destination: an ordinary disk, or an S3 destination, with records
    /// is given up there as in any edit.
    #[test]
    fn only_a_disk_that_may_name_s3_is_kept_with_its_records() -> Result<()> {
        for (kind, target) in [("filesystem", "/mnt/plain"), ("s3", "s3://foo/bucket")] {
            let (dir, catalog) = catalog()?;
            let raw = Connection::open(dir.path().join("t.db"))?;
            raw.pragma_update(None, "foreign_keys", false)?;
            raw.execute(
                "INSERT INTO Destinations (kind, target, ident) VALUES (?1, ?2, ?3)",
                params![kind, target, [1_u8; 16].as_slice()],
            )?;
            let id = raw.last_insert_rowid();
            raw.execute(
                "INSERT INTO BlobCopies (file_id, dest_id, state) VALUES (1, ?1, 'verified')",
                params![id],
            )?;
            let new = "/mnt/new".to_string();
            catalog.set_destinations(
                std::slice::from_ref(&new),
                &Idents::from([(new.clone(), [9; 16])]),
            )?;
            let given_up: bool = raw.query_row(
                "SELECT NOT EXISTS (SELECT 1 FROM Destinations WHERE dest_id = ?1 AND target = ?2)",
                params![id, target],
                |row| row.get(0),
            )?;
            assert!(given_up, "{kind} {target}");
        }
        Ok(())
    }

    /// A detached S3 destination is taken back at an S3 target with its
    /// marker, as an S3 destination, and never at a disk: its records name
    /// objects in an S3 destination's layout.
    #[test]
    fn a_detached_s3_destination_is_taken_back_only_as_one() -> Result<()> {
        let (dir, catalog) = catalog()?;
        let targets = ["/mnt/a".to_string()];
        catalog.set_destinations(&targets, &idents_of(&targets))?;
        let detached = DestinationKind::detached_target_of(DestinationKind::S3, &[6; 16]);
        assert_eq!(
            DestinationKind::of_target(&detached),
            DestinationKind::Detached
        );
        assert_eq!(
            DestinationKind::detached_layout(&detached),
            Some(DestinationKind::S3)
        );
        assert_eq!(
            crate::storage::label(DestinationKind::Detached, 9, &detached),
            detached
        );
        Connection::open(dir.path().join("t.db"))?.execute(
            "INSERT INTO Destinations (kind, target, ident) VALUES ('detached', ?1, ?2)",
            params![detached, [6_u8; 16].as_slice()],
        )?;

        let disk = "/mnt/b".to_string();
        let all = [targets[0].clone(), detached.clone(), disk.clone()];
        let Err(refused) = catalog.set_destinations(&all, &Idents::from([(disk, [6; 16])])) else {
            return Err(anyhow!("an S3 destination was taken back at a disk"));
        };
        assert!(
            refused.to_string().contains("which was an S3 destination"),
            "{refused}"
        );

        let bucket = "s3://host/bucket".to_string();
        let all = [targets[0].clone(), detached, bucket.clone()];
        catalog.set_destinations(&all, &Idents::from([(bucket.clone(), [6; 16])]))?;
        let back = catalog
            .destinations()?
            .into_iter()
            .find(|destination| destination.ident == Some([6; 16]))
            .ok_or_else(|| anyhow!("gone"))?;
        assert_eq!((back.kind, back.target), (DestinationKind::S3, bucket));
        Ok(())
    }

    /// Nothing is on record of an S3 destination that was never enrolled: no
    /// copy, lost or not, and no intended write; and a detached disk is not
    /// taken back at an S3 target that has its marker.
    #[test]
    fn an_unenrolled_s3_destination_has_no_records() -> Result<()> {
        let (dir, catalog) = catalog()?;
        let targets = ["/mnt/a".to_string(), "s3://host/bucket".to_string()];
        catalog.set_destinations(&targets, &idents_of(&targets[..1]))?;
        let [a, placeholder] = <[i64; 2]>::try_from(
            catalog
                .destinations()?
                .iter()
                .map(|destination| destination.id)
                .collect::<Vec<_>>(),
        )
        .map_err(|ids| anyhow!("{ids:?}"))?;
        scan_storing(&catalog, &[(b"/b/x", "h")], &[("h", a)])?;
        for state in [CopyState::Uploaded, CopyState::Verified, CopyState::Lost] {
            let refused = catalog.record_copy_states(&[(id("h"), placeholder, state)]);
            assert!(refused.is_err(), "{state:?}");
        }
        let digest = catalog
            .blob_digest(&id("h"))?
            .ok_or_else(|| anyhow!("no digest"))?;
        assert!(catalog.intend_write(&id("h"), placeholder, digest).is_err());
        drop(catalog);
        drop(SqliteCatalog::open(&dir.path().join("t.db"))?);

        // A disk detached by a recovery, with the identity [5; 16].
        let catalog = SqliteCatalog::open(&dir.path().join("t.db"))?;
        let detached = DestinationKind::detached_target(&[5; 16]);
        Connection::open(dir.path().join("t.db"))?.execute(
            "INSERT INTO Destinations (kind, target, ident) VALUES ('detached', ?1, ?2)",
            params![detached, [5_u8; 16].as_slice()],
        )?;
        let copied = "s3://host/other".to_string();
        let all = [targets[0].clone(), detached.clone(), copied.clone()];
        let Err(refused) = catalog.set_destinations(&all, &Idents::from([(copied, [5; 16])]))
        else {
            return Err(anyhow!("a disk was taken back at an S3 target"));
        };
        assert!(
            refused.to_string().contains("which was a disk"),
            "{refused}"
        );
        let kinds: Vec<DestinationKind> = catalog.destinations()?.iter().map(|d| d.kind).collect();
        assert_eq!(
            kinds,
            [
                DestinationKind::Filesystem,
                DestinationKind::S3,
                DestinationKind::Detached
            ]
        );
        Ok(())
    }

    /// A catalog is folded into one file once a connection that still holds
    /// it lets it go, with what was committed in its log; one that is not
    /// there is not made.
    #[test]
    fn a_catalog_is_folded_once_it_is_let_go() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let db_path = dir.path().join("catalog");
        let catalog = SqliteCatalog::initialize(&db_path)?;
        catalog.save_definition(&PublicKey::from([7; 32]), &[], &[], &[], &Idents::new())?;
        drop(catalog);

        let holder = Connection::open(&db_path)?;
        holder.execute_batch("BEGIN; SELECT count(*) FROM sqlite_master;")?;
        let held = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(200));
            let _ = holder.execute_batch("COMMIT;");
            drop(holder);
        });
        SqliteCatalog::fold_into_file(&db_path)?;
        held.join().map_err(|_| anyhow!("the holder failed"))?;

        let mut names: Vec<String> = std::fs::read_dir(dir.path())?
            .map(|entry| Ok(entry?.file_name().to_string_lossy().into_owned()))
            .collect::<Result<_>>()?;
        names.sort();
        assert_eq!(names, ["catalog"]);
        assert_eq!(
            SqliteCatalog::open_to_read(&db_path)?.public_key()?,
            PublicKey::from([7; 32])
        );

        let missing = dir.path().join("missing");
        assert!(SqliteCatalog::fold_into_file(&missing).is_err());
        assert!(!missing.exists());

        // A catalog in another format is not folded: not a byte of it, nor
        // of its log, changes.
        let other = dir.path().join("other");
        let catalog = SqliteCatalog::initialize(&other)?;
        catalog.save_definition(&PublicKey::from([7; 32]), &[], &[], &[], &Idents::new())?;
        let raw = Connection::open(&other)?;
        raw.pragma_update(None, "wal_autocheckpoint", 0)?;
        raw.pragma_update(None, "user_version", CATALOG_FORMAT - 1)?;
        drop(catalog);
        let log = dir.path().join("other-wal");
        let before = (std::fs::read(&other)?, std::fs::read(&log)?);
        let Err(err) = SqliteCatalog::fold_into_file(&other) else {
            return Err(anyhow!("a catalog in another format was folded"));
        };
        assert!(err.to_string().contains("is not supported"), "{err:#}");
        assert_eq!((std::fs::read(&other)?, std::fs::read(&log)?), before);
        drop(raw);
        Ok(())
    }

    /// The definition of a new backup is saved whole or not at all: a local
    /// destination without an identity takes the rest with it.
    #[test]
    fn a_definition_is_saved_whole_or_not_at_all() -> Result<()> {
        let (_dir, catalog) = catalog()?;
        let public_key = PublicKey::from([7_u8; 32]);
        let directories = [PathBuf::from("/src")];
        let targets = ["/mnt/a".to_string(), "/mnt/b".to_string()];
        let mut idents = idents_of(&targets);
        idents.remove("/mnt/b");

        assert!(
            catalog
                .save_definition(&public_key, &directories, &[], &targets, &idents)
                .is_err()
        );
        assert!(catalog.public_key().is_err());
        assert_eq!(catalog.configured_directories()?, Vec::<PathBuf>::new());
        assert_eq!(catalog.configured_destinations()?, Vec::<String>::new());

        catalog.save_definition(
            &public_key,
            &directories,
            &[],
            &targets,
            &idents_of(&targets),
        )?;
        assert_eq!(catalog.public_key()?.as_bytes(), public_key.as_bytes());
        assert_eq!(catalog.configured_directories()?, directories);
        assert_eq!(catalog.configured_destinations()?, targets);

        Ok(())
    }

    /// An edit is saved whole or not at all: a destination that is refused
    /// leaves the directories and the files as they were.
    #[test]
    fn an_edit_is_saved_whole_or_not_at_all() -> Result<()> {
        let (_dir, catalog) = catalog()?;
        let targets = ["/mnt/a".to_string()];
        catalog.set_destinations(&targets, &idents_of(&targets))?;
        catalog.set_directories(&[PathBuf::from("/src")])?;
        catalog.set_files(&[PathBuf::from("/f")])?;

        let more = ["/mnt/a".to_string(), "/mnt/b".to_string()];
        assert!(
            catalog
                .set_definition(&[PathBuf::from("/other")], &[], &more, &idents_of(&targets))
                .is_err()
        );
        assert_eq!(catalog.configured_directories()?, [PathBuf::from("/src")]);
        assert_eq!(catalog.configured_files()?, [PathBuf::from("/f")]);
        assert_eq!(catalog.configured_destinations()?, targets);

        catalog.set_definition(&[PathBuf::from("/other")], &[], &more, &idents_of(&more))?;
        assert_eq!(catalog.configured_directories()?, [PathBuf::from("/other")]);
        assert_eq!(catalog.configured_files()?, Vec::<PathBuf>::new());
        assert_eq!(catalog.configured_destinations()?, more);
        Ok(())
    }

    /// At the last generation a catalog allocates, a loss is still recorded,
    /// and takes the seal off at once: what it owes is one above every
    /// generation, which no credit reaches. A higher one is not taken.
    #[test]
    fn a_loss_is_recorded_at_the_last_generation() -> Result<()> {
        let (_dir, catalog, a, b) = catalog_with(&["/mnt/a", "/mnt/b"])?;
        let v1 = scan_storing(&catalog, &[(b"/b/x", "h")], &[("h", a), ("h", b)])?;
        credit(&catalog, a, GENERATION_MAX)?;
        credit(&catalog, b, GENERATION_MAX)?;
        assert_eq!(sealed(&catalog, v1)?, vec![true, true]);

        catalog.record_copy_states(&[(id("h"), a, CopyState::Lost)])?;
        assert_eq!(held(&catalog, v1)?, vec![false, true]);
        assert_eq!(sealed(&catalog, v1)?, vec![false, true]);
        assert_eq!(
            generations(&catalog)?,
            (GENERATION_MAX, 0, GENERATION_MAX + 1)
        );

        // A version made now needs a generation no destination can have.
        let v2 = scan(&catalog, &[(b"/b/x", "h")])?;
        assert_eq!(held(&catalog, v2)?, vec![false, true]);
        assert_eq!(sealed(&catalog, v2)?, vec![false, false]);

        // Nothing goes past the last generation.
        let conn = catalog.pool.get()?;
        assert!(
            conn.execute("UPDATE Generations SET catalog_gen = catalog_gen + 1", [])
                .is_err()
        );
        assert!(
            conn.execute(
                "UPDATE Destinations SET floor_gen = floor_gen + 1 WHERE dest_id = ?1",
                params![b],
            )
            .is_err()
        );

        Ok(())
    }

    /// A lost copy takes the seals of the versions that need it at once; a
    /// key replaced takes every seal everywhere at once, until a catalog with
    /// the new key is published there. A copy written or lost is owed to every
    /// destination.
    #[test]
    fn a_loss_or_a_new_key_takes_seals_off_at_once() -> Result<()> {
        let (_dir, catalog) = catalog()?;
        catalog.save_destinations(
            &["/mnt/a".to_string(), "/mnt/c".to_string()],
            &idents_of(&["/mnt/a".to_string(), "/mnt/c".to_string()]),
        )?;
        let ids: Vec<i64> = catalog.destinations()?.iter().map(|d| d.id).collect();
        let [a, c] = ids.as_slice() else {
            return Err(anyhow!("expected two destinations"));
        };
        let (a, c) = (*a, *c);

        let v1 = scan_storing(&catalog, &[(b"/b/x", "h")], &[("h", a), ("h", c)])?;
        let v2 = scan_storing(
            &catalog,
            &[(b"/b/x", "h"), (b"/b/y", "g")],
            &[("g", a), ("g", c)],
        )?;
        credit(&catalog, a, 2)?;
        credit(&catalog, c, 2)?;
        assert_eq!(sealed(&catalog, v1)?, vec![true, true]);
        assert_eq!(sealed(&catalog, v2)?, vec![true, true]);
        assert_eq!(generations(&catalog)?, (2, 0, 1));

        // The loss of g at a: v2 is no longer sealed there, v1 still is.
        catalog.record_copy_states(&[(id("g"), a, CopyState::Lost)])?;
        assert_eq!(sealed(&catalog, v2)?, vec![false, true]);
        assert_eq!(sealed(&catalog, v1)?, vec![true, true]);
        assert_eq!(generations(&catalog)?, (2, 0, 3));

        // g is held nowhere: sealed again under a new key, which no catalog
        // published so far holds. Every seal goes, v1's included.
        catalog.record_copy_states(&[(id("g"), c, CopyState::Lost)])?;
        catalog.record_sealed_copy(&id("g"), &sealed_key(&[9], &[3; 32]), a)?;
        assert_eq!(generations(&catalog)?, (2, 3, 3));
        catalog.hold_complete_versions(&[a])?;
        assert_eq!(held(&catalog, v2)?, vec![true, false]);
        assert_eq!(sealed(&catalog, v1)?, vec![false, false]);
        assert_eq!(sealed(&catalog, v2)?, vec![false, false]);

        // A catalog with the new key, published at a.
        credit(&catalog, a, 3)?;
        assert_eq!(sealed(&catalog, v1)?, vec![true, false]);
        assert_eq!(sealed(&catalog, v2)?, vec![true, false]);

        Ok(())
    }

    /// The key of a content is not replaced while a copy made under it is on
    /// record anywhere (at a destination that cannot be reached now too), nor
    /// while a write of its blob is intended somewhere; a write found to have
    /// left another object does not keep it. Removing a destination drops its
    /// intents.
    #[test]
    fn a_key_stays_while_a_copy_or_an_intended_write_needs_it() -> Result<()> {
        let (_dir, catalog, a, b) = catalog_with_destinations()?;
        let first = sealed_key(&[1], &[2; 32]);
        let second = sealed_key(&[9], &[3; 32]);
        let key = |catalog: &SqliteCatalog| catalog.wrapped_content_key(&id("h"));

        // The only copy is at b, which this host cannot reach (S3).
        catalog.record_sealed_copy(&id("h"), &first, b)?;
        let recorded = key(&catalog)?;
        let Err(err) = catalog.record_sealed_copy(&id("h"), &second, a) else {
            return Err(anyhow!("replaced a key that a copy needs"));
        };
        assert!(err.to_string().contains("copy made under"), "{err:#}");
        assert_eq!(key(&catalog)?, recorded);
        assert_eq!(generations(&catalog)?.1, 0);

        // The copy is lost, but a write of the blob at b is still intended.
        catalog.record_copy_states(&[(id("h"), b, CopyState::Lost)])?;
        let intend = |state: &str| -> Result<()> {
            catalog.pool.get()?.execute(
                "INSERT INTO WriteIntents (file_id, dest_id, blob_len, blob_hash, state, attempt)
                 SELECT file_id, ?1, blob_len, blob_hash, ?2, 1 FROM Files WHERE hash = ?3
                 ON CONFLICT (file_id, dest_id) DO UPDATE SET state = ?2",
                params![b, state, id("h")],
            )?;
            Ok(())
        };
        intend("intended")?;
        let Err(err) = catalog.record_sealed_copy(&id("h"), &second, a) else {
            return Err(anyhow!("replaced a key that an intended write needs"));
        };
        assert!(err.to_string().contains("may have left it"), "{err:#}");
        assert_eq!(key(&catalog)?, recorded);

        // The object found there is another: it does not need the key.
        intend("conflict")?;
        catalog.record_sealed_copy(&id("h"), &second, a)?;
        assert_ne!(key(&catalog)?, recorded);
        assert_eq!(generations(&catalog)?.1, 1);

        let intents = |catalog: &SqliteCatalog| -> Result<i64> {
            Ok(catalog
                .pool
                .get()?
                .query_row("SELECT COUNT(*) FROM WriteIntents", [], |row| row.get(0))?)
        };
        assert_eq!(intents(&catalog)?, 1);
        catalog.set_destinations(&["/mnt/a".to_string()], &idents_of(&["/mnt/a".to_string()]))?;
        assert_eq!(intents(&catalog)?, 0);

        Ok(())
    }

    /// A destination that a recovered catalog knows only by its floor (the
    /// newest head known to be there) has no credit: the versions it held are
    /// held, and sealed nowhere, until a catalog is confirmed there.
    #[test]
    fn a_floor_without_credit_seals_nothing() -> Result<()> {
        let (_dir, catalog, a, _) = catalog_with_destinations()?;
        let v1 = scan_storing(&catalog, &[(b"/b/x", "h")], &[("h", a)])?;
        {
            let conn = catalog.pool.get()?;
            conn.execute("UPDATE Generations SET catalog_gen = 3", [])?;
            conn.execute(
                "UPDATE Destinations SET floor_gen = 3, floor_head = ?1 WHERE dest_id = ?2",
                params![[7_u8; 32].as_slice(), a],
            )?;
            // A floor is a generation with the digest of its head, or neither.
            assert!(
                conn.execute(
                    "UPDATE Destinations SET floor_gen = 4, floor_head = NULL WHERE dest_id = ?1",
                    params![a],
                )
                .is_err()
            );
        }
        assert_eq!(held(&catalog, v1)?, vec![true, false]);
        assert_eq!(sealed(&catalog, v1)?, vec![false, false]);

        credit(&catalog, a, 3)?;
        assert_eq!(sealed(&catalog, v1)?, vec![true, false]);

        Ok(())
    }

    /// A destination that is removed takes the record of what it holds with it,
    /// and starts empty when it is added again; the others keep theirs.
    #[test]
    fn a_removed_destination_forgets_what_it_held() -> Result<()> {
        let (_dir, catalog, a, b) = catalog_with_destinations()?;
        let v1 = scan_storing(&catalog, &[(b"/b/x", "h1")], &[("h1", a), ("h1", b)])?;
        assert_eq!(held(&catalog, v1)?, vec![true, true]);

        catalog.set_destinations(&["/mnt/a".to_string()], &idents_of(&["/mnt/a".to_string()]))?;
        assert_eq!(holders(&catalog, &id("h1"))?, vec![a]);
        assert_eq!(held(&catalog, v1)?, vec![true]);

        catalog.set_destinations(
            &["/mnt/a".to_string(), "s3://bucket/b".to_string()],
            &idents_of(&["/mnt/a".to_string(), "s3://bucket/b".to_string()]),
        )?;
        assert_eq!(holders(&catalog, &id("h1"))?, vec![a]);
        assert_eq!(held(&catalog, v1)?, vec![true, false]);
        assert_eq!(
            catalog.configured_destinations()?,
            vec!["/mnt/a".to_string(), "s3://bucket/b".to_string()]
        );

        Ok(())
    }

    /// The latest completed version is viewed through the names no version
    /// has ended, and that is the same listing as through the versions that
    /// span it: after changes, deletions, a content that comes back, and a
    /// run that was stopped before it recorded its version.
    #[test]
    fn the_latest_version_is_listed_by_its_active_names() -> Result<()> {
        let (_dir, catalog) = catalog()?;
        let v1 = scan(
            &catalog,
            &[(b"/b/a", "h1"), (b"/b/b", "h2"), (b"/b/c", "h3")],
        )?;
        let v2 = scan(
            &catalog,
            &[(b"/b/a", "h1"), (b"/b/b", "h4"), (b"/b/d/e", "h5")],
        )?;
        let v3 = scan(
            &catalog,
            &[(b"/b/a", "h1"), (b"/b/b", "h2"), (b"/b/c", "h3")],
        )?;
        // A run that stopped: a version that is not complete, nothing recorded.
        let stopped = catalog.create_version()?;
        assert!(stopped > v3);

        let conn = catalog.pool.get()?;
        let both = |version: i64| -> Result<()> {
            let names = names_of(&conn, version)?;
            assert_eq!(matches!(names, NamesOf::Latest), version == v3);
            let spanned = NamesOf::At(version);
            for root in [None, Some(raw(b"/b")), Some(raw(b"/b/d"))] {
                assert_eq!(
                    view_listing(&conn, names, root.as_deref())?,
                    view_listing(&conn, spanned, root.as_deref())?
                );
            }
            Ok(())
        };
        for version in [v1, v2, v3] {
            both(version)?;
        }
        assert_eq!(
            restored(&catalog, v3)?,
            expected(&[(b"/b/a", "h1"), (b"/b/b", "h2"), (b"/b/c", "h3")])
        );
        assert_eq!(
            restored(&catalog, v2)?,
            expected(&[(b"/b/a", "h1"), (b"/b/b", "h4"), (b"/b/d/e", "h5")])
        );
        // The version that was stopped is not the latest: it has no names.
        assert!(matches!(names_of(&conn, stopped)?, NamesOf::At(_)));
        Ok(())
    }

    /// A scan is recorded only as a version that was begun and is not
    /// complete, after the latest complete one; anything else is refused with
    /// nothing changed, and the latest version is listed as it was.
    #[test]
    fn a_scan_is_recorded_only_as_the_newest_open_version() -> Result<()> {
        let (_dir, catalog) = catalog()?;
        let stopped = catalog.create_version()?;
        let v = scan(&catalog, &[(b"/b/old", "h1")])?;
        assert!(v > stopped);
        let record = |version: i64| {
            let scanned = [ScannedFile::of(raw(b"/b/new"), id("h2"))];
            catalog.record_scan(
                &ScanRecord {
                    public_key: public_key(),
                    version,
                    scanned_files: &scanned,
                    others: &[],
                    unread: &[],
                    mounts: &[],
                    let_go: &[],
                    read_again: &[],
                    admitted: None,
                },
                None,
            )
        };
        // Never begun, complete, and begun before the latest complete one.
        for version in [v + 1, v, stopped] {
            let refused = record(version);
            assert!(
                refused
                    .as_ref()
                    .is_err_and(|err| err.to_string().contains("cannot be recorded")),
                "{version}: {refused:?}"
            );
            assert_eq!(restored(&catalog, v)?, expected(&[(b"/b/old", "h1")]));
            let listed: Vec<PathBuf> = catalog
                .view_entries(v, None)?
                .into_iter()
                .map(|entry| entry.path)
                .collect();
            assert_eq!(listed, vec![raw(b"/b/old")]);
        }
        Ok(())
    }

    /// `view` of the latest version reads through the index of the names no
    /// version has ended, and of an older one does not: without the index,
    /// the one cannot be listed and the other can.
    #[test]
    fn view_reads_the_latest_version_through_its_index() -> Result<()> {
        let (_dir, catalog) = catalog()?;
        let older = scan(&catalog, &[(b"/b/a", "h1")])?;
        let latest = scan(&catalog, &[(b"/b/a", "h2")])?;
        catalog
            .pool
            .get()?
            .execute_batch("DROP INDEX idx_entries_one_active")?;
        assert_eq!(catalog.view_entries(older, None)?.len(), 1);
        let refused = catalog.view_entries(latest, None);
        assert!(
            refused
                .as_ref()
                .is_err_and(|err| format!("{err:#}").contains("no such index")),
            "{refused:?}"
        );
        Ok(())
    }

    /// The latest version is viewed through the index of the names no version
    /// has ended, not through the history of every name.
    #[test]
    fn the_latest_version_is_read_through_the_active_index() -> Result<()> {
        let (_dir, catalog) = catalog()?;
        scan(&catalog, &[(b"/b/a", "h1")])?;
        let conn = catalog.pool.get()?;
        let plan = |sql: &str| -> Result<String> {
            let mut stmt = conn.prepare(&format!("EXPLAIN QUERY PLAN {sql}"))?;
            let unbound = vec![None::<i64>; stmt.parameter_count()];
            let details = stmt
                .query_map(rusqlite::params_from_iter(unbound), |row| {
                    row.get::<_, String>(3)
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            Ok(details.join("\n"))
        };
        for sql in [
            view_sql(NamesOf::Latest, false),
            view_sql(NamesOf::Latest, true),
        ] {
            let plan = plan(&sql)?;
            assert!(plan.contains("idx_entries_one_active"), "{plan}");
        }
        Ok(())
    }

    /// How long listing the latest version takes for `view` through its
    /// active names and through the versions that span it, and for `restore`,
    /// on a long history: run with
    /// `cargo test --release -- --ignored --nocapture listing_a_long_history`.
    #[test]
    #[ignore = "a measurement, not a check"]
    fn listing_a_long_history() -> Result<()> {
        use std::time::Instant;

        const FILES: i64 = 200_000;
        const VERSIONS: i64 = 500;
        const CHANGED: i64 = FILES / 100;

        let (_dir, catalog) = catalog()?;
        let mut conn = catalog.pool.get()?;
        let tx = conn.transaction()?;
        {
            let mut version = tx.prepare(
                "INSERT INTO Versions (version_id, completed_at, needs_gen) VALUES (?1, 1, 1)",
            )?;
            let mut path = tx.prepare("INSERT INTO Paths (path_id, path) VALUES (?1, ?2)")?;
            let mut file = tx.prepare(
                "INSERT INTO Files (file_id, hash, encrypted_key, ephemeral_public_key)
                 VALUES (?1, ?2, x'00', x'00')",
            )?;
            let mut name = tx.prepare(
                "INSERT INTO Entries (path_id, name, kind, file_id, first_version,
                                      mode, uid, gid, mtime_sec, mtime_nsec, torn)
                 VALUES (?1, ?2, 'file', ?3, ?4, 0, 0, 0, 0, 0, 0)",
            )?;
            let mut end = tx.prepare(
                "UPDATE Entries SET last_version = ?3
                 WHERE path_id = ?1 AND name = ?2 AND last_version IS NULL",
            )?;
            for directory in 0..1000_i64 {
                path.execute(params![
                    directory,
                    format!("/data/{directory:04}").into_bytes()
                ])?;
            }
            let mut contents = 0_i64;
            let mut put = |slot: i64, first: i64| -> Result<()> {
                contents += 1;
                file.execute(params![contents, id(&format!("h{contents}"))])?;
                let leaf = format!("f{slot}").into_bytes();
                if first > 1 {
                    end.execute(params![slot % 1000, leaf, first - 1])?;
                }
                name.execute(params![slot % 1000, leaf, contents, first])?;
                Ok(())
            };
            version.execute(params![1])?;
            for slot in 0..FILES {
                put(slot, 1)?;
            }
            for v in 2..=VERSIONS {
                version.execute(params![v])?;
                for k in 0..CHANGED {
                    put((v * 7919 + k * 104_729) % FILES, v)?;
                }
            }
        }
        tx.commit()?;
        let rows: i64 = conn.query_row("SELECT COUNT(*) FROM Entries", [], |row| row.get(0))?;

        // Each listing takes its connection when it runs and gives it back,
        // as `view` does: with a pool of one, nothing waits for another.
        drop(conn);
        let time = |list: &dyn Fn() -> Result<usize>| -> Result<std::time::Duration> {
            let started = Instant::now();
            assert_eq!(list()?, usize::try_from(FILES)?);
            Ok(started.elapsed())
        };
        println!("{rows} names on record, {FILES} in the latest of {VERSIONS} versions");
        // The whole of what `view` does for the latest version, against the
        // query over the versions that span it, in turns, each first in turn.
        let (mut active, mut spanned) = (Vec::new(), Vec::new());
        for round in 0..6 {
            let new = || Ok(catalog.view_entries(VERSIONS, None)?.len());
            let old = || {
                let conn = catalog.pool.get()?;
                let tx = conn.unchecked_transaction()?;
                let listed = view_listing(&tx, NamesOf::At(VERSIONS), None)?.len();
                tx.finish()?;
                Ok(listed)
            };
            if round % 2 == 0 {
                active.push(time(&new)?);
                spanned.push(time(&old)?);
            } else {
                spanned.push(time(&old)?);
                active.push(time(&new)?);
            }
        }
        active.sort();
        spanned.sort();
        println!("view, through the active names: {active:?}");
        println!("view, through the spanned versions: {spanned:?}");
        let restore: Vec<_> = (0..3)
            .map(|_| time(&|| Ok(catalog.restore_entries(VERSIONS)?.len())))
            .collect::<Result<_>>()?;
        println!("restore: {restore:?}");
        let root = raw(b"/data/0042");
        let started = Instant::now();
        let below = catalog.view_entries(VERSIONS, Some(&root))?.len();
        println!(
            "view of a directory: {below} entries in {:?}",
            started.elapsed()
        );
        Ok(())
    }

    /// What a version restores, as path bytes and content id, sorted.
    pub(super) fn restored(
        catalog: &SqliteCatalog,
        version: i64,
    ) -> Result<Vec<(Vec<u8>, ContentId)>> {
        let mut entries: Vec<(Vec<u8>, ContentId)> = catalog
            .restore_entries(version)?
            .into_iter()
            .map(|entry| (path_bytes(&entry.path).to_vec(), entry.hash))
            .collect();
        entries.sort();
        Ok(entries)
    }

    fn expected(files: &[(&[u8], &str)]) -> Vec<(Vec<u8>, ContentId)> {
        let mut entries: Vec<(Vec<u8>, ContentId)> = files
            .iter()
            .map(|(path, label)| (path.to_vec(), id(label)))
            .collect();
        entries.sort();
        entries
    }

    fn user_version(db_path: &Path) -> Result<i64> {
        let conn = Connection::open(db_path)?;
        Ok(conn.query_row("PRAGMA user_version", [], |row| row.get(0))?)
    }

    /// Names that a lossy conversion would merge: two that differ only in an
    /// invalid byte, the text both would have become, the text their display
    /// looks like, and a file below a directory with an invalid name.
    const LOOKALIKES: [(&[u8], &str); 6] = [
        (b"/b/a\xFE", "h-fe"),
        (b"/b/a\xFF", "h-ff"),
        (b"/b/a\xEF\xBF\xBD", "h-replacement-character"),
        (b"/b/a\\xFF", "h-literal-backslash"),
        (b"/b/d\xFF/in.txt", "h-in-invalid-directory"),
        (b"/b/caf\xC3\xA9.txt", "h-valid-utf8"),
    ];

    #[test]
    fn names_round_trip_byte_for_byte_and_do_not_collide() -> Result<()> {
        let (_dir, catalog) = catalog()?;

        let version = scan(&catalog, &LOOKALIKES)?;

        assert_eq!(restored(&catalog, version)?, expected(&LOOKALIKES));
        assert_eq!(catalog.count_active_file_names()?, 6);
        // The same holds when they all have the same content.
        let same: Vec<(&[u8], &str)> = LOOKALIKES.iter().map(|(path, _)| (*path, "h")).collect();
        let version = scan(&catalog, &same)?;
        assert_eq!(restored(&catalog, version)?, expected(&same));
        assert_eq!(catalog.count_active_file_names()?, 6);

        // Each id resolves to its own name, and the listing has them all.
        let listed = catalog.view_entries(version, None)?;
        assert_eq!(listed.len(), 6);
        for entry in &listed {
            assert_eq!(
                catalog.file_path_at_version(entry.id, version)?.as_ref(),
                Some(&entry.path)
            );
        }

        // Everything is stored as bytes, valid UTF-8 or not.
        let conn = Connection::open(catalog.db_path())?;
        let not_blobs: i64 = conn.query_row(
            "SELECT (SELECT COUNT(*) FROM Paths WHERE typeof(path) <> 'blob')
                  + (SELECT COUNT(*) FROM Entries WHERE typeof(name) <> 'blob')",
            [],
            |row| row.get(0),
        )?;
        assert_eq!(not_blobs, 0);

        Ok(())
    }

    #[test]
    fn names_that_differ_only_in_invalid_bytes_have_separate_histories() -> Result<()> {
        let (_dir, catalog) = catalog()?;
        let (fe, ff, kept): (&[u8], &[u8], &[u8]) = (b"/b/a\xFE", b"/b/a\xFF", b"/b/kept");

        let first = scan(&catalog, &[(fe, "h1"), (ff, "h2"), (kept, "h3")])?;
        let unchanged = scan(&catalog, &[(fe, "h1"), (ff, "h2"), (kept, "h3")])?;
        // One is modified and the other deleted, then the first goes back.
        let changed = scan(&catalog, &[(fe, "h4"), (kept, "h3")])?;
        let reverted = scan(&catalog, &[(fe, "h1"), (kept, "h3")])?;

        let both = expected(&[(fe, "h1"), (ff, "h2"), (kept, "h3")]);
        assert_eq!(restored(&catalog, first)?, both);
        assert_eq!(restored(&catalog, unchanged)?, both);
        assert_eq!(
            restored(&catalog, changed)?,
            expected(&[(fe, "h4"), (kept, "h3")])
        );
        assert_eq!(
            restored(&catalog, reverted)?,
            expected(&[(fe, "h1"), (kept, "h3")])
        );
        // fe: h1, h4, h1 again; ff: one closed interval; kept: one open interval.
        assert_eq!(catalog.count_rows("Entries")?, 5);
        assert_eq!(catalog.count_active_file_names()?, 2);
        assert_eq!(catalog.count_unique_hashes()?, 4);

        Ok(())
    }

    #[test]
    fn subtree_is_selected_by_bytes() -> Result<()> {
        let (_dir, catalog) = catalog()?;
        let files: [(&[u8], &str); 7] = [
            (b"/r/f", "h1"),
            (b"/r/sub/g", "h2"),
            (b"/r/d\xFF/in", "h3"),
            (b"/r/d\xFF/deep/er", "h4"),
            // Siblings whose names start like the directory's.
            (b"/rx/f", "h5"),
            (b"/r0/f", "h6"),
            (b"/r\xFF/f", "h7"),
        ];
        let version = scan(&catalog, &files)?;

        let under = |root: &[u8]| -> Result<Vec<Vec<u8>>> {
            let mut paths: Vec<Vec<u8>> = catalog
                .view_entries(version, Some(&raw(root)))?
                .into_iter()
                .map(|entry| path_bytes(&entry.path).to_vec())
                .collect();
            paths.sort();
            Ok(paths)
        };
        let paths = |items: &[&[u8]]| -> Vec<Vec<u8>> {
            let mut paths: Vec<Vec<u8>> = items.iter().map(|path| path.to_vec()).collect();
            paths.sort();
            paths
        };

        let in_r = paths(&[b"/r/f", b"/r/sub/g", b"/r/d\xFF/in", b"/r/d\xFF/deep/er"]);
        assert_eq!(under(b"/r")?, in_r);
        assert_eq!(under(b"/r/")?, in_r);
        assert_eq!(
            under(b"/r/d\xFF")?,
            paths(&[b"/r/d\xFF/in", b"/r/d\xFF/deep/er"])
        );
        assert_eq!(under(b"/r\xFF")?, paths(&[b"/r\xFF/f"]));
        assert_eq!(under(b"/r/sub")?, paths(&[b"/r/sub/g"]));
        assert_eq!(under(b"/r/su")?, Vec::<Vec<u8>>::new());
        assert_eq!(under(b"/")?.len(), 7);

        Ok(())
    }

    #[test]
    fn configured_sources_are_kept_byte_for_byte() -> Result<()> {
        let (_dir, catalog) = catalog()?;
        let directories = [raw(b"/data/d\xFF"), raw(b"/data/plain")];
        let files = [
            raw(b"/etc/caf\xE9.conf"),
            // Below a configured directory: covered by it, not stored.
            raw(b"/data/d\xFF/inside"),
        ];

        catalog.save_directories(&directories)?;
        catalog.save_files(&files)?;
        assert_eq!(catalog.configured_directories()?, directories);
        assert_eq!(catalog.configured_files()?, [raw(b"/etc/caf\xE9.conf")]);

        catalog.set_directories(&[raw(b"/other\xFE")])?;
        catalog.set_files(&[raw(b"/f\xFE"), raw(b"/f\xFF")])?;
        assert_eq!(catalog.configured_directories()?, [raw(b"/other\xFE")]);
        assert_eq!(
            catalog.configured_files()?,
            [raw(b"/f\xFE"), raw(b"/f\xFF")]
        );

        Ok(())
    }

    #[test]
    fn text_is_refused_where_a_path_or_name_belongs() -> Result<()> {
        let (_dir, catalog) = catalog()?;
        scan(&catalog, &[(b"/b/a", "h")])?;
        let conn = Connection::open(catalog.db_path())?;

        for statement in [
            "INSERT INTO Paths (path) VALUES ('/text')",
            "UPDATE Paths SET path = '/text'",
            "INSERT INTO Entries (path_id, name, kind, file_id, first_version,
                                  mode, uid, gid, mtime_sec, mtime_nsec, torn)
             VALUES (1, 'text', 'file', 1, 9, 0, 0, 0, 0, 0, 0)",
            "UPDATE Entries SET name = 'text'",
            "INSERT INTO config_directories (path) VALUES ('/text')",
            "INSERT INTO config_files (path) VALUES ('/text')",
        ] {
            let error = conn
                .execute_batch(statement)
                .err()
                .ok_or_else(|| anyhow!("accepted: {statement}"))?;
            assert!(
                error
                    .to_string()
                    .contains("cannot store TEXT value in BLOB column"),
                "{statement}: {error}"
            );
        }

        Ok(())
    }

    /// An entry goes on while its file keeps its content and its attributes;
    /// a change of either starts a new one, which the stat cache follows. The
    /// cache is written only when what was seen changed, and gives a content
    /// only for a file seen as it is now, not racy, not torn.
    #[test]
    fn entries_and_the_stat_cache_follow_what_is_seen() -> Result<()> {
        let (_dir, catalog) = catalog()?;
        let seen = |mode: u32, size: u64, racy: bool, torn: bool| -> ScannedFile {
            let mut file = ScannedFile::of(raw(b"/b/a"), id("h"));
            file.observed.attributes.mode = mode;
            file.observed.signature = Signature {
                size,
                mtime_ns: 10,
                ctime_ns: 20,
                ino: u64::MAX,
                dev: 7,
                nlink: 1,
            };
            file.racy = racy;
            file.torn = torn;
            file
        };
        let record = |file: ScannedFile| -> Result<i64> {
            let version = catalog.create_version()?;
            catalog.record_scan(
                &ScanRecord {
                    public_key: public_key(),
                    version,
                    scanned_files: &[file],
                    others: &[],
                    unread: &[],
                    mounts: &[],
                    let_go: &[],
                    read_again: &[],
                    admitted: None,
                },
                None,
            )?;
            Ok(version)
        };
        let signature = |size| Signature {
            size,
            mtime_ns: 10,
            ctime_ns: 20,
            ino: u64::MAX,
            dev: 7,
            nlink: 2,
        };
        let path = raw(b"/b/a");

        record(seen(0o644, 5, false, false))?;
        assert_eq!(catalog.count_rows("Entries")?, 1);
        // Seen again as it was: another link count is the same file; another
        // device is not (another volume at the same place).
        assert_eq!(
            catalog.unchanged_content(&path, &signature(5))?,
            Some(id("h"))
        );
        assert_eq!(
            catalog.unchanged_content(
                &path,
                &Signature {
                    dev: 8,
                    ..signature(5)
                }
            )?,
            None
        );
        assert_eq!(catalog.unchanged_content(&path, &signature(6))?, None);
        assert_eq!(
            catalog.unchanged_content(&raw(b"/b/other"), &signature(5))?,
            None
        );

        // The same file seen again changes no row of the cache.
        let cached = |catalog: &SqliteCatalog| -> Result<Vec<(i64, i64)>> {
            Ok(catalog
                .pool
                .get()?
                .prepare("SELECT entry_id, size FROM StatCache")?
                .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?
                .collect::<rusqlite::Result<_>>()?)
        };
        let before = cached(&catalog)?;
        record(seen(0o644, 5, false, false))?;
        assert_eq!(cached(&catalog)?, before);

        // Another mode is a new entry, with its own cache row.
        record(seen(0o600, 5, false, false))?;
        assert_eq!(catalog.count_rows("Entries")?, 2);
        let rows = cached(&catalog)?;
        assert_eq!(rows.len(), 1);
        assert_ne!(rows, before);

        // Racy or torn: the file is read again, whatever it looks like.
        record(seen(0o600, 5, true, false))?;
        assert_eq!(catalog.unchanged_content(&path, &signature(5))?, None);
        record(seen(0o600, 5, false, true))?;
        assert_eq!(catalog.unchanged_content(&path, &signature(5))?, None);
        record(seen(0o600, 5, false, false))?;
        assert_eq!(
            catalog.unchanged_content(&path, &signature(5))?,
            Some(id("h"))
        );

        Ok(())
    }

    /// A root covers its own path, and what is below it only as a subtree,
    /// component by component.
    #[test]
    fn an_unread_root_covers_its_path_and_below_it_its_subtree() {
        let root = |path: &str, subtree| UnreadRoot {
            path: PathBuf::from(path),
            subtree,
            reason: String::new(),
        };
        let covers = |root: &UnreadRoot, path: &str| root.covers(Path::new(path));
        assert!(covers(&root("/a/b", false), "/a/b"));
        assert!(!covers(&root("/a/b", false), "/a/b/c"));
        assert!(covers(&root("/a/b", true), "/a/b/c/d"));
        assert!(!covers(&root("/a/b", true), "/a/bc"));
        assert!(!covers(&root("/a/b", true), "/a"));
        assert!(covers(&root("/", true), "/x"));
    }

    /// What is carried: what a root covers, unless a path above it was
    /// found to be something other than a directory.
    #[test]
    fn nothing_is_carried_below_what_is_no_directory_now() {
        let unread = [
            UnreadRoot {
                path: PathBuf::from("/src"),
                subtree: true,
                reason: String::new(),
            },
            UnreadRoot {
                path: PathBuf::from("/other/file"),
                subtree: false,
                reason: String::new(),
            },
        ];
        let files = [ScannedFile::of(PathBuf::from("/src/now-a-file"), id("h"))];
        let others = [ScannedEntry {
            path: PathBuf::from("/src/still-a-directory"),
            special: Special::Directory,
            attributes: Attributes::default(),
        }];
        let carried = Carried::new(&unread, &files, &others);
        assert!(carried.carries(Path::new("/src/a/b")));
        assert!(carried.carries(Path::new("/src/still-a-directory/c")));
        assert!(!carried.carries(Path::new("/src/now-a-file/c")));
        assert!(carried.carries(Path::new("/other/file")));
        assert!(!carried.carries(Path::new("/other/file2")));
        assert!(!carried.carries(Path::new("/elsewhere")));
    }

    /// A source root is keyed by its own path and the empty name, `/`
    /// included; anything else by the directory it is in and its name.
    #[test]
    fn a_source_root_is_keyed_by_its_own_path() {
        let roots: HashSet<PathBuf> = [raw(b"/"), raw(b"/a/x"), raw(b"/a/y")]
            .into_iter()
            .collect();
        for (path, directory, name) in [
            ("/", "/", ""),
            ("/a/x", "/a/x", ""),
            ("/a/y", "/a/y", ""),
            ("/a/x/f", "/a/x", "f"),
            ("/a", "/", "a"),
        ] {
            assert_eq!(
                entry_key(Path::new(path), &roots),
                Some((directory.as_bytes(), name.as_bytes())),
                "{path}"
            );
        }
        // Not a source: `/` has nothing to be keyed by.
        assert_eq!(entry_key(Path::new("/"), &HashSet::new()), None);
    }

    /// An entry that is not a regular file as a scan finds it, with `mode`
    /// and a fixed time.
    fn other(path: &[u8], special: Special, mode: u32) -> ScannedEntry {
        ScannedEntry {
            path: raw(path),
            special,
            attributes: Attributes {
                mode,
                uid: 1,
                gid: 2,
                mtime_sec: 1_700_000_000,
                mtime_nsec: 5,
            },
        }
    }

    /// A directory as a scan finds it, with `mode` and a fixed time.
    fn directory(path: &[u8], mode: u32) -> ScannedEntry {
        other(path, Special::Directory, mode)
    }

    /// A directory entry on record: the stored directory, the name, the mode,
    /// and whether no version has ended it.
    type DirectoryRow = (Vec<u8>, Vec<u8>, u32, bool);

    /// The directory entries on record, active or not.
    fn directory_rows(catalog: &SqliteCatalog) -> Result<Vec<DirectoryRow>> {
        let conn = catalog.pool.get()?;
        let rows = conn
            .prepare(
                "SELECT Paths.path, Entries.name, Entries.mode, Entries.last_version IS NULL
                 FROM Entries JOIN Paths ON Paths.path_id = Entries.path_id
                 WHERE Entries.kind = 'dir'
                 ORDER BY Paths.path, Entries.name, Entries.first_version",
            )?
            .query_map([], |row| {
                Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
            })?
            .collect::<rusqlite::Result<_>>()?;
        Ok(rows)
    }

    /// Record a scan of `others` and `files` as a new version, with what it
    /// could not read.
    fn scan_entries(
        catalog: &SqliteCatalog,
        others: &[ScannedEntry],
        files: &[(&[u8], &str)],
        unread: &[UnreadRoot],
    ) -> Result<i64> {
        let version = catalog.create_version()?;
        let scanned: Vec<ScannedFile> = files
            .iter()
            .map(|(path, label)| ScannedFile::of(raw(path), id(label)))
            .collect();
        catalog.record_scan(
            &ScanRecord {
                public_key: public_key(),
                version,
                scanned_files: &scanned,
                others,
                unread,
                mounts: &[],
                let_go: &[],
                read_again: &[],
                admitted: None,
            },
            None,
        )?;
        Ok(version)
    }

    /// The directories of `version` with their modes, by path.
    fn directories_of(catalog: &SqliteCatalog, version: i64) -> Result<Vec<(PathBuf, u32)>> {
        Ok(catalog
            .other_entries(version)?
            .into_iter()
            .map(|entry| (entry.path, entry.attributes.mode))
            .collect())
    }

    /// Two sources in one directory have an entry each, keyed by its own path
    /// and the empty name, with its attributes: each goes on or ends on its
    /// own, one that was not read is carried, one no longer a source ends,
    /// and a listing by path has them at their paths.
    #[test]
    fn sibling_sources_have_entries_of_their_own() -> Result<()> {
        let (_dir, catalog) = catalog()?;
        catalog.set_directories(&[raw(b"/a/x"), raw(b"/a/y")])?;
        let v1 = scan_entries(
            &catalog,
            &[directory(b"/a/x", 0o750), directory(b"/a/y", 0o700)],
            &[(b"/a/x/f", "h1")],
            &[],
        )?;
        assert_eq!(
            directory_rows(&catalog)?,
            vec![
                (b"/a/x".to_vec(), Vec::new(), 0o750, true),
                (b"/a/y".to_vec(), Vec::new(), 0o700, true),
            ]
        );
        let recorded = catalog.other_entries(v1)?;
        assert_eq!(
            recorded,
            vec![directory(b"/a/x", 0o750), directory(b"/a/y", 0o700)]
        );
        let listed: Vec<PathBuf> = catalog
            .view_entries(v1, Some(Path::new("/a/x")))?
            .into_iter()
            .map(|entry| entry.path)
            .collect();
        assert_eq!(listed, vec![raw(b"/a/x/f")]);

        // Nothing changed: no entry starts.
        let rows = catalog.count_rows("Entries")?;
        scan_entries(
            &catalog,
            &[directory(b"/a/x", 0o750), directory(b"/a/y", 0o700)],
            &[(b"/a/x/f", "h1")],
            &[],
        )?;
        assert_eq!(catalog.count_rows("Entries")?, rows);

        // One changes its mode, the other is not read: the one starts an
        // entry, the other is carried with what is below it.
        let unread = [UnreadRoot {
            path: raw(b"/a/y"),
            subtree: true,
            reason: "not read".to_string(),
        }];
        let v3 = scan_entries(
            &catalog,
            &[directory(b"/a/x", 0o755)],
            &[(b"/a/x/f", "h1")],
            &unread,
        )?;
        assert_eq!(
            directories_of(&catalog, v3)?,
            vec![(raw(b"/a/x"), 0o755), (raw(b"/a/y"), 0o700)]
        );
        assert_eq!(
            directories_of(&catalog, v1)?,
            vec![(raw(b"/a/x"), 0o750), (raw(b"/a/y"), 0o700)]
        );

        // No longer a source, and not seen: its entry ends.
        catalog.set_directories(&[raw(b"/a/x")])?;
        let v4 = scan_entries(
            &catalog,
            &[directory(b"/a/x", 0o755)],
            &[(b"/a/x/f", "h1")],
            &[],
        )?;
        assert_eq!(directories_of(&catalog, v4)?, vec![(raw(b"/a/x"), 0o755)]);
        assert_eq!(
            directory_rows(&catalog)?,
            vec![
                (b"/a/x".to_vec(), Vec::new(), 0o750, false),
                (b"/a/x".to_vec(), Vec::new(), 0o755, true),
                (b"/a/y".to_vec(), Vec::new(), 0o700, false),
            ]
        );
        Ok(())
    }

    /// `/` as a source is recorded under its own path and the empty name, and
    /// a scan that could not read it carries it with everything below it.
    #[test]
    fn the_root_of_the_system_as_a_source_has_an_entry() -> Result<()> {
        let (_dir, catalog) = catalog()?;
        catalog.set_directories(&[raw(b"/")])?;
        let v1 = scan_entries(
            &catalog,
            &[directory(b"/", 0o755), directory(b"/etc", 0o750)],
            &[(b"/etc/f", "h1")],
            &[],
        )?;
        assert_eq!(
            directory_rows(&catalog)?,
            vec![
                (b"/".to_vec(), Vec::new(), 0o755, true),
                (b"/".to_vec(), b"etc".to_vec(), 0o750, true),
            ]
        );
        let everything = [UnreadRoot {
            path: raw(b"/"),
            subtree: true,
            reason: "not read".to_string(),
        }];
        let v2 = scan_entries(&catalog, &[], &[], &everything)?;
        for version in [v1, v2] {
            assert_eq!(
                directories_of(&catalog, version)?,
                vec![(raw(b"/"), 0o755), (raw(b"/etc"), 0o750)]
            );
            assert_eq!(restored(&catalog, version)?, expected(&[(b"/etc/f", "h1")]));
        }
        Ok(())
    }

    /// Every entry with what is cached of it, as text: what a scan that found
    /// nothing changed leaves exactly as it is.
    fn entries_and_cache(catalog: &SqliteCatalog) -> Result<Vec<String>> {
        use std::fmt::Write as _;
        let conn = catalog.pool.get()?;
        let mut stmt = conn.prepare(
            "SELECT Paths.path, Entries.name, Entries.entry_id, Entries.first_version,
                    Entries.last_version, Entries.kind, Entries.file_id, Entries.target,
                    Entries.rdev_major, Entries.link_group, Entries.torn, StatCache.size,
                    StatCache.mtime_ns, StatCache.racy, StatCache.weak
             FROM Entries JOIN Paths ON Paths.path_id = Entries.path_id
             LEFT JOIN StatCache ON StatCache.entry_id = Entries.entry_id
             ORDER BY Paths.path, Entries.name, Entries.first_version",
        )?;
        let width = stmt.column_count();
        let mut found = stmt.query([])?;
        let mut all = Vec::new();
        while let Some(row) = found.next()? {
            let mut line = String::new();
            for column in 0..width {
                write!(line, " {:?}", row.get_ref(column)?)?;
            }
            all.push(line);
        }
        Ok(all)
    }

    /// A directory with an entry of every kind and a file: what is the same is
    /// left as it is, and only what changed starts an entry.
    #[test]
    fn a_directory_of_every_kind_diffs_what_changed() -> Result<()> {
        let (_dir, catalog) = catalog()?;
        let kinds = |target: &[u8]| -> Vec<ScannedEntry> {
            vec![
                other(
                    b"/b/block",
                    Special::BlockDevice { major: 8, minor: 1 },
                    0o660,
                ),
                other(
                    b"/b/char",
                    Special::CharDevice { major: 1, minor: 3 },
                    0o666,
                ),
                directory(b"/b/dir", 0o750),
                other(b"/b/fifo", Special::Fifo, 0o644),
                other(b"/b/link", Special::Symlink(raw(target)), 0o777),
                other(b"/b/socket", Special::Socket, 0o600),
            ]
        };
        let v1 = scan_entries(&catalog, &kinds(b"target"), &[(b"/b/f", "h1")], &[])?;
        assert_eq!(catalog.other_entries(v1)?, kinds(b"target"));
        let before = entries_and_cache(&catalog)?;
        let entries = catalog.count_rows("Entries")?;

        // Nothing changed: the entries are the very same rows.
        let v2 = scan_entries(&catalog, &kinds(b"target"), &[(b"/b/f", "h1")], &[])?;
        assert_eq!(entries_and_cache(&catalog)?, before);
        assert_eq!(catalog.other_entries(v2)?, kinds(b"target"));

        // The link points elsewhere and the file has other content: those two
        // names start entries, and the five others are left as they were.
        let v3 = scan_entries(&catalog, &kinds(b"other"), &[(b"/b/f", "h2")], &[])?;
        assert_eq!(catalog.other_entries(v3)?, kinds(b"other"));
        assert_eq!(restored(&catalog, v3)?, expected(&[(b"/b/f", "h2")]));
        assert_eq!(catalog.count_rows("Entries")?, entries + 2);
        Ok(())
    }

    /// A name that is another kind than it was takes its entry with it: what
    /// it was ends (with the cache of the file it may have been) and what it is
    /// now starts, while each version keeps what it had.
    #[test]
    fn a_name_that_changed_kind_takes_its_entry_with_it() -> Result<()> {
        let (_dir, catalog) = catalog()?;
        let v1 = scan_entries(&catalog, &[], &[(b"/b/f", "h1")], &[])?;
        assert_eq!(restored(&catalog, v1)?, expected(&[(b"/b/f", "h1")]));
        assert_eq!(catalog.count_rows("StatCache")?, 1);

        // A link where the file was: its entry ends, and its cache with it.
        let link = other(b"/b/f", Special::Symlink(raw(b"target")), 0o777);
        let v2 = scan_entries(&catalog, std::slice::from_ref(&link), &[], &[])?;
        assert_eq!(catalog.other_entries(v2)?, vec![link.clone()]);
        assert_eq!(restored(&catalog, v2)?, expected(&[]));
        assert_eq!(catalog.count_rows("StatCache")?, 0);
        assert_eq!(catalog.count_rows("Entries")?, 2);

        // And a file where the link was.
        let v3 = scan_entries(&catalog, &[], &[(b"/b/f", "h2")], &[])?;
        assert_eq!(catalog.other_entries(v3)?, Vec::new());
        assert_eq!(restored(&catalog, v3)?, expected(&[(b"/b/f", "h2")]));
        assert_eq!(catalog.count_rows("StatCache")?, 1);
        assert_eq!(catalog.count_rows("Entries")?, 3);

        assert_eq!(catalog.other_entries(v1)?, Vec::new());
        assert_eq!(restored(&catalog, v1)?, expected(&[(b"/b/f", "h1")]));
        Ok(())
    }

    /// What is under a directory the scan could not list is carried as it was,
    /// while what another directory lost is confirmed absent and takes its
    /// cache rows with it.
    #[test]
    fn a_directory_that_could_not_be_read_carries_what_was_in_it() -> Result<()> {
        let (_dir, catalog) = catalog()?;
        let v1 = scan_entries(
            &catalog,
            &[],
            &[
                (b"/a/f", "h1"),
                (b"/a/g", "h2"),
                (b"/b/f", "h3"),
                (b"/b/g", "h4"),
            ],
            &[],
        )?;
        let unread = [UnreadRoot {
            path: raw(b"/a"),
            subtree: true,
            reason: "it could not be listed".to_string(),
        }];
        let v2 = scan_entries(&catalog, &[], &[(b"/b/f", "h3")], &unread)?;
        // /a is carried with everything under it, and /b/g is gone.
        assert_eq!(
            restored(&catalog, v2)?,
            expected(&[(b"/a/f", "h1"), (b"/a/g", "h2"), (b"/b/f", "h3")])
        );
        assert_eq!(catalog.count_rows("StatCache")?, 3);
        assert_eq!(
            restored(&catalog, v1)?,
            expected(&[
                (b"/a/f", "h1"),
                (b"/a/g", "h2"),
                (b"/b/f", "h3"),
                (b"/b/g", "h4"),
            ])
        );
        Ok(())
    }

    /// A source root's own entry is keyed by its own path and the empty name:
    /// it goes on while the root is one. A directory that stops being a source
    /// takes its entry at its own path with it, even where what is below it is
    /// carried: the scan saw it under the key it has now.
    #[test]
    fn a_source_root_has_an_entry_of_its_own() -> Result<()> {
        let (_dir, catalog) = catalog()?;
        catalog.set_directories(&[raw(b"/a/b")])?;
        let v1 = scan_entries(
            &catalog,
            &[directory(b"/a/b", 0o750)],
            &[(b"/a/b/f", "h1")],
            &[],
        )?;
        assert_eq!(
            directory_rows(&catalog)?,
            vec![(b"/a/b".to_vec(), Vec::new(), 0o750, true)]
        );

        // The source is /a now: /a/b is a name of it, and the entry keyed by
        // its own path ends although what is below it is carried.
        catalog.set_directories(&[raw(b"/a")])?;
        let unread = [UnreadRoot {
            path: raw(b"/a/b"),
            subtree: true,
            reason: "it could not be listed".to_string(),
        }];
        let v2 = scan_entries(
            &catalog,
            &[directory(b"/a", 0o755), directory(b"/a/b", 0o750)],
            &[],
            &unread,
        )?;
        assert_eq!(
            directory_rows(&catalog)?,
            vec![
                (b"/a".to_vec(), Vec::new(), 0o755, true),
                (b"/a".to_vec(), b"b".to_vec(), 0o750, true),
                (b"/a/b".to_vec(), Vec::new(), 0o750, false),
            ]
        );
        for version in [v1, v2] {
            assert_eq!(restored(&catalog, version)?, expected(&[(b"/a/b/f", "h1")]));
        }
        Ok(())
    }

    /// A file left out of a version is read by the next scan whatever it
    /// finds; one that is gone takes its cache row with its entry.
    #[test]
    fn the_stat_cache_forgets_what_a_version_does_not_vouch_for() -> Result<()> {
        let (_dir, catalog) = catalog()?;
        let path = raw(b"/b/a");
        let signature = Signature {
            size: 5,
            mtime_ns: 10,
            ctime_ns: 20,
            ino: 3,
            dev: 1,
            nlink: 1,
        };
        let mut file = ScannedFile::of(path.clone(), id("h"));
        file.observed.signature = signature;
        file.racy = false;
        let record = |files: &[ScannedFile], close: bool, read_again: &[PathBuf]| {
            let everything = [UnreadRoot {
                path: PathBuf::from("/"),
                subtree: true,
                reason: "not read".to_string(),
            }];
            let unread: &[UnreadRoot] = if close { &[] } else { &everything };
            let version = catalog.create_version()?;
            catalog.record_scan(
                &ScanRecord {
                    public_key: public_key(),
                    version,
                    scanned_files: files,
                    others: &[],
                    unread,
                    mounts: &[],
                    let_go: &[],
                    read_again,
                    admitted: None,
                },
                None,
            )
        };
        let cached = || -> Result<i64> { catalog.count_rows("StatCache") };

        record(std::slice::from_ref(&file), true, &[])?;
        assert_eq!(catalog.unchanged_content(&path, &signature)?, Some(id("h")));

        // Left out of a version: its cache says to read it.
        record(&[], false, std::slice::from_ref(&path))?;
        assert_eq!(catalog.unchanged_content(&path, &signature)?, None);

        // Gone: its entry ends, and its cache row with it.
        record(std::slice::from_ref(&file), true, &[])?;
        assert_eq!(cached()?, 1);
        record(&[], true, &[])?;
        assert_eq!(cached()?, 0);
        assert_eq!(catalog.unchanged_content(&path, &signature)?, None);

        Ok(())
    }

    /// A content id is kept as its 32 bytes and read back as it was; the
    /// catalog takes no id of another length, and reads none.
    #[test]
    fn a_content_id_is_kept_as_its_32_bytes() -> Result<()> {
        let (dir, catalog) = catalog()?;
        let version = scan(&catalog, &[(b"/b/a", "h")])?;
        assert_eq!(restored(&catalog, version)?, expected(&[(b"/b/a", "h")]));

        let conn = Connection::open(dir.path().join("t.db"))?;
        let (kind, stored): (String, Vec<u8>) =
            conn.query_row("SELECT typeof(hash), hash FROM Files", [], |row| {
                Ok((row.get(0)?, row.get(1)?))
            })?;
        assert_eq!(kind, "blob");
        assert_eq!(stored, id("h").as_bytes());

        for wrong in ["x'00'", "zeroblob(31)", "zeroblob(33)", "'0011'"] {
            let insert = format!(
                "INSERT INTO Files (hash, encrypted_key, ephemeral_public_key)
                 VALUES ({wrong}, x'01', x'02')"
            );
            assert!(conn.execute(&insert, []).is_err(), "{wrong}");
        }
        let short: rusqlite::Result<ContentId> =
            conn.query_row("SELECT zeroblob(31)", [], |row| row.get(0));
        assert!(short.is_err());

        Ok(())
    }

    #[test]
    fn both_catalog_initializers_default_to_packs() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let initialized = dir.path().join("initialized.db");
        let schema = dir.path().join("schema.db");
        assert_eq!(
            SqliteCatalog::initialize(&initialized)?.layout()?,
            Layout::Packs
        );
        create_metadata_schema(&schema)?;
        assert_eq!(
            SqliteCatalog::open_to_read(&schema)?.layout()?,
            Layout::Packs
        );
        Ok(())
    }

    #[test]
    fn new_catalog_is_stamped_and_reopens() -> Result<()> {
        let (dir, catalog) = catalog()?;
        let db_path = dir.path().join("t.db");
        let version = scan(&catalog, &[(b"/b/a", "h")])?;
        drop(catalog);

        assert_eq!(user_version(&db_path)?, CATALOG_FORMAT);
        assert_eq!(
            application_id(&Connection::open(&db_path)?)?,
            APPLICATION_ID
        );
        // Every table enforces its column types.
        let not_strict: i64 = Connection::open(&db_path)?.query_row(
            "SELECT COUNT(*) FROM pragma_table_list
             WHERE schema = 'main' AND type = 'table' AND name NOT LIKE 'sqlite_%' AND strict = 0",
            [],
            |row| row.get(0),
        )?;
        assert_eq!(not_strict, 0);
        // Initializing again leaves an existing catalog as it is.
        let reopened = SqliteCatalog::initialize(&db_path)?;
        assert_eq!(restored(&reopened, version)?, expected(&[(b"/b/a", "h")]));
        assert_eq!(
            restored(&SqliteCatalog::open(&db_path)?, version)?,
            expected(&[(b"/b/a", "h")])
        );

        Ok(())
    }

    #[test]
    fn database_that_is_not_a_current_catalog_is_refused_and_left_alone() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let make = |name: &str, sql: &str| -> Result<PathBuf> {
            let db_path = dir.path().join(name);
            Connection::open(&db_path)?.execute_batch(sql)?;
            Ok(db_path)
        };

        // What 0.1.x wrote: text columns, its own table name, no format number.
        let earlier = make(
            "earlier.db",
            "CREATE TABLE Paths (path_id INTEGER PRIMARY KEY, path TEXT NOT NULL UNIQUE);
             CREATE TABLE BackupVersions (version_id INTEGER PRIMARY KEY);
             INSERT INTO Paths (path) VALUES ('/b');",
        )?;
        // A catalog in a later format, and one in the format before this one.
        let later = dir.path().join("later.db");
        create_metadata_schema(&later)?;
        Connection::open(&later)?.pragma_update(None, "user_version", CATALOG_FORMAT + 1)?;
        let previous = make(
            "previous.db",
            &format!(
                "CREATE TABLE Paths (path_id INTEGER PRIMARY KEY, path BLOB NOT NULL UNIQUE) STRICT;
                 CREATE TABLE Versions (version_id INTEGER PRIMARY KEY, timestamp INTEGER) STRICT;
                 CREATE TABLE config_destinations (id INTEGER PRIMARY KEY, target TEXT) STRICT;
                 PRAGMA application_id = {APPLICATION_ID};
                 PRAGMA user_version = {};",
                CATALOG_FORMAT - 1
            ),
        )?;
        // Databases that are not catalogs, whatever they carry: nothing, a format
        // number, the catalog mark alone, or a table with a familiar name.
        let empty = make("empty.db", "")?;
        let stamped = make(
            "stamped.db",
            &format!("PRAGMA user_version = {CATALOG_FORMAT};"),
        )?;
        let later_stamp = make(
            "later-stamp.db",
            &format!("PRAGMA user_version = {};", CATALOG_FORMAT + 1),
        )?;
        let other = make("other.db", "CREATE VIEW v AS SELECT 1;")?;
        let same_table = make(
            "same-table.db",
            &format!(
                "CREATE TABLE Versions (release TEXT, timestamp INTEGER);
                 PRAGMA user_version = {CATALOG_FORMAT};"
            ),
        )?;
        let marked = make(
            "marked.db",
            &format!("PRAGMA application_id = {APPLICATION_ID};"),
        )?;

        let (open, initialize): (Open, Open) = (SqliteCatalog::open, SqliteCatalog::initialize);
        let unsupported = |format: i64| format!("Catalog format {format} is not supported");
        let (too_new, too_old) = (
            unsupported(CATALOG_FORMAT + 1),
            unsupported(CATALOG_FORMAT - 1),
        );
        for (db_path, message, attempts) in [
            (
                &earlier,
                "created by an earlier version",
                vec![open, initialize],
            ),
            (&later, too_new.as_str(), vec![open, initialize]),
            (&previous, too_old.as_str(), vec![open, initialize]),
            (
                &marked,
                "Catalog format 0 is not supported",
                vec![open, initialize],
            ),
            (&later_stamp, "Not a backup catalog", vec![open, initialize]),
            (&stamped, "Not a backup catalog", vec![open, initialize]),
            (&other, "Not a backup catalog", vec![open, initialize]),
            (&same_table, "Not a backup catalog", vec![open, initialize]),
            (&empty, "Not a backup catalog", vec![open]),
        ] {
            let before = std::fs::read(db_path)?;
            for attempt in attempts {
                let error = attempt(db_path)
                    .err()
                    .ok_or_else(|| anyhow!("{} was opened", db_path.display()))?;
                assert!(error.to_string().contains(message), "{error}");
                // Not a byte changed: no format number, no schema, no journal mode.
                assert_eq!(std::fs::read(db_path)?, before, "{}", db_path.display());
            }
        }

        // An empty database is what `initialize` starts from.
        SqliteCatalog::initialize(&empty)?;
        assert_eq!(user_version(&empty)?, CATALOG_FORMAT);

        Ok(())
    }

    #[test]
    fn catalog_path_is_a_file_name_not_a_uri() -> Result<()> {
        let (dir, catalog) = catalog()?;
        let db_path = dir.path().join("t.db");
        scan(&catalog, &[(b"/b/a", "h")])?;
        drop(catalog);
        let before = std::fs::read(&db_path)?;

        // As a URI this would be the catalog above; as the relative file name it
        // is, it lies below a directory called `file:` that does not exist.
        let spelled_as_uri = PathBuf::from(format!("file:{}", db_path.display()));
        assert!(!spelled_as_uri.exists());

        assert!(SqliteCatalog::open(&spelled_as_uri).is_err());
        assert!(SqliteCatalog::initialize(&spelled_as_uri).is_err());
        assert!(get_public_key(&spelled_as_uri).is_err());
        assert_eq!(std::fs::read(&db_path)?, before);

        Ok(())
    }

    /// The threads of a connection pool end with the pool: what the pool left
    /// scheduled for later (its upkeep) is dropped, not waited for.
    #[test]
    fn the_threads_of_a_pool_end_with_it() {
        use std::{sync::mpsc, time::Duration};

        let (done, ended) = mpsc::channel::<()>();
        let threads = pool_threads();
        threads.execute_after(Duration::from_secs(3600), move || drop(done));
        drop(threads);

        // The job goes with the last thread, and its end of the channel with it.
        assert_eq!(
            ended.recv_timeout(Duration::from_secs(30)),
            Err(mpsc::RecvTimeoutError::Disconnected)
        );
    }

    /// A pool keeps the threads it was given for as long as it lives, and no
    /// longer: they are the ones that end with it.
    #[test]
    fn a_pool_keeps_its_threads_until_it_is_dropped() -> Result<()> {
        let (dir, catalog) = catalog()?;
        drop(catalog);

        let threads = Arc::new(pool_threads());
        let held = Arc::downgrade(&threads);
        let pool = pool_of(
            SqliteConnectionManager::file(dir.path().join("t.db")),
            threads,
        )?;
        assert!(held.upgrade().is_some());

        drop(pool);
        assert!(soon(|| held.upgrade().is_none()));
        Ok(())
    }

    /// Whether `done` comes true within a while: what a dropped pool still
    /// does on its threads (it closes its connections) takes a moment.
    fn soon(done: impl Fn() -> bool) -> bool {
        use std::time::{Duration, Instant};

        let until = Instant::now() + Duration::from_secs(20);
        while !done() {
            if Instant::now() > until {
                return false;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        true
    }

    fn journal_mode(db: &Path) -> Result<String> {
        let conn = Connection::open_with_flags(db, READ_ONLY)?;
        Ok(conn.query_row("PRAGMA journal_mode", [], |row| row.get(0))?)
    }

    /// Give `path` the permission bits `mode`.
    fn set_mode(path: &Path, mode: u32) -> Result<()> {
        use std::os::unix::fs::PermissionsExt;

        Ok(std::fs::set_permissions(
            path,
            std::fs::Permissions::from_mode(mode),
        )?)
    }

    /// A catalog that is closed, with its keys in it, in a directory of its own
    /// whose name has what a URI gives a meaning to.
    fn closed_catalog() -> Result<(tempfile::TempDir, PathBuf)> {
        let dir = tempfile::tempdir()?;
        let home = dir.path().join("a home?with=1#and%41 more");
        std::fs::create_dir(&home)?;
        let db = home.join("t.db");
        let catalog = SqliteCatalog::initialize(&db)?;
        catalog.save_public_key(&public_key())?;
        drop(catalog);
        // The last connection folds the log into the database and removes it.
        let log = home.join("t.db-wal");
        assert!(soon(|| !log.exists()));
        Ok((dir, db))
    }

    /// Reading a catalog leaves it in the journal mode it has; opening it to
    /// write is what changes that.
    #[test]
    fn a_catalog_opened_to_read_keeps_its_journal_mode() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let db = dir.path().join("t.db");
        create_metadata_schema(&db)?;
        assert_eq!(journal_mode(&db)?, "delete");

        let catalog = SqliteCatalog::open_to_read(&db)?;
        assert_eq!(catalog.configured_directories()?, Vec::<PathBuf>::new());
        drop(catalog);
        assert_eq!(journal_mode(&db)?, "delete");

        drop(SqliteCatalog::open(&db)?);
        assert_eq!(journal_mode(&db)?, "wal");
        Ok(())
    }

    #[test]
    fn a_catalog_opened_to_read_is_not_written() -> Result<()> {
        let (_dir, db) = closed_catalog()?;

        let catalog = SqliteCatalog::open_to_read(&db)?;
        assert_eq!(catalog.public_key()?, public_key());
        assert!(catalog.save_public_key(&public_key()).is_err());
        assert!(catalog.create_version().is_err());
        Ok(())
    }

    /// A reader sees what a writer commits while both have the catalog open.
    #[test]
    fn a_reader_sees_what_is_committed_meanwhile() -> Result<()> {
        let (_dir, writer) = catalog()?;
        let reader = SqliteCatalog::open_to_read(writer.db_path())?;
        assert!(reader.public_key().is_err());

        writer.save_public_key(&public_key())?;
        assert_eq!(reader.public_key()?, public_key());
        Ok(())
    }

    /// A catalog whose file and directory cannot be written (a read-only
    /// volume) is read all the same.
    #[test]
    fn a_catalog_that_cannot_be_written_is_read() -> Result<()> {
        let (_dir, db) = closed_catalog()?;
        let home = db.parent().ok_or_else(|| anyhow!("no parent"))?;
        set_mode(&db, 0o444)?;
        set_mode(home, 0o555)?;

        // Also under a path that begins with two slashes, which is the same
        // place and no host.
        let mut doubled = OsString::from("/");
        doubled.push(&db);
        let read = [db.clone(), PathBuf::from(doubled)].map(|path| {
            SqliteCatalog::open_to_read(&path).and_then(|catalog| catalog.public_key())
        });
        // Nothing was made beside it.
        let beside = std::fs::read_dir(home)?.count();
        set_mode(home, 0o755)?;

        for read in read {
            assert_eq!(read?, public_key());
        }
        assert_eq!(beside, 1);
        Ok(())
    }

    /// Changes that wait in the write-ahead log are part of the catalog: where
    /// they cannot be read, the catalog is refused, not read without them, also
    /// when it is reached through a link (the log is beside the file itself).
    #[test]
    fn changes_waiting_in_the_log_are_not_passed_over() -> Result<()> {
        let (dir, writer) = catalog()?;
        writer.save_public_key(&public_key())?;
        // The database and its log as they are while the writer is at work,
        // without the file that readers and writers share.
        let home = dir.path().join("copy");
        std::fs::create_dir(&home)?;
        let db = home.join("t.db");
        std::fs::copy(writer.db_path(), &db)?;
        let log = dir.path().join("t.db-wal");
        assert!(std::fs::metadata(&log)?.len() > 0);
        std::fs::copy(&log, home.join("t.db-wal"))?;
        let link = dir.path().join("link.db");
        std::os::unix::fs::symlink(&db, &link)?;
        set_mode(home.as_path(), 0o555)?;

        let read = [&db, &link].map(|path| SqliteCatalog::open_to_read(path));
        set_mode(home.as_path(), 0o755)?;

        for read in read {
            let Err(err) = read else {
                return Err(anyhow!("a catalog was read without its log"));
            };
            assert!(format!("{err:#}").contains("write-ahead log"), "{err:#}");
        }
        Ok(())
    }

    /// A change that was not completed is taken back from the rollback journal
    /// before the database is read: where that cannot be done, the catalog is
    /// refused, not read with half a change in it.
    #[test]
    fn a_change_to_take_back_is_not_passed_over() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let home = dir.path().join("home");
        std::fs::create_dir(&home)?;
        let db = home.join("t.db");
        create_metadata_schema(&db)?;
        std::fs::write(home.join("t.db-journal"), b"what was there before")?;
        set_mode(home.as_path(), 0o555)?;

        let read = SqliteCatalog::open_to_read(&db);
        set_mode(home.as_path(), 0o755)?;

        let Err(err) = read else {
            return Err(anyhow!("a catalog was read with a change to take back"));
        };
        assert!(format!("{err:#}").contains("rollback journal"), "{err:#}");
        Ok(())
    }

    /// The name of a database that nobody changes is its path byte for byte:
    /// nothing in the path is taken for a part of a URI.
    #[test]
    fn a_path_is_spelled_out_in_the_name_of_an_unchanging_database() {
        assert_eq!(
            unchanging(&raw(b"/a b/c?d=1#e%41/\xe9.db")),
            "file:///a%20b/c%3Fd%3D1%23e%2541/%E9.db?immutable=1"
        );
        assert_eq!(
            unchanging(Path::new("//a/b.db")),
            "file:////a/b.db?immutable=1"
        );
    }

    #[test]
    fn public_key_is_read_from_a_catalog_only() -> Result<()> {
        let (dir, catalog) = catalog()?;
        catalog.save_public_key(&public_key())?;
        assert_eq!(get_public_key(catalog.db_path())?, public_key());

        // A database that only looks like one where the key is.
        let foreign = dir.path().join("foreign.db");
        Connection::open(&foreign)?.execute_batch(
            "CREATE TABLE Config (name TEXT PRIMARY KEY, value TEXT NOT NULL);
             INSERT INTO Config VALUES
                 ('public_key', 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=');",
        )?;
        let error = get_public_key(&foreign)
            .err()
            .ok_or_else(|| anyhow!("a key was read from a database that is not a catalog"))?;
        assert!(
            error.to_string().contains("Not a backup catalog"),
            "{error}"
        );

        Ok(())
    }

    #[test]
    fn refused_database_keeps_its_write_ahead_log() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let db_path = dir.path().join("earlier.db");
        let wal_path = dir.path().join("earlier.db-wal");

        // A 0.1.x catalog with a committed row that is still only in its log.
        let writer = Connection::open(&db_path)?;
        writer.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA wal_autocheckpoint = 0;
             CREATE TABLE BackupVersions (version_id INTEGER PRIMARY KEY);
             INSERT INTO BackupVersions DEFAULT VALUES;",
        )?;
        let (database, log) = (std::fs::read(&db_path)?, std::fs::read(&wal_path)?);
        assert_ne!(log, Vec::<u8>::new());

        for attempt in [SqliteCatalog::open as Open, SqliteCatalog::initialize] {
            let error = attempt(&db_path)
                .err()
                .ok_or_else(|| anyhow!("an earlier catalog was opened"))?;
            assert!(error.to_string().contains("created by an earlier version"));
            assert_eq!(std::fs::read(&db_path)?, database);
            assert_eq!(std::fs::read(&wal_path)?, log);
        }
        drop(writer);

        Ok(())
    }

    #[test]
    fn earlier_binaries_fail_when_they_open_the_catalog() -> Result<()> {
        let (_dir, catalog) = catalog()?;
        let conn = Connection::open(catalog.db_path())?;

        // 0.1.x starts by looking at `BackupVersions` and adding a column to it.
        assert!(!has_table(&conn, EARLIER_VERSIONS_TABLE)?);
        let error = conn
            .execute(
                "ALTER TABLE BackupVersions ADD COLUMN completed_at INTEGER",
                [],
            )
            .err()
            .ok_or_else(|| anyhow!("the earlier version's first statement succeeded"))?;
        assert!(error.to_string().contains("no such table"), "{error}");

        Ok(())
    }
}
