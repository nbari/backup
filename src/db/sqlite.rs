use crate::{
    storage::{DestinationKind, retention::Retention},
    utils::{
        chunk::ChunkHash,
        format::escaped_path,
        hash::{BlobDigest, ContentId},
        stat::{Attributes, Observed, Signature, Special, Unchecked, from_stored, to_stored},
    },
};
use anyhow::{Result, anyhow, ensure};
use base64::{Engine as _, engine::general_purpose};
use r2d2::{ManageConnection, Pool};
use r2d2_sqlite::SqliteConnectionManager;
use rusqlite::{
    Connection, OpenFlags, OptionalExtension, Transaction, TransactionBehavior, params,
    types::{Assign, FromSql, FromSqlError, FromSqlResult, ToSql, ValueRef},
};
use scheduled_thread_pool::{OnPoolDropBehavior, ScheduledThreadPool};
use std::{
    cmp,
    collections::{BTreeMap, HashMap, HashSet},
    ffi::{OsStr, OsString},
    os::unix::ffi::{OsStrExt, OsStringExt},
    path::{Path, PathBuf},
    sync::Arc,
};
use x25519_dalek::PublicKey;

pub(crate) mod admission;
mod attributes;
mod check;
pub(crate) mod contents;
mod delete_intents;
pub mod format1;
pub(crate) mod history;
mod holding;
pub mod images;
pub(crate) mod pack_reads;
mod pack_supply;
mod packs;
mod probe;
mod prune;
mod recipients;
mod restore;
mod scan_files;
mod status;
pub(crate) use contents::MANIFEST_PAGE_ROWS;
pub use contents::{ManifestChunk, Recorded};
pub(crate) use delete_intents::{DeleteIntent, DeleteMode, DeleteWait};
pub use history::{UnreadKind, VersionDetails};
pub(crate) use pack_supply::{PackLocation, PackSource, PackWork, Supply};
pub(crate) use packs::EncodingSource;
pub(crate) use packs::PackToCheck;
pub use packs::{PackEntry, PackProposal, RecipientWrap, WriteIntent};
pub(crate) use prune::{
    OrphanSummary, PackChecks, PackRead, PackRetirements, PlannedPrune, RepackLimits, RetentionMark,
};
pub(crate) use prune::{PruneRecord, SelectionSummary};
pub use recipients::{Begun, Recipient, RecipientState, Unwrapped};
pub(crate) use scan_files::{AttributeLook, SCAN_BATCH, ScanFile, ScanFiles};
pub(crate) use status::UnreadDiagnostic;
pub use status::{
    CatalogStatus, Coverage, Deletes, DestinationStatus, LatestVersion, Publication,
    REFUSALS_SHOWN, Tally,
};

/// The only working catalog format this release opens.
pub(crate) const CATALOG_FORMAT: i64 = 60;

/// The highest generation a catalog allocates. A threshold one above it
/// (`needs_gen`, `seal_gen`, `copies_changed_gen`) is never reached by any
/// credit, and is still a number SQLite keeps as an integer. A destination
/// whose heads go past it is not one this catalog published to.
pub const GENERATION_MAX: i64 = 1 << 62;

/// What marks a database as a backup catalog, kept in `PRAGMA application_id`
/// ("bckp"). The format number alone says nothing about whose database it is.
const APPLICATION_ID: i64 = 0x6263_6B70;

/// How a database is opened to look at it without changing it.
const READ_ONLY: OpenFlags =
    OpenFlags::SQLITE_OPEN_READ_ONLY.union(OpenFlags::SQLITE_OPEN_NO_MUTEX);

/// A source file as a scan found it: its path, and the id of its content (the
/// keyed hash of its bytes).
/// What the stat cache has of the files of one directory that a scan may
/// trust ([`SqliteCatalog::cached_directory`]), by name.
#[derive(Debug, Default)]
pub struct CachedFiles {
    files: HashMap<
        OsString,
        (
            ContentId,
            Signature,
            bool,
            crate::utils::file_flags::Observation,
        ),
    >,
    /// The fields the observation of a file was not checked on, for the
    /// files that have any (`StatCache.weak`): apart, and empty unless a run
    /// left a field out, so that a file costs no more memory without them.
    weak: HashMap<OsString, Unchecked>,
    indirect_attributes: std::collections::HashSet<OsString>,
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
        self.unchanged_with_attributes(name, signature, unchecked)
            .map(|(id, weak, _, _, _)| (id, weak))
    }

    pub(crate) fn unchanged_with_attributes(
        &self,
        name: &OsStr,
        signature: &Signature,
        unchecked: Unchecked,
    ) -> Option<(
        ContentId,
        Unchecked,
        bool,
        bool,
        crate::utils::file_flags::Observation,
    )> {
        let (id, cached, attrs_seen, flags) = self.files.get(name)?;
        let weak = if self.weak.is_empty() {
            Unchecked::NONE
        } else {
            self.weak.get(name).copied().unwrap_or(Unchecked::NONE)
        };
        (unchecked.has(weak) && signature.matches_but(cached, unchecked)).then(|| {
            (
                *id,
                weak.with(signature.differing(cached, unchecked)),
                cached == signature,
                *attrs_seen,
                *flags,
            )
        })
    }

    pub(crate) fn attribute_evidence(&self, name: &OsStr, signature: &Signature) -> (bool, bool) {
        self.files
            .get(name)
            .map_or((false, false), |(_, seen, attrs, _)| {
                (seen == signature, *attrs)
            })
    }

    pub(crate) fn has_indirect_attributes(&self, name: &OsStr) -> bool {
        self.indirect_attributes.contains(name)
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
    pub(crate) fn link_candidate(&self) -> bool {
        self.observed.signature.nlink > 1 && !self.torn
    }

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

/// Scratch queries carry the form followed by the digest, when present.
/// The working tables keep the two kinds of digest in their own columns.
impl ToSql for ContentId {
    fn to_sql(&self, column: Assign) -> rusqlite::Result<()> {
        let mut tagged = [0_u8; 33];
        tagged[0] = self.form();
        let bytes = if let Some(digest) = self.digest() {
            tagged[1..].copy_from_slice(digest);
            &tagged[..]
        } else {
            &tagged[..1]
        };
        bytes.to_sql(column)
    }
}

impl FromSql for ContentId {
    fn column_result(value: ValueRef<'_>) -> FromSqlResult<Self> {
        match value.as_blob()? {
            [0] => Ok(Self::Empty),
            [form @ (1 | 2), digest @ ..] => {
                let bytes = digest
                    .try_into()
                    .map_err(|_| FromSqlError::InvalidBlobSize {
                        expected_size: 32,
                        blob_size: digest.len(),
                    })?;
                Ok(if *form == 1 {
                    Self::One(ChunkHash::from_bytes(bytes))
                } else {
                    Self::from_bytes(bytes)
                })
            }
            _ => Err(FromSqlError::InvalidType),
        }
    }
}

/// A place the backup is stored in (a `Destinations` row).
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
    /// The explicit Object Lock retention of an S3 destination; unset, it
    /// inherits the bucket default.
    pub retention: Option<Retention>,
}

impl Destination {
    /// What the destination is called in a message (see
    /// [`crate::storage::label`]).
    #[must_use]
    pub fn label(&self) -> String {
        crate::storage::label(self.kind, self.id, &self.target)
    }

    /// The label on one line in a diagnostic.
    pub(crate) fn display_label(&self) -> String {
        crate::utils::format::escaped_path(Path::new(&self.label()))
    }

    /// [`Destination::label`], with what the catalog records of the retention
    /// of an S3 destination (read from the catalog, not from the bucket:
    /// unset is not unlocked).
    #[must_use]
    pub fn described(&self) -> String {
        match (self.kind, self.retention) {
            (DestinationKind::S3, Some(retention)) => {
                format!("{} (retention: {retention})", self.label())
            }
            (DestinationKind::S3, None) => {
                format!("{} (retention: the bucket default)", self.label())
            }
            _ => self.label(),
        }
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

#[derive(Clone, Copy)]
pub(crate) struct DefinitionSettings<'a> {
    pub retention: &'a [(String, Option<Retention>)],
    pub size_limits: &'a [(i64, Option<u64>)],
    pub versions: &'a [history::VersionEdit],
}

/// What a catalog knows of one generation that a destination may hold.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct HeadEvidence {
    /// The BLAKE3 of the head this catalog made for the destination, if it
    /// made one.
    pub ours: Option<[u8; 32]>,
    /// The commitment of a recovered paged generation, for late siblings.
    pub image_commitment: Option<[u8; 32]>,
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
    /// The sealed manifest the head names.
    pub manifest: BlobDigest,
    /// The image commitment in the head.
    pub image_commitment: [u8; 32],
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
    /// The latest version with every chunk covered by a counted pack copy at
    /// the destination recovered from, if it holds one.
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
    /// The digest of the sealed manifest.
    pub manifest: BlobDigest,
    /// The anchor of the credited local state.
    pub state_digest: [u8; 32],
    /// A replacement must be built without reusing this state.
    pub fresh_required: bool,
}

#[derive(Default, PartialEq, Eq)]
pub(crate) struct PublicationCredits {
    pub valid: Vec<CreditedPublication>,
    /// Destination and generation of each credit without matching evidence.
    pub inconsistent: Vec<(i64, u64)>,
}

/// Each credited destination with the acknowledged head of its credited
/// generation and state digest and that generation's publication, looked up
/// by their keys; a credit without both is inconsistent evidence.
const CREDITED: &str = "SELECT d.dest_id, d.acked_gen, h.head_digest,
        h.manifest_len, h.manifest_digest,
        d.acked_state_digest, d.publication_fresh,
        p.gen IS NOT NULL AND h.state_digest IS NOT NULL
    FROM DestinationState d
    LEFT JOIN PublicationHeads h
      ON h.dest_id = d.dest_id AND h.gen = d.acked_gen AND h.state = 'acknowledged'
      AND h.state_digest = d.acked_state_digest
    LEFT JOIN Publications p ON p.gen = h.gen
    WHERE d.acked_gen > 0
    ORDER BY d.dest_id";

/// The credited state used to plan a paged publication.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct PublicationBase {
    pub generation: u64,
    pub digest: [u8; 32],
}

/// What a paged publication records for one destination.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct PagedPublication {
    pub dest_id: i64,
    pub head: [u8; 32],
    pub manifest: BlobDigest,
    pub state_digest: [u8; 32],
    pub base: Option<PublicationBase>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct PendingPagedPublication {
    pub generation: u64,
    pub latest_version: u64,
    pub image_commitment: [u8; 32],
    pub publication: PagedPublication,
}

/// An acknowledged head selected as one of a marker's two witnesses.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct RetainedClosure {
    pub publication: CreditedPublication,
    pub valid: bool,
}

/// Checked local evidence needed to pin a pending publication or its base.
#[derive(Clone, Copy, Debug)]
pub(crate) struct SweepClosure {
    pub generation: u64,
    pub state_digest: [u8; 32],
    pub manifest: BlobDigest,
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct PendingSweepClosure {
    pub pending: SweepClosure,
    pub base: Option<SweepClosure>,
}

/// A generation burned before a snapshot. Only the command that reserved it
/// can record a new intent for it.
pub(crate) struct PublicationReservation(u64);

impl PublicationReservation {
    pub(crate) fn generation(&self) -> u64 {
        self.0
    }
}

/// What one destination holds of a version.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DestinationSeal {
    pub dest_id: i64,
    pub kind: DestinationKind,
    /// The target as it is stored: never printed (see
    /// [`DestinationSeal::label`]).
    pub target: String,
    /// When the destination came to hold all the data of the version (Unix
    /// seconds), or `None` if it does not hold all the data.
    pub held_at: Option<i64>,
    /// Whether the version is sealed there. The destination holds all its
    /// data and a catalog with the version and its keys, so the version can
    /// be recovered from that destination alone.
    pub sealed: bool,
}

/// A write the catalog does not allow now, and why.
#[derive(Debug)]
pub struct Refused(pub String);

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Refused {}

/// What reconciliation found at the name of an intended pack.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IntentFound {
    /// No object at the name of the pack.
    Absent,
    /// Another object at its name: another length, or other bytes.
    Foreign,
}

/// One scan to record as a version (see [`SqliteCatalog::record_scan`]).
pub struct ScanRecord<'a> {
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
    /// Contents whose entries the next scan reads whatever it finds: the run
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

#[derive(Clone, Copy)]
pub(crate) struct ScanCounts<'a> {
    pub files: usize,
    pub read: usize,
    pub has_links: bool,
    /// Reported ancestors of oversized paths, outside the carried roots.
    pub report_only: &'a [UnreadRoot],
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
/// everything below it). When the path itself is too long, the recorded
/// root is the nearest directory that fits.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UnreadRoot {
    pub path: PathBuf,
    pub subtree: bool,
    pub reason: String,
    pub reason_code: i64,
    pub kind: UnreadKind,
}

impl UnreadRoot {
    /// Whether the entry at `path` is among what was not read.
    #[must_use]
    pub fn covers(&self, path: &Path) -> bool {
        self.reason_code != PATH_LIMIT_REPORT
            && (path == self.path || (self.subtree && path.starts_with(&self.path)))
    }
}

/// A descendant's path did not fit. The directory and its other entries were read.
pub(crate) const PATH_LIMIT_REPORT: i64 = -1;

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

    /// What `unread` covers, given the special entries the scan saw.
    pub fn new<'a>(
        unread: impl IntoIterator<Item = &'a UnreadRoot>,
        others: &[ScannedEntry],
    ) -> Self {
        let mut carried = Self::default();
        for root in unread
            .into_iter()
            .filter(|root| root.reason_code != PATH_LIMIT_REPORT)
        {
            let roots = if root.subtree {
                &mut carried.subtrees
            } else {
                &mut carried.exact
            };
            roots.insert(root.path.clone());
        }
        if !carried.is_empty() {
            carried.not_directories = others
                .iter()
                .filter(|other| other.special != Special::Directory)
                .map(|other| other.path.clone())
                .collect();
        }
        carried
    }

    /// Whether nothing is carried.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.exact.is_empty() && self.subtrees.is_empty()
    }

    fn carries_after_scan(
        &self,
        path: &Path,
        files: &Connection,
        last_parent: &mut Option<(PathBuf, bool)>,
    ) -> Result<bool> {
        if !self.carries(path) {
            return Ok(false);
        }
        let Some(parent) = path.parent() else {
            return Ok(true);
        };
        // Siblings share their ancestors. Keep the last answer as recording
        // walks a directory without storing anything per carried file.
        if let Some((cached, blocked)) = last_parent
            && cached == parent
        {
            return Ok(!*blocked);
        }
        let mut blocked = false;
        for ancestor in parent.ancestors() {
            if scan_files::contains(files, ancestor)? {
                blocked = true;
                break;
            }
        }
        *last_parent = Some((parent.to_path_buf(), blocked));
        Ok(!blocked)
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

/// A regular file of a version: its path, its content and what a restore
/// applies to it besides.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct RestoreEntry {
    pub path: PathBuf,
    pub hash: ContentId,
    /// The length of its content.
    pub size: u64,
    pub attributes: Attributes,
    /// The set of names of one file (hard links) it is in, in its version.
    pub link_group: Option<i64>,
    /// Whether the bytes may mix several states of the source file.
    pub torn: bool,
    pub(crate) extended: RestoreAttributes,
    pub(crate) state: u8,
}

#[derive(Clone, Copy, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub(crate) struct RestoreAttributes {
    pub id: Option<i64>,
    pub state: u8,
    pub system: u8,
    pub access: u8,
    pub default: u8,
    pub missing: u8,
    pub carried: bool,
}

pub(crate) struct RestoreSnapshot {
    pub exact_file: bool,
    pub version: i64,
    pub system: crate::utils::file_flags::System,
    pub files: Vec<RestoreEntry>,
    pub others: Vec<ScannedEntry>,
    pub above: Vec<ScannedEntry>,
    pub directory_attributes: HashMap<PathBuf, RestoreAttributes>,
    pub attribute_hashes: HashMap<i64, [u8; 32]>,
}

/// A file entry for browsing: its stable id (`Entries.entry_id`) and full path.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct ViewEntry {
    pub id: i64,
    pub path: PathBuf,
    pub torn: bool,
    pub state: u8,
    pub size: i64,
}

#[derive(Clone)]
pub struct SqliteCatalog {
    db_path: PathBuf,
    pool: Arc<Pool<CatalogManager>>,
    reading: Reading,
    reader: Option<Arc<crate::engine::lock::HeldLock>>,
}

/// Closes the attachment before releasing its share of the reader lock.
pub(crate) struct CatalogConnection {
    conn: Connection,
    reader: Option<Arc<crate::engine::lock::HeldLock>>,
}

impl CatalogConnection {
    pub(crate) const fn new(conn: Connection) -> Self {
        Self { conn, reader: None }
    }

    pub(crate) fn detach_catalog(&mut self) -> Result<()> {
        self.conn.execute_batch("DETACH DATABASE catalog")?;
        self.reader = None;
        Ok(())
    }
}

impl std::ops::Deref for CatalogConnection {
    type Target = Connection;

    fn deref(&self) -> &Connection {
        &self.conn
    }
}

impl std::ops::DerefMut for CatalogConnection {
    fn deref_mut(&mut self) -> &mut Connection {
        &mut self.conn
    }
}

const CACHED_DIRECTORY: &str =
    "SELECT Entries.name, ContentIdentities.identity, StatCache.size, StatCache.mtime_ns,
            StatCache.ctime_ns, StatCache.ino, StatCache.dev, StatCache.nlink,
            StatCache.weak, StatCache.attrs_seen, EXISTS (
                SELECT 1 FROM AttributeContents WHERE set_id = Entries.attrs_id
            ), Entries.content_id, Entries.attrs_id, Entries.flags, Entries.flags_state
     FROM Paths
     JOIN Entries ON Entries.path_id = Paths.path_id
     JOIN StatCache ON StatCache.entry_id = Entries.entry_id
     JOIN ContentIdentities ON ContentIdentities.content_id = Entries.content_id
     WHERE Paths.path = ?1
       AND Entries.is_active = 1
       AND Entries.state IN (0, 2) AND StatCache.racy = 0
       AND (SELECT system FROM Versions WHERE completed_at IS NOT NULL
            ORDER BY version_id DESC LIMIT 1) = ?2";

fn read_cached_directory(
    conn: &Connection,
    directory: &Path,
    affected: &contents::LostReferences,
) -> Result<CachedFiles> {
    let mut stmt = conn.prepare_cached(CACHED_DIRECTORY)?;
    let rows = stmt.query_map(
        params![path_bytes(directory), std::env::consts::OS],
        |row| {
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
                row.get(9)?,
                row.get::<_, bool>(10)?,
                row.get::<_, i64>(11)?,
                row.get::<_, Option<i64>>(12)?,
                history::flags(row, 13)?,
            ))
        },
    )?;
    let mut cached = CachedFiles::default();
    for row in rows {
        let (name, id, signature, weak, attrs_seen, indirect, content, set, flags) = row?;
        if affected.contains(content, set) {
            continue;
        }
        if weak != Unchecked::NONE {
            cached.weak.insert(name.clone(), weak);
        }
        if indirect {
            cached.indirect_attributes.insert(name.clone());
        }
        cached
            .files
            .insert(name, (id, signature, attrs_seen, flags));
    }
    Ok(cached)
}

impl SqliteCatalog {
    /// Initialize a metadata catalog database.
    ///
    /// # Errors
    /// Returns an error if the database cannot be initialized.
    pub fn initialize(db_path: &Path) -> Result<Self> {
        create_metadata_schema(db_path)?;
        Self::open(db_path)
    }

    /// Open an existing metadata catalog database.
    ///
    /// # Errors
    /// Returns an error if the connection pool cannot be created, or if the
    /// catalog is not in the format this version supports.
    pub fn open(db_path: &Path) -> Result<Self> {
        Self::open_writable(db_path, true)
    }

    /// A private recovery reader adopts a staging image in DELETE mode.
    pub(crate) fn open_private_writable(db_path: &Path) -> Result<Self> {
        Self::open_writable(db_path, false)
    }

    fn open_writable(db_path: &Path, wal: bool) -> Result<Self> {
        let db_path = &catalog_file(db_path)?;
        // Look before touching anything: the pool switches the database to WAL,
        // and a database that is not a catalog in this format stays as it is.
        {
            let conn = probe::open(db_path)?;
            check_catalog_format(&conn, db_path)?;
            check::allocation_counters(&conn)?;
        }
        let pool = create_connection_pool(db_path, wal)?;
        Ok(Self {
            db_path: db_path.clone(),
            pool,
            reading: Reading::Shared,
            reader: None,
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
        Self::read_with_gate(db_path, None)
    }

    pub(crate) fn read_with_gate(
        db_path: &Path,
        gate: Option<Arc<crate::engine::lock::HeldLock>>,
    ) -> Result<Self> {
        use crate::engine::lock::{reader_lock, unchanging_reader_lock};

        let path = catalog_file(db_path)?;
        // An unsupported catalog needs no new reader lock.
        // Reopen after locking so even an immutable connection starts with
        // the protected catalog.
        let (reading, ()) =
            read_probe(&path, probe::open, |conn| classify(conn)?.require_current())?;
        let reader = if let Some(gate) = gate {
            Some(gate)
        } else {
            let canonical = std::fs::canonicalize(&path)?;
            match reading {
                Reading::Shared => Some(reader_lock(&canonical, false)?),
                Reading::Unchanging => unchanging_reader_lock(&canonical)?,
            }
            .map(Arc::new)
        };
        let conn = match reading {
            Reading::Shared => probe::open(&path)?,
            Reading::Unchanging => {
                unchanging_connection(&path, anyhow!("Catalog directory is unwritable"))?.1
            }
        };
        check_catalog_format(&conn, &path)?;
        drop(conn);
        Self::reading_pool(path, reading, reader)
    }

    pub(crate) fn open_private_image(db_path: &Path) -> Result<Self> {
        let path = catalog_file(db_path)?;
        let conn = Connection::open_with_flags(unchanging(&path), READ_UNCHANGING)?;
        check_catalog_format(&conn, &path)?;
        drop(conn);
        Self::reading_pool(path, Reading::Unchanging, None)
    }

    fn reading_pool(
        path: PathBuf,
        reading: Reading,
        reader: Option<Arc<crate::engine::lock::HeldLock>>,
    ) -> Result<Self> {
        let pool = create_reading_pool(&path, reading, reader.clone())?;
        Ok(Self {
            db_path: path,
            pool,
            reading,
            reader,
        })
    }

    /// Open an existing scratch file as a work database and attach the catalog read-only.
    pub(crate) fn open_work(&self, path: &Path) -> Result<CatalogConnection> {
        let mut conn = CatalogConnection::new(Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_WRITE
                | OpenFlags::SQLITE_OPEN_URI
                | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?);
        conn.execute_batch("PRAGMA main.journal_mode = OFF; PRAGMA main.cache_size = -2048;")?;
        self.attach_work(&mut conn)?;
        Ok(conn)
    }

    pub(crate) fn attach_work(&self, conn: &mut CatalogConnection) -> Result<()> {
        let uri = match self.reading {
            Reading::Shared => catalog_uri(&self.db_path, "?mode=ro"),
            Reading::Unchanging => unchanging(&self.db_path),
        };
        conn.execute("ATTACH DATABASE ?1 AS catalog", [uri])?;
        conn.reader.clone_from(&self.reader);
        Ok(())
    }

    pub(crate) fn format(&self) -> Result<i64> {
        let conn = self.pool.get()?;
        format_number(&conn)
    }

    pub(crate) fn catalog_generation(&self) -> Result<u64> {
        let conn = self.pool.get()?;
        Ok(u64::try_from(conn.query_row(
            CATALOG_GENERATION,
            [],
            |row| row.get::<_, i64>(0),
        )?)?)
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
        public_key_in(&*self.pool.get()?).map_err(|err| read_error(&self.db_path, err))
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
        retention: &[(String, Option<Retention>)],
    ) -> Result<()> {
        let mut conn = self.pool.get()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        save_public_key_in(&tx, public_key)?;
        add_sources(&tx, "dir", directories)?;
        add_sources(&tx, "file", files)?;
        for target in destinations {
            add_destination(&tx, target, idents.get(target))?;
        }
        set_retention(&tx, retention)?;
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
        add_sources(&tx, "dir", dirs)?;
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
        add_sources(&tx, "file", files)?;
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
        set_sources(&tx, "dir", dirs)?;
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
    pub(crate) fn set_definition(
        &self,
        dirs: &[PathBuf],
        files: &[PathBuf],
        destinations: &[String],
        idents: &Idents,
        settings: DefinitionSettings<'_>,
    ) -> Result<Vec<(String, String)>> {
        let mut conn = self.pool.get()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        set_sources(&tx, "dir", dirs)?;
        set_sources(&tx, "file", files)?;
        let reattached = set_destinations_in(&tx, destinations, idents, settings.retention)?;
        {
            let mut limits = tx.prepare_cached(
                "UPDATE Destinations SET size_limit = ?2 WHERE dest_id = ?1 AND kind != 'detached'",
            )?;
            for &(id, limit) in settings.size_limits {
                let limit = limit.map(i64::try_from).transpose()?;
                anyhow::ensure!(
                    limits.execute(params![id, limit])? == 1,
                    "No configured destination {id}"
                );
            }
        }
        history::edit_versions(&tx, settings.versions)?;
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
        set_sources(&tx, "file", files)?;
        tx.commit()?;
        Ok(())
    }

    pub(crate) fn check_excludes(&self) -> Result<()> {
        let exists: bool =
            self.pool
                .get()?
                .query_one("SELECT EXISTS (SELECT 1 FROM Excludes)", [], |row| {
                    row.get(0)
                })?;
        anyhow::ensure!(
            !exists,
            "This release cannot interpret the catalog's stored exclude patterns."
        );
        Ok(())
    }

    pub(crate) fn size_limits(&self) -> Result<Vec<(i64, u64)>> {
        let conn = self.pool.get()?;
        let mut query = conn.prepare_cached(
            "SELECT dest_id, size_limit FROM Destinations WHERE size_limit IS NOT NULL AND kind != 'detached'",
        )?;
        query
            .query_map([], |row| Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?)))?
            .map(|row| {
                let (id, limit) = row?;
                Ok((id, u64::try_from(limit)?))
            })
            .collect()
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

    /// Adopt this catalog, which a recovery took from the destination
    /// `from` (see DESIGN §8), in one transaction: its latest version must be
    /// the one the head names. The destination with the identity of the head
    /// is where it is now (one that was on record there is detached: its disk
    /// is at no path until `edit` points it at one). The publication of the
    /// head, which the catalog it seals could not hold, is on record. Its
    /// head raises the source's floor, and every destination starts without
    /// credit and publishes again. Pending attempts have no kept bytes on
    /// the recovered host. No generation up to the head's is allocated again.
    ///
    /// Supply every sealed piece named by the recovered manifest in `pieces`.
    ///
    /// ```compile_fail
    /// use backup::db::sqlite::{RecoveredFrom, SqliteCatalog};
    /// fn adopt(catalog: &SqliteCatalog, from: &RecoveredFrom<'_>) {
    ///     let _ = catalog.adopt_recovered(from);
    /// }
    /// ```
    ///
    /// # Errors
    /// Returns an error if the catalog is not the one the head names (another
    /// latest version, no destination of that identity, a publication of that
    /// generation on record already), a piece cannot be read, or the catalog
    /// cannot be written.
    pub fn adopt_recovered(
        &self,
        from: &RecoveredFrom<'_>,
        pieces: impl Iterator<Item = Result<BlobDigest>>,
    ) -> Result<Rebound> {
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
            "INSERT INTO Publications (gen, latest_version, image_commitment, state, recovered)
             VALUES (?1, ?2, ?3, 'published', 1)",
            params![generation, latest_version, from.image_commitment.as_slice()],
        )
        .map_err(|err| anyhow!("the publication of generation {generation}: {err}"))?;
        tx.execute(
            "INSERT INTO PublicationHeads
                 (gen, dest_id, head_digest, manifest_len, manifest_digest, state)
             VALUES (?1, ?2, ?3, ?4, ?5, 'acknowledged')",
            params![
                generation,
                dest_id,
                from.head_digest.as_slice(),
                i64::try_from(from.manifest.len)?,
                from.manifest.hash.as_slice()
            ],
        )?;
        record_catalog_objects(&tx, dest_id, generation, pieces)?;
        tx.execute(
            "UPDATE Destinations SET floor_gen = ?2, floor_head = ?3
             WHERE dest_id = ?1 AND floor_gen < ?2",
            params![dest_id, generation, from.head_digest.as_slice()],
        )?;
        tx.execute(
            "UPDATE DestinationAttempts
             SET acked_gen = 0, acked_state_digest = NULL, publication_fresh = 1",
            [],
        )?;
        tx.execute(
            "UPDATE PublicationHeads SET retained = 0, closure_valid = 0
             WHERE retained = 1",
            [],
        )?;
        tx.execute(
            "UPDATE PublicationHeads SET state = 'cancelled' WHERE state = 'pending'",
            [],
        )?;
        // A recovered image can still name bytes being retired. Keep their
        // maps for reads, but discard the old policy's retirement decision.
        contents::discard_unusable_expired_chunks(&tx)?;
        delete_intents::discard_recovered(&tx)?;
        discard_retiring_copies(&tx)?;
        finish_publications(&tx)?;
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

        holding::hold_checked(&tx, destinations)?;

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
    /// packs it holds and the versions sealed there. One that is dropped takes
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
        self.set_destinations_with(destinations, idents, &[])
    }

    /// [`SqliteCatalog::set_destinations`], with the explicit retention to set
    /// (`Some`) or clear (`None`) at the S3 destinations `retention` names, in
    /// the same transaction. The retention is applied to the rows that
    /// result (a destination taken back from detached keeps its own until it
    /// is overridden here), and a change of any makes the next catalog owed to
    /// every destination.
    ///
    /// # Errors
    /// Returns an error if the destinations cannot be stored, a local one that
    /// is added has no identity, or a target named in `retention` is not an S3
    /// destination of the result.
    pub fn set_destinations_with(
        &self,
        destinations: &[String],
        idents: &Idents,
        retention: &[(String, Option<Retention>)],
    ) -> Result<Vec<(String, String)>> {
        let mut conn = self.pool.get()?;
        let tx = conn.transaction()?;
        let reattached = set_destinations_in(&tx, destinations, idents, retention)?;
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
                "SELECT head_digest FROM PublicationHeads WHERE gen = ?1 AND dest_id = ?2
                 UNION ALL
                 SELECT a.head_digest FROM ArchivedPublicationHeads a
                 JOIN Destinations d ON d.ident = a.ident AND d.dest_id = ?2
                 WHERE a.gen = ?1 AND a.layout = CASE
                     WHEN d.kind = 'detached' AND d.target GLOB 'detached-s3:*' THEN 's3'
                     WHEN d.kind = 'detached' THEN 'filesystem'
                     ELSE d.kind
                 END
                 LIMIT 1",
                params![generation, dest_id],
                |row| row.get(0),
            )
            .optional()?;
        let image_commitment = conn
            .query_row(
                "SELECT image_commitment FROM Publications WHERE gen = ?1 AND recovered = 1",
                params![generation],
                |row| row.get::<_, Vec<u8>>(0),
            )
            .optional()?;

        Ok(HeadEvidence {
            ours: ours.map(digest_of).transpose()?,
            image_commitment: image_commitment.map(digest_of).transpose()?,
        })
    }

    /// The image commitment of this head, if it was acknowledged here.
    /// A floor can advance on admission before a pending head is confirmed.
    /// Archived digests also include pending heads, without their state.
    pub(crate) fn acknowledged_image(
        &self,
        dest_id: i64,
        generation: u64,
        digest: &[u8; 32],
    ) -> Result<Option<[u8; 32]>> {
        let conn = self.pool.get()?;
        conn.query_row(
            "SELECT p.image_commitment FROM PublicationHeads h JOIN Publications p ON p.gen = h.gen
             WHERE h.dest_id = ?1 AND h.gen = ?2 AND h.head_digest = ?3
               AND h.state = 'acknowledged'",
            params![dest_id, i64::try_from(generation)?, digest.as_slice()],
            |row| row.get::<_, Vec<u8>>(0),
        )
        .optional()?
        .map(digest_of)
        .transpose()
    }

    /// Whether a newer head could have reached the destination without an acknowledgment.
    pub(crate) fn pending_head_after(&self, dest_id: i64, generation: u64) -> Result<bool> {
        let conn = self.pool.get()?;
        Ok(conn.query_row(
            "SELECT EXISTS (SELECT 1 FROM PublicationHeads
             WHERE dest_id = ?1 AND gen > ?2 AND state = 'pending')",
            params![dest_id, i64::try_from(generation)?],
            |row| row.get(0),
        )?)
    }

    /// Finish the private staging file, after dropping every catalog handle.
    /// Folding waits for the pool to let go. Switch back here, not on the
    /// first live write: the switch itself uses a rollback journal.
    pub(crate) fn finish_install(db_path: &Path) -> Result<()> {
        Self::fold_into_file(db_path)?;
        let path = catalog_file(db_path)?;
        let conn = Connection::open_with_flags(&path, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
        conn.execute_batch("PRAGMA synchronous = FULL; PRAGMA fullfsync = ON;")?;
        enable_wal(&conn)?;
        let (busy, frames, written): (i64, i64, i64) =
            conn.query_row("PRAGMA main.wal_checkpoint(FULL)", [], |row| {
                Ok((row.get(0)?, row.get(1)?, row.get(2)?))
            })?;
        anyhow::ensure!(
            busy == 0 && frames >= 0 && written == frames,
            "Cannot finish the staged catalog: checkpoint wrote {written} of {frames} frames (busy: {busy})"
        );
        conn.close().map_err(|(_, err)| err)?;
        for suffix in ["-wal", "-shm", "-journal"] {
            let mut beside = path.as_os_str().to_owned();
            beside.push(suffix);
            match std::fs::symlink_metadata(beside) {
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Err(err) => return Err(err.into()),
                Ok(_) => return Err(anyhow!("Staged catalog still has a {suffix} file")),
            }
        }
        crate::utils::durability::sync(std::fs::File::open(path)?)?;
        Ok(())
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
            let conn = probe::open(db_path)?;
            check_catalog_format(&conn, db_path)?;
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
            "UPDATE PublicationHeads SET state = 'cancelled'
             WHERE state = 'pending'
               AND EXISTS (
                   SELECT 1 FROM PublicationHeads AS newer
                   WHERE newer.dest_id = PublicationHeads.dest_id
                     AND newer.gen > PublicationHeads.gen
                     AND newer.state IN ('pending', 'acknowledged')
               )",
            [],
        )?;
        let done = finish_publications(&tx)?;
        tx.commit()?;
        Ok(done)
    }

    pub(crate) fn pending_paged_publications(&self) -> Result<Vec<PendingPagedPublication>> {
        let conn = self.pool.get()?;
        Self::pending_paged_in(&conn)
    }

    /// Read both sets of evidence from one snapshot for a lock-free check.
    pub(crate) fn publication_evidence(
        &self,
    ) -> Result<(PublicationCredits, Vec<PendingPagedPublication>)> {
        let mut conn = self.pool.get()?;
        let tx = conn.transaction()?;
        Ok((Self::credited_in(&tx)?, Self::pending_paged_in(&tx)?))
    }

    fn pending_paged_in(conn: &Connection) -> Result<Vec<PendingPagedPublication>> {
        let mut stmt = conn.prepare(
            "SELECT h.gen, h.dest_id, h.head_digest, h.manifest_len, h.manifest_digest,
                    h.state_digest, h.base_gen, h.base_state_digest,
                    p.latest_version, p.image_commitment
             FROM PublicationHeads h JOIN Publications p ON p.gen = h.gen
             WHERE h.state = 'pending' ORDER BY h.gen, h.dest_id",
        )?;
        let mut rows = stmt.query([])?;
        let mut pending = Vec::new();
        while let Some(row) = rows.next()? {
            let base = row
                .get::<_, Option<i64>>(6)?
                .map(|generation| -> Result<_> {
                    Ok(PublicationBase {
                        generation: u64::try_from(generation)?,
                        digest: digest_of(row.get(7)?)?,
                    })
                })
                .transpose()?;
            pending.push(PendingPagedPublication {
                generation: u64::try_from(row.get::<_, i64>(0)?)?,
                latest_version: u64::try_from(row.get::<_, i64>(8)?)?,
                image_commitment: digest_of(row.get(9)?)?,
                publication: PagedPublication {
                    dest_id: row.get(1)?,
                    head: digest_of(row.get(2)?)?,
                    manifest: BlobDigest {
                        len: u64::try_from(row.get::<_, i64>(3)?)?,
                        hash: digest_of(row.get(4)?)?,
                    },
                    state_digest: digest_of(row.get(5)?)?,
                    base,
                },
            });
        }
        Ok(pending)
    }

    /// Which per-destination files are still selected by the catalog.
    pub(crate) fn kept_paged_publications(&self) -> Result<Vec<(i64, u64, bool)>> {
        let conn = self.pool.get()?;
        let mut stmt = conn.prepare(
            "SELECT dest_id, gen, 1 FROM PublicationHeads
             WHERE state = 'pending'
             UNION ALL
             SELECT dest_id, gen, 0 FROM PublicationHeads WHERE retained = 1",
        )?;
        let mut rows = stmt.query([])?;
        let mut kept = Vec::new();
        while let Some(row) = rows.next()? {
            kept.push((
                row.get(0)?,
                u64::try_from(row.get::<_, i64>(1)?)?,
                row.get(2)?,
            ));
        }
        Ok(kept)
    }

    /// An attempt that must prove every inherited piece before its head.
    pub(crate) fn pending_prune_proof(&self, dest_id: i64, generation: u64) -> Result<bool> {
        self.pool
            .get()?
            .query_row(
                "SELECT prune_proof FROM PublicationHeads
             WHERE dest_id = ?1 AND gen = ?2 AND state = 'pending'",
                params![dest_id, i64::try_from(generation)?],
                |row| row.get(0),
            )
            .map_err(Into::into)
    }

    /// The retained witnesses, newest first. Validity is withdrawn on a
    /// confirmed loss or when the local evidence cannot be used.
    pub(crate) fn retained_closures(&self, dest_id: i64) -> Result<Vec<RetainedClosure>> {
        let conn = self.pool.get()?;
        let mut stmt = conn.prepare(
            "SELECT gen, head_digest, manifest_len, manifest_digest, state_digest, closure_valid
             FROM PublicationHeads
             WHERE dest_id = ?1 AND retained = 1 ORDER BY gen DESC",
        )?;
        let mut rows = stmt.query([dest_id])?;
        let mut found = Vec::new();
        while let Some(row) = rows.next()? {
            let Some(state) = row.get::<_, Option<Vec<u8>>>(4)? else {
                continue;
            };
            found.push(RetainedClosure {
                publication: CreditedPublication {
                    dest_id,
                    generation: u64::try_from(row.get::<_, i64>(0)?)?,
                    head: digest_of(row.get(1)?)?,
                    manifest: BlobDigest {
                        len: u64::try_from(row.get::<_, i64>(2)?)?,
                        hash: digest_of(row.get(3)?)?,
                    },
                    state_digest: digest_of(state)?,
                    fresh_required: false,
                },
                valid: row.get(5)?,
            });
        }
        Ok(found)
    }

    /// An old head is not credit. Its state can still protect the objects of
    /// the exact manifest named by the authenticated head.
    pub(crate) fn state_for_manifest(
        &self,
        dest: i64,
        generation: u64,
        manifest: BlobDigest,
    ) -> Result<Option<[u8; 32]>> {
        self.pool
            .get()?
            .query_row(
                "SELECT state_digest FROM PublicationHeads WHERE dest_id = ?1 AND gen = ?2
             AND manifest_digest = ?3 AND manifest_len = ?4 AND state_digest IS NOT NULL",
                params![
                    dest,
                    i64::try_from(generation)?,
                    manifest.hash.as_slice(),
                    i64::try_from(manifest.len)?
                ],
                |row| row.get(0),
            )
            .optional()?
            .map(digest_of)
            .transpose()
    }

    /// Page pending closures and the exact checked base named by each attempt.
    pub(crate) fn pending_sweep_closures(
        &self,
        dest_id: i64,
        after: u64,
    ) -> Result<Vec<PendingSweepClosure>> {
        let conn = self.pool.get()?;
        let mut stmt = conn.prepare(
            "SELECT h.gen, h.state_digest, h.manifest_digest, h.manifest_len,
                    h.base_gen, b.state_digest, b.manifest_digest, b.manifest_len
             FROM PublicationHeads h LEFT JOIN PublicationHeads b
               ON b.dest_id = h.dest_id AND b.gen = h.base_gen
                 AND b.state_digest = h.base_state_digest
             WHERE h.dest_id = ?1 AND h.state = 'pending' AND h.gen > ?2
             ORDER BY h.gen LIMIT 64",
        )?;
        let rows = stmt.query_map(params![dest_id, i64::try_from(after)?], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, Vec<u8>>(1)?,
                row.get::<_, Vec<u8>>(2)?,
                row.get::<_, i64>(3)?,
                row.get::<_, Option<i64>>(4)?,
                row.get::<_, Option<Vec<u8>>>(5)?,
                row.get::<_, Option<Vec<u8>>>(6)?,
                row.get::<_, Option<i64>>(7)?,
            ))
        })?;
        rows.map(|row| {
            let (generation, state, hash, len, base_generation, base_state, base_hash, base_size) =
                row?;
            let pending = SweepClosure {
                generation: u64::try_from(generation)?,
                state_digest: digest_of(state)?,
                manifest: BlobDigest {
                    hash: digest_of(hash)?,
                    len: u64::try_from(len)?,
                },
            };
            let base = match (base_generation, base_state, base_hash, base_size) {
                (None, _, _, _) => None,
                (Some(base_generation), Some(state), Some(hash), Some(len)) => Some(SweepClosure {
                    generation: u64::try_from(base_generation)?,
                    state_digest: digest_of(state)?,
                    manifest: BlobDigest {
                        hash: digest_of(hash)?,
                        len: u64::try_from(len)?,
                    },
                }),
                _ => return Err(anyhow!("pending publication reuse base is unavailable")),
            };
            Ok(PendingSweepClosure { pending, base })
        })
        .collect()
    }

    /// The older retained witness must cover both the retirement and seal
    /// threshold. A destination without attempt state supplies no proof.
    pub(crate) fn prune_barrier_met(&self, dest_id: i64) -> Result<bool> {
        let conn = self.pool.get()?;
        conn.query_row(
            &format!(
                "SELECT NOT {BARRIER_PENDING} FROM DestinationState AS d WHERE d.dest_id = ?1"
            ),
            [dest_id],
            |row| row.get(0),
        )
        .map_err(Into::into)
    }

    /// A head in the witness gap, a kept seal, or a counted survivor can
    /// require a newer retained pair.
    pub(crate) fn advance_prune_barrier(&self, dest_id: i64, generation: u64) -> Result<()> {
        let conn = self.pool.get()?;
        let current: i64 = conn.query_row(CATALOG_GENERATION, [], |row| row.get(0))?;
        if generation > u64::try_from(current)? + 1 {
            let source = prune_barrier_source(&conn, dest_id, i64::try_from(generation)?)?;
            return Err(anyhow!(
                "Corrupt {source} at destination {dest_id}: generation {generation} exceeds catalog generation {current} plus one"
            ));
        }
        conn.execute(
            "UPDATE DestinationAttempts SET prune_barrier_gen = max(prune_barrier_gen, ?2)
             WHERE dest_id = ?1",
            params![dest_id, i64::try_from(generation)?],
        )?;
        Ok(())
    }

    /// Whether this marker still has a publication whose head might be sent.
    pub(crate) fn has_pending_publication(&self, dest_id: i64) -> Result<bool> {
        self.pool
            .get()?
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM PublicationHeads
             WHERE dest_id = ?1 AND state = 'pending' LIMIT 1)",
                [dest_id],
                |row| row.get(0),
            )
            .map_err(Into::into)
    }

    /// A failed closure check leaves its exact head and floor on record,
    /// while requiring a new generation in the retained pair.
    pub(crate) fn invalidate_retained(&self, dest_id: i64, generation: u64) -> Result<()> {
        let mut conn = self.pool.get()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "UPDATE PublicationHeads SET closure_valid = 0
             WHERE dest_id = ?1 AND gen = ?2 AND retained = 1",
            params![dest_id, i64::try_from(generation)?],
        )?;
        tx.execute(
            "UPDATE DestinationAttempts SET publication_fresh = 1
             WHERE dest_id = ?1 AND acked_gen = ?2",
            params![dest_id, i64::try_from(generation)?],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Require a fresh publication when credited evidence is unusable.
    /// Existing credit still describes what was confirmed at the destination.
    pub(crate) fn require_fresh_publication(&self, dest_id: i64) -> Result<()> {
        let mut conn = self.pool.get()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "UPDATE DestinationAttempts SET publication_fresh = 1 WHERE dest_id = ?1",
            params![dest_id],
        )?;
        tx.execute(
            "UPDATE PublicationHeads SET closure_valid = 0
             WHERE dest_id = ?1 AND gen =
               (SELECT acked_gen FROM DestinationState WHERE dest_id = ?1)",
            params![dest_id],
        )?;
        tx.execute(
            "UPDATE PublicationHeads SET state = 'cancelled'
             WHERE dest_id = ?1 AND state = 'pending' AND base_gen IS NOT NULL",
            params![dest_id],
        )?;
        finish_publications(&tx)?;
        tx.commit()?;
        Ok(())
    }

    /// A piece of the credited catalog was found missing or damaged at the
    /// destination: no closure retained there is valid any more (an older
    /// one may map the same piece), the attempts that inherit from it are
    /// given up, and the next publication is a fresh one. Credit, floors and
    /// head evidence stay as they were; `verify --repair` withdraws credit.
    pub(crate) fn distrust_closures(&self, dest_id: i64) -> Result<()> {
        let mut conn = self.pool.get()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "UPDATE DestinationAttempts SET publication_fresh = 1 WHERE dest_id = ?1",
            params![dest_id],
        )?;
        tx.execute(
            "UPDATE PublicationHeads SET closure_valid = 0
             WHERE dest_id = ?1 AND retained = 1",
            params![dest_id],
        )?;
        tx.execute(
            "UPDATE PublicationHeads SET state = 'cancelled'
             WHERE dest_id = ?1 AND state = 'pending' AND base_gen IS NOT NULL",
            params![dest_id],
        )?;
        finish_publications(&tx)?;
        tx.commit()?;
        Ok(())
    }

    /// Give up one paged attempt while retaining its exact head evidence.
    pub(crate) fn cancel_paged_publication(&self, dest_id: i64, generation: u64) -> Result<()> {
        let mut conn = self.pool.get()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "UPDATE PublicationHeads SET state = 'cancelled'
             WHERE dest_id = ?1 AND gen = ?2 AND state = 'pending'",
            params![dest_id, i64::try_from(generation)?],
        )?;
        finish_publications(&tx)?;
        tx.commit()?;
        Ok(())
    }

    /// Record that the new pieces, the manifest and the head of `generation`
    /// are confirmed at `dest_id`. The head's bytes have the BLAKE3 `head`.
    /// The newest head sets the destination's floor, and credit for the
    /// generation seals the versions it holds.
    ///
    /// Supply every confirmed piece named by the manifest in `pieces`,
    /// including pieces inherited from an earlier publication.
    ///
    /// ```compile_fail
    /// use backup::db::sqlite::SqliteCatalog;
    /// fn confirm(catalog: &SqliteCatalog) {
    ///     let _ = catalog.acknowledge(1, 1, &[0; 32]);
    /// }
    /// ```
    ///
    /// # Errors
    /// Returns an error if no such head is pending, the destination is known
    /// to have another head of that generation, or the catalog cannot be
    /// written. A piece iterator error also rolls back the acknowledgement.
    pub fn acknowledge(
        &self,
        generation: u64,
        dest_id: i64,
        head: &[u8; 32],
        pieces: impl Iterator<Item = Result<BlobDigest>>,
    ) -> Result<()> {
        let generation = i64::try_from(generation)?;
        let mut conn = self.pool.get()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        ensure!(
            has_destination_attempt(&tx, dest_id)?,
            "Cannot acknowledge a publication without destination attempt state"
        );
        let confirmed = tx.execute(
            "UPDATE PublicationHeads SET state = 'acknowledged'
             WHERE gen = ?1 AND dest_id = ?2 AND state = 'pending' AND head_digest = ?3
               AND (base_gen IS NULL OR EXISTS (
                   SELECT 1 FROM DestinationState d WHERE d.dest_id = ?2
                     AND d.acked_gen = base_gen AND d.acked_state_digest = base_state_digest
                     AND d.publication_fresh = 0
               ))",
            params![generation, dest_id, head.as_slice()],
        )?;
        if confirmed != 1 {
            return Err(Refused(format!(
                "Cannot confirm generation {generation} of the catalog at a destination it was \
                 not to be published at"
            ))
            .into());
        }
        tx.execute(
            "UPDATE PublicationHeads SET retained = 1
             WHERE gen = ?1 AND dest_id = ?2",
            params![generation, dest_id],
        )?;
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
            return Err(Refused(format!(
                "Cannot confirm generation {generation} of the catalog at a destination: \
                 another head of that generation is on record there"
            ))
            .into());
        }
        tx.execute(
            "UPDATE DestinationAttempts
             SET acked_gen = ?1,
                 acked_state_digest = (SELECT state_digest FROM PublicationHeads
                                       WHERE gen = ?1 AND dest_id = ?2),
                 publication_fresh = 0
             WHERE dest_id = ?2 AND acked_gen < ?1",
            params![generation, dest_id],
        )?;
        let third: Option<i64> = tx
            .query_row(
                "SELECT gen FROM PublicationHeads
             WHERE dest_id = ?1 AND retained = 1
             ORDER BY gen DESC LIMIT 1 OFFSET 2",
                params![dest_id],
                |row| row.get(0),
            )
            .optional()?;
        if let Some(third) = third {
            tx.execute(
                "UPDATE PublicationHeads SET retained = 0
                 WHERE gen = ?1 AND dest_id = ?2",
                params![third, dest_id],
            )?;
        }
        record_catalog_objects(&tx, dest_id, generation, pieces)?;
        tx.commit()?;
        Ok(())
    }

    /// Each destination's credited generation, with the BLAKE3 of its head,
    /// the sealed manifest's digest and length, and the local state digest.
    ///
    /// # Errors
    /// Returns an error if the catalog cannot be read.
    pub fn credited_publications(&self) -> Result<Vec<CreditedPublication>> {
        Ok(self.publication_credits()?.valid)
    }

    pub(crate) fn publication_credits(&self) -> Result<PublicationCredits> {
        let conn = self.pool.get()?;
        Self::credited_in(&conn)
    }

    /// Each credit with its evidence, or as inconsistent where it has none
    /// (`verify` and `status` ask this).
    fn credited_in(conn: &Connection) -> Result<PublicationCredits> {
        let mut stmt = conn.prepare_cached(CREDITED)?;
        let mut rows = stmt.query([])?;
        let mut credits = PublicationCredits::default();
        while let Some(row) = rows.next()? {
            let dest_id = row.get(0)?;
            let generation = u64::try_from(row.get::<_, i64>(1)?)?;
            if !row.get::<_, bool>(7)? {
                credits.inconsistent.push((dest_id, generation));
                continue;
            }
            credits.valid.push(CreditedPublication {
                dest_id,
                generation,
                head: digest_of(row.get(2)?)?,
                manifest: BlobDigest {
                    len: u64::try_from(row.get::<_, i64>(3)?)?,
                    hash: digest_of(row.get(4)?)?,
                },
                state_digest: digest_of(row.get(5)?)?,
                fresh_required: row.get(6)?,
            });
        }
        Ok(credits)
    }

    /// Take the credit of the publication `generation` from the destination
    /// `dest_id`, whose catalog or head was found gone or damaged there: the
    /// versions it sealed there are not sealed any more, and the destination
    /// is owed a fresh publication. Its floor stays where it is. Pending
    /// paged attempts survive only with checked evidence of independence.
    ///
    /// # Errors
    /// Returns an error if the catalog cannot be written.
    pub(crate) fn withdraw_credit(
        &self,
        dest_id: i64,
        generation: u64,
        independent: &[u64],
    ) -> Result<()> {
        let mut conn = self.pool.get()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let withdrawn = tx.execute(
            "UPDATE DestinationAttempts
             SET acked_gen = 0, acked_state_digest = NULL, publication_fresh = 1
             WHERE dest_id = ?1 AND acked_gen = ?2",
            params![dest_id, i64::try_from(generation)?],
        )?;
        if withdrawn != 0 {
            tx.execute(
                "UPDATE PublicationHeads SET closure_valid = 0
                 WHERE dest_id = ?1 AND gen = ?2",
                params![dest_id, i64::try_from(generation)?],
            )?;
            cancel_dependent_heads(&tx, dest_id, independent)?;
            finish_publications(&tx)?;
        }
        tx.commit()?;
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
        Ok(self
            .publication_gaps(dest_ids)?
            .into_iter()
            .filter_map(|(id, _, behind)| behind.then_some(id))
            .collect())
    }

    /// Read whether credit is below the retention barrier (the catalog that
    /// records the retention is not published there yet, which is less than
    /// [`Self::prune_barrier_met`] asks) and the latest seal together.
    pub(crate) fn publication_gaps(&self, dest_ids: &[i64]) -> Result<Vec<(i64, bool, bool)>> {
        let conn = self.pool.get()?;
        let mut stmt = conn.prepare_cached(
            "WITH latest AS (
                 SELECT version_id, needs_gen FROM Versions
                 WHERE completed_at IS NOT NULL ORDER BY version_id DESC LIMIT 1
             )
             SELECT d.dest_id, d.acked_gen IS NULL OR d.acked_gen < d.prune_barrier_gen AS pending,
                    coalesce(d.acked_gen < coalesce(h.seal_gen, latest.needs_gen), 0) AS behind
             FROM DestinationState AS d
             LEFT JOIN latest ON true
             LEFT JOIN HeldVersions AS h
               ON h.version_id = latest.version_id AND h.dest_id = d.dest_id
             WHERE pending OR behind
             ORDER BY d.dest_id",
        )?;
        let mut gaps = Vec::new();
        let mut rows = stmt.query([])?;
        while let Some(row) = rows.next()? {
            let dest_id = row.get(0)?;
            if dest_ids.contains(&dest_id) {
                gaps.push((dest_id, row.get(1)?, row.get(2)?));
            }
        }
        Ok(gaps)
    }

    /// Which of the destinations `dest_ids` are owed a catalog: one that has
    /// a completed version this catalog has, and whose credit is below what a
    /// catalog published now would give them (a version they have no catalog
    /// of, or a copy recorded written or lost since). A retention barrier
    /// also owes a publication until credit reaches it.
    ///
    /// # Errors
    /// Returns an error if the catalog cannot be read.
    pub fn owed_publication(&self, dest_ids: &[i64]) -> Result<Vec<i64>> {
        let conn = self.pool.get()?;
        let ids = owed_publication_in(&conn)?;
        Ok(ids.into_iter().filter(|id| dest_ids.contains(id)).collect())
    }

    /// Take a single-file snapshot with the layout required for page publication.
    pub(crate) fn paged_snapshot_into(&self, path: &Path) -> Result<()> {
        let conn = self.pool.get()?;
        let mut snapshot = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_WRITE
                | OpenFlags::SQLITE_OPEN_CREATE
                | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        catalog_cache(&snapshot)?;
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
        let page_size: u32 = snapshot.pragma_query_value(None, "page_size", |row| row.get(0))?;
        let auto_vacuum: u32 =
            snapshot.pragma_query_value(None, "auto_vacuum", |row| row.get(0))?;
        anyhow::ensure!(
            page_size == crate::engine::catalog_pages::PAGE_SIZE && auto_vacuum == 0,
            "the catalog snapshot must use 4 KiB pages and no auto-vacuum"
        );
        // What is sealed opens as a catalog: one that a recovery would refuse
        // is never published.
        check_catalog_format(&snapshot, path)?;
        let started = std::time::Instant::now();
        check::catalog(&snapshot)?;
        tracing::debug!("Checked the catalog snapshot in {:?}", started.elapsed());
        snapshot
            .close()
            .map_err(|(_, err)| anyhow!("The copy of the catalog cannot be closed: {err}"))?;
        Ok(())
    }

    /// Burn a paged generation without changing what any destination owes.
    pub(crate) fn reserve_paged_generation(
        &self,
        seen: u64,
    ) -> Result<Option<PublicationReservation>> {
        let mut conn = self.pool.get()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let allocated: i64 = tx.query_row(CATALOG_GENERATION, [], |row| row.get(0))?;
        let generation = u64::try_from(allocated)?.max(seen).saturating_add(1);
        if generation > GENERATION_MAX.unsigned_abs() {
            return Ok(None);
        }
        allocate_publication(&tx, i64::try_from(generation)?)?;
        tx.commit()?;
        Ok(Some(PublicationReservation(generation)))
    }

    /// Record a paged generation and the exact objects and baseline at each
    /// destination. The whole image commitment is common to all its heads.
    pub(crate) fn record_paged_publication(
        &self,
        PublicationReservation(generation): PublicationReservation,
        latest_version: u64,
        image_commitment: &[u8; 32],
        publications: &[PagedPublication],
    ) -> Result<()> {
        let generation = i64::try_from(generation)?;
        let mut conn = self.pool.get()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "INSERT INTO Publications (gen, image_commitment, latest_version, state)
             VALUES (?1, ?2, ?3, 'pending')",
            params![
                generation,
                image_commitment.as_slice(),
                i64::try_from(latest_version)?
            ],
        )?;
        for publication in publications {
            record_paged_head(&tx, generation, publication)?;
        }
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
        version_seals_in(&conn, version)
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
        self.create_scanned_version(history::unix_seconds(std::time::SystemTime::now()), None)
    }

    pub(crate) fn create_scanned_version(&self, started: i64, scanned: Option<i64>) -> Result<i64> {
        let conn = self.pool.get()?;
        history::start(&conn, started, scanned, std::env::consts::OS, None)
    }

    /// Record the files of a completed scan and which admitted destinations
    /// hold their data. The copies are already on record when the scan ends.
    ///
    /// Use the preceding version to prove coverage of unchanged entries.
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
        let files = ScanFiles::of_slice(record.scanned_files)?;
        self.record_scan_files(
            record,
            None,
            &files,
            ScanCounts {
                files: record.scanned_files.len(),
                read: record.scanned_files.len(),
                has_links: record.scanned_files.iter().any(ScannedFile::link_candidate),
                report_only: &[],
            },
            progress,
            None,
        )
        .map(|_| ())
    }

    pub(crate) fn record_scan_files(
        &self,
        record: &ScanRecord<'_>,
        start: Option<history::ScanStart<'_>>,
        files: &ScanFiles,
        counts: ScanCounts<'_>,
        progress: Option<&dyn Fn(usize)>,
        meter: Option<&crate::engine::progress::Progress>,
    ) -> Result<(i64, (ScanChanges, i64))> {
        let ScanRecord {
            version,
            scanned_files: _,
            others,
            unread,
            mounts,
            let_go,
            read_again,
            admitted,
        } = *record;
        let files = files.db();
        let mut conn = self.pool.get()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

        let check_locations = start.is_some();
        let version = if let Some(start) = start {
            history::start(
                &tx,
                start.started,
                Some(start.scanned),
                start.system,
                start.label,
            )?
        } else {
            check_open_scan_version(&tx, version)?;
            version
        };
        let same_system = history::same_system(&tx, version)?;

        // A file left out of the version was not read either.
        let left_out: Vec<UnreadRoot> = read_again
            .iter()
            .map(|path| UnreadRoot {
                path: path.clone(),
                subtree: false,
                reason: "left out: it was not the content scanned".to_string(),
                reason_code: 0,
                kind: UnreadKind::Other,
            })
            .collect();
        let carried = Carried::new(unread.iter().chain(&left_out), others);
        // The directories the scan was given: each one's own entry is keyed
        // by its own path (see [`entry_key`]).
        let roots: HashSet<PathBuf> = configured_directories(&tx)?.into_iter().collect();
        let found = found_others(others, &roots, &files)?;
        let linked = if counts.has_links {
            ScanFiles::linked(&files)?
        } else {
            Vec::new()
        };
        let groups = link_groups(&tx, version, &linked, &carried, &files)?;

        // One directory at a time: what is active in it, and what was seen of
        // each of its names, is read once, and only what differs is written.
        let mut recording = Recording {
            conn: &tx,
            version,
            groups,
            owners: history::Owners::default(),
            same_system,
            carried: &carried,
            scan_files: &files,
            attribute_sets: attributes::Sets::default(),
            carried_parent: None,
            // Read only where something is carried (see [`Recording::end`]).
            others: if carried.is_empty() {
                HashSet::new()
            } else {
                others.iter().map(|other| other.path.as_path()).collect()
            },
            visited: HashSet::new(),
            written: 0,
            changes: ScanChanges::default(),
            files: counts.files,
            progress,
            meter,
        };
        recording.scan_files(&found)?;
        recording.close_unvisited()?;
        let changes = recording.changes;
        record_mounts(&tx, version, mounts, let_go, &carried, &files)?;
        record_unread(
            &tx,
            version,
            unread.iter().chain(&left_out).chain(counts.report_only),
        )?;
        for path in read_again {
            let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
                continue;
            };
            tx.prepare_cached(
                "UPDATE StatCache SET racy = 1, attrs_seen = 0
                 WHERE entry_id = (
                     SELECT Entries.entry_id FROM Entries
                     JOIN Paths ON Paths.path_id = Entries.path_id
                     WHERE Paths.path = ?1 AND Entries.name = ?2
                       AND Entries.is_active = 1
                 )",
            )?
            .execute(params![path_bytes(parent), name.as_bytes()])?;
        }

        // Mark the version complete in the same transaction as its metadata:
        // "complete" means the file set is committed. Holding and sealing
        // are tracked for each destination. Interrupted runs never reach here.
        let completed_at = history::complete(&tx, version, counts.read, &changes)?;
        if check_locations {
            contents::check_scan_locations(&tx, version)?;
        }

        holding::hold_version_by_chunks(&tx, version, admitted)?;

        tx.commit()?;

        Ok((version, (changes, completed_at)))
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
            "SELECT path, subtree, reason_code, detail, unread_kind FROM UnreadRoots
             WHERE version_id = ?1 ORDER BY path",
        )?;
        let roots = statement
            .query_map(params![version], |row| {
                let path: Vec<u8> = row.get(0)?;
                let reason_code = row.get(2)?;
                Ok(UnreadRoot {
                    path: PathBuf::from(OsString::from_vec(path)),
                    subtree: row.get(1)?,
                    reason_code,
                    reason: row
                        .get::<_, Option<String>>(3)?
                        .unwrap_or_else(|| format!("Reason code {reason_code}")),
                    kind: UnreadKind::from_row(row, 4)?,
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
        let mut conn = self.pool.get()?;
        let tx = conn.transaction()?;
        let affected = contents::LostReferences::read(&tx)?;
        read_cached_directory(&tx, directory, &affected)
    }

    pub(crate) fn cached_scan_directory(
        &self,
        directory: &Path,
        affected: &contents::LostReferences,
    ) -> Result<CachedFiles> {
        read_cached_directory(&*self.pool.get()?, directory, affected)
    }

    pub(crate) fn stored_attribute_bytes(&self) -> Result<u64> {
        let bytes: i64 = self.pool.get()?.query_row(
            "SELECT COALESCE(sum(length(data)), 0) FROM AttributeSets",
            [],
            |row| row.get(0),
        )?;
        Ok(u64::try_from(bytes)?)
    }

    /// Count the entries of the version just recorded, including carried entries.
    pub(crate) fn current_missing_attributes(&self) -> Result<u64> {
        let count: i64 = self.pool.get()?.query_row(
            "SELECT count(*) FROM Entries INDEXED BY idx_entries_attrs_missing
             WHERE is_active = 1 AND attrs_missing != 0",
            [],
            |row| row.get(0),
        )?;
        Ok(u64::try_from(count)?)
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
        other_entries(&conn, version)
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
        Ok(self
            .view_entry_at_version(entry_id, version)?
            .map(|entry| entry.path))
    }

    pub(crate) fn view_entry_at_version(
        &self,
        entry_id: i64,
        version: i64,
    ) -> Result<Option<ViewEntry>> {
        let conn = self.pool.get()?;
        let row = conn
            .query_row(
                "SELECT Entries.entry_id, Paths.path, Entries.name, (Entries.state IN (1, 3)),
                    Entries.state, Entries.size
                 FROM Entries
                 JOIN Paths ON Paths.path_id = Entries.path_id
                 LEFT JOIN Ends USING (entry_id)
                 WHERE Entries.entry_id = ?1
                   AND Entries.kind = 'file'
                   AND EXISTS (SELECT 1 FROM Versions WHERE version_id = ?2 AND completed_at IS NOT NULL)
                   AND Entries.first_version <= ?2
                   AND (Ends.last_version IS NULL OR Ends.last_version >= ?2)",
                params![entry_id, version],
                view_entry,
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

    /// Whether recovery is on record and no newer version has completed.
    pub(crate) fn before_first_recovered_version(&self) -> Result<bool> {
        Ok(self.pool.get()?.query_row(
            "SELECT EXISTS (
                 SELECT 1 FROM (
                     SELECT latest_version FROM Publications
                     WHERE recovered = 1 ORDER BY gen DESC LIMIT 1
                 ) AS recovery
                 WHERE NOT EXISTS (
                     SELECT 1 FROM Versions
                     WHERE version_id > recovery.latest_version AND completed_at IS NOT NULL
                 )
             )",
            [],
            |row| row.get(0),
        )?)
    }

    /// The version `version` of the backup `name`, when a run completed it
    /// and it was not removed: what every command that takes a version asks.
    ///
    /// # Errors
    /// Returns an error that says the version was removed by prune when it
    /// was, that the backup has no such version otherwise, or that the
    /// catalog cannot be read.
    pub fn completed_version(&self, name: &str, version: i64) -> Result<i64> {
        let conn = self.pool.get()?;
        completed_version_in(&conn, name, version)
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

    /// The latest version of the catalog published as generation
    /// `generation`, when this catalog knows that publication.
    ///
    /// # Errors
    /// Returns an error if the catalog cannot be read.
    pub fn publication_version(&self, generation: u64) -> Result<Option<u64>> {
        let conn = self.pool.get()?;
        let version = conn
            .query_row(
                PUBLICATION_VERSION,
                params![i64::try_from(generation)?],
                |row| row.get::<_, i64>(0),
            )
            .optional()?;
        Ok(version.map(u64::try_from).transpose()?)
    }

    /// When `version` was completed (Unix seconds, by the clock of the host
    /// that ran it), and how many versions are completed and not pruned.
    ///
    /// # Errors
    /// Returns an error if the version metadata cannot be read.
    pub fn completion(&self, version: i64) -> Result<(Option<i64>, u64)> {
        let conn = self.pool.get()?;
        let at = conn
            .query_row(VERSION_COMPLETED_AT, params![version], |row| {
                row.get::<_, Option<i64>>(0)
            })
            .optional()?
            .flatten();
        let count: i64 = conn.query_row(COMPLETED_VERSIONS, [], |row| row.get(0))?;
        Ok((at, u64::try_from(count)?))
    }

    /// Return the unix timestamp (seconds) a version was recorded.
    ///
    /// # Errors
    /// Returns an error if the version metadata cannot be read.
    pub fn version_timestamp(&self, version: i64) -> Result<Option<i64>> {
        let conn = self.pool.get()?;

        let timestamp = conn
            .query_row(
                "SELECT started_at FROM Versions WHERE version_id = ?1",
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
        if !matches!(
            table,
            "Contents" | "Entries" | "StatCache" | "Chunks" | "Packs" | "PackCopies"
        ) {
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

        Ok(conn.query_row("SELECT COUNT(*) FROM Contents", [], |row| row.get(0))?)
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
            "SELECT COUNT(*) FROM Entries WHERE is_active = 1 AND kind = 'file'",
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

const ADOPT_RETIRING_PAGE: &str = "SELECT pack_id, dest_id FROM PackCopies
    WHERE (pack_id, dest_id) > (?1, ?2) AND state IN ('retiring', 'deleted')
    ORDER BY pack_id, dest_id LIMIT 64";
const ADOPT_ORPHAN_MAP: &str = "UPDATE Packs SET orphaned = 1 WHERE pack_id = ?1";
const ADOPT_DELETE_RETIRING: &str = "DELETE FROM PackCopies WHERE pack_id = ?1 AND dest_id = ?2";

fn discard_retiring_copies(tx: &Transaction<'_>) -> Result<()> {
    let mut after = (0_i64, 0_i64);
    loop {
        let page = {
            let mut query = tx.prepare_cached(ADOPT_RETIRING_PAGE)?;
            query
                .query_map(params![after.0, after.1], |row| {
                    Ok((row.get(0)?, row.get(1)?))
                })?
                .collect::<rusqlite::Result<Vec<(i64, i64)>>>()?
        };
        if page.is_empty() {
            break;
        }
        for (pack, dest) in page {
            tx.execute(ADOPT_ORPHAN_MAP, [pack])?;
            tx.execute(ADOPT_DELETE_RETIRING, params![pack, dest])?;
            after = (pack, dest);
        }
    }
    Ok(())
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
    CREATE INDEX idx_entries_version
        ON Entries(first_version);

    CREATE UNIQUE INDEX idx_entries_one_active
        ON Entries(path_id, name)
        WHERE is_active = 1;

    CREATE INDEX idx_ends_version ON Ends(last_version);

    CREATE TRIGGER ends_close_entry AFTER INSERT ON Ends
    BEGIN
        SELECT CASE WHEN NEW.last_version <
            (SELECT first_version FROM Entries WHERE entry_id = NEW.entry_id)
        THEN RAISE(ABORT, 'entry ends before it starts') END;
        UPDATE Entries SET is_active = 0 WHERE entry_id = NEW.entry_id;
    END;

    -- Find the entries of a content across all versions.
    CREATE INDEX idx_entries_content
        ON Entries(content_id);

    CREATE INDEX idx_entries_active_content
        ON Entries(content_id) WHERE is_active = 1 AND content_id IS NOT NULL;
";

const LINK_SCHEMA: &str = "
    CREATE TABLE LinkGroups (
        link_group INTEGER PRIMARY KEY AUTOINCREMENT,
        first_version INTEGER NOT NULL CHECK (first_version > 0)
    ) STRICT;

    -- The names a set has now, asked for each set a scan finds.
    CREATE INDEX idx_entries_link_group
        ON Entries(link_group)
        WHERE link_group IS NOT NULL AND is_active = 1;

    -- Retention can release a group only after its last historical name.
    CREATE INDEX idx_entries_link_group_history
        ON Entries(link_group) WHERE link_group IS NOT NULL;
";

const UNREAD_SCHEMA: &str = "
        -- What the scan of a version could not read, nor tell absent: a
        -- file, or a directory (subtree: and all that is below it). What
        -- the version before had there is carried into the version.
        CREATE TABLE UnreadRoots (
            version_id INTEGER NOT NULL REFERENCES Versions(version_id),
            path BLOB NOT NULL,
            subtree INTEGER NOT NULL CHECK (subtree IN (0, 1)),
            reason_code INTEGER NOT NULL CHECK (reason_code >= 0 OR (reason_code = -1 AND subtree = 1)),
            detail TEXT,
            unread_kind INTEGER NOT NULL DEFAULT 0 CHECK (unread_kind BETWEEN 0 AND 2),
            PRIMARY KEY (version_id, path)
        ) STRICT, WITHOUT ROWID;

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
        ) STRICT, WITHOUT ROWID;";

// A range belongs to the smallest aligned power-of-two block covering it.
// Its endpoints straddle that block's midpoint, so a lookup inside the block
// needs just one endpoint to find all matching ranges.
macro_rules! catalog_range_sql {
    (@hex) => {
        "ltrim(printf('%x', (first_gen | last_gen) - (first_gen & last_gen)), '0')"
    };
    (@bits) => {
        concat!(
            "(max(0, length(", catalog_range_sql!(@hex), ") - 1) * 4 ",
            "+ (substr(", catalog_range_sql!(@hex), ", 1, 1) >= '1') ",
            "+ (substr(", catalog_range_sql!(@hex), ", 1, 1) >= '2') ",
            "+ (substr(", catalog_range_sql!(@hex), ", 1, 1) >= '4') ",
            "+ (substr(", catalog_range_sql!(@hex), ", 1, 1) >= '8'))",
        )
    };
    (@block) => { concat!("(first_gen >> ", catalog_range_sql!(@bits), ")") };
}

const CATALOG_RANGE_INDEXES: &str = concat!(
    "CREATE INDEX idx_catalog_objects_by_start ON CatalogObjects (dest_id, ",
    catalog_range_sql!(@bits),
    ", ",
    catalog_range_sql!(@block),
    ", first_gen);
     CREATE INDEX idx_catalog_objects_by_end ON CatalogObjects (dest_id, ",
    catalog_range_sql!(@bits),
    ", ",
    catalog_range_sql!(@block),
    ", last_gen);",
);

/// The tables that say where the packs and the catalogs are: the
/// destinations, the pack copies a destination holds, the versions
/// a destination holds in full and those it has sealed, the catalogs published
/// at them, and the pack write intents that may have left an object there.
const DESTINATION_SCHEMA: &str = "
    -- Where the packs are stored. `target` is a path or an `s3://` URL.
    -- Credentials are never kept here: `credential_ref` only names where a
    -- backend finds them. created_at is Unix seconds.
    --
    -- `ident` is the identity written in the destination's marker when it
    -- was enrolled. `acked_gen` is the last generation whose catalog and head
    -- are confirmed there (0: none): the credit a seal needs. Paged credit
    -- also selects its state by digest. Publication debt can require a fresh
    -- image regardless of the credit. `floor_gen` and
    -- `floor_head` are the newest authenticated head known to be there (the
    -- digest of its bytes), which the destination may never go below: a
    -- confirmation raises both, and a recovered catalog knows the floor of
    -- its source before any credit. Generations go up to GENERATION_MAX.
    -- pack_hold_dirty marks a new destination, an added pack copy, or a
    -- completed version skipped since holding was checked there.
    CREATE TABLE Destinations (
        dest_id INTEGER PRIMARY KEY AUTOINCREMENT CHECK (dest_id > 0),
        kind TEXT NOT NULL CHECK (kind IN ('filesystem', 's3', 'detached')),
        target TEXT NOT NULL UNIQUE,
        ident BLOB UNIQUE CHECK (length(ident) = 16),
        created_at INTEGER NOT NULL DEFAULT (unixepoch()),
        floor_gen INTEGER NOT NULL DEFAULT 0
            CHECK (floor_gen BETWEEN 0 AND 4611686018427387904),
        floor_head BLOB CHECK (length(floor_head) = 32),
        s3_retention_mode TEXT CHECK (s3_retention_mode IN ('COMPLIANCE', 'GOVERNANCE')),
        s3_retention_days INTEGER CHECK (s3_retention_days BETWEEN 1 AND 365),
        host_can_delete INTEGER NOT NULL DEFAULT 0 CHECK (host_can_delete IN (0, 1)),
        term_seen INTEGER NOT NULL DEFAULT 0 CHECK (term_seen >= 0),
        size_limit INTEGER CHECK (size_limit > 0),
        CHECK ((s3_retention_mode IS NULL) = (s3_retention_days IS NULL)),
        CHECK (s3_retention_mode IS NULL OR kind IN ('s3', 'detached')),
        CHECK ((floor_gen = 0) = (floor_head IS NULL)),
        CHECK (floor_gen = 0 OR ident IS NOT NULL),
        CHECK (kind = 's3' OR ident IS NOT NULL)
    ) STRICT;

    CREATE TABLE DestinationAttempts (
        dest_id INTEGER PRIMARY KEY REFERENCES Destinations(dest_id) ON DELETE CASCADE,
        acked_gen INTEGER NOT NULL DEFAULT 0 CHECK (acked_gen BETWEEN 0 AND 4611686018427387904),
        acked_state_digest BLOB CHECK (length(acked_state_digest) = 32),
        publication_fresh INTEGER NOT NULL DEFAULT 0 CHECK (publication_fresh IN (0, 1)),
        pack_hold_dirty INTEGER NOT NULL DEFAULT 1 CHECK (pack_hold_dirty IN (0, 1)),
        prune_barrier_gen INTEGER NOT NULL DEFAULT 0
            CHECK (prune_barrier_gen BETWEEN 0 AND 4611686018427387904),
        CHECK ((acked_gen = 0) = (acked_state_digest IS NULL))
    ) STRICT;

    CREATE TRIGGER destination_initial_attempt AFTER INSERT ON Destinations
    BEGIN
        INSERT INTO DestinationAttempts(dest_id) VALUES (NEW.dest_id);
    END;

    CREATE TRIGGER destination_credit_floor BEFORE UPDATE OF acked_gen ON DestinationAttempts
    WHEN NEW.acked_gen > (SELECT floor_gen FROM Destinations WHERE dest_id = NEW.dest_id)
    BEGIN
        SELECT RAISE(ABORT, 'destination credit exceeds the floor');
    END;

    CREATE TRIGGER destination_floor_credit BEFORE UPDATE OF floor_gen ON Destinations
    WHEN NEW.floor_gen < (SELECT acked_gen FROM DestinationAttempts WHERE dest_id = NEW.dest_id)
    BEGIN
        SELECT RAISE(ABORT, 'destination floor is below the credited head');
    END;

    CREATE VIEW DestinationState AS
        SELECT d.*, a.acked_gen, a.acked_state_digest, a.publication_fresh,
               a.pack_hold_dirty, a.prune_barrier_gen
        FROM Destinations AS d LEFT JOIN DestinationAttempts AS a USING (dest_id);

    CREATE TABLE CatalogObjects (
        dest_id INTEGER NOT NULL REFERENCES Destinations(dest_id) ON DELETE CASCADE,
        kind TEXT NOT NULL CHECK (kind IN ('manifest', 'piece')),
        hash BLOB NOT NULL CHECK (length(hash) = 32),
        len INTEGER NOT NULL CHECK (len > 0),
        first_gen INTEGER NOT NULL CHECK (first_gen > 0),
        last_gen INTEGER NOT NULL CHECK (last_gen BETWEEN first_gen AND 4611686018427387904),
        CHECK (kind != 'manifest' OR first_gen = last_gen),
        PRIMARY KEY (dest_id, kind, hash, first_gen)
    ) STRICT, WITHOUT ROWID;

    -- The generations of the catalog, in one row. `catalog_gen` is the
    -- highest generation allocated (0: none). `copies_changed_gen` is the
    -- generation owed to every destination after a copy is recorded or lost.
    -- `losses` counts the copies that counted and were recorded lost: a check,
    -- which takes no lock, tells by it whether one was while it went on.
    CREATE TABLE Generations (
        one INTEGER PRIMARY KEY CHECK (one = 1),
        catalog_gen INTEGER NOT NULL DEFAULT 0
            CHECK (catalog_gen BETWEEN 0 AND 4611686018427387904),
        copies_changed_gen INTEGER NOT NULL DEFAULT 0
            CHECK (copies_changed_gen BETWEEN 0 AND 4611686018427387905),
        losses INTEGER NOT NULL DEFAULT 0 CHECK (losses >= 0)
    ) STRICT;
    INSERT INTO Generations (one) VALUES (1);

    -- A completed version is held once every chunk has a copy there.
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
    -- entries and the pack maps and keys needed to restore them (`seal_gen`).
    -- Such a version can be recovered from that destination alone.
    CREATE VIEW VersionSeals AS
        SELECT HeldVersions.version_id, HeldVersions.dest_id
        FROM HeldVersions
        JOIN DestinationAttempts ON DestinationAttempts.dest_id = HeldVersions.dest_id
        WHERE DestinationAttempts.acked_gen >= HeldVersions.seal_gen;

    -- A catalog generation records its image commitment and latest completed
    -- version.
    -- An attempt starts 'pending'. Settling marks it 'published' when no heads
    -- are pending, including when all its heads were cancelled or removed.
    -- Recovery records a 'published' generation. No generation is used again.
    CREATE TABLE Publications (
        gen INTEGER PRIMARY KEY CHECK (gen BETWEEN 1 AND 4611686018427387904),
        image_commitment BLOB NOT NULL CHECK (length(image_commitment) = 32),
        latest_version INTEGER NOT NULL CHECK (latest_version >= 1),
        state TEXT NOT NULL CHECK (state IN ('pending', 'published')),
        recovered INTEGER NOT NULL DEFAULT 0 CHECK (recovered IN (0, 1))
    ) STRICT;

    -- The head of a publication at one destination (it binds the
    -- destination's ident): the BLAKE3 of its bytes, recorded before it is
    -- written; 'acknowledged' once the catalog and the head are confirmed
    -- there. A cancelled head still identifies an exact publication made
    -- here. Paged heads carry a manifest and a digest for their local state.
    -- A reused map also records its exact credit and state digest.
    -- Retained selects the latest two acknowledged heads with local state.
    -- Closure validity can be withdrawn without losing exact head evidence.
    -- Prune proof survives a stopped send and requires inherited piece reads.
    CREATE TABLE PublicationHeads (
        gen INTEGER NOT NULL,
        dest_id INTEGER NOT NULL,
        head_digest BLOB NOT NULL CHECK (length(head_digest) = 32),
        state TEXT NOT NULL CHECK (state IN ('pending', 'acknowledged', 'cancelled')),
        manifest_len INTEGER NOT NULL CHECK (manifest_len > 0),
        manifest_digest BLOB NOT NULL CHECK (length(manifest_digest) = 32),
        state_digest BLOB CHECK (length(state_digest) = 32),
        retained INTEGER NOT NULL DEFAULT 0 CHECK (retained IN (0, 1)),
        closure_valid INTEGER NOT NULL DEFAULT 1 CHECK (closure_valid IN (0, 1)),
        prune_proof INTEGER NOT NULL DEFAULT 0 CHECK (prune_proof IN (0, 1)),
        base_gen INTEGER CHECK (base_gen > 0 AND base_gen < gen),
        base_state_digest BLOB CHECK (length(base_state_digest) = 32),

        CHECK (state_digest IS NOT NULL OR state = 'acknowledged'),
        CHECK ((base_gen IS NULL) = (base_state_digest IS NULL)),
        CHECK (base_gen IS NULL OR state_digest IS NOT NULL),
        PRIMARY KEY (gen, dest_id),
        FOREIGN KEY (gen) REFERENCES Publications(gen),
        FOREIGN KEY (dest_id) REFERENCES Destinations(dest_id) ON DELETE CASCADE
    ) STRICT, WITHOUT ROWID;

    -- Removing a destination clears its credit and floor. Its exact heads
    -- still identify publications made here if the same marker comes back.
    CREATE TABLE ArchivedPublicationHeads (
        ident BLOB NOT NULL CHECK (length(ident) = 16),
        layout TEXT NOT NULL CHECK (layout IN ('filesystem', 's3')),
        gen INTEGER NOT NULL REFERENCES Publications(gen),
        head_digest BLOB NOT NULL CHECK (length(head_digest) = 32),
        PRIMARY KEY (ident, layout, gen)
    ) STRICT, WITHOUT ROWID;

    CREATE TRIGGER archive_publication_heads BEFORE DELETE ON Destinations
    WHEN OLD.ident IS NOT NULL
    BEGIN
        INSERT INTO ArchivedPublicationHeads (ident, layout, gen, head_digest)
        SELECT OLD.ident, CASE
            WHEN OLD.kind = 'detached' AND OLD.target GLOB 'detached-s3:*' THEN 's3'
            WHEN OLD.kind = 'detached' THEN 'filesystem'
            ELSE OLD.kind
        END, gen, head_digest
        FROM PublicationHeads WHERE dest_id = OLD.dest_id;
    END;

    CREATE INDEX idx_heldversions_destination
        ON HeldVersions(dest_id, version_id);

    CREATE INDEX idx_publicationheads_destination
        ON PublicationHeads(dest_id, gen);

    CREATE INDEX idx_publicationheads_pending
        ON PublicationHeads(dest_id, gen) WHERE state = 'pending';

    CREATE INDEX idx_publicationheads_retained
        ON PublicationHeads(dest_id, gen) WHERE retained = 1;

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
    use std::os::unix::fs::OpenOptionsExt as _;
    let db_path = &catalog_file(db_path)?;
    // A file with something in it is only looked at: it must already be a
    // catalog in this format, and a writable connection would change it (it
    // checkpoints a write-ahead log, for one).
    if let Ok(metadata) = std::fs::metadata(db_path) {
        let conn = probe::open(db_path)?;
        if metadata.len() > 0 {
            return check_catalog_format(&conn, db_path);
        }
    }

    // A catalog made here is the owner's alone, whatever the umask: it holds
    // every path in plain text, and SQLite gives its journal files (`-wal`,
    // `-shm`) the mode of the database. An empty file that is there keeps its
    // own.
    match std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(db_path)
    {
        Ok(_) => {}
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(err) => {
            return Err(anyhow!("Cannot create {}: {err}", escaped_path(db_path)));
        }
    }
    let mut conn = Connection::open(db_path)?;
    conn.pragma_update(None, "page_size", crate::engine::catalog_pages::PAGE_SIZE)?;
    conn.pragma_update(None, "auto_vacuum", "NONE")?;
    // Decide and create under one write lock: only a database with nothing in it
    // and no mark of its own is initialized.
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let objects: i64 = tx.query_row("SELECT COUNT(*) FROM sqlite_master", [], |row| row.get(0))?;
    if objects != 0 || format_number(&tx)? != 0 || application_id(&tx)? != 0 {
        return check_catalog_format(&tx, db_path);
    }

    tx.execute_batch(CONFIG_SCHEMA)?;
    tx.execute_batch(METADATA_SCHEMA)?;
    tx.execute_batch(&[ENTRY_INDEXES, STAT_CACHE_SCHEMA, LINK_SCHEMA, UNREAD_SCHEMA].concat())?;
    tx.execute_batch(DESTINATION_SCHEMA)?;
    tx.execute_batch(CATALOG_RANGE_INDEXES)?;
    tx.execute_batch(packs::SCHEMA)?;
    tx.execute_batch(format1::publications::SCHEMA)?;
    tx.execute_batch(pack_reads::SCHEMA)?;
    tx.execute_batch(delete_intents::SCHEMA)?;
    tx.execute_batch(contents::SCHEMA)?;
    tx.execute_batch(attributes::SCHEMA)?;
    tx.execute_batch(images::SCHEMA)?;
    tx.execute_batch(images::expiry::SCHEMA)?;
    tx.pragma_update(None, "application_id", APPLICATION_ID)?;
    tx.pragma_update(None, "user_version", CATALOG_FORMAT)?;
    tx.commit()?;

    Ok(())
}

const CONFIG_SCHEMA: &str = "CREATE TABLE Config (
            name TEXT PRIMARY KEY,
            value TEXT NOT NULL
        ) STRICT";

const METADATA_SCHEMA: &str = "CREATE TABLE Contents (
            content_id INTEGER PRIMARY KEY AUTOINCREMENT CHECK (content_id > 0),
            form INTEGER NOT NULL CHECK (form IN (0, 1, 2)),
            hash BLOB CHECK (length(hash) = 32),
            chunk_id INTEGER REFERENCES Chunks(chunk_id),
            size INTEGER NOT NULL CHECK (size >= 0),
            chunks INTEGER NOT NULL CHECK (chunks >= 0),
            profile INTEGER NOT NULL CHECK (profile = 1),
            CHECK (
                (form = 0 AND hash IS NULL AND chunk_id IS NULL AND size = 0 AND chunks = 0)
                OR (form = 1 AND hash IS NULL AND chunk_id IS NOT NULL AND size > 0 AND chunks = 1)
                OR (form = 2 AND hash IS NOT NULL AND chunk_id IS NULL AND size > 0 AND chunks >= 2)
            )
        ) STRICT;
        CREATE UNIQUE INDEX idx_contents_empty ON Contents(profile) WHERE form = 0;
        CREATE UNIQUE INDEX idx_contents_one ON Contents(chunk_id, profile) WHERE form = 1;
        CREATE INDEX idx_contents_chunk ON Contents(chunk_id) WHERE chunk_id IS NOT NULL;
        CREATE UNIQUE INDEX idx_contents_many ON Contents(hash, profile) WHERE form = 2;

        CREATE TABLE Paths (
            path_id INTEGER PRIMARY KEY AUTOINCREMENT,
            path BLOB NOT NULL UNIQUE
        ) STRICT;

        CREATE TABLE Names (
            name_id INTEGER PRIMARY KEY AUTOINCREMENT,
            kind TEXT NOT NULL CHECK (kind IN ('user', 'group')),
            name BLOB NOT NULL,
            UNIQUE (kind, name)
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
            entry_id INTEGER PRIMARY KEY AUTOINCREMENT,
            path_id INTEGER NOT NULL,
            name BLOB NOT NULL,
            kind TEXT NOT NULL
                CHECK (kind IN ('file', 'dir', 'symlink', 'fifo', 'socket', 'char', 'block')),
            content_id INTEGER,
            size INTEGER,
            target BLOB,
            rdev_major INTEGER,
            rdev_minor INTEGER,
            first_version INTEGER NOT NULL CHECK (first_version > 0),
            mode INTEGER NOT NULL CHECK (mode BETWEEN 0 AND 4095),
            uid INTEGER NOT NULL CHECK (uid BETWEEN 0 AND 4294967295),
            gid INTEGER NOT NULL CHECK (gid BETWEEN 0 AND 4294967295),
            user_name_id INTEGER REFERENCES Names(name_id),
            group_name_id INTEGER REFERENCES Names(name_id),
            mtime_sec INTEGER NOT NULL,
            mtime_nsec INTEGER NOT NULL CHECK (mtime_nsec BETWEEN 0 AND 999999999),
            btime_sec INTEGER,
            btime_nsec INTEGER CHECK (btime_nsec BETWEEN 0 AND 999999999),
            flags INTEGER,
            state INTEGER NOT NULL DEFAULT 0 CHECK (state BETWEEN 0 AND 3),
            link_group INTEGER,
            attrs_id INTEGER REFERENCES AttributeSets(set_id),
            attrs_state INTEGER NOT NULL DEFAULT 4 CHECK (attrs_state BETWEEN 0 AND 4),
            acl_state INTEGER NOT NULL DEFAULT 4 CHECK (acl_state BETWEEN 0 AND 4),
            flags_state INTEGER NOT NULL DEFAULT 4 CHECK (flags_state BETWEEN 0 AND 4),
            is_active INTEGER NOT NULL DEFAULT 1 CHECK (is_active IN (0, 1)),

            FOREIGN KEY (path_id) REFERENCES Paths(path_id),
            FOREIGN KEY (content_id) REFERENCES Contents(content_id),
            FOREIGN KEY (link_group) REFERENCES LinkGroups(link_group),
            CHECK ((kind = 'file') = (content_id IS NOT NULL)),
            CHECK ((kind = 'file') = (size IS NOT NULL) AND coalesce(size, 0) >= 0),
            CHECK ((kind = 'symlink') = (target IS NOT NULL)),
            CHECK (target IS NULL OR (length(target) > 0 AND instr(target, x'00') = 0)),
            CHECK ((kind IN ('char', 'block')) = (rdev_major IS NOT NULL)),
            CHECK ((rdev_major IS NULL) = (rdev_minor IS NULL)),
            CHECK (rdev_major BETWEEN 0 AND 4294967295 AND rdev_minor BETWEEN 0 AND 4294967295),
            CHECK ((btime_sec IS NULL) = (btime_nsec IS NULL)),
            CHECK ((flags IS NOT NULL) = (flags_state = 1)),
            CHECK (attrs_id IS NULL OR attrs_state = 1 OR acl_state = 1),
            CHECK (state NOT IN (1, 3) OR kind = 'file'),
            CHECK (link_group IS NULL OR kind = 'file'),
            CHECK (name <> x'' OR kind = 'dir'),

            UNIQUE(path_id, name, first_version)
        ) STRICT;

        CREATE TABLE Ends (
            entry_id INTEGER PRIMARY KEY REFERENCES Entries(entry_id) ON DELETE CASCADE,
            last_version INTEGER NOT NULL CHECK (last_version > 0)
        ) STRICT;

        -- Keep the run's generation for growth accounting. Version edits
        -- can advance the generation required to publish the current row.
        CREATE TABLE Versions (
            version_id INTEGER PRIMARY KEY AUTOINCREMENT,
            started_at INTEGER NOT NULL DEFAULT (unixepoch()),
            scanned_at INTEGER,
            completed_at INTEGER,
            as_of INTEGER,
            label TEXT CHECK (length(CAST(label AS BLOB)) BETWEEN 1 AND 200),
            pinned INTEGER NOT NULL DEFAULT 0 CHECK (pinned IN (0, 1)),
            system TEXT NOT NULL DEFAULT 'linux' CHECK (system IN ('linux', 'freebsd', 'macos')),
            files_read INTEGER NOT NULL DEFAULT 0 CHECK (files_read >= 0),
            files_carried INTEGER NOT NULL DEFAULT 0 CHECK (files_carried >= 0),
            files_unread INTEGER NOT NULL DEFAULT 0 CHECK (files_unread >= 0),
            files_torn INTEGER NOT NULL DEFAULT 0 CHECK (files_torn >= 0),
            meta_omitted INTEGER NOT NULL DEFAULT 0 CHECK (meta_omitted >= 0),
            created_gen INTEGER NOT NULL
                CHECK (created_gen BETWEEN 1 AND 4611686018427387905),
            needs_gen INTEGER NOT NULL
                CHECK (needs_gen BETWEEN created_gen AND 4611686018427387905),
            CHECK (completed_at IS NULL OR scanned_at IS NOT NULL)
        ) STRICT;

        -- Local evidence for diagnostics and the destination-growth estimate.
        CREATE TABLE PrunedVersions (
            version_id INTEGER PRIMARY KEY CHECK (version_id > 0),
            created_gen INTEGER NOT NULL
                CHECK (created_gen BETWEEN 1 AND 4611686018427387905)
        ) STRICT;

        CREATE INDEX idx_versions_kept ON Versions(version_id) WHERE completed_at IS NOT NULL;

        CREATE UNIQUE INDEX idx_versions_label ON Versions(label) WHERE label IS NOT NULL;

        CREATE INDEX idx_versions_completed
            ON Versions(coalesce(as_of, completed_at) DESC, version_id DESC)
            WHERE completed_at IS NOT NULL;

        CREATE TABLE Sources (
            source_id INTEGER PRIMARY KEY AUTOINCREMENT CHECK (source_id > 0),
            kind TEXT NOT NULL CHECK (kind IN ('dir', 'file')),
            path BLOB NOT NULL,
            explicit INTEGER NOT NULL CHECK (explicit IN (0, 1)),
            profile INTEGER NOT NULL CHECK (profile = 1),
            added_at INTEGER NOT NULL DEFAULT (unixepoch()),
            UNIQUE (kind, path)
        ) STRICT;

        CREATE TABLE Excludes (
            pattern BLOB PRIMARY KEY CHECK (length(pattern) > 0),
            added_at INTEGER NOT NULL DEFAULT (unixepoch())
        ) STRICT, WITHOUT ROWID;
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

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum CatalogFormat {
    Current,
    TooOld(i64),
    Newer(i64),
    Foreign,
}

fn classify(conn: &Connection) -> Result<CatalogFormat> {
    // Read the mark and format together. Initialization
    // already holds a transaction; a plain probe needs one of its own.
    let _read = conn
        .is_autocommit()
        .then(|| conn.unchecked_transaction())
        .transpose()?;
    if application_id(conn)? != APPLICATION_ID {
        return Ok(CatalogFormat::Foreign);
    }
    Ok(CatalogFormat::marked(format_number(conn)?))
}

/// A catalog whose format this release does not support. Typed so that
/// `show` can list the refusal beside the other backups.
#[derive(Debug)]
pub(crate) struct UnsupportedFormat(String);

impl std::fmt::Display for UnsupportedFormat {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for UnsupportedFormat {}

impl CatalogFormat {
    fn marked(format: i64) -> Self {
        match format.cmp(&CATALOG_FORMAT) {
            std::cmp::Ordering::Equal => Self::Current,
            std::cmp::Ordering::Less => Self::TooOld(format),
            std::cmp::Ordering::Greater => Self::Newer(format),
        }
    }

    fn require_current(self) -> Result<()> {
        match self {
            Self::Current => Ok(()),
            Self::TooOld(format) | Self::Newer(format) => Err(UnsupportedFormat(format!(
                "Catalog format {format} is not supported by this release of backup."
            ))
            .into()),
            Self::Foreign => Err(anyhow!("Not a backup catalog.")),
        }
    }
}

fn check_catalog_format(conn: &Connection, path: &Path) -> Result<()> {
    classify(conn)
        .map_err(|err| read_error(path, err))?
        .require_current()
}

/// Read the backup public key from a `SQLite` database.
/// # Errors
/// Returns an error if the database cannot be read or the stored key is invalid.
pub fn get_public_key(db_path: &Path) -> Result<PublicKey> {
    let db_path = &catalog_file(db_path)?;
    let conn = probe::open(db_path)?;
    check_catalog_format(&conn, db_path)?;

    public_key_in(&conn).map_err(|err| read_error(db_path, err))
}

// Take the format and key from the same SQLite snapshot. Catalogs in
// other formats cannot establish identity for this recovery.
pub(crate) fn recovery_public_key(path: &Path) -> Result<Option<PublicKey>> {
    let result = read_probe(&catalog_file(path)?, probe::open, |conn| {
        let _read = conn.unchecked_transaction()?;
        classify(conn)?.require_current()?;
        public_key_in(conn)
    });
    match result {
        Ok((_, key)) => Ok(Some(key)),
        Err(err) if err.is::<UnsupportedFormat>() => Ok(None),
        Err(err) => Err(err),
    }
}

/// The public key that a catalog holds.
fn public_key_in(conn: &Connection) -> Result<PublicKey> {
    let mut stmt = conn.prepare("SELECT value FROM Config WHERE name='public_key'")?;

    let key: String = stmt.query_row([], |row| row.get(0))?;

    decode_public_key(&key)
}

fn decode_public_key(key: &str) -> Result<PublicKey> {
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

// Keep caches and temporary query results bounded on every catalog connection.
fn catalog_cache(conn: &Connection) -> rusqlite::Result<()> {
    conn.execute_batch(
        "PRAGMA main.cache_size = -2048;
         PRAGMA temp_store = FILE;
         PRAGMA temp.cache_size = -2048;",
    )
}

struct CatalogManager {
    sqlite: SqliteConnectionManager,
    reader: Option<Arc<crate::engine::lock::HeldLock>>,
}

impl ManageConnection for CatalogManager {
    type Connection = CatalogConnection;
    type Error = rusqlite::Error;

    fn connect(&self) -> rusqlite::Result<Self::Connection> {
        Ok(CatalogConnection {
            conn: self.sqlite.connect()?,
            reader: self.reader.clone(),
        })
    }

    fn is_valid(&self, conn: &mut Self::Connection) -> rusqlite::Result<()> {
        self.sqlite.is_valid(conn)
    }

    fn has_broken(&self, conn: &mut Self::Connection) -> bool {
        self.sqlite.has_broken(conn)
    }
}

fn enable_wal(conn: &Connection) -> rusqlite::Result<()> {
    let mode: String = conn.query_row("PRAGMA main.journal_mode = WAL", [], |row| row.get(0))?;
    if !mode.eq_ignore_ascii_case("wal") {
        return Err(rusqlite::Error::SqliteFailure(
            rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_ERROR),
            Some(format!(
                "Cannot enable WAL for the catalog: journal mode is {mode}"
            )),
        ));
    }
    Ok(())
}

fn writable_manager(db_file: &Path, wal: bool) -> SqliteConnectionManager {
    // A commit is on disk when it returns (`synchronous = FULL`): what a command
    // does next relies on it. The pack map, wraps and write intent must survive
    // a power failure before a pack is sent. Its copy counts once the commit
    // recording it is durable.
    // On macOS a sync reaches the disk only with `fullfsync` (elsewhere the
    // setting does nothing).
    SqliteConnectionManager::file(db_file)
        .with_flags(OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX)
        .with_init(move |conn| {
            catalog_cache(conn)?;
            if wal {
                enable_wal(conn)?;
            }
            conn.execute_batch(
                "PRAGMA synchronous = FULL;
                 PRAGMA fullfsync = ON;
                 PRAGMA foreign_keys = ON;",
            )
        })
}

fn create_connection_pool(db_file: &Path, wal: bool) -> Result<Arc<Pool<CatalogManager>>> {
    pool_of(
        CatalogManager {
            sqlite: writable_manager(db_file, wal),
            reader: None,
        },
        Arc::new(pool_threads()),
    )
}

/// One connection per logical CPU (falling back to 1), capped at 32. `SQLite`
/// serializes writers under WAL, so a larger pool mainly helps concurrent reads.
pub(crate) fn pool_size() -> Result<u32> {
    let logical = std::thread::available_parallelism().map_or(1, std::num::NonZeroUsize::get);
    Ok(u32::try_from(cmp::min(logical, 32))?)
}

/// A pool of connections that `manager` opens, kept supplied by `threads`,
/// which the pool keeps for as long as it lives and no longer.
fn pool_of<M: ManageConnection>(
    manager: M,
    threads: Arc<ScheduledThreadPool>,
) -> Result<Arc<Pool<M>>> {
    Ok(Arc::new(
        Pool::builder()
            .max_size(pool_size()?)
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

fn needs_rollback(err: &anyhow::Error) -> bool {
    matches!(
        err.downcast_ref::<rusqlite::Error>(),
        Some(rusqlite::Error::SqliteFailure(failure, _))
            if failure.extended_code.get() == rusqlite::ffi::SQLITE_READONLY_ROLLBACK
    )
}

fn read_error(path: &Path, err: anyhow::Error) -> anyhow::Error {
    if !needs_rollback(&err) {
        return err;
    }
    err.context(rollback_advice(path))
}

fn rollback_advice(path: &Path) -> String {
    let mut advice =
        String::from("SQLite says this catalog needs rollback processing before it can be read. ");
    if let Some(name) = path
        .file_stem()
        .and_then(|stem| stem.to_str())
        .filter(|name| crate::engine::create::check_name(name).is_ok())
    {
        advice.push_str("Its owner can try `backup run ");
        advice.push_str(name);
        advice.push_str("` in a writable configuration. ");
    }
    advice.push_str("Leave the catalog and its sidecars together, including the rollback journal.");
    advice
}

// A rollback refusal must survive the first read, even in a directory
// where ordinary WAL readers would fall back to the immutable file.
fn read_probe<T>(
    path: &Path,
    open: impl FnOnce(&Path) -> Result<Connection>,
    read: impl Fn(&Connection) -> Result<T>,
) -> Result<(Reading, T)> {
    let conn = open(path)?;
    match read(&conn) {
        Ok(value) => Ok((Reading::Shared, value)),
        Err(err) if needs_rollback(&err) => Err(read_error(path, err)),
        Err(err) if wants_to_write(&err) && directory_unwritable(&std::fs::canonicalize(path)?) => {
            drop(conn);
            let (reading, conn) = unchanging_connection(path, err)?;
            Ok((reading, read(&conn).map_err(|err| read_error(path, err))?))
        }
        Err(err) => Err(err),
    }
}

fn directory_unwritable(db_path: &Path) -> bool {
    db_path.parent().is_some_and(|parent| {
        matches!(
            rustix::fs::access(parent, rustix::fs::Access::WRITE_OK),
            Err(rustix::io::Errno::ACCESS | rustix::io::Errno::ROFS)
        )
    })
}

fn unchanging_connection(db_path: &Path, refused: anyhow::Error) -> Result<(Reading, Connection)> {
    // The database can only be shared with a writer through files beside it,
    // and they can neither be made nor written here. Without changes waiting
    // in one of them, the file is the whole catalog. They are beside the file
    // itself, wherever a link has led to it.
    let file = std::fs::canonicalize(db_path)?;
    for (suffix, waiting) in BESIDE_A_DATABASE {
        let mut beside = file.clone().into_os_string();
        beside.push(suffix);
        let pending = match rustix::fs::stat(Path::new(&beside)) {
            Ok(stat) => stat.st_size > 0,
            Err(rustix::io::Errno::NOENT) => false,
            Err(err)
                if suffix == "-journal"
                    && probe::impossible_sidecar(err, rustix::fs::CWD, Path::new(&beside)) =>
            {
                false
            }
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
    Ok((Reading::Unchanging, conn))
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
                failure.extended_code.get(),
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
    catalog_uri(db_path, "?immutable=1")
}

fn catalog_uri(db_path: &Path, options: &str) -> String {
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
    uri.push_str(options);
    uri
}

/// The connections of a catalog that is only read: read-only, and the database
/// keeps the journal mode it has.
fn create_reading_pool(
    db_file: &Path,
    reading: Reading,
    reader: Option<Arc<crate::engine::lock::HeldLock>>,
) -> Result<Arc<Pool<CatalogManager>>> {
    let manager = match reading {
        Reading::Shared => SqliteConnectionManager::file(db_file).with_flags(READ_ONLY),
        Reading::Unchanging => {
            SqliteConnectionManager::file(unchanging(db_file)).with_flags(READ_UNCHANGING)
        }
    };
    pool_of(
        CatalogManager {
            sqlite: manager.with_init(|conn| catalog_cache(conn)),
            reader,
        },
        Arc::new(pool_threads()),
    )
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
pub(crate) const MAX_PATH_BYTES: usize = 65_536;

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
fn entry_key(path: &Path, own_root: bool) -> Option<(&[u8], &[u8])> {
    if own_root {
        return Some((path_bytes(path), b""));
    }
    Some((path_bytes(path.parent()?), path.file_name()?.as_bytes()))
}

fn configured_directories(conn: &Connection) -> Result<Vec<PathBuf>> {
    let directories: Vec<Vec<u8>> = conn
        .prepare("SELECT path FROM Sources WHERE kind = 'dir' ORDER BY source_id")?
        .query_map([], |row| row.get(0))?
        .collect::<Result<_, _>>()?;

    Ok(directories.into_iter().map(path_from_bytes).collect())
}

fn configured_files(conn: &Connection) -> Result<Vec<PathBuf>> {
    let files: Vec<Vec<u8>> = conn
        .prepare("SELECT path FROM Sources WHERE kind = 'file' ORDER BY source_id")?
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
    retention: Option<(String, i64)>,
}

/// For each configured destination, whether it holds `?1` in full and whether
/// the version is sealed there, by the rule of the `VersionSeals` view
/// ([`SqliteCatalog::version_seals`]).
const VERSION_SEALS: &str = "SELECT Destinations.dest_id, Destinations.kind, Destinations.target,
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
 ORDER BY Destinations.dest_id";

fn version_seals_in(conn: &Connection, version: i64) -> Result<Vec<DestinationSeal>> {
    Ok(conn
        .prepare_cached(VERSION_SEALS)?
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
        .collect::<rusqlite::Result<Vec<_>>>()?)
}

fn record_catalog_objects(
    tx: &Transaction<'_>,
    dest: i64,
    generation: i64,
    pieces: impl Iterator<Item = Result<BlobDigest>>,
) -> Result<()> {
    tx.execute(
        "INSERT INTO CatalogObjects (dest_id, kind, hash, len, first_gen, last_gen)
         SELECT dest_id, 'manifest', manifest_digest, manifest_len, gen, gen
         FROM PublicationHeads WHERE gen = ?1 AND dest_id = ?2",
        params![generation, dest],
    )?;
    record_catalog_pieces(tx, dest, generation, pieces)
}

fn record_catalog_pieces(
    tx: &Transaction<'_>,
    dest: i64,
    generation: i64,
    pieces: impl Iterator<Item = Result<BlobDigest>>,
) -> Result<()> {
    let mut insert = tx.prepare_cached(
        "INSERT INTO CatalogObjects (dest_id, kind, hash, len, first_gen, last_gen)
         VALUES (?1, 'piece', ?2, ?3, ?4, ?4)",
    )?;
    let mut extend = tx.prepare_cached(
        "UPDATE CatalogObjects SET last_gen = ?4
         WHERE dest_id = ?1 AND kind = 'piece' AND hash = ?2 AND len = ?3
           AND first_gen = (
               SELECT max(first_gen) FROM CatalogObjects
               WHERE dest_id = ?1 AND kind = 'piece' AND hash = ?2 AND first_gen < ?4
           ) AND last_gen = ?4 - 1",
    )?;
    for piece in pieces {
        let piece = piece?;
        let args = params![
            dest,
            piece.hash.as_slice(),
            i64::try_from(piece.len)?,
            generation
        ];
        if extend.execute(args)? == 0 {
            insert.execute(args)?;
        }
    }
    Ok(())
}

const CATALOG_RANGES_AT: &str = concat!(
    "WITH RECURSIVE blocks(bits, prefix, right_half) AS (
         VALUES (0, ?2, 0)
         UNION ALL SELECT bits + 1, prefix >> 1, prefix & 1
         FROM blocks WHERE bits < coalesce((
             SELECT ",
    catalog_range_sql!(@bits),
    " FROM CatalogObjects
             INDEXED BY idx_catalog_objects_by_start WHERE dest_id = ?1
             ORDER BY ",
    catalog_range_sql!(@bits),
    " DESC LIMIT 1
         ), 0)
     )
     SELECT kind, hash, len, first_gen, last_gen
     FROM blocks CROSS JOIN CatalogObjects INDEXED BY idx_catalog_objects_by_start
     WHERE right_half = 0 AND dest_id = ?1
       AND ",
    catalog_range_sql!(@bits),
    " = bits
       AND ",
    catalog_range_sql!(@block),
    " = prefix AND first_gen <= ?2
     UNION ALL
     SELECT kind, hash, len, first_gen, last_gen
     FROM blocks CROSS JOIN CatalogObjects INDEXED BY idx_catalog_objects_by_end
     WHERE right_half = 1 AND dest_id = ?1
       AND ",
    catalog_range_sql!(@bits),
    " = bits
       AND ",
    catalog_range_sql!(@block),
    " = prefix AND last_gen >= ?2",
);

fn forget_catalog_generation(tx: &Transaction<'_>, dest: i64, generation: i64) -> Result<()> {
    let ranges = tx
        .prepare_cached(CATALOG_RANGES_AT)?
        .query_map(params![dest, generation], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, Vec<u8>>(1)?,
                row.get::<_, i64>(2)?,
                row.get::<_, i64>(3)?,
                row.get::<_, i64>(4)?,
            ))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let mut remove = tx.prepare_cached(
        "DELETE FROM CatalogObjects
         WHERE dest_id = ?1 AND kind = ?2 AND hash = ?3 AND first_gen = ?4",
    )?;
    let mut insert = tx.prepare_cached(
        "INSERT INTO CatalogObjects (dest_id, kind, hash, len, first_gen, last_gen)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
    )?;
    for (kind, hash, len, first, last) in ranges {
        remove.execute(params![dest, kind, hash, first])?;
        if first < generation {
            insert.execute(params![dest, kind, hash, len, first, generation - 1])?;
        }
        if last > generation {
            insert.execute(params![dest, kind, hash, len, generation + 1, last])?;
        }
    }
    Ok(())
}

/// The credit a catalog published now would give: the generation of the last
/// change of copies or of the newest completed version's needs, whichever is
/// higher; none while no version is completed.
const OWED_GENERATION: &str = "SELECT max(
     copies_changed_gen,
     (SELECT max(needs_gen) FROM Versions WHERE completed_at IS NOT NULL)
 )
 FROM Generations
 WHERE EXISTS (SELECT 1 FROM Versions WHERE completed_at IS NOT NULL)";

/// The destinations owed a catalog by [`OWED_GENERATION`] bound as `?1`.
fn owed_destinations() -> String {
    format!(
        "SELECT d.dest_id FROM DestinationState AS d
         WHERE {BARRIER_PENDING}
            OR (?1 IS NOT NULL AND (d.acked_gen < ?1 OR d.publication_fresh = 1))
         ORDER BY d.dest_id"
    )
}

/// Every destination owed a catalog ([`SqliteCatalog::owed_publication`]).
fn owed_publication_in(conn: &Connection) -> Result<Vec<i64>> {
    let owed: Option<i64> = conn
        .query_row(OWED_GENERATION, [], |row| row.get(0))
        .optional()?
        .flatten();
    let mut stmt = conn.prepare(&owed_destinations())?;
    let rows = stmt.query_map(params![owed], |row| row.get(0))?;
    Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
}

fn configured_destinations(conn: &Connection) -> Result<Vec<Destination>> {
    let rows: Vec<DestinationRow> = conn
        .prepare(
            "SELECT dest_id, kind, target, ident, coalesce(acked_gen, 0), floor_gen, floor_head,
                    s3_retention_mode, s3_retention_days
             FROM DestinationState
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
                retention: row.get::<_, Option<String>>(7)?.zip(row.get(8)?),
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
                retention: row
                    .retention
                    .map(|(mode, days)| Retention::from_record(&mode, days))
                    .transpose()?,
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

fn allocate_publication(tx: &Transaction<'_>, generation: i64) -> Result<()> {
    let changed = tx.execute(
        "UPDATE Generations SET catalog_gen = ?1 WHERE catalog_gen < ?1",
        params![generation],
    )?;
    if changed == 0 {
        return Err(anyhow!(
            "Generation {generation} of the catalog was allocated already"
        ));
    }
    Ok(())
}

fn has_destination_attempt(conn: &Connection, dest: i64) -> Result<bool> {
    Ok(conn
        .prepare_cached("SELECT EXISTS (SELECT 1 FROM DestinationAttempts WHERE dest_id = ?1)")?
        .query_one([dest], |row| row.get(0))?)
}

fn record_paged_head(tx: &Transaction<'_>, generation: i64, at: &PagedPublication) -> Result<()> {
    ensure!(
        has_destination_attempt(tx, at.dest_id)?,
        "Cannot record a publication without destination attempt state"
    );
    let (base_gen, base_digest) = match &at.base {
        Some(base) => {
            let base_gen = i64::try_from(base.generation)?;
            let current: bool = tx.query_row(
                "SELECT EXISTS (SELECT 1 FROM DestinationState
                 WHERE dest_id = ?1 AND acked_gen = ?2 AND acked_state_digest = ?3
                   AND publication_fresh = 0)",
                params![at.dest_id, base_gen, base.digest.as_slice()],
                |row| row.get(0),
            )?;
            if !current {
                return Err(anyhow!(
                    "The base of generation {generation} is no longer credited"
                ));
            }
            (Some(base_gen), Some(base.digest.as_slice()))
        }
        None => (None, None),
    };
    tx.execute(
        &format!(
            "INSERT INTO PublicationHeads
             (gen, dest_id, head_digest, state, manifest_len, manifest_digest,
              state_digest, base_gen, base_state_digest, prune_proof)
         VALUES (?1, ?2, ?3, 'pending', ?4, ?5, ?6, ?7, ?8,
                 EXISTS (SELECT 1 FROM DestinationState d WHERE d.dest_id = ?2
                   AND {BARRIER_PENDING}))"
        ),
        params![
            generation,
            at.dest_id,
            at.head.as_slice(),
            i64::try_from(at.manifest.len)?,
            at.manifest.hash.as_slice(),
            at.state_digest.as_slice(),
            base_gen,
            base_digest,
        ],
    )?;
    Ok(())
}

fn cancel_dependent_heads(tx: &Transaction<'_>, dest_id: i64, independent: &[u64]) -> Result<()> {
    // A fresh attempt can survive withdrawal when its checked state
    // proves that it needs none of the lost pieces.
    let mut query = tx.prepare(
        "SELECT gen, base_gen IS NOT NULL FROM PublicationHeads
         WHERE dest_id = ?1 AND state = 'pending'",
    )?;
    let mut rows = query.query(params![dest_id])?;
    let mut cancelled = Vec::new();
    while let Some(row) = rows.next()? {
        let generation = row.get::<_, i64>(0)?;
        if row.get::<_, bool>(1)? || !independent.contains(&u64::try_from(generation)?) {
            cancelled.push(generation);
        }
    }
    let mut cancel = tx.prepare(
        "UPDATE PublicationHeads SET state = 'cancelled' WHERE dest_id = ?1 AND gen = ?2",
    )?;
    for generation in cancelled {
        cancel.execute(params![dest_id, generation])?;
    }
    Ok(())
}

fn finish_publications(tx: &Transaction<'_>) -> Result<Vec<u64>> {
    tx.prepare(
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

pub(crate) fn validate_source(path: &Path) -> Result<()> {
    ensure!(
        path.is_absolute(),
        "Source path must be absolute: {}",
        escaped_path(path)
    );
    let bytes = path_bytes(path);
    ensure!(
        bytes.len() <= MAX_PATH_BYTES,
        "Source path exceeds the catalog byte limit: {}",
        escaped_path(path)
    );
    ensure!(
        check::valid_absolute_path(bytes),
        "Source path has invalid components: {}",
        escaped_path(path)
    );
    Ok(())
}

fn add_sources(conn: &Connection, kind: &str, paths: &[PathBuf]) -> Result<()> {
    let mut stmt = conn.prepare_cached(
        "INSERT INTO Sources(kind, path, explicit, profile)
         SELECT ?1, ?2, 1, 1 WHERE NOT EXISTS (
             SELECT 1 FROM Sources WHERE kind = ?1 AND path = ?2
         )",
    )?;
    for path in paths {
        validate_source(path)?;
        stmt.execute(params![kind, path_bytes(path)])?;
    }
    Ok(())
}

/// Add a destination, unless one with this target is configured already: a
/// local one with the identity that enrollment gave it. Whether it was added.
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
        "INSERT INTO Destinations (kind, target, ident, host_can_delete) VALUES (?1, ?2, ?3, ?4)",
        params![
            kind.tag(),
            target,
            ident.map(<[u8; 16]>::as_slice),
            kind == DestinationKind::Filesystem
        ],
    )?;

    Ok(added == 1)
}

fn note_copies_changed(conn: &Connection) -> Result<()> {
    conn.prepare_cached("UPDATE Generations SET copies_changed_gen = catalog_gen + 1")?
        .execute([])?;

    Ok(())
}

/// Keep each surviving source's number and date, including explicit files
/// that also happen to be under a configured directory.
fn set_sources(tx: &Connection, kind: &str, paths: &[PathBuf]) -> Result<()> {
    let kept: HashSet<_> = paths.iter().map(|path| path_bytes(path)).collect();
    let mut query = tx.prepare_cached("SELECT source_id, path FROM Sources WHERE kind = ?1")?;
    let existing = query
        .query_map([kind], |row| {
            Ok((row.get::<_, i64>(0)?, row.get::<_, Vec<u8>>(1)?))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let mut remove = tx.prepare_cached("DELETE FROM Sources WHERE source_id = ?1")?;
    for (id, path) in existing {
        if !kept.contains(path.as_slice()) {
            remove.execute([id])?;
        }
    }
    add_sources(tx, kind, paths)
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
                 OR EXISTS (SELECT 1 FROM PackCopies WHERE dest_id = ?1 AND state != 'deleted')
                 OR EXISTS (SELECT 1 FROM WriteIntents WHERE dest_id = ?1)
                 OR EXISTS (SELECT 1 FROM HeldVersions WHERE dest_id = ?1)
                 OR EXISTS (SELECT 1 FROM PublicationHeads WHERE dest_id = ?1)
             FROM DestinationState WHERE dest_id = ?1",
            params![row.id],
            |found| found.get(0),
        )?;
        if records {
            return Err(anyhow!(
                "Cannot give up the destination {} while a destination is added: no path \
                 added has its marker, so none is where its disk is, and its records would \
                 be lost. Add the path where its disk is, or give it up in an edit that adds \
                 nothing to let its records go",
                crate::utils::format::escaped_path(Path::new(&row.label()))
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
    retention: &[(String, Option<Retention>)],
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
                    crate::utils::format::escaped_text(&crate::storage::label(kind, 0, target)),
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
            let other_pending: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM DeleteIntents di
                 JOIN Packs p ON p.hash = di.hash AND p.len = di.object_len
                 JOIN PackCopies pc ON pc.pack_id = p.pack_id AND pc.dest_id = ?2
                 WHERE di.active = 1 AND di.state = 'pending' AND di.kind = 'pack'
                   AND di.ident != ?1 AND pc.state IN ('uploaded', 'verified'))",
                params![
                    destination.ident.map(|ident| ident.to_vec()),
                    destination.id
                ],
                |row| row.get(0),
            )?;
            anyhow::ensure!(
                !other_pending,
                "Cannot remove {}: it holds a pack needed as evidence for another destination's pending delete",
                destination.display_label()
            );
            packs::delete_destination(tx, destination.id)?;
            changed = true;
        }
    }
    for target in destinations {
        changed |= add_destination(tx, target, idents.get(target))?;
    }
    changed |= set_retention(tx, retention)?;
    // The next catalog says which destinations there are and what each
    // holds: a destination given up is owed to the others like a copy
    // that is lost.
    if changed {
        note_copies_changed(tx)?;
    }

    Ok(reattached)
}

/// Set or clear the explicit retention of the S3 destinations named in
/// `retention`, in `tx`: whether any row changed.
fn set_retention(tx: &Connection, retention: &[(String, Option<Retention>)]) -> Result<bool> {
    let mut changed = false;
    for (target, wanted) in retention {
        let row = configured_destinations(tx)?
            .into_iter()
            .find(|row| &row.target == target)
            .filter(|row| row.kind == DestinationKind::S3)
            .ok_or_else(|| {
                anyhow!(
                    "{} is not an S3 destination",
                    crate::storage::label(DestinationKind::S3, 0, target)
                )
            })?;
        if row.retention == *wanted {
            continue;
        }
        tx.execute(
            "UPDATE Destinations SET s3_retention_mode = ?2, s3_retention_days = ?3
             WHERE dest_id = ?1",
            params![
                row.id,
                wanted.map(Retention::mode_tag),
                wanted.map(Retention::days)
            ],
        )?;
        changed = true;
    }
    Ok(changed)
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
        return Err(anyhow!(
            "{} is on record without an identity",
            crate::utils::format::escaped_text(&shown)
        ));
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
            Self::Latest => "Entries.is_active = 1",
            Self::At(_) => {
                "Entries.first_version <= ?1
                 AND (Ends.last_version IS NULL OR Ends.last_version >= ?1)"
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
    const fn ends(self) -> &'static str {
        match self {
            Self::Latest => "",
            Self::At(_) => "LEFT JOIN Ends USING (entry_id)",
        }
    }

    const fn version(self) -> Option<i64> {
        match self {
            Self::Latest => None,
            Self::At(version) => Some(version),
        }
    }
}

const OTHER_COLUMNS: &str = "Paths.path, Entries.name, Entries.kind, Entries.target,
    Entries.rdev_major, Entries.rdev_minor, Entries.mode, Entries.uid, Entries.gid,
    Entries.mtime_sec, Entries.mtime_nsec, Entries.btime_sec, Entries.btime_nsec, Entries.flags, Entries.flags_state";

fn other_entries(conn: &Connection, version: i64) -> Result<Vec<ScannedEntry>> {
    let mut stmt = conn.prepare(&format!(
        "SELECT {OTHER_COLUMNS}
             FROM Entries
             JOIN Paths ON Paths.path_id = Entries.path_id
             LEFT JOIN Ends USING (entry_id)
             WHERE Entries.kind <> 'file'
               AND EXISTS (SELECT 1 FROM Versions WHERE version_id = ?1 AND completed_at IS NOT NULL)
               AND Entries.first_version <= ?1
               AND (Ends.last_version IS NULL OR Ends.last_version >= ?1)",
    ))?;
    let mut entries = stmt
        .query_map(params![version], other_entry)?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    entries.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(entries)
}

fn other_entry(row: &rusqlite::Row<'_>) -> rusqlite::Result<ScannedEntry> {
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
            birth_time: history::birth_time(row, 11)?,
            flags: history::flags(row, 13)?,
        },
    })
}

const RESTORE_COLUMNS: &str = "Paths.path, Entries.name, ContentIdentities.identity,
    Entries.mode, Entries.uid, Entries.gid, Entries.mtime_sec, Entries.mtime_nsec,
    Entries.link_group, Entries.size, (Entries.state IN (1, 3)),
    Entries.state, Entries.btime_sec, Entries.btime_nsec, Entries.flags, Entries.flags_state";

/// The files of `version`, sorted, with their content ids. Through the
/// versions that span it, for the latest one too: the names no version has
/// ended are held by an index in path order, and reading the content of each
/// through it costs more than reading the history in the order it was written
/// (measured with `listing_a_long_history`).
fn restore_entries(conn: &Connection, version: i64) -> Result<Vec<RestoreEntry>> {
    restore_entries_with(conn, version, RESTORE_COLUMNS)
}

fn restore_entries_with(
    conn: &Connection,
    version: i64,
    columns: &str,
) -> Result<Vec<RestoreEntry>> {
    let mut stmt = conn.prepare(&format!(
        "SELECT {columns}
         FROM Entries
         JOIN Paths ON Paths.path_id = Entries.path_id
         JOIN ContentIdentities ON ContentIdentities.content_id = Entries.content_id
         LEFT JOIN Ends USING (entry_id)
         WHERE Entries.first_version <= ?1
           AND EXISTS (SELECT 1 FROM Versions WHERE version_id = ?1 AND completed_at IS NOT NULL)
           AND (
               Ends.last_version IS NULL
               OR Ends.last_version >= ?1
           )",
    ))?;

    let mut entries = stmt
        .query_map(params![version], restore_entry)?
        .collect::<rusqlite::Result<Vec<_>>>()?;

    entries.sort();

    Ok(entries)
}

fn restore_entry(row: &rusqlite::Row<'_>) -> rusqlite::Result<RestoreEntry> {
    Ok(RestoreEntry {
        path: joined_path(row.get(0)?, row.get(1)?),
        hash: row.get(2)?,
        // The schema keeps it at zero or more.
        size: u64::try_from(row.get::<_, i64>(9)?).map_err(|err| {
            rusqlite::Error::FromSqlConversionFailure(9, rusqlite::types::Type::Integer, err.into())
        })?,
        attributes: Attributes {
            mode: row.get(3)?,
            uid: row.get(4)?,
            gid: row.get(5)?,
            mtime_sec: row.get(6)?,
            mtime_nsec: row.get(7)?,
            birth_time: history::birth_time(row, 12)?,
            flags: history::flags(row, 14)?,
        },
        link_group: row.get(8)?,
        torn: row.get(10)?,
        state: row.get(11)?,
        extended: if row.as_ref().column_count() > 16 {
            RestoreAttributes::from_row(row, 16)?
        } else {
            RestoreAttributes::default()
        },
    })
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
    let retained = match names {
        NamesOf::At(_) => {
            "AND EXISTS (SELECT 1 FROM Versions WHERE version_id = ?1 AND completed_at IS NOT NULL)"
        }
        NamesOf::Latest => "",
    };
    format!(
        "SELECT Entries.entry_id, Paths.path, Entries.name, (Entries.state IN (1, 3)),
                    Entries.state, Entries.size
         FROM {}
         {}
         JOIN Paths ON Paths.path_id = Entries.path_id
         WHERE {}
           AND Entries.kind = 'file'
           {retained}
           {scope_sql}
         ORDER BY Paths.path, Entries.name",
        names.table(),
        names.ends(),
        names.condition()
    )
}

fn view_entry(row: &rusqlite::Row<'_>) -> rusqlite::Result<ViewEntry> {
    Ok(ViewEntry {
        id: row.get(0)?,
        path: joined_path(row.get(1)?, row.get(2)?),
        torn: row.get(3)?,
        state: row.get(4)?,
        size: row.get(5)?,
    })
}

/// The files of `names`, below `root` if one is given, sorted, with their ids.
fn view_listing(conn: &Connection, names: NamesOf, root: Option<&Path>) -> Result<Vec<ViewEntry>> {
    let mut stmt = conn.prepare(&view_sql(names, root.is_some()))?;

    // `?1` is bound when the condition has it: the scope's parameters keep
    // their numbers either way (a statement takes as many as its highest).
    let mut entries = match (root, names.version()) {
        (Some(root), version) => {
            let (directory, first, end) = subtree_bounds(root);
            stmt.query_map(params![version, directory, first, end], view_entry)?
                .collect::<rusqlite::Result<Vec<_>>>()?
        }
        (None, Some(version)) => stmt
            .query_map(params![version], view_entry)?
            .collect::<rusqlite::Result<Vec<_>>>()?,
        (None, None) => stmt
            .query_map([], view_entry)?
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
    File(&'a ScannedFile, bool, Option<attributes::Metadata>),
    /// An entry of another kind, which has no content.
    Other(&'a ScannedEntry),
}

/// What the scan saw, one name each, sorted by the key of its entry. One name
/// cannot hold two entries: a scan that saw it twice is refused.
fn found_others<'a>(
    others: &'a [ScannedEntry],
    roots: &HashSet<PathBuf>,
    files: &Connection,
) -> Result<Vec<Found<'a>>> {
    let mut found = Vec::with_capacity(others.len());
    let mut seen_roots = HashSet::new();
    for other in others {
        let configured_root = roots.contains(&other.path);
        let own_root = configured_root && other.special == Special::Directory;
        let Some((directory, name)) = entry_key(&other.path, own_root) else {
            return Err(anyhow!("{} names no entry", escaped_path(&other.path)));
        };
        // Only a source directory has two possible keys for its own path.
        anyhow::ensure!(
            !configured_root
                || (seen_roots.insert(&other.path) && !scan_files::contains(files, &other.path)?),
            "{} is held by two entries of one scan",
            escaped_path(&other.path)
        );
        found.push(Found {
            directory,
            name,
            entry: FoundEntry::Other(other),
        });
    }
    found.sort_by(|a, b| (a.directory, a.name).cmp(&(b.directory, b.name)));

    for pair in found.windows(2) {
        if let [previous, entry] = pair
            && (previous.directory, previous.name) == (entry.directory, entry.name)
        {
            return Err(anyhow!(
                "{} is held by two entries of one scan",
                escaped_path(&joined_path(entry.directory.to_vec(), entry.name.to_vec()))
            ));
        }
    }
    Ok(found)
}

/// Changes to the file set made by the committed scan.
#[derive(Default)]
pub(crate) struct ScanChanges {
    pub any: bool,
    pub new: usize,
    pub changed: usize,
    pub deleted: usize,
    pub carried: usize,
    pub(crate) torn_paths: crate::engine::verify::Sample<PathBuf>,
    meta_omitted: usize,
}

/// What one version's recording holds while it compares what a scan saw with
/// the catalog one directory at a time: the active entries of a directory and
/// their cache rows are read once, and only what differs is written.
struct Recording<'a> {
    meter: Option<&'a crate::engine::progress::Progress>,
    conn: &'a Connection,
    version: i64,
    /// The set of names each file of more than one name is in.
    groups: HashMap<&'a Path, i64>,
    owners: history::Owners,
    same_system: bool,
    carried: &'a Carried,
    scan_files: &'a Connection,
    attribute_sets: attributes::Sets,
    carried_parent: Option<(PathBuf, bool)>,
    /// The paths of the entries that are not regular files the scan saw: one
    /// it saw under a key other than the one it is carried under is not kept
    /// under that key too (see [`Recording::end`]).
    others: HashSet<&'a Path>,
    /// The directories the scan named, by their id in `Paths`.
    visited: HashSet<i64>,
    /// How many files were recorded, and how many the scan had.
    written: usize,
    changes: ScanChanges,
    files: usize,
    progress: Option<&'a dyn Fn(usize)>,
}

impl Recording<'_> {
    /// Record what the scan saw, one directory at a time, in the order of the
    /// keys of its names.
    fn scan_others(&mut self, found: &[Found<'_>]) -> Result<()> {
        let mut rest = found;
        while let Some((first, tail)) = rest.split_first() {
            let names = tail.partition_point(|entry| entry.directory == first.directory) + 1;
            let (here, next) = rest.split_at(names);
            self.directory(first.directory, here)?;
            rest = next;
        }
        Ok(())
    }

    /// Merge regular files and special entries in catalog key order.
    fn scan_files(&mut self, mut others: &[Found<'_>]) -> Result<()> {
        let mut stmt = self.scan_files.prepare(scan_files::BY_NAME)?;
        let mut scanned = stmt.query([])?;
        let mut row = scanned.next()?;
        while let Some(first) = row {
            let directory: Vec<u8> = first.get(0)?;
            let before = others.partition_point(|entry| entry.directory < directory.as_slice());
            let (earlier, rest) = others.split_at(before);
            self.scan_others(earlier)?;
            let here = rest.partition_point(|entry| entry.directory == directory.as_slice());
            let (mut here, rest) = rest.split_at(here);
            let active = active_entries(self.conn, &directory)?;
            let mut names = DirectoryRecording::new(&active);
            while let Some(file) = row {
                if file.get_ref(0)?.as_blob()? != directory {
                    break;
                }
                let name = file.get_ref(1)?.as_blob()?;
                while let Some((first, tail)) = here.split_first() {
                    match first.name.cmp(name) {
                        cmp::Ordering::Less => {
                            names.record(self, first)?;
                            here = tail;
                        }
                        cmp::Ordering::Equal => {
                            return Err(anyhow!(
                                "{} is held by two entries of one scan",
                                escaped_path(&joined_path(directory, name.to_vec()))
                            ));
                        }
                        cmp::Ordering::Greater => break,
                    }
                }
                let attrs = attributes::Metadata::staged(file, 20, 33)?
                    .map(|attrs| {
                        self.attribute_sets
                            .transfer(self.conn, self.scan_files, attrs)
                    })
                    .transpose()?;
                names.record(
                    self,
                    &Found {
                        directory: &directory,
                        name,
                        entry: FoundEntry::File(&scan_files::scanned(file)?, file.get(19)?, attrs),
                    },
                )?;
                row = scanned.next()?;
            }
            for entry in here {
                names.record(self, entry)?;
            }
            names.finish(self, &directory)?;
            others = rest;
        }
        self.scan_others(others)
    }

    /// Record one directory: what the scan saw there against what is active
    /// there, and what is left as confirmed absent.
    fn directory(&mut self, directory: &[u8], names: &[Found<'_>]) -> Result<()> {
        let active = active_entries(self.conn, directory)?;
        let mut recording = DirectoryRecording::new(&active);
        for entry in names {
            recording.record(self, entry)?;
        }
        recording.finish(self, directory)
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
            FoundEntry::File(file, attrs_seen, attrs) => {
                let group = self.groups.get(file.path.as_path()).copied();
                let names = self
                    .owners
                    .ids(self.conn, file.observed.attributes, Some(active))?;
                let same_file =
                    self.same_system && active.same_file(file, group) && active.names == names;
                let (attrs, attrs_seen) = match attrs {
                    Some(attrs) => (attrs, attrs_seen),
                    None if active.kind != "file" || !self.same_system => {
                        (attributes::Metadata::default(), false)
                    }
                    None if !same_file
                        && !active.attributes.same_access(file.observed.attributes) =>
                    {
                        (active.attrs.access_unconfirmed(self.conn, false)?, false)
                    }
                    None => (active.attrs, attrs_seen),
                };
                if file.torn {
                    self.changes.torn_paths.push(file.path.clone());
                }
                self.count_omitted(file.observed.attributes, attrs);
                let cache = CacheRow::of(file, attrs_seen);
                if same_file && (active.attrs == attrs) {
                    // A file seen as it was: its cache row is written only
                    // when what was seen of it changed.
                    if active.cache != Some(cache) {
                        observe(self.conn, active.entry_id, cache)?;
                    }
                } else {
                    self.changes.any = true;
                    if active.kind == "file" {
                        self.changes.changed += 1;
                    } else {
                        self.changes.new += 1;
                    }
                    self.close(active.entry_id)?;
                    self.start_file(path_id, entry, file, group, (cache, attrs), names)?;
                }
                self.recorded();
            }
            FoundEntry::Other(other) => {
                let attrs = match self.other_attributes(other)? {
                    Some(attrs) => attrs,
                    None if self.same_system
                        && other.special == Special::Directory
                        && active.kind == "dir" =>
                    {
                        if active.attributes.same_access(other.attributes) {
                            active.attrs
                        } else {
                            active.attrs.access_unconfirmed(self.conn, true)?
                        }
                    }
                    None => attributes::Metadata::default(),
                };
                self.count_omitted(other.attributes, attrs);
                let names = self.owners.ids(self.conn, other.attributes, Some(active))?;
                if !self.same_system
                    || active.names != names
                    || !active.same_other(other)
                    || !(active.attrs == attrs)
                {
                    self.changes.any = true;
                    self.changes.deleted += usize::from(active.kind == "file");
                    self.close(active.entry_id)?;
                    self.start_other(path_id, entry, other, attrs, names)?;
                }
            }
        }
        Ok(())
    }

    /// A name the scan saw that is not active starts an entry.
    fn unseen(&mut self, path_id: &mut Option<i64>, entry: &Found<'_>) -> Result<()> {
        self.changes.any = true;
        match entry.entry {
            FoundEntry::File(file, attrs_seen, attrs) => {
                self.changes.new += 1;
                if file.torn {
                    self.changes.torn_paths.push(file.path.clone());
                }
                let attrs = attrs.unwrap_or_default();
                self.count_omitted(file.observed.attributes, attrs);
                let group = self.groups.get(file.path.as_path()).copied();
                let names = self.owners.ids(self.conn, file.observed.attributes, None)?;
                self.start_file(
                    path_id,
                    entry,
                    file,
                    group,
                    (CacheRow::of(file, attrs_seen), attrs),
                    names,
                )?;
                self.recorded();
            }
            FoundEntry::Other(other) => {
                let attrs = self.other_attributes(other)?.unwrap_or_default();
                self.count_omitted(other.attributes, attrs);
                let names = self.owners.ids(self.conn, other.attributes, None)?;
                self.start_other(path_id, entry, other, attrs, names)?;
            }
        }
        Ok(())
    }

    fn count_omitted(&mut self, observed: Attributes, attrs: attributes::Metadata) {
        self.changes.meta_omitted += usize::from(
            observed.flags.bits().is_none() || observed.birth_time.is_none() || attrs.omitted(),
        );
    }

    /// Start the entry of the file the scan saw at `entry`: its content is on
    /// record already (it was stored when it was read, or it is of a version
    /// that has it), and the entry starts with what was seen of it.
    fn start_file(
        &mut self,
        path_id: &mut Option<i64>,
        entry: &Found<'_>,
        file: &ScannedFile,
        group: Option<i64>,
        (cache, attrs): (CacheRow, attributes::Metadata),
        names: history::NameIds,
    ) -> Result<()> {
        let path_id = directory_id(self.conn, path_id, entry.directory)?;
        let content_id = contents::find(self.conn, &file.hash)?
            .ok_or_else(|| anyhow!("No manifest for content {}", file.hash))?;
        let entry_id = insert_entry(
            self.conn,
            path_id,
            entry.name,
            (content_id, group),
            self.version,
            file,
        )?;
        history::Owners::write(self.conn, entry_id, file.observed.attributes, names)?;
        attrs.write(self.conn, entry_id, &mut self.attribute_sets)?;
        observe(self.conn, entry_id, cache)
    }

    fn other_attributes(&mut self, other: &ScannedEntry) -> Result<Option<attributes::Metadata>> {
        if other.special == Special::Directory
            && let Some(look) = scan_files::directory_attributes(self.scan_files, &other.path)?
        {
            return self
                .attribute_sets
                .transfer(self.conn, self.scan_files, look)
                .map(Some);
        }
        Ok(None)
    }

    /// Start the entry of what the scan saw at `entry` that is not a regular
    /// file.
    fn start_other(
        &mut self,
        path_id: &mut Option<i64>,
        entry: &Found<'_>,
        other: &ScannedEntry,
        attrs: attributes::Metadata,
        names: history::NameIds,
    ) -> Result<()> {
        let path_id = directory_id(self.conn, path_id, entry.directory)?;
        let attributes = other.attributes;
        self.conn
            .prepare_cached(
                "INSERT INTO Entries
                 (path_id, name, kind, target, rdev_major, rdev_minor, first_version,
                  mode, uid, gid, mtime_sec, mtime_nsec, state)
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
        let entry_id = self.conn.last_insert_rowid();
        history::Owners::write(self.conn, entry_id, attributes, names)?;
        attrs.write(self.conn, entry_id, &mut self.attribute_sets)
    }

    /// End the entry of a name that is not there any more: it takes its cache
    /// row with it.
    fn close(&self, entry_id: i64) -> Result<()> {
        self.conn
            .prepare_cached("INSERT INTO Ends (entry_id, last_version) VALUES (?2, ?1 - 1)")?
            .execute(params![self.version, entry_id])?;
        self.conn
            .prepare_cached("DELETE FROM StatCache WHERE entry_id = ?1")?
            .execute(params![entry_id])?;
        Ok(())
    }

    /// End what the scan did not find in a directory: its name was confirmed
    /// absent, unless it is carried and was not seen under another key.
    fn end(&mut self, directory: &[u8], active: &Active) -> Result<()> {
        if !self.carried.is_empty() {
            // A source root's own entry is at its directory's path.
            let path = joined_path(directory.to_vec(), active.name.clone());
            if !self.others.contains(path.as_path())
                && self.carried.carries_after_scan(
                    &path,
                    self.scan_files,
                    &mut self.carried_parent,
                )?
                && !scan_files::contains(self.scan_files, &path)?
            {
                self.changes.carried += usize::from(active.kind == "file");
                if matches!(active.state, 1 | 3) {
                    self.changes.torn_paths.push(path);
                }
                if self.same_system && active.state >= 2 {
                    return Ok(());
                }
                self.changes.any = true;
                return history::carry_entry(
                    self.conn,
                    self.version,
                    active.entry_id,
                    self.same_system,
                );
            }
        }
        self.changes.any = true;
        self.changes.deleted += usize::from(active.kind == "file");
        self.close(active.entry_id)
    }

    /// End what is active in a directory the scan did not name: what is at or
    /// below a directory that is gone is confirmed absent.
    fn close_unvisited(&mut self) -> Result<()> {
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
                self.end(&path, &active)?;
            }
        }
        Ok(())
    }

    /// Count a file recorded, and tell the progress every hundred of them and
    /// at the last one.
    fn recorded(&mut self) {
        self.written += 1;
        if self.written.is_multiple_of(100) || self.written == self.files {
            if let Some(meter) = self.meter {
                meter.set_items(self.written as u64);
            }
            if let Some(progress) = self.progress {
                progress(self.written);
            }
        }
    }
}

struct DirectoryRecording<'a> {
    path_id: Option<i64>,
    active: &'a [Active],
}

impl<'a> DirectoryRecording<'a> {
    fn new(active: &'a [Active]) -> Self {
        Self {
            path_id: active.first().map(|row| row.path_id),
            active,
        }
    }

    fn record(&mut self, recording: &mut Recording<'_>, entry: &Found<'_>) -> Result<()> {
        while let Some((active, rest)) = self.active.split_first() {
            match active.name.as_slice().cmp(entry.name) {
                cmp::Ordering::Less => {
                    recording.end(entry.directory, active)?;
                    self.active = rest;
                }
                cmp::Ordering::Equal => {
                    recording.seen(&mut self.path_id, active, entry)?;
                    self.active = rest;
                    return Ok(());
                }
                cmp::Ordering::Greater => break,
            }
        }
        recording.unseen(&mut self.path_id, entry)
    }

    fn finish(self, recording: &mut Recording<'_>, directory: &[u8]) -> Result<()> {
        for active in self.active {
            recording.end(directory, active)?;
        }
        if let Some(path_id) = self.path_id {
            recording.visited.insert(path_id);
        }
        Ok(())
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
    state: u8,
    names: history::NameIds,
    link_group: Option<i64>,
    cache: Option<CacheRow>,
    attrs: attributes::Metadata,
}

impl Active {
    /// Whether the entry is the file the scan saw at its name: its content,
    /// what a restore applies to it, and its other names are the same.
    fn same_file(&self, file: &ScannedFile, group: Option<i64>) -> bool {
        self.kind == "file"
            && self.hash == Some(file.hash)
            && self.attributes.for_comparison() == file.observed.attributes.for_comparison()
            && self.state == u8::from(file.torn)
            && self.link_group == group
    }

    /// Whether the entry is what the scan saw at its name that is not a
    /// regular file: its kind, the bytes of a link or the numbers of a
    /// device, and what a restore applies to it are the same.
    fn same_other(&self, scanned: &ScannedEntry) -> bool {
        self.state == 0
            && self.kind == scanned.special.kind()
            && self.target.as_deref() == link_target(&scanned.special)
            && self.device == device_numbers(&scanned.special)
            && self.attributes.for_comparison() == scanned.attributes.for_comparison()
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
    attrs_seen: bool,
}

impl CacheRow {
    /// What the scan saw of `file`.
    fn of(file: &ScannedFile, attrs_seen: bool) -> Self {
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
            attrs_seen,
        }
    }
}

/// The active entries of one directory, with what is cached of each, in name
/// order: one query for a whole directory.
fn active_entries(conn: &Connection, directory: &[u8]) -> Result<Vec<Active>> {
    let mut stmt = conn.prepare_cached(
        "SELECT Entries.path_id, Entries.entry_id, Entries.name, Entries.kind,
                ContentIdentities.identity, Entries.target, Entries.rdev_major, Entries.rdev_minor,
                Entries.mode, Entries.uid, Entries.gid, Entries.mtime_sec,
                Entries.mtime_nsec, Entries.state, Entries.link_group, StatCache.entry_id,
                StatCache.size, StatCache.mtime_ns, StatCache.ctime_ns, StatCache.ino,
                StatCache.dev, StatCache.nlink, StatCache.racy, StatCache.weak,
                StatCache.attrs_seen, Entries.attrs_id, Entries.attrs_capture,
                Entries.access_acl, Entries.default_acl, Entries.attrs_missing, Entries.attrs_system,
                Entries.user_name_id, Entries.group_name_id, Entries.btime_sec, Entries.btime_nsec, Entries.flags, Entries.flags_state,
                Entries.attrs_state, Entries.acl_state
         FROM Paths
         JOIN Entries ON Entries.path_id = Paths.path_id
         LEFT JOIN ContentIdentities ON ContentIdentities.content_id = Entries.content_id
         LEFT JOIN StatCache ON StatCache.entry_id = Entries.entry_id
         WHERE Paths.path = ?1 AND Entries.is_active = 1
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
                attrs_seen: row.get(24)?,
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
                birth_time: history::birth_time(row, 33)?,
                flags: history::flags(row, 35)?,
            },
            state: row.get(13)?,
            names: (row.get(31)?, row.get(32)?),
            link_group: row.get(14)?,
            cache,
            attrs: attributes::Metadata {
                id: row.get(25)?,
                state: row.get(26)?,
                access: row.get(27)?,
                default: row.get(28)?,
                missing: row.get(29)?,
                system: row.get(30)?,
                attrs_state: row.get(37)?,
                acl_state: row.get(38)?,
            },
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
             SELECT MIN(path_id) FROM Entries WHERE is_active = 1
             UNION ALL
             SELECT (
                 SELECT MIN(path_id) FROM Entries
                 WHERE is_active = 1 AND path_id > directories.path_id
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
        "INSERT INTO StatCache (entry_id, size, mtime_ns, ctime_ns, ino, dev, nlink, racy, weak, attrs_seen)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
         ON CONFLICT (entry_id) DO UPDATE SET
             size = excluded.size, mtime_ns = excluded.mtime_ns,
             ctime_ns = excluded.ctime_ns, ino = excluded.ino, dev = excluded.dev,
             nlink = excluded.nlink, racy = excluded.racy, weak = excluded.weak,
             attrs_seen = excluded.attrs_seen",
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
        seen.attrs_seen,
    ])?;

    Ok(())
}

fn get_or_insert_path(conn: &Connection, path: &[u8]) -> Result<i64> {
    let mut stmt = conn.prepare_cached("SELECT path_id FROM Paths WHERE path = ?1")?;
    if let Some(id) = stmt.query_row([path], |row| row.get(0)).optional()? {
        return Ok(id);
    }
    conn.prepare_cached("INSERT INTO Paths (path) VALUES (?1)")?
        .execute([path])?;
    Ok(conn.last_insert_rowid())
}

fn insert_entry(
    conn: &Connection,
    path_id: i64,
    file_name: &[u8],
    (content_id, group): (i64, Option<i64>),
    version: i64,
    scanned_file: &ScannedFile,
) -> Result<i64> {
    let attributes = scanned_file.observed.attributes;
    conn.prepare_cached(
        "INSERT INTO Entries
             (path_id, name, kind, content_id, first_version, mode, uid, gid, mtime_sec,
              mtime_nsec, state, link_group, size)
         VALUES (?1, ?2, 'file', ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11,
                 (SELECT size FROM Contents WHERE content_id = ?3))",
    )?
    .execute(params![
        path_id,
        file_name,
        content_id,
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
    linked: &'a [ScannedFile],
    carried: &Carried,
    files: &Connection,
) -> Result<HashMap<&'a Path, i64>> {
    type Key = (u64, u64, ContentId, Attributes);
    let mut sets: HashMap<Key, Vec<&'a Path>> = HashMap::new();
    for file in linked {
        let signature = file.observed.signature;
        let key = (
            signature.dev,
            signature.ino,
            file.hash,
            file.observed.attributes.for_comparison(),
        );
        sets.entry(key).or_default().push(file.path.as_path());
    }
    let mut sets: Vec<_> = sets
        .into_iter()
        .map(|((dev, ino, hash, _), mut set)| {
            set.sort_unstable();
            ((dev, ino, hash), set)
        })
        .collect();
    sets.sort_unstable_by(|a, b| a.1.cmp(&b.1));

    let mut groups = HashMap::new();
    let mut taken = HashSet::new();
    let mut last_parent = None;
    for (file, set) in sets {
        let mut had: Vec<(usize, i64)> = previous_groups(conn, &set)?
            .into_iter()
            .filter(|(_, group)| !taken.contains(group))
            .collect();
        had.sort_unstable_by_key(|&(votes, group)| (std::cmp::Reverse(votes), group));
        let mut kept = None;
        for (_, group) in had {
            // None: a carried name of another file has it.
            if let Some(carried) =
                carried_names(conn, group, file, carried, files, &mut last_parent)?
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
                   AND Entries.is_active = 1",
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

/// How many names that are `carried` have the number `group` and were last
/// seen as `file` (its device and file number); `None` when one of them was
/// last seen as another file, or cannot be told: the number is not given
/// to the set of `file` then. A name that was read is not counted (it is in a set of
/// its own, or none), nor one that ends.
fn carried_names(
    conn: &Connection,
    group: i64,
    file: (u64, u64, ContentId),
    carried: &Carried,
    files: &Connection,
    last_parent: &mut Option<(PathBuf, bool)>,
) -> Result<Option<usize>> {
    // Where each name is, and the device and file number it was last seen as.
    type Seen = (Vec<u8>, Vec<u8>, Option<i64>, Option<i64>, ContentId);
    let names: Vec<Seen> = conn
        .prepare_cached(
            "SELECT Paths.path, Entries.name, StatCache.dev, StatCache.ino, ContentIdentities.identity
             FROM Entries
             JOIN Paths ON Paths.path_id = Entries.path_id
             JOIN ContentIdentities ON ContentIdentities.content_id = Entries.content_id
             LEFT JOIN StatCache ON StatCache.entry_id = Entries.entry_id
             WHERE Entries.link_group = ?1 AND Entries.is_active = 1",
        )?
        .query_map(params![group], |row| {
            Ok((
                row.get(0)?,
                row.get(1)?,
                row.get(2)?,
                row.get(3)?,
                row.get(4)?,
            ))
        })?
        .collect::<rusqlite::Result<_>>()?;
    let mut count = 0;
    for (parent, name, dev, ino, hash) in names {
        // The names of `set` were read as well.
        if scan_files::has_name(files, &parent, &name)? {
            continue;
        }
        let path = Path::new(OsStr::from_bytes(&parent)).join(OsStr::from_bytes(&name));
        if !carried.carries_after_scan(&path, files, last_parent)? {
            continue;
        }
        match (dev, ino) {
            (Some(dev), Some(ino)) if (from_stored(dev), from_stored(ino), hash) == file => {
                count += 1;
            }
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
    files: &Connection,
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
    let mut kept = Vec::new();
    let mut last_parent = None;
    for mount in before.values() {
        let path = &mount.path;
        // Carried, or above what was not read: what may be on it is not
        // told by this run (a volume that went away as it was looked at).
        let kept_here = carried.carries_after_scan(path, files, &mut last_parent)?
            || carried.unread_at_or_below(path);
        if !found.contains(path.as_path()) && !let_go.contains(path) && kept_here {
            kept.push(mount);
        }
    }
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
        // An escaped path can make a human-readable mount hint longer than
        // the byte path itself. The unread row already records the path.
        let detail = if root.reason.len() <= MAX_PATH_BYTES {
            root.reason.as_str()
        } else {
            "See the skipped files log for details"
        };
        conn.prepare_cached(
            "INSERT INTO UnreadRoots (version_id, path, subtree, reason_code, detail, unread_kind)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT (version_id, path) DO UPDATE SET
               subtree = CASE
                   WHEN reason_code = -1 THEN excluded.subtree
                   WHEN excluded.reason_code = -1 THEN subtree
                   ELSE max(subtree, excluded.subtree)
               END,
               (reason_code, detail, unread_kind) = (
                   SELECT code, detail, kind FROM (
                       SELECT reason_code AS code, detail, unread_kind AS kind, 0 AS fallback
                       UNION ALL SELECT excluded.reason_code, excluded.detail, excluded.unread_kind, 1
                   ) ORDER BY (code = -1), (kind = 2) DESC, (kind != 1) DESC, (code != 0) DESC, fallback LIMIT 1
               )",
        )?
        .execute(params![
            version,
            path_bytes(&root.path),
            root.subtree,
            root.reason_code,
            detail,
            root.kind as u8
        ])?;
    }
    Ok(())
}

#[cfg(test)]
pub(crate) trait IndexedQuery<'a> {
    fn parts(self) -> (&'a str, &'a str, bool);
}

#[cfg(test)]
impl<'a> IndexedQuery<'a> for (&'a str, &'a str) {
    fn parts(self) -> (&'a str, &'a str, bool) {
        (self.0, self.1, false)
    }
}

#[cfg(test)]
impl<'a> IndexedQuery<'a> for (&'a str, &'a str, bool) {
    fn parts(self) -> (&'a str, &'a str, bool) {
        self
    }
}

const CATALOG_GENERATION: &str = "SELECT catalog_gen FROM Generations";
const PUBLICATION_VERSION: &str = "SELECT latest_version FROM Publications WHERE gen = ?1";
const VERSION_COMPLETED_AT: &str = "SELECT completed_at FROM Versions WHERE version_id = ?1";
const COMPLETED_VERSIONS: &str = "SELECT count(*) FROM Versions WHERE completed_at IS NOT NULL";

const PRUNE_SEAL_SOURCE: &str = "SELECT version_id FROM HeldVersions
    WHERE dest_id = ?1 AND seal_gen = ?2 ORDER BY version_id LIMIT 1";
const PRUNE_COPY_SOURCE: &str = "SELECT p.hash
    FROM PackCopies AS pc CROSS JOIN Packs AS p USING (pack_id)
    WHERE pc.dest_id = ?1 AND pc.recorded_gen = ?2 AND pc.state IN ('uploaded', 'verified')
    ORDER BY pc.pack_id LIMIT 1";

fn prune_barrier_source(conn: &Connection, dest: i64, generation: i64) -> Result<String> {
    if let Some(version) = conn
        .query_row(PRUNE_SEAL_SOURCE, params![dest, generation], |row| {
            row.get::<_, i64>(0)
        })
        .optional()?
    {
        return Ok(format!("seal for version {version}"));
    }
    if let Some(hash) = conn
        .query_row(PRUNE_COPY_SOURCE, params![dest, generation], |row| {
            row.get::<_, [u8; 32]>(0)
        })
        .optional()?
    {
        return Ok(format!(
            "copy of pack {}",
            crate::storage::PackHash::from_bytes(hash)
        ));
    }
    Ok("prune barrier".into())
}

/// Whether the retention barrier of the `Destinations` row `d` is pending:
/// it is until the older of two valid closures retained there covers the
/// barrier and the highest seal threshold the destination keeps.
const BARRIER_PENDING: &str =
    "(d.prune_barrier_gen IS NULL OR (d.prune_barrier_gen > 0 AND NOT EXISTS (
     SELECT 1 FROM PublicationHeads AS older
     WHERE older.dest_id = d.dest_id AND older.retained = 1
       AND older.closure_valid = 1 AND older.gen >= max(
         d.prune_barrier_gen,
         coalesce((SELECT max(seal_gen) FROM HeldVersions
                   WHERE dest_id = d.dest_id), 0))
       AND EXISTS (SELECT 1 FROM PublicationHeads AS newer
           WHERE newer.dest_id = older.dest_id AND newer.retained = 1
             AND newer.closure_valid = 1 AND newer.gen > older.gen))))";

/// Whether the version `?1` was completed, and whether it was removed by
/// prune (which keeps its row): one row by its key.
const VERSION_STATE: &str = "SELECT completed_at IS NOT NULL, 0 FROM Versions WHERE version_id = ?1
     UNION ALL SELECT 0, 1 FROM PrunedVersions WHERE version_id = ?1";

/// The version `version` of the backup `name` when a run completed it, or
/// why it cannot be used: prune removed it (its row stays, so that the
/// intervals of the entries keep their ends), or there is no such version.
pub(crate) fn completed_version_in(conn: &Connection, name: &str, version: i64) -> Result<i64> {
    let state: Option<(bool, bool)> = conn
        .prepare_cached(VERSION_STATE)?
        .query_row([version], |row| Ok((row.get(0)?, row.get(1)?)))
        .optional()?;
    match state {
        Some((true, _)) => Ok(version),
        Some((false, true)) => Err(anyhow!(
            "Backup \"{name}\" has no version {version}: version {version} was removed by prune."
        )),
        Some((false, false)) | None => Err(anyhow!("Backup \"{name}\" has no version {version}.")),
    }
}

#[cfg(test)]
pub(crate) fn assert_indexed_queries<'a, Q: IndexedQuery<'a>>(
    conn: &Connection,
    queries: impl IntoIterator<Item = Q>,
) -> Result<()> {
    use anyhow::Context as _;

    let mut failures = Vec::new();
    for item in queries {
        let (name, query, fixed) = item.parts();
        let mut explained = conn
            .prepare(&format!("EXPLAIN QUERY PLAN {query}"))
            .with_context(|| format!("cannot explain {name}"))?;
        let mut rows = explained.raw_query();
        while let Some(row) = rows.next()? {
            let detail: String = row.get(3)?;
            if detail.contains("USE TEMP B-TREE") {
                failures.push(format!("{name}: {detail}"));
            }
        }
        // The bytecode also exposes temporary row lists for bulk writes.
        let mut explained = conn.prepare(&format!("EXPLAIN {query}"))?;
        let mut rows = explained.raw_query();
        while let Some(row) = rows.next()? {
            let op: String = row.get(1)?;
            if matches!(op.as_str(), "SorterOpen" | "OpenAutoindex")
                || (op == "OpenEphemeral" && !fixed)
            {
                failures.push(format!("{name}: {op}"));
            }
        }
    }
    assert!(
        failures.is_empty(),
        "{}",
        failures.join(
            "
"
        )
    );
    Ok(())
}

#[cfg(test)]
mod retention_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use anyhow::Context as _;
    use std::ffi::OsStr;
    use x25519_dalek::StaticSecret;

    pub(super) fn vm_steps(conn: &Connection, run: impl FnOnce() -> Result<()>) -> Result<u64> {
        use rusqlite::ffi;
        use std::ffi::{c_int, c_void};

        unsafe extern "C" fn count_steps(counter: *mut c_void) -> c_int {
            // SAFETY: the callback runs on this thread while the counter is live.
            unsafe { *counter.cast::<u64>() += 100 };
            0
        }

        let mut count = 0_u64;
        // SAFETY: this test's connection is local and the callback is removed
        // before its counter goes out of scope.
        unsafe {
            let db = conn.handle();
            ffi::sqlite3_progress_handler(db, 100, Some(count_steps), (&raw mut count).cast());
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(run));
            ffi::sqlite3_progress_handler(db, 0, None, std::ptr::null_mut());
            match result {
                Ok(result) => result?,
                Err(payload) => std::panic::resume_unwind(payload),
            }
        }
        Ok(count)
    }

    #[test]
    fn adopting_retiring_rows_uses_persistent_indexes() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let catalog = SqliteCatalog::initialize(&dir.path().join("catalog.db"))?;
        let conn = catalog.pool.get()?;
        assert_indexed_queries(
            &conn,
            [
                ("retiring page", ADOPT_RETIRING_PAGE),
                ("orphan map", ADOPT_ORPHAN_MAP),
                ("retiring delete", ADOPT_DELETE_RETIRING),
                ("catalog generation", CATALOG_GENERATION),
                ("bad seal source", PRUNE_SEAL_SOURCE),
                ("bad copy source", PRUNE_COPY_SOURCE),
            ],
        )
    }

    type Open = fn(&Path) -> Result<SqliteCatalog>;

    /// The content a test calls `label`.
    pub(super) fn id(label: &str) -> ContentId {
        crate::utils::hash::blake3_keyed_bytes(label.as_bytes(), &[0; 32])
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
        let catalog = SqliteCatalog::initialize(&dir.path().join("t.db"))?;
        Ok((dir, catalog))
    }

    fn raw(bytes: &[u8]) -> PathBuf {
        PathBuf::from(OsStr::from_bytes(bytes))
    }

    /// Record a full scan of `files` (path bytes and content id) as a new version.
    pub(super) fn scan(catalog: &SqliteCatalog, files: &[(&[u8], &str)]) -> Result<i64> {
        scan_storing(catalog, files, &[])
    }

    /// Record a full scan of `files` as a new version, after the pack `copies`
    /// (content id and destination) that were written for it, as a run does.
    pub(super) fn scan_storing(
        catalog: &SqliteCatalog,
        files: &[(&[u8], &str)],
        copies: &[(&str, i64)],
    ) -> Result<i64> {
        let version = catalog.create_version()?;
        for (label, dest) in copies {
            store_test_pack(catalog, label, *dest)?;
        }
        finish_scan(catalog, version, files)?;
        Ok(version)
    }

    fn store_test_pack(
        catalog: &SqliteCatalog,
        label: &str,
        dest: i64,
    ) -> Result<crate::storage::PackHash> {
        use crate::{engine::pack::PackBuilder, storage::spool::Scratch};
        let bytes = label.as_bytes();
        record_test_manifest(catalog, label)?;
        let mut builder = PackBuilder::new(&Scratch::new(std::env::temp_dir()))?;
        builder.push(bytes, &[0; 32])?;
        if catalog.public_key().is_err() {
            catalog.save_public_key(&public_key())?;
        }
        let (_, proposal) = builder.finish(&[public_key()])?;
        let intents = catalog.propose_pack(&proposal, &[dest])?;
        let [intent] = intents.as_slice() else {
            return Err(anyhow!("expected one intent"));
        };
        catalog.record_pack_copy(intent.hash, dest, intent.attempt)?;
        Ok(intent.hash)
    }

    fn record_test_manifest(catalog: &SqliteCatalog, label: &str) -> Result<()> {
        use crate::utils::chunk::ChunkHash;
        let hash = id(label);
        if catalog.content_manifest(&hash).is_ok() {
            return Ok(());
        }
        let bytes = label.as_bytes();
        let size = u64::try_from(bytes.len())?;
        let chunks = (size > 0).then(|| {
            Ok(ManifestChunk {
                seq: 0,
                offset: 0,
                hash: ChunkHash::of(bytes, &[0; 32]),
                size,
            })
        });
        catalog.record_content(&hash, size, chunks)?;
        Ok(())
    }

    pub(super) fn finish_scan(
        catalog: &SqliteCatalog,
        version: i64,
        files: &[(&[u8], &str)],
    ) -> Result<()> {
        for (_, label) in files {
            record_test_manifest(catalog, label)?;
        }
        let scanned: Vec<ScannedFile> = files
            .iter()
            .map(|(path, label)| ScannedFile::of(raw(path), id(label)))
            .collect();
        catalog.record_scan(
            &ScanRecord {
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
        let dir = tempfile::tempdir()?;
        let catalog = SqliteCatalog::initialize(&dir.path().join("t.db"))?;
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

    /// For each destination, whether counted pack copies cover every chunk of `version`.
    fn held(catalog: &SqliteCatalog, version: i64) -> Result<Vec<bool>> {
        Ok(catalog
            .version_seals(version)?
            .into_iter()
            .map(|seal| seal.held_at.is_some())
            .collect())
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
                    retention: None,
                },
                Destination {
                    id: b,
                    kind: DestinationKind::S3,
                    target: "s3://bucket/b".to_string(),
                    ident: idents_of(&["s3://bucket/b".to_string()])
                        .get("s3://bucket/b")
                        .copied(),
                    heads: KnownHeads::default(),
                    retention: None,
                },
            ]
        );
        // Saving one again changes nothing.
        catalog.save_destinations(&["/mnt/a".to_string()], &idents_of(&["/mnt/a".to_string()]))?;
        assert_eq!(catalog.destinations()?.len(), 2);

        Ok(())
    }

    /// A version is held at a destination once all its chunks are there.
    /// A run that adds pack copies revisits earlier versions.
    #[test]
    fn a_version_is_held_where_all_its_chunks_are() -> Result<()> {
        let (_dir, catalog, a, b) = catalog_with_destinations()?;
        let files: &[(&[u8], &str)] = &[(b"/b/x", "h1"), (b"/b/y", "h2")];

        // The catalog has the manifests before any pack copies.
        let v1 = scan(&catalog, files)?;
        assert_eq!(held(&catalog, v1)?, vec![false, false]);

        // One destination gets both chunks, the other only one.
        let v2 = scan_storing(&catalog, files, &[("h1", a), ("h2", a), ("h1", b)])?;
        assert_eq!(held(&catalog, v2)?, vec![true, false]);
        assert_eq!(held(&catalog, v1)?, vec![true, false]);

        // A version with another file is not complete where that file is not.
        let v3 = scan_storing(
            &catalog,
            &[(b"/b/x", "h1"), (b"/b/y", "h2"), (b"/b/z", "h3")],
            &[("h3", b), ("h2", b)],
        )?;
        assert_eq!(held(&catalog, v3)?, vec![false, true]);
        // Those copies also complete the earlier versions at the second destination.
        assert_eq!(held(&catalog, v2)?, vec![true, true]);
        assert_eq!(held(&catalog, v1)?, vec![true, true]);

        // A version that was started and never completed is sealed nowhere.
        let unfinished = catalog.create_version()?;
        assert_eq!(held(&catalog, unfinished)?, vec![false, false]);

        Ok(())
    }

    /// Only a copy that counted is a loss when it is recorded lost: one that
    /// was lost already, or never made, is not counted again.
    #[test]
    fn a_loss_is_counted_once() -> Result<()> {
        let (_dir, catalog, a, b) = catalog_with_destinations()?;
        scan(&catalog, &[(b"/b/x", "h1")])?;
        let pack = store_test_pack(&catalog, "h1", a)?;
        assert_eq!(catalog.losses()?, 0);
        catalog.record_pack_lost(pack, a)?;
        assert_eq!(catalog.losses()?, 1);
        catalog.record_pack_lost(pack, a)?;
        catalog.record_pack_lost(pack, b)?;
        assert_eq!(catalog.losses()?, 1);
        Ok(())
    }

    /// A version is sealed at a destination by the scan that finds it complete
    /// there, whichever run wrote the copies: a run that was stopped after it
    /// had written them left the seals to the next one, which writes nothing.
    #[test]
    fn the_next_scan_holds_what_an_earlier_run_completed() -> Result<()> {
        let (_dir, catalog, a, b) = catalog_with_destinations()?;
        let files: &[(&[u8], &str)] = &[(b"/b/x", "h1")];
        let v1 = scan_storing(&catalog, files, &[("h1", a)])?;
        let v2 = scan_storing(&catalog, &[(b"/b/x", "h2")], &[("h2", a), ("h2", b)])?;
        assert_eq!(held(&catalog, v1)?, vec![true, false]);
        assert_eq!(held(&catalog, v2)?, vec![true, true]);

        // A run supplies the missing chunk to the other destination and stops.
        catalog.create_version()?;
        store_test_pack(&catalog, "h1", b)?;
        assert_eq!(held(&catalog, v1)?, vec![true, false]);

        let v4 = scan(&catalog, &[(b"/b/x", "h2")])?;
        assert_eq!(held(&catalog, v4)?, vec![true, true]);
        assert_eq!(held(&catalog, v1)?, vec![true, true]);

        Ok(())
    }

    /// Every connection syncs its commits. A repair relies on that before
    /// counting pack copies.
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

    /// Repair records holding for a version without files at a new destination.
    #[test]
    fn repair_holds_an_empty_version_at_new_destinations() -> Result<()> {
        let (_dir, catalog) = catalog()?;
        let empty = scan(&catalog, &[])?;
        let with_a_file = scan(&catalog, &[(b"/b/x", "h1")])?;

        catalog.save_destinations(&["/mnt/a".to_string()], &idents_of(&["/mnt/a".to_string()]))?;
        catalog.set_destinations(
            &["/mnt/a".to_string(), "/mnt/b".to_string()],
            &idents_of(&["/mnt/a".to_string(), "/mnt/b".to_string()]),
        )?;

        assert_eq!(held(&catalog, empty)?, vec![false, false]);
        let dests: Vec<_> = catalog.destinations()?.into_iter().map(|d| d.id).collect();
        catalog.hold_complete_versions(&dests)?;
        assert_eq!(held(&catalog, empty)?, vec![true, true]);
        assert_eq!(held(&catalog, with_a_file)?, vec![false, false]);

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
             SET floor_gen = ?1, floor_head = randomblob(32) WHERE dest_id = ?2",
            params![generation, dest_id],
        )?;
        conn.execute(
            "UPDATE DestinationAttempts SET acked_gen = ?1, acked_state_digest = zeroblob(32)
             WHERE dest_id = ?2",
            params![generation, dest_id],
        )?;
        Ok(())
    }

    /// `catalog_gen` and `copies_changed_gen`.
    pub(super) fn generations(catalog: &SqliteCatalog) -> Result<(i64, i64)> {
        Ok(catalog.pool.get()?.query_row(
            "SELECT catalog_gen, copies_changed_gen FROM Generations",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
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
        // Credit without the chunks seals nothing either.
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
        let dests: Vec<_> = catalog.destinations()?.into_iter().map(|d| d.id).collect();
        catalog.hold_complete_versions(&dests)?;
        assert_eq!(held(&catalog, v1)?, vec![true, true, true]);
        assert_eq!(sealed(&catalog, v1)?, vec![true, true, false]);

        Ok(())
    }

    fn paged(dest_id: i64, byte: u8) -> PagedPublication {
        PagedPublication {
            dest_id,
            head: [byte; 32],
            manifest: BlobDigest {
                len: 512,
                hash: [byte; 32],
            },
            state_digest: [byte; 32],
            base: None,
        }
    }

    fn reserve(catalog: &SqliteCatalog, generation: u64) -> Result<PublicationReservation> {
        let reservation = catalog
            .reserve_paged_generation(generation - 1)?
            .ok_or_else(|| anyhow!("no generation left"))?;
        assert_eq!(reservation.generation(), generation);
        Ok(reservation)
    }

    fn check_retained_manifest_corruption(sql: &str) -> Result<()> {
        let (_dir, catalog, dest, _) = catalog_with(&["/mnt/a", "/mnt/b"])?;
        catalog.save_public_key(&public_key())?;
        let version = u64::try_from(scan(&catalog, &[])?)?;
        let publication = paged(dest, 1);
        catalog.record_paged_publication(
            reserve(&catalog, 1)?,
            version,
            &[1; 32],
            &[publication],
        )?;
        catalog.acknowledge(1, dest, &publication.head, std::iter::empty())?;
        catalog.check()?;
        assert_eq!(catalog.pool.get()?.execute(sql, [])?, 1);
        let error = catalog
            .check()
            .err()
            .context("Accepted a damaged retained manifest")?;
        assert!(
            format!("{error:#}").contains("retained head lacks matching catalog manifest coverage")
        );
        Ok(())
    }

    #[test]
    fn a_retained_head_requires_a_manifest_row() -> Result<()> {
        check_retained_manifest_corruption("DELETE FROM CatalogObjects WHERE kind = 'manifest'")
    }

    #[test]
    fn a_retained_head_requires_the_exact_manifest_length() -> Result<()> {
        check_retained_manifest_corruption(
            "UPDATE CatalogObjects SET len = len + 1 WHERE kind = 'manifest'",
        )
    }

    #[test]
    fn two_retained_acknowledgments_cross_the_prune_barrier() -> Result<()> {
        let (_dir, catalog, dest, _) = catalog_with(&["/mnt/a", "/mnt/b"])?;
        let version = u64::try_from(scan(&catalog, &[])?)?;
        let baseline = paged(dest, 1);
        catalog.record_paged_publication(reserve(&catalog, 1)?, version, &[1; 32], &[baseline])?;
        catalog.acknowledge(1, dest, &baseline.head, std::iter::empty())?;
        assert_eq!(catalog.owed_publication(&[dest])?, Vec::<i64>::new());
        catalog.pool.get()?.execute(
            "UPDATE DestinationAttempts SET prune_barrier_gen = 2 WHERE dest_id = ?1",
            [dest],
        )?;
        let mut count = 0;
        for generation in 2..=3_u64 {
            assert!(!catalog.prune_barrier_met(dest)?);
            let publication = paged(dest, u8::try_from(generation)?);
            catalog.record_paged_publication(
                reserve(&catalog, generation)?,
                version,
                &[2; 32],
                &[publication],
            )?;
            assert!(catalog.pending_prune_proof(dest, generation)?);
            catalog.acknowledge(generation, dest, &publication.head, std::iter::empty())?;
            count += 1;
        }
        assert_eq!(count, 2);
        assert!(catalog.prune_barrier_met(dest)?);
        assert_eq!(catalog.owed_publication(&[dest])?, Vec::<i64>::new());
        let retained = catalog.retained_closures(dest)?;
        assert_eq!(
            retained
                .iter()
                .map(|at| at.publication.generation)
                .collect::<Vec<_>>(),
            [3, 2]
        );
        assert!(retained.iter().all(|at| at.valid));
        assert_eq!(
            catalog
                .kept_paged_publications()?
                .iter()
                .filter(|at| at.0 == dest)
                .count(),
            2
        );
        assert_eq!(
            catalog.destinations()?.first().map(|at| at.heads.floor),
            Some(Some((3, paged(dest, 3).head)))
        );
        catalog.invalidate_retained(dest, 2)?;
        assert!(!catalog.prune_barrier_met(dest)?);
        assert_eq!(catalog.owed_publication(&[dest])?, [dest]);
        assert_eq!(
            catalog.destinations()?.first().map(|at| at.heads.floor),
            Some(Some((3, paged(dest, 3).head)))
        );
        for generation in 4..=5_u64 {
            let publication = paged(dest, u8::try_from(generation)?);
            catalog.record_paged_publication(
                reserve(&catalog, generation)?,
                version,
                &[3; 32],
                &[publication],
            )?;
            catalog.acknowledge(generation, dest, &publication.head, std::iter::empty())?;
        }
        assert!(catalog.prune_barrier_met(dest)?);
        assert_eq!(
            catalog
                .retained_closures(dest)?
                .iter()
                .map(|at| at.publication.generation)
                .collect::<Vec<_>>(),
            [5, 4]
        );
        catalog.withdraw_credit(dest, 5, &[])?;
        assert!(!catalog.prune_barrier_met(dest)?);
        assert_eq!(
            catalog.destinations()?.first().map(|at| at.heads.floor),
            Some(Some((5, paged(dest, 5).head)))
        );
        for generation in 6..=7_u64 {
            let publication = paged(dest, u8::try_from(generation)?);
            catalog.record_paged_publication(
                reserve(&catalog, generation)?,
                version,
                &[4; 32],
                &[publication],
            )?;
            catalog.acknowledge(generation, dest, &publication.head, std::iter::empty())?;
        }
        assert!(catalog.prune_barrier_met(dest)?);
        assert_eq!(
            catalog.destinations()?.first().map(|at| at.heads.floor),
            Some(Some((7, paged(dest, 7).head)))
        );
        Ok(())
    }

    #[test]
    fn head_report_and_recovery_queries_use_indexes() -> Result<()> {
        let (_dir, catalog, _, _) = catalog_with(&["/mnt/a", "/mnt/b"])?;
        let conn = catalog.pool.get()?;
        assert_indexed_queries(
            &conn,
            [
                ("publication version", PUBLICATION_VERSION),
                ("version completed at", VERSION_COMPLETED_AT),
                ("completed versions", COMPLETED_VERSIONS),
                ("version state", VERSION_STATE),
            ],
        )
    }

    #[test]
    fn retained_closure_queries_use_index_order() -> Result<()> {
        let (_dir, catalog, _, _) = catalog_with(&["/mnt/a", "/mnt/b"])?;
        let conn = catalog.pool.get()?;
        assert_indexed_queries(
            &conn,
            [
                (
                    "retained heads",
                    "SELECT gen, head_digest FROM PublicationHeads
              WHERE dest_id = ?1 AND retained = 1 ORDER BY gen DESC",
                ),
                (
                    "older retained head",
                    "SELECT gen FROM PublicationHeads
              WHERE dest_id = ?1 AND retained = 1
              ORDER BY gen DESC LIMIT 1 OFFSET 2",
                ),
                (
                    "distrust retained closures",
                    "UPDATE PublicationHeads SET closure_valid = 0
             WHERE dest_id = ?1 AND retained = 1",
                ),
                (
                    "drop third witness",
                    "UPDATE PublicationHeads SET retained = 0
                 WHERE gen = ?1 AND dest_id = ?2",
                ),
                (
                    "retain acknowledged witness",
                    "UPDATE PublicationHeads SET retained = 1
                 WHERE gen = ?1 AND dest_id = ?2",
                ),
                (
                    "pending proof",
                    "SELECT prune_proof FROM PublicationHeads
              WHERE dest_id = ?1 AND gen = ?2 AND state = 'pending'",
                ),
                (
                    "pending head publication",
                    "SELECT EXISTS(SELECT 1 FROM PublicationHeads
                     WHERE dest_id = ?1 AND state = 'pending' LIMIT 1)",
                ),
                (
                    "advance prune barrier",
                    "UPDATE DestinationAttempts SET prune_barrier_gen = max(prune_barrier_gen, ?2)
                     WHERE dest_id = ?1",
                ),
                (
                    "pending sweep closure",
                    "SELECT h.gen FROM PublicationHeads h
                     LEFT JOIN PublicationHeads b ON b.dest_id = h.dest_id
                       AND b.gen = h.base_gen AND b.state_digest = h.base_state_digest
                     WHERE h.dest_id = ?1 AND h.state = 'pending' AND h.gen > ?2
                     ORDER BY h.gen LIMIT 64",
                ),
            ],
        )
    }

    #[test]
    fn pending_sweep_closure_keeps_its_exact_reuse_base() -> Result<()> {
        let (_dir, catalog, dest, _) = catalog_with(&["/mnt/a", "/mnt/b"])?;
        let version = u64::try_from(scan(&catalog, &[])?)?;
        let first = paged(dest, 1);
        catalog.record_paged_publication(reserve(&catalog, 1)?, version, &[7; 32], &[first])?;
        catalog.acknowledge(1, dest, &first.head, std::iter::empty())?;
        let mut second = paged(dest, 2);
        second.base = Some(PublicationBase {
            generation: 1,
            digest: first.state_digest,
        });
        catalog.record_paged_publication(reserve(&catalog, 2)?, version, &[8; 32], &[second])?;
        let page = catalog.pending_sweep_closures(dest, 0)?;
        let found = page
            .first()
            .ok_or_else(|| anyhow!("pending sweep closure"))?;
        assert_eq!(found.pending.generation, 2);
        assert_eq!(found.pending.manifest, second.manifest);
        assert_eq!(found.base.map(|at| at.generation), Some(1));
        assert_eq!(found.base.map(|at| at.manifest), Some(first.manifest));
        assert!(catalog.pending_sweep_closures(dest, 2)?.is_empty());
        Ok(())
    }

    #[test]
    fn publication_state_withdrawal_cancels_reuse_and_keeps_exact_head_evidence() -> Result<()> {
        let (_dir, catalog, a, b) = catalog_with(&["/mnt/a", "/mnt/b"])?;
        let version = u64::try_from(scan(&catalog, &[])?)?;
        let first = paged(a, 1);
        catalog.record_paged_publication(reserve(&catalog, 1)?, version, &[7; 32], &[first])?;
        assert_eq!(catalog.without_latest_catalog(&[a, b])?, vec![a, b]);
        assert_eq!(
            catalog
                .pending_paged_publications()?
                .first()
                .map(|at| at.publication),
            Some(first)
        );
        catalog.acknowledge(1, a, &first.head, std::iter::empty())?;
        assert_eq!(catalog.without_latest_catalog(&[a, b])?, vec![b]);
        let mut reuse = paged(a, 2);
        reuse.base = Some(PublicationBase {
            generation: 1,
            digest: first.state_digest,
        });
        let independent = paged(b, 3);
        catalog.record_paged_publication(
            reserve(&catalog, 2)?,
            version,
            &[8; 32],
            &[reuse, independent],
        )?;

        catalog.withdraw_credit(a, 1, &[])?;
        assert_eq!(catalog.without_latest_catalog(&[a, b])?, vec![a, b]);
        assert_eq!(catalog.owed_publication(&[a])?, vec![a]);
        let pending = catalog.pending_paged_publications()?;
        assert!(matches!(pending.as_slice(), [at] if at.publication == independent));
        assert!(
            catalog
                .acknowledge(2, a, &reuse.head, std::iter::empty())
                .is_err()
        );
        assert!(
            catalog
                .record_paged_publication(reserve(&catalog, 3)?, version, &[9; 32], &[reuse])
                .is_err()
        );
        assert_eq!(generations(&catalog)?.0, 3);
        assert_eq!(catalog.head_evidence(a, 2)?.ours, Some(reuse.head));
        let saved = catalog.destinations()?;
        assert!(matches!(saved.as_slice(), [d, _] if d.heads.floor == Some((1, first.head))));

        let fresh = paged(a, 4);
        catalog.record_paged_publication(reserve(&catalog, 4)?, version, &[9; 32], &[fresh])?;
        catalog.acknowledge(4, a, &fresh.head, std::iter::empty())?;
        catalog.withdraw_credit(a, 1, &[])?;
        catalog.settle_publications()?;
        assert_eq!(catalog.owed_publication(&[a])?, Vec::<i64>::new());
        assert_eq!(catalog.without_latest_catalog(&[a, b])?, vec![b]);
        assert_eq!(catalog.head_evidence(a, 2)?.ours, Some(reuse.head));
        assert!(
            matches!(catalog.credited_publications()?.as_slice(), [credit]
            if credit.generation == 4 && credit.state_digest == fresh.state_digest)
        );
        Ok(())
    }

    #[test]
    fn confirmed_head_deletion_trims_only_its_catalog_object_coverage() -> Result<()> {
        let (_dir, catalog, dest, _) = catalog_with(&["/mnt/a", "/mnt/b"])?;
        let ident = catalog
            .destinations()?
            .first()
            .and_then(|dest| dest.ident)
            .context("missing destination marker")?;
        let version = u64::try_from(scan(&catalog, &[])?)?;
        let shared = BlobDigest {
            len: 128,
            hash: [99; 32],
        };
        let unique = BlobDigest {
            len: 128,
            hash: [98; 32],
        };
        for generation in 1..=4 {
            let publication = paged(dest, u8::try_from(generation)?);
            catalog.record_paged_publication(
                reserve(&catalog, generation)?,
                version,
                &[8; 32],
                &[publication],
            )?;
            let pieces = std::iter::once(shared).chain((generation == 2).then_some(unique));
            catalog.acknowledge(generation, dest, &publication.head, pieces.map(Ok))?;
        }
        let db = catalog.pool.get()?;
        let rows = || -> Result<Vec<(String, i64, i64)>> {
            Ok(db
                .prepare(
                    "SELECT kind, first_gen, last_gen FROM CatalogObjects
                           WHERE dest_id = ?1 ORDER BY kind, first_gen, last_gen",
                )?
                .query_map([dest], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))?
                .collect::<rusqlite::Result<_>>()?)
        };
        let before = rows()?;
        assert_eq!(before.len(), 6);
        let key = crate::storage::ObjectKey::Head(crate::storage::Generation::new(2)?);
        catalog.record_delete_intents(dest, ident, &[key], 1, 4)?;
        let intents = catalog.delete_intents_page(ident, "pending", true, 0, 10)?;
        catalog.settle_delete_page(dest, &intents, &[false])?;
        assert_eq!(rows()?, before);
        catalog.settle_delete_page(dest, &intents, &[true])?;
        let after = rows()?;
        assert_eq!(
            after
                .iter()
                .map(|(kind, first, last)| (kind.as_str(), *first, *last))
                .collect::<Vec<_>>(),
            [
                ("manifest", 1, 1),
                ("manifest", 3, 3),
                ("manifest", 4, 4),
                ("piece", 1, 1),
                ("piece", 3, 4)
            ]
        );
        assert!(catalog.head_evidence(dest, 2)?.ours.is_some());
        // A proved orphan can also be absent while the catalog still has
        // its mapping from a snapshot made before the head disappeared.
        let orphan_manifest = crate::storage::ObjectKey::CatalogManifest(paged(dest, 1).manifest);
        catalog.record_delete_intents(dest, ident, &[orphan_manifest], 2, 4)?;
        let intents = catalog.delete_intents_page(ident, "pending", true, 0, 10)?;
        catalog.settle_delete_page(dest, &intents, &[true])?;
        assert!(
            !rows()?
                .iter()
                .any(|(kind, first, _)| kind == "manifest" && *first == 1)
        );
        Ok(())
    }

    #[test]
    fn settling_old_head_ranges_scales_with_the_ranges_changed() -> Result<()> {
        fn steps(generations: i64) -> Result<i32> {
            use rusqlite::StatementStatus::VmStep;
            let (_dir, catalog, dest, _) = catalog_with(&["/mnt/a", "/mnt/b"])?;
            let mut conn = catalog.pool.get()?;
            let tx = conn.transaction()?;
            tx.execute(
                "WITH RECURSIVE gens(n) AS (
                    VALUES (1) UNION ALL SELECT n + 1 FROM gens WHERE n < ?2
                 )
                 INSERT INTO CatalogObjects
                 SELECT ?1, 'manifest', randomblob(32), 1, n, n FROM gens
                 UNION ALL SELECT ?1, 'piece', randomblob(32), 2, n, n + 1 FROM gens
                 UNION ALL SELECT ?1, 'piece', randomblob(32), 2, 1, ?2",
                params![dest, generations],
            )?;
            for generation in 1..=generations {
                forget_catalog_generation(&tx, dest, generation)?;
            }
            let left: Vec<(i64, i64)> = tx
                .prepare("SELECT first_gen, last_gen FROM CatalogObjects")?
                .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?
                .collect::<rusqlite::Result<_>>()?;
            assert_eq!(left, [(generations + 1, generations + 1)]);
            Ok(tx.prepare_cached(CATALOG_RANGES_AT)?.get_status(VmStep))
        }

        let small = steps(256)?;
        let large = steps(1024)?;
        assert!(
            small > 0 && large < 6 * small,
            "{small} to {large} VM steps"
        );
        Ok(())
    }

    #[test]
    fn generation_settlement_matches_range_membership_at_large_boundaries() -> Result<()> {
        let (_dir, catalog, dest, _) = catalog_with(&["/mnt/a", "/mnt/b"])?;
        let mut conn = catalog.pool.get()?;
        let tx = conn.transaction()?;
        let end = 1_i64 << 62;
        let ranges = [(1, end), (end - 7, end - 2), (end - 1, end), (end, end)];
        for (i, (first, last)) in ranges.into_iter().enumerate() {
            tx.execute(
                "INSERT INTO CatalogObjects VALUES (?1, 'piece', randomblob(32), ?2, ?3, ?4)",
                params![dest, i64::try_from(i)? + 1, first, last],
            )?;
        }
        for generation in [end - 3, 1, end] {
            forget_catalog_generation(&tx, dest, generation)?;
        }
        let actual: Vec<(i64, i64, i64)> = tx
            .prepare("SELECT len, first_gen, last_gen FROM CatalogObjects ORDER BY 1, 2")?
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))?
            .collect::<rusqlite::Result<_>>()?;
        assert_eq!(
            actual,
            [
                (1, 2, end - 4),
                (1, end - 2, end - 1),
                (2, end - 7, end - 4),
                (2, end - 2, end - 2),
                (3, end - 1, end - 1),
            ]
        );
        Ok(())
    }

    #[test]
    fn publication_state_adoption_clears_all_credit_and_preserves_floors() -> Result<()> {
        let (_dir, catalog, a, b) = catalog_with(&["/mnt/a", "/mnt/b"])?;
        let version = u64::try_from(scan(&catalog, &[])?)?;
        let (one, two) = (paged(a, 1), paged(b, 2));
        catalog.record_paged_publication(reserve(&catalog, 1)?, version, &[7; 32], &[one, two])?;
        catalog.acknowledge(1, a, &one.head, std::iter::empty())?;
        catalog.acknowledge(1, b, &two.head, std::iter::empty())?;
        let pending = paged(b, 3);
        catalog.record_paged_publication(reserve(&catalog, 2)?, version, &[8; 32], &[pending])?;
        catalog.raise_floor(b, 2, &pending.head)?;
        let source = "/mnt/a";
        let ident = idents_of(&[source.to_string()])
            .get(source)
            .copied()
            .ok_or_else(|| anyhow!("no marker"))?;
        let recovered = RecoveredFrom {
            ident,
            target: source,
            aliases: &[],
            generation: 3,
            head_digest: [4; 32],
            manifest: one.manifest,
            image_commitment: [9; 32],
            latest_version: version,
        };
        let piece = BlobDigest {
            hash: [5; 32],
            len: 128,
        };
        catalog.adopt_recovered(&recovered, std::iter::once(Ok(piece)))?;
        let conn = catalog.pool.get()?;
        let mut objects = conn.prepare(
            "SELECT kind, hash FROM CatalogObjects WHERE dest_id = ?1
             AND first_gen <= 3 AND last_gen >= 3 ORDER BY kind",
        )?;
        let objects = objects
            .query_map([a], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, [u8; 32]>(1)?))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        assert_eq!(
            objects,
            [
                ("manifest".into(), one.manifest.hash),
                ("piece".into(), piece.hash)
            ]
        );
        let destinations = catalog.destinations()?;
        assert!(matches!(destinations.as_slice(), [first, second]
            if first.heads.floor == Some((3, recovered.head_digest))
            && second.heads.floor == Some((2, pending.head))
            && first.heads.acked_gen == 0 && second.heads.acked_gen == 0));
        assert_eq!(catalog.pending_paged_publications()?, []);
        assert_eq!(catalog.credited_publications()?, []);
        assert_eq!(catalog.kept_paged_publications()?, []);
        assert_eq!(catalog.head_evidence(b, 2)?.ours, Some(pending.head));
        assert_eq!(
            catalog.head_evidence(b, 3)?.image_commitment,
            Some(recovered.image_commitment)
        );
        assert_eq!(catalog.owed_publication(&[a, b])?, vec![a, b]);
        assert_eq!(catalog.without_latest_catalog(&[a, b])?, vec![a, b]);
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
        assert_eq!(generations(&catalog)?, (2, 1));

        let both = ["/mnt/a".to_string(), "/mnt/b".to_string()];
        catalog.set_destinations(&both, &Idents::new())?;
        assert_eq!(generations(&catalog)?, (2, 1));

        let kept = ["/mnt/b".to_string()];
        catalog.set_destinations(&kept, &Idents::new())?;
        assert_eq!(generations(&catalog)?, (2, 3));

        Ok(())
    }

    /// Every row of the destinations and of what they hold, as text.
    fn rows(raw: &Connection) -> Result<Vec<String>> {
        use std::fmt::Write as _;
        let mut all = Vec::new();
        for table in [
            "Destinations",
            "PackCopies",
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
            "INSERT INTO PackCopies (pack_id, dest_id, state, recorded_gen) VALUES (1, ?1, 'verified', 1)",
            "INSERT INTO HeldVersions (version_id, dest_id, seal_gen) VALUES (1, ?1, 1)",
            "INSERT INTO WriteIntents (pack_id, dest_id, state, attempt)
             VALUES (1, ?1, 'intended', 1)",
            "INSERT INTO PublicationHeads (gen, dest_id, head_digest, manifest_len, manifest_digest, state_digest, state)
             VALUES (1, ?1, zeroblob(32), 1, zeroblob(32), zeroblob(32), 'pending')",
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
                "INSERT INTO PackCopies (pack_id, dest_id, state, recorded_gen) VALUES (1, ?1, 'verified', 1)",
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
        let pack = store_test_pack(&catalog, "h", a)?;
        assert!(catalog.intend_pack_write(pack, placeholder).is_err());
        assert!(catalog.record_pack_copy(pack, placeholder, 1).is_err());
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
        catalog.save_definition(
            &PublicKey::from([7; 32]),
            &[],
            &[],
            &[],
            &Idents::new(),
            &[],
        )?;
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

        // A catalog in an unsupported format is not folded: not a byte of
        // it, nor of its log, changes.
        let other = dir.path().join("other");
        let catalog = SqliteCatalog::initialize(&other)?;
        catalog.save_definition(
            &PublicKey::from([7; 32]),
            &[],
            &[],
            &[],
            &Idents::new(),
            &[],
        )?;
        let raw = Connection::open(&other)?;
        raw.pragma_update(None, "wal_autocheckpoint", 0)?;
        raw.pragma_update(None, "user_version", 31)?;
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
                .save_definition(&public_key, &directories, &[], &targets, &idents, &[])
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
            &[],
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
                .set_definition(
                    &[PathBuf::from("/other")],
                    &[],
                    &more,
                    &idents_of(&targets),
                    DefinitionSettings {
                        retention: &[],
                        size_limits: &[],
                        versions: &[]
                    }
                )
                .is_err()
        );
        assert_eq!(catalog.configured_directories()?, [PathBuf::from("/src")]);
        assert_eq!(catalog.configured_files()?, [PathBuf::from("/f")]);
        assert_eq!(catalog.configured_destinations()?, targets);

        catalog.set_definition(
            &[PathBuf::from("/other")],
            &[],
            &more,
            &idents_of(&more),
            DefinitionSettings {
                retention: &[],
                size_limits: &[],
                versions: &[],
            },
        )?;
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

        let conn = catalog.pool.get()?;
        let hash = conn.query_row(
            "SELECT p.hash FROM Packs AS p JOIN PackCopies USING (pack_id) WHERE dest_id = ?1",
            [a],
            |row| row.get::<_, [u8; 32]>(0),
        )?;
        catalog.record_pack_lost(crate::storage::PackHash::from_bytes(hash), a)?;
        assert_eq!(held(&catalog, v1)?, vec![false, true]);
        assert_eq!(sealed(&catalog, v1)?, vec![false, true]);
        assert_eq!(generations(&catalog)?, (GENERATION_MAX, GENERATION_MAX + 1));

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
        assert_eq!(catalog.packs_page(a, 0, 10)?.len(), 1);
        assert_eq!(held(&catalog, v1)?, vec![true]);

        catalog.set_destinations(
            &["/mnt/a".to_string(), "s3://bucket/b".to_string()],
            &idents_of(&["/mnt/a".to_string(), "s3://bucket/b".to_string()]),
        )?;
        assert_eq!(catalog.packs_page(a, 0, 10)?.len(), 1);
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
                "INSERT INTO Versions (version_id, scanned_at, completed_at, created_gen, needs_gen, system) VALUES (?1, 1, 1, 1, 1, 'linux')",
            )?;
            let mut path = tx.prepare("INSERT INTO Paths (path_id, path) VALUES (?1, ?2)")?;
            let mut file = tx.prepare(
                "INSERT INTO Contents (content_id, hash, size, chunks)
                 VALUES (?1, ?2, 0, 0)",
            )?;
            let mut name = tx.prepare(
                "INSERT INTO Entries (path_id, name, kind, content_id, first_version,
                                      mode, uid, gid, mtime_sec, mtime_nsec, state, size)
                 VALUES (?1, ?2, 'file', ?3, ?4, 0, 0, 0, 0, 0, 0,
                         (SELECT size FROM Contents WHERE content_id = ?3))",
            )?;
            let mut end = tx.prepare(
                "INSERT INTO Ends (entry_id, last_version)
                 SELECT entry_id, ?3 FROM Entries
                 WHERE path_id = ?1 AND name = ?2 AND is_active = 1",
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
        let files = [raw(b"/etc/caf\xE9.conf"), raw(b"/data/d\xFF/inside")];

        catalog.save_directories(&directories)?;
        catalog.save_files(&files)?;
        assert_eq!(catalog.configured_directories()?, directories);
        assert_eq!(catalog.configured_files()?, files);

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
            "INSERT INTO Entries (path_id, name, kind, content_id, first_version,
                                  mode, uid, gid, mtime_sec, mtime_nsec, state)
             VALUES (1, 'text', 'file', 1, 9, 0, 0, 0, 0, 0, 0)",
            "UPDATE Entries SET name = 'text'",
            "INSERT INTO Sources (kind, path, explicit, profile) VALUES ('dir', '/text', 1, 1)",
            "INSERT INTO Sources (kind, path, explicit, profile) VALUES ('file', '/text', 1, 1)",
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
        record_test_manifest(&catalog, "h")?;
        let record = |file: ScannedFile| -> Result<i64> {
            let version = catalog.create_version()?;
            catalog.record_scan(
                &ScanRecord {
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
            reason_code: 0,
            kind: crate::db::sqlite::UnreadKind::Other,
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
    fn nothing_is_carried_below_what_is_no_directory_now() -> Result<()> {
        let unread = [
            UnreadRoot {
                path: PathBuf::from("/src"),
                subtree: true,
                reason: String::new(),
                reason_code: 0,
                kind: crate::db::sqlite::UnreadKind::Other,
            },
            UnreadRoot {
                path: PathBuf::from("/other/file"),
                subtree: false,
                reason: String::new(),
                reason_code: 0,
                kind: crate::db::sqlite::UnreadKind::Other,
            },
        ];
        let files = [ScannedFile::of(PathBuf::from("/src/now-a-file"), id("h"))];
        let others = [ScannedEntry {
            path: PathBuf::from("/src/still-a-directory"),
            special: Special::Directory,
            attributes: Attributes::default(),
        }];
        let files = ScanFiles::of_slice(&files)?;
        let carried = Carried::new(&unread, &others);
        assert!(carried.carries(Path::new("/src/a/b")));
        assert!(carried.carries(Path::new("/src/still-a-directory/c")));
        assert!(!carried.carries_after_scan(
            Path::new("/src/now-a-file/c"),
            &files.db(),
            &mut None
        )?);
        assert!(carried.carries(Path::new("/other/file")));
        assert!(!carried.carries(Path::new("/other/file2")));
        assert!(!carried.carries(Path::new("/elsewhere")));
        Ok(())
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
                entry_key(Path::new(path), roots.contains(Path::new(path))),
                Some((directory.as_bytes(), name.as_bytes())),
                "{path}"
            );
        }
        // Not a source: `/` has nothing to be keyed by.
        assert_eq!(entry_key(Path::new("/"), false), None);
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
                birth_time: None,
                flags: crate::utils::file_flags::Observation::Omitted,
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
                "SELECT Paths.path, Entries.name, Entries.mode, Entries.is_active = 1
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
        for (_, label) in files {
            record_test_manifest(catalog, label)?;
        }
        let version = catalog.create_version()?;
        let scanned: Vec<ScannedFile> = files
            .iter()
            .map(|(path, label)| ScannedFile::of(raw(path), id(label)))
            .collect();
        catalog.record_scan(
            &ScanRecord {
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
            reason_code: 0,
            kind: crate::db::sqlite::UnreadKind::Other,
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
            reason_code: 0,
            kind: crate::db::sqlite::UnreadKind::Other,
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
                    Ends.last_version, Entries.kind, Entries.content_id, Entries.target,
                    Entries.rdev_major, Entries.link_group, (Entries.state IN (1, 3)), StatCache.size,
                    StatCache.mtime_ns, StatCache.racy, StatCache.weak
             FROM Entries JOIN Paths ON Paths.path_id = Entries.path_id
             LEFT JOIN Ends USING (entry_id)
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
            reason_code: 0,
            kind: crate::db::sqlite::UnreadKind::Other,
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
            reason_code: 0,
            kind: crate::db::sqlite::UnreadKind::Other,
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
        record_test_manifest(&catalog, "h")?;
        let record = |files: &[ScannedFile], close: bool, read_again: &[PathBuf]| {
            let everything = [UnreadRoot {
                path: PathBuf::from("/"),
                subtree: true,
                reason: "not read".to_string(),
                reason_code: 0,
                kind: crate::db::sqlite::UnreadKind::Other,
            }];
            let unread: &[UnreadRoot] = if close { &[] } else { &everything };
            let version = catalog.create_version()?;
            catalog.record_scan(
                &ScanRecord {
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
        let (kind, stored): (String, Vec<u8>) = conn.query_row(
            "SELECT typeof(c.hash), c.hash FROM Contents f JOIN Chunks c USING (chunk_id)",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
        assert_eq!(kind, "blob");
        assert_eq!(
            Some(stored.as_slice()),
            id("h").digest().map(<[u8; 32]>::as_slice)
        );

        for wrong in ["x'00'", "zeroblob(31)", "zeroblob(33)", "'0011'"] {
            let insert = format!(
                "INSERT INTO Contents (form, hash, size, chunks, profile)
                 VALUES (2, {wrong}, 2, 2, 1)"
            );
            assert!(conn.execute(&insert, []).is_err(), "{wrong}");
        }
        let short: rusqlite::Result<ContentId> =
            conn.query_row("SELECT zeroblob(31)", [], |row| row.get(0));
        assert!(short.is_err());

        Ok(())
    }

    #[test]
    fn new_catalog_is_stamped_and_reopens() -> Result<()> {
        let (dir, catalog) = catalog()?;
        let db_path = dir.path().join("t.db");
        let version = scan(&catalog, &[(b"/b/a", "h")])?;
        drop(catalog);

        assert_eq!(user_version(&db_path)?, CATALOG_FORMAT);
        let conn = Connection::open(&db_path)?;
        assert_eq!(application_id(&conn)?, APPLICATION_ID);
        let page_size: u32 = conn.pragma_query_value(None, "page_size", |row| row.get(0))?;
        let auto_vacuum: u32 = conn.pragma_query_value(None, "auto_vacuum", |row| row.get(0))?;
        assert_eq!((page_size, auto_vacuum), (4096, 0));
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
    fn a_format_33_catalog_with_fixed_size_cuts_is_refused() -> Result<()> {
        use crate::utils::chunk::ChunkHash;

        let dir = tempfile::tempdir()?;
        let db_path = dir.path().join("fixed-cuts.db");
        let catalog = SqliteCatalog::initialize(&db_path)?;
        let extent = 1 << 20;
        let rows = [0_u64, 1].map(|seq| {
            Ok(ManifestChunk {
                seq,
                offset: seq * extent,
                hash: ChunkHash::from_bytes([42; 32]),
                size: extent,
            })
        });
        catalog.record_content(&ContentId::from_bytes([0; 32]), 2 * extent, rows)?;
        drop(catalog);
        SqliteCatalog::fold_into_file(&db_path)?;
        Connection::open(&db_path)?.pragma_update(None, "user_version", 33)?;
        let before = std::fs::read(&db_path)?;

        for open in [
            SqliteCatalog::open as Open,
            SqliteCatalog::open_to_read,
            SqliteCatalog::initialize,
        ] {
            let error = open(&db_path)
                .err()
                .ok_or_else(|| anyhow!("Format 33 was opened"))?;
            assert!(
                error
                    .to_string()
                    .contains("Catalog format 33 is not supported"),
                "{error}"
            );
            assert_eq!(std::fs::read(&db_path)?, before);
        }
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
                 PRAGMA user_version = 31;"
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
        let (too_new, too_old) = (unsupported(CATALOG_FORMAT + 1), unsupported(31));
        for (db_path, message, attempts) in [
            (&earlier, "Not a backup catalog", vec![open, initialize]),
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
    fn unsupported_catalog_is_refused_without_changes() -> Result<()> {
        let dir = crate::engine::testing::temp_config()?;
        let db_path = dir.path().join("t.db");
        let mut conn = Connection::open(&db_path)?;
        conn.execute_batch(&format!(
            "PRAGMA application_id = {APPLICATION_ID}; PRAGMA user_version = 97;"
        ))?;
        for mode in ["delete", "persist"] {
            let actual: String =
                conn.query_row(&format!("PRAGMA journal_mode = {mode}"), [], |row| {
                    row.get(0)
                })?;
            assert_eq!(actual, mode);
            conn.execute_batch("CREATE TABLE IF NOT EXISTS sample (value INTEGER);")?;
            let tx = conn.transaction()?;
            tx.execute("INSERT INTO sample VALUES (1)", [])?;
            tx.commit()?;
            let journal = dir.path().join("t.db-journal");
            assert_eq!(journal.try_exists()?, mode == "persist");
            let before = crate::engine::testing::tree(dir.path())?;
            for attempt in [
                SqliteCatalog::open as Open,
                SqliteCatalog::open_to_read,
                SqliteCatalog::initialize,
            ] {
                let error = attempt(&db_path).err().context("opened format 97")?;
                assert_eq!(
                    format!("{error:#}"),
                    "Catalog format 97 is not supported by this release of backup."
                );
                assert_eq!(crate::engine::testing::tree(dir.path())?, before);
            }
            let error = admission::refuse_unsupported_if_known(&db_path)
                .err()
                .context("accepted format 97")?;
            assert!(error.is::<UnsupportedFormat>());
            assert_eq!(crate::engine::testing::tree(dir.path())?, before);
        }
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

    #[test]
    fn writable_pool_refuses_non_wal_and_never_creates_a_missing_file() -> Result<()> {
        let result = writable_manager(Path::new(":memory:"), true).connect();
        assert!(result.is_err(), "lent a connection in memory journal mode");
        let err = result.err().ok_or_else(|| anyhow!("missing WAL refusal"))?;
        assert!(err.to_string().contains("Cannot enable WAL"), "{err}");
        assert!(err.to_string().contains("memory"), "{err}");
        let dir = tempfile::tempdir()?;
        let missing = dir.path().join("missing.db");
        assert!(writable_manager(&missing, true).connect().is_err());
        assert!(!missing.try_exists()?);
        Ok(())
    }

    #[test]
    fn rollback_advice_is_not_for_other_read_failures() {
        use rusqlite::ffi;
        for code in [
            ffi::SQLITE_READONLY,
            ffi::SQLITE_READONLY_RECOVERY,
            ffi::SQLITE_BUSY,
            ffi::SQLITE_CANTOPEN,
        ] {
            let failure = rusqlite::Error::SqliteFailure(ffi::Error::new(code), None);
            let err = read_error(Path::new("t.db"), failure.into());
            assert!(
                !err.to_string().contains("rollback processing"),
                "{code}: {err:#}"
            );
            assert!(err.is::<rusqlite::Error>());
        }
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
        use std::os::unix::fs::FileExt as _;

        let dir = crate::engine::testing::temp_config()?;
        let original = dir.path().join("original.db");
        let writer = Connection::open(&original)?;
        writer.execute_batch(&format!(
            "PRAGMA application_id = {APPLICATION_ID}; PRAGMA user_version = 97;
             PRAGMA journal_mode = WAL; PRAGMA wal_autocheckpoint = 0;
             CREATE TABLE pending (value INTEGER); INSERT INTO pending VALUES (1);"
        ))?;
        let refused = dir.path().join("refused");
        std::fs::create_dir(&refused)?;
        let db_path = refused.join("t.db");
        let wal_path = refused.join("t.db-wal");
        std::fs::copy(&original, &db_path)?;
        assert!(std::fs::copy(dir.path().join("original.db-wal"), &wal_path)? > 0);
        for (mode, message) in [
            (2, "cannot be told"),
            (1, "Catalog format 97 is not supported"),
        ] {
            std::fs::OpenOptions::new()
                .write(true)
                .open(&db_path)?
                .write_all_at(&[mode, mode], 18)?;
            let before = crate::engine::testing::tree(&refused)?;
            for attempt in [
                SqliteCatalog::open as Open,
                SqliteCatalog::open_to_read,
                SqliteCatalog::initialize,
            ] {
                let error = attempt(&db_path).err().context("opened format 97")?;
                assert!(format!("{error:#}").contains(message), "{error:#}");
                assert_eq!(error.is::<UnsupportedFormat>(), mode == 1);
                assert_eq!(crate::engine::testing::tree(&refused)?, before);
            }
            let error = admission::refuse_unsupported_if_known(&db_path)
                .err()
                .context("accepted format 97")?;
            assert!(format!("{error:#}").contains(message), "{error:#}");
            assert_eq!(error.is::<UnsupportedFormat>(), mode == 1);
            assert_eq!(crate::engine::testing::tree(&refused)?, before);
        }
        drop(writer);
        Ok(())
    }

    #[test]
    fn earlier_binaries_fail_when_they_open_the_catalog() -> Result<()> {
        let (_dir, catalog) = catalog()?;
        let conn = Connection::open(catalog.db_path())?;

        // 0.1.x starts by looking at `BackupVersions` and adding a column to it.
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
