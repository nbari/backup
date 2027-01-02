//! What `status` reads of the catalog: the committed state of the backup and
//! of each destination, in one read.

use super::{
    BARRIER_PENDING, SqliteCatalog, format_number, joined_path, owed_publication_in,
    version_seals_in,
};
use crate::{
    engine::verify::Sample,
    format1::{
        head::HEAD_LEN,
        marker::MARKER_LEN,
        object_name::HeadName,
        tree::{Generation, Term, TermSalt},
    },
    storage::{DestinationKind, retention::Retention},
    utils::hash::BlobDigest,
};
use anyhow::{Result, anyhow};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use std::{
    ffi::OsString,
    os::unix::ffi::OsStringExt,
    path::{Path, PathBuf},
};

pub(crate) type LossVisitor<'a> = dyn FnMut(i64, &Path, bool) -> Result<()> + 'a;

mod saved_limits;
pub(crate) use saved_limits::SavedLimit;

#[cfg(test)]
mod tests;

/// What one read of the catalog gives a status report: all of it from the
/// same moment, whatever a writer does meanwhile.
pub(crate) struct StatusRead<T> {
    pub(crate) status: CatalogStatus,
    /// An error is only told: a limit never decides whether a backup is ok.
    pub(crate) limits: Result<Vec<SavedLimit>>,
    pub(crate) given_up_heads: Vec<super::format1::given_up_heads::Decision>,
    /// What the caller's check of the destinations gave.
    pub(crate) checked: T,
}

/// What is on record at a destination, as the size limits count it.
fn recorded_bytes(conn: &Connection, dest_id: i64, enrolled: bool) -> Result<u64> {
    let (packs, retiring) = tallies(conn, COPIES, dest_id)?;
    s3_bytes(conn, dest_id, enrolled, packs, retiring)
}

/// How many refused deletes of a destination are told with their reason; the
/// rest are counted.
pub const REFUSALS_SHOWN: usize = 3;

/// The latest completed version.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LatestVersion {
    pub version: i64,
    /// When its run completed it (Unix seconds).
    pub completed_at: i64,
}

/// How much of the latest version a destination that does not hold it has,
/// by the distinct chunks of the version and their size before compression
/// and encryption.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Coverage {
    /// Chunks with no counted copy there.
    pub owed_chunks: u64,
    pub owed_bytes: u64,
    /// Chunks with a counted copy there.
    pub held_chunks: u64,
    pub held_bytes: u64,
}

/// A number of packs and the bytes they take.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Tally {
    pub count: u64,
    pub bytes: u64,
}

/// What the catalog has on record of one destination.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DestinationStatus {
    pub dest_id: i64,
    pub kind: DestinationKind,
    /// The target as it is stored: never printed (see
    /// [`DestinationStatus::label`]).
    pub(crate) target: String,
    /// Whether it was enrolled (its marker identity is on record), so that
    /// it holds records: an S3 destination that never was holds none.
    pub enrolled: bool,
    pub(crate) ident: Option<[u8; 16]>,
    pub(crate) known_s3_bytes: Option<u64>,
    pub(crate) growth_bytes: Option<u64>,
    /// The newest completed version it holds all the data of.
    pub latest_held: Option<i64>,
    /// The newest completed version sealed there, with when it was
    /// completed ([`SqliteCatalog::latest_sealed`]).
    pub latest_sealed: Option<LatestVersion>,
    /// Whether it holds the latest completed version, and whether that one
    /// is sealed there.
    pub holds_latest: bool,
    pub sealed_latest: bool,
    /// What it has of the latest completed version, counted only where it
    /// does not hold it and can hold records
    /// ([`DestinationStatus::can_hold_records`]).
    pub coverage: Option<Coverage>,
    /// Counted pack copies (uploaded or verified), and those prune retires.
    pub packs: Tally,
    pub retiring: Tally,
    /// Pack writes on record and not confirmed, and those that found another
    /// object at the name of the pack.
    pub unconfirmed_writes: Tally,
    pub conflicts: Tally,
    pub oldest_full_read: Option<i64>,
    pub packs_never_read: u64,
    /// Earliest full read or, for an unread copy, its upload. None for an
    /// empty destination or if even one unread copy lacks an upload date.
    pub(crate) oldest_read_or_upload: Option<i64>,
    pub publication: Publication,
    pub deletes: Deletes,
    /// The explicit Object Lock retention recorded for an S3 destination;
    /// unset, it inherits the bucket default (read from the catalog, not
    /// from the bucket).
    pub retention: Option<Retention>,
}

impl DestinationStatus {
    /// What the destination is called in a message (see
    /// [`crate::storage::label`]).
    #[must_use]
    pub fn label(&self) -> String {
        crate::storage::label(self.kind, self.dest_id, &self.target)
    }

    /// Why its store is never opened, known from its record alone (see
    /// [`crate::storage::refused_by_record`]): what it holds on record is
    /// of no use until it is moved.
    #[must_use]
    pub fn refused(&self) -> Option<&'static str> {
        crate::storage::refused_by_record(self.kind, &self.target)
    }

    /// Whether it can hold records: enrolled and not detached. Only there is
    /// what it has of the latest version counted, or is nothing owed for
    /// holding it.
    #[must_use]
    pub fn can_hold_records(&self) -> bool {
        self.enrolled && self.kind != DestinationKind::Detached
    }
}

fn read_destinations(
    conn: &Connection,
    now: i64,
    latest: Option<LatestVersion>,
) -> Result<Vec<DestinationStatus>> {
    let seals = match latest {
        Some(latest) => version_seals_in(conn, latest.version)?,
        None => Vec::new(),
    };
    let owed = owed_publication_in(conn)?;

    let mut destinations = Vec::new();
    let mut stmt = conn.prepare(&destinations_sql())?;
    let mut rows = stmt.query([])?;
    while let Some(row) = rows.next()? {
        let kind: String = row.get(1)?;
        let kind = DestinationKind::from_tag(&kind)
            .ok_or_else(|| anyhow!("Unknown destination kind in the catalog: {kind}"))?;
        let ident: Option<Vec<u8>> = row.get(3)?;
        let dest_id: i64 = row.get(0)?;
        let seal = seals.iter().find(|seal| seal.dest_id == dest_id);
        let holds_latest = seal.is_some_and(|seal| seal.held_at.is_some());
        let (packs, retiring) = tallies(conn, COPIES, dest_id)?;
        let (oldest_full_read, never, oldest_read_or_upload): (Option<i64>, i64, Option<i64>) =
            conn.prepare_cached(
                "SELECT min(r.read_at), count(*) FILTER (WHERE r.read_at IS NULL),
                    CASE WHEN count(*) = count(coalesce(r.read_at, pc.uploaded_at))
                         THEN min(coalesce(r.read_at, pc.uploaded_at)) END
                 FROM PackCopies AS pc
                 LEFT JOIN PackReads AS r ON r.dest_id = pc.dest_id AND r.pack_id = pc.pack_id
                   AND r.read_at <= ?2
                 WHERE pc.dest_id = ?1 AND pc.state IN ('uploaded', 'verified')",
            )?
            .query_one(params![dest_id, now], |row| {
                Ok((row.get(0)?, row.get(1)?, row.get(2)?))
            })?;
        let (unconfirmed_writes, conflicts) = tallies(conn, WRITES, dest_id)?;
        let deletes = match &ident {
            Some(ident) => deletes(conn, ident, now)?,
            None => Deletes::default(),
        };
        let publication = publication(row, owed.contains(&dest_id))?;
        let mut destination = DestinationStatus {
            dest_id,
            kind,
            target: row.get(2)?,
            enrolled: ident.is_some(),
            ident: row.get(3)?,
            known_s3_bytes: (kind == DestinationKind::S3)
                .then(|| s3_bytes(conn, dest_id, ident.is_some(), packs, retiring).ok())
                .flatten(),
            growth_bytes: recent_growth(conn, dest_id).ok().flatten(),
            latest_held: row.get(8)?,
            latest_sealed: latest_sealed_in(conn, dest_id)?,
            holds_latest,
            sealed_latest: seal.is_some_and(|seal| seal.sealed),
            coverage: None,
            packs,
            retiring,
            unconfirmed_writes,
            conflicts,
            oldest_full_read,
            oldest_read_or_upload,
            packs_never_read: u64::try_from(never)?,
            publication,
            deletes,
            retention: row
                .get::<_, Option<String>>(10)?
                .zip(row.get::<_, Option<i64>>(11)?)
                .map(|(mode, days)| Retention::from_record(&mode, days))
                .transpose()?,
        };
        // The chunks are counted only where the version is not on record as
        // held and the destination can hold records: one that holds it, is
        // detached or was never enrolled costs no scan, as the count could
        // not change what is told of it.
        if latest.is_some() && !holds_latest && destination.can_hold_records() {
            destination.coverage = Some(coverage(conn, dest_id)?);
        }
        destinations.push(destination);
    }

    Ok(destinations)
}

/// The published catalog at a destination.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Publication {
    /// The newest generation this catalog published there and saw
    /// acknowledged: its credit.
    pub credited_gen: Option<u64>,
    /// The newest head known to be there (its floor, which never goes
    /// down).
    pub floor_gen: Option<u64>,
    /// The publication sent there and not acknowledged.
    pub pending_gen: Option<u64>,
    /// The next publication there must not reuse what is there.
    pub fresh_required: bool,
    /// A catalog published now would give it credit it has not.
    pub owed: bool,
    /// Prune waits for a publication there before it removes anything.
    pub prune_barrier_pending: bool,
    /// The floor this catalog adopted when it was recovered, where it has
    /// not published since: a floor above the credit, which only a recovery
    /// sets.
    pub recovered_gen: Option<u64>,
}

/// The deletes prune recorded at a destination and has not settled.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Deletes {
    pub pending: u64,
    pub timed: u64,
    pub held: u64,
    pub earliest_retry: Option<i64>,
    pub overdue: u64,
    /// How many of them carry the reason their last attempt failed.
    pub refused: u64,
    /// The first [`REFUSALS_SHOWN`] of those reasons, each with the kind of
    /// object.
    pub refusals: Vec<String>,
}

/// What the catalog has on record of the backup.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CatalogStatus {
    pub format: i64,
    pub completed: u64,
    pub pruned: u64,
    pub latest: Option<LatestVersion>,
    pub history: Option<super::VersionDetails>,
    pub oldest_restorable: Option<i64>,
    pub(crate) unreadable: UnreadPaths,
    pub(crate) torn: Sample<PathBuf>,
    /// The files and other names of the latest version that use a chunk
    /// whose loss a person accepted (`LostChunks`), attributes included.
    pub(crate) given_up: Sample<PathBuf>,
    /// In destination order.
    pub destinations: Vec<DestinationStatus>,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(crate) struct UnreadPaths {
    pub(crate) other: Sample<PathBuf>,
    pub(crate) path_limits: Sample<PathBuf>,
    pub(crate) missing_mounts: Sample<PathBuf>,
    pub(crate) vanished: Sample<PathBuf>,
    pub(crate) reasons: Vec<UnreadDiagnostic>,
}

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize)]
pub(crate) struct UnreadDiagnostic {
    path: String,
    subtree: bool,
    reason_code: i64,
    detail: Option<String>,
}

fn unreadable(conn: &Connection, version: i64) -> Result<UnreadPaths> {
    let mut stmt = conn.prepare(
        "SELECT unread_kind, path, subtree, reason_code, detail
         FROM UnreadRoots WHERE version_id = ?1 ORDER BY path",
    )?;
    let mut rows = stmt.query([version])?;
    let mut unread = UnreadPaths::default();
    while let Some(row) = rows.next()? {
        use super::UnreadKind;
        let path = PathBuf::from(OsString::from_vec(row.get(1)?));
        let reason_code = row.get(3)?;
        if unread.reasons.len() < 4 {
            unread.reasons.push(UnreadDiagnostic {
                path: crate::utils::format::escaped_path(&path),
                subtree: row.get(2)?,
                reason_code,
                detail: row.get(4)?,
            });
        }
        if reason_code == super::PATH_LIMIT_REPORT {
            unread.path_limits.push(path);
            continue;
        }
        match UnreadKind::from_row(row, 0)? {
            UnreadKind::Vanished => unread.vanished.push(path),
            UnreadKind::Mount => unread.missing_mounts.push(path),
            UnreadKind::Other => unread.other.push(path),
        }
    }
    Ok(unread)
}

fn latest_torn_paths(conn: &Connection) -> Result<Sample<PathBuf>> {
    let mut stmt = conn.prepare(
        "SELECT Paths.path, Entries.name FROM Entries INDEXED BY idx_entries_one_active
         JOIN Paths ON Paths.path_id = Entries.path_id
         WHERE Entries.state IN (1, 3) AND Entries.is_active = 1",
    )?;
    let mut rows = stmt.query([])?;
    let mut paths = Sample::default();
    while let Some(row) = rows.next()? {
        paths.push(joined_path(row.get(0)?, row.get(1)?));
    }
    Ok(paths)
}

impl SqliteCatalog {
    /// What the catalog has on record of the backup and of each destination.
    ///
    /// One read transaction, so every number is of the same committed state,
    /// also while a run commits. Nothing is written. The chunks of the latest
    /// version are counted only at a destination that does not hold it.
    ///
    /// # Errors
    /// Returns an error if the catalog cannot be read.
    pub fn status(&self) -> Result<CatalogStatus> {
        self.status_at(jiff::Timestamp::now().as_second())
    }

    pub(crate) fn known_s3_bytes(&self, dest_id: i64, enrolled: bool) -> Result<u64> {
        recorded_bytes(&*self.pool.get()?, dest_id, enrolled)
    }

    /// The saved size limits, and what is on record at their destinations.
    pub(crate) fn saved_limits(&self) -> Result<Vec<SavedLimit>> {
        let mut conn = self.pool.get()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Deferred)?;
        saved_limits::read(&tx)
    }

    pub(crate) fn recent_growth(&self, dest_id: i64) -> Option<u64> {
        recent_growth(&*self.pool.get().ok()?, dest_id)
            .ok()
            .flatten()
    }

    pub(crate) fn status_at(&self, now: i64) -> Result<CatalogStatus> {
        self.status_with_losses(now, None, |_| Ok(()))
            .map(|read| read.status)
    }

    /// Check the requested destinations before writing any rows. The latest
    /// sample and the full list come from the same read of the same snapshot.
    pub(crate) fn status_with_losses<T>(
        &self,
        now: i64,
        mut losses: Option<&mut LossVisitor<'_>>,
        check: impl FnOnce(&[DestinationStatus]) -> Result<T>,
    ) -> Result<StatusRead<T>> {
        let mut conn = self.pool.get()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Deferred)?;
        let mut status = read_status(&tx, now)?;
        let checked = check(&status.destinations)?;
        let limits = saved_limits::read(&tx);
        let given_up_heads = super::format1::given_up_heads::read(&tx)?;
        if let Some(latest) = status.latest {
            let only = losses.is_none().then_some(latest.version);
            Self::visit_losses(&tx, only, |version, path, later| {
                if let Some(visit) = &mut losses {
                    visit(version, &path, later)?;
                }
                if version == latest.version {
                    status.given_up.push(path);
                }
                Ok(())
            })?;
        }
        tx.commit()?;
        Ok(StatusRead {
            status,
            limits,
            given_up_heads,
            checked,
        })
    }

    /// The newest completed version sealed at the destination `dest_id`, by
    /// the rule of the `VersionSeals` view, with when its run completed it:
    /// what a disk that is away still restores on its own, and how old that
    /// is.
    ///
    /// # Errors
    /// Returns an error if the catalog cannot be read.
    pub fn latest_sealed(&self, dest_id: i64) -> Result<Option<LatestVersion>> {
        let conn = self.pool.get()?;
        latest_sealed_in(&conn, dest_id)
    }

    /// For each kept version, the names that use a chunk whose loss a person
    /// accepted (`LostChunks`), by their content or by a large attribute
    /// value: what a restore of that version cannot make. Versions without
    /// such a name are left out.
    ///
    /// # Errors
    /// Returns an error if the catalog cannot be read.
    pub(crate) fn given_up(&self) -> Result<Vec<(i64, Sample<PathBuf>)>> {
        let mut versions = Vec::<(i64, Sample<PathBuf>)>::new();
        Self::visit_losses(&*self.pool.get()?, None, |version, path, _| {
            if let Some((last, sample)) = versions.last_mut()
                && *last == version
            {
                sample.push(path);
            } else {
                let mut sample = Sample::default();
                sample.push(path);
                versions.push((version, sample));
            }
            Ok(())
        })?;
        Ok(versions)
    }

    /// Visit each affected name once per kept version, in the caller's
    /// transaction. Every version is asked for by itself, so that only its own
    /// names are sorted at a time.
    pub(crate) fn visit_losses(
        conn: &Connection,
        version: Option<i64>,
        mut visit: impl FnMut(i64, PathBuf, bool) -> Result<()>,
    ) -> Result<()> {
        let mut versions = conn.prepare_cached(LOSS_VERSIONS)?;
        let mut versions = versions.query([version])?;
        let mut stmt = conn.prepare_cached(GIVEN_UP)?;
        while let Some(row) = versions.next()? {
            let mut rows = stmt.query([row.get::<_, i64>(0)?])?;
            while let Some(row) = rows.next()? {
                visit(
                    row.get(0)?,
                    super::path_from_bytes(row.get(1)?),
                    row.get(2)?,
                )?;
            }
        }
        Ok(())
    }

    /// The publication each destination's floor names, where it has one: the
    /// head on record there by its exact bytes, and the manifest its
    /// `CatalogObjects` record for that generation.
    ///
    /// # Errors
    /// Returns an error if the catalog cannot be read.
    pub(crate) fn published_floors(&self) -> Result<Vec<PublishedFloor>> {
        let conn = self.pool.get()?;
        let mut stmt = conn.prepare_cached(PUBLISHED_FLOORS)?;
        let rows = stmt.query_map([], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, [u8; 32]>(2)?,
                row.get::<_, Option<u32>>(3)?,
                row.get::<_, Option<[u8; 32]>>(4)?,
                row.get::<_, Option<[u8; 32]>>(5)?,
                row.get::<_, Option<i64>>(6)?,
                row.get::<_, i64>(7)?,
            ))
        })?;
        rows.map(|row| {
            let (dest_id, floor, head, term, salt, manifest, len, credit) = row?;
            let generation = Generation::new(u64::try_from(floor)?)?;
            let name = match (term, salt) {
                (Some(term), Some(salt)) => Some(HeadName::new(
                    Term::new(term)?,
                    &TermSalt::parse(&salt)?,
                    generation,
                )),
                _ => None,
            };
            Ok(PublishedFloor {
                dest_id,
                generation,
                head,
                name,
                manifest: manifest
                    .zip(len)
                    .map(|(hash, len)| {
                        Ok::<_, anyhow::Error>(BlobDigest {
                            hash,
                            len: u64::try_from(len)?,
                        })
                    })
                    .transpose()?,
                credited: credit == floor,
            })
        })
        .collect()
    }

    /// The latest version of the catalog published as `generation`, when
    /// this catalog made or adopted that publication.
    ///
    /// # Errors
    /// Returns an error if the catalog cannot be read.
    pub(crate) fn published_version(&self, generation: u64) -> Result<Option<u64>> {
        let conn = self.pool.get()?;
        let version: Option<Option<i64>> = conn
            .prepare_cached("SELECT latest_version FROM Format1Publications WHERE gen = ?1")?
            .query_row([i64::try_from(generation)?], |row| row.get(0))
            .optional()?;
        Ok(version.flatten().map(u64::try_from).transpose()?)
    }

    pub(crate) fn latest_seals(
        &self,
        destinations: impl Iterator<Item = (i64, Option<[u8; 16]>)>,
    ) -> Result<(Option<i64>, Vec<Option<i64>>)> {
        let conn = self.pool.get()?;
        let tx = conn.unchecked_transaction()?;
        let latest = tx.query_row(LATEST, [], |row| row.get(0)).optional()?;
        let mut matches = tx.prepare(
            "SELECT EXISTS (
                SELECT 1 FROM Destinations WHERE dest_id = ?1 AND ident = ?2 AND kind != 'detached'
            )",
        )?;
        let seals = destinations
            .map(|(id, ident)| {
                if matches.query_row(params![id, ident], |row| row.get(0))? {
                    Ok(latest_sealed_in(&tx, id)?.map(|seal| seal.version))
                } else {
                    Ok(None)
                }
            })
            .collect::<Result<_>>()?;
        Ok((latest, seals))
    }

    /// The floor this catalog adopted at the destination `dest_id` when it
    /// was recovered, while it has published nothing there since: the rule
    /// `status` tells it by ([`Publication::recovered_gen`]).
    ///
    /// # Errors
    /// Returns an error if the catalog cannot be read.
    pub fn unpublished_since_recovery(&self, dest_id: i64) -> Result<Option<u64>> {
        let conn = self.pool.get()?;
        Ok(conn
            .prepare_cached(SINCE_RECOVERY)?
            .query_row([dest_id], |row| row.get::<_, i64>(0))
            .optional()?
            .map(u64::try_from)
            .transpose()?)
    }

    /// Whether a recovery installed this catalog: it adopted the head that
    /// it was read from, at whatever destination.
    ///
    /// # Errors
    /// Returns an error if the catalog cannot be read.
    pub fn adopted_a_head(&self) -> Result<bool> {
        let conn = self.pool.get()?;
        Ok(conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM Format1PublicationHeads WHERE state='adopted')",
            [],
            |row| row.get(0),
        )?)
    }
}

/// The publication a destination's floor names ([`SqliteCatalog::published_floors`]).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct PublishedFloor {
    pub dest_id: i64,
    pub generation: Generation,
    /// The plain BLAKE3 of the exact head bytes.
    pub head: [u8; 32],
    /// Where the head lies, when the term and salt of that publication are
    /// on record.
    pub name: Option<HeadName>,
    /// The manifest the head names, as `CatalogObjects` records it.
    pub manifest: Option<BlobDigest>,
    /// This catalog published it there and saw it acknowledged; otherwise a
    /// recovery adopted it.
    pub credited: bool,
}

/// Each destination with a floor, the term and salt of that publication and
/// the manifest `CatalogObjects` records for it there.
pub(super) const PUBLISHED_FLOORS: &str = "SELECT d.dest_id, d.floor_gen, d.floor_head,
        p.term, p.term_salt, o.hash, o.len, d.acked_gen
    FROM DestinationState AS d
    LEFT JOIN Format1Publications AS p ON p.gen = d.floor_gen
    LEFT JOIN CatalogObjects AS o ON o.dest_id = d.dest_id AND o.kind = 'manifest'
        AND o.first_gen = d.floor_gen
    WHERE d.floor_gen > 0
    ORDER BY d.dest_id";

/// The hash of the exact bytes of the head on record there for that
/// generation, sent or adopted, acknowledged or not.
pub(super) const PUBLISHED_HEAD: &str = "SELECT head_hash FROM Format1PublicationHeads
    WHERE dest_id = ?1 AND gen = ?2";

/// The names of each kept version (or of version `?1` alone) that reach a
/// chunk in `LostChunks`, through their content or the large values of their
/// attributes, by version.
pub(super) const GIVEN_UP: &str = "WITH lost_contents AS (
        SELECT f.content_id,l.shown_version FROM LostChunks AS l
        CROSS JOIN Contents AS f ON f.chunk_id = l.chunk_id AND f.form = 1
        UNION
        SELECT cc.content_id,l.shown_version FROM LostChunks AS l
        CROSS JOIN ContentChunks AS cc ON cc.chunk_id = l.chunk_id
    ), lost_entries AS (
        SELECT e.entry_id,c.shown_version FROM lost_contents AS c
        CROSS JOIN Entries AS e ON e.content_id = c.content_id
        UNION
        SELECT e.entry_id,c.shown_version FROM lost_contents AS c
        CROSS JOIN AttributeContents AS ac ON ac.content_id = c.content_id
        CROSS JOIN Entries AS e ON e.attrs_id = ac.set_id
    )
    SELECT v.version_id, CAST(CASE
        WHEN length(e.name) = 0 THEN p.path
        WHEN p.path = x'2f' THEN p.path || e.name
        ELSE p.path || '/' || e.name END AS BLOB) AS full_path, max(v.version_id > l.shown_version)
    FROM lost_entries AS l
    CROSS JOIN Entries AS e ON e.entry_id = l.entry_id
    CROSS JOIN Paths AS p ON p.path_id = e.path_id
    LEFT JOIN Ends AS x ON x.entry_id = e.entry_id
    CROSS JOIN Versions AS v ON v.completed_at IS NOT NULL
        AND v.version_id BETWEEN e.first_version
            AND coalesce(x.last_version, 9223372036854775807)
    WHERE v.version_id = ?1
    GROUP BY 1, 2
    ORDER BY 1, 2";

/// The kept versions to ask for losses: none where nothing was given up.
pub(super) const LOSS_VERSIONS: &str = "SELECT version_id FROM Versions
    WHERE completed_at IS NOT NULL AND (?1 IS NULL OR version_id = ?1)
        AND EXISTS (SELECT 1 FROM LostChunks)
    ORDER BY version_id";

// The copy and the version get the next publication generation. Group by
// generation so that versions awaiting the same publication count once.
// Exclude the initial full run and each destination's first recorded fill.
// A fill can happen outside a run (repair), and a deleted copy can still
// mark that first write while it remains on record.
const RECENT_GROWTH: &str = "SELECT max(bytes) FROM (
    SELECT sum(p.len) AS bytes
    FROM PackCopies AS pc JOIN Packs AS p USING (pack_id)
    WHERE pc.dest_id = ?1 AND pc.state != 'deleted' AND pc.uploaded_at IS NOT NULL
      AND pc.recorded_gen > (
          SELECT created_gen FROM (
              SELECT created_gen, version_id FROM Versions WHERE completed_at IS NOT NULL
              UNION ALL SELECT created_gen, version_id FROM PrunedVersions
          ) ORDER BY version_id LIMIT 1
      )
      AND pc.recorded_gen > (
          SELECT min(recorded_gen) FROM PackCopies
          WHERE dest_id = ?1 AND uploaded_at IS NOT NULL
      )
      AND pc.recorded_gen IN (
          SELECT created_gen FROM Versions WHERE completed_at IS NOT NULL
          UNION ALL SELECT created_gen FROM PrunedVersions
      )
    GROUP BY pc.recorded_gen ORDER BY pc.recorded_gen DESC LIMIT 10
)";

fn recent_growth(conn: &Connection, dest_id: i64) -> Result<Option<u64>> {
    let bytes: Option<i64> = conn
        .prepare_cached(RECENT_GROWTH)?
        .query_row([dest_id], |row| row.get(0))?;
    Ok(bytes.map(u64::try_from).transpose()?)
}

/// The floor of the destination `?1` where it is above the credit: a head
/// that a recovery adopted there, and no publication of this catalog
/// acknowledged since. One row by its key.
pub(super) const SINCE_RECOVERY: &str = "SELECT d.floor_gen FROM DestinationState AS d
    WHERE d.dest_id = ?1 AND d.floor_gen > d.acked_gen";

/// The newest completed version sealed at the destination `?1` (by the rule
/// of the `VersionSeals` view), with its completion time. It goes down the
/// versions held there from the newest (`idx_heldversions_destination`) and
/// stops at the first one that is sealed and completed.
pub(super) const LATEST_SEALED: &str = "SELECT s.version_id, v.completed_at
    FROM VersionSeals AS s
    CROSS JOIN Versions AS v ON v.version_id = s.version_id
    WHERE s.dest_id = ?1 AND v.completed_at IS NOT NULL
    ORDER BY s.version_id DESC LIMIT 1";

fn latest_sealed_in(conn: &Connection, dest_id: i64) -> Result<Option<LatestVersion>> {
    Ok(conn
        .prepare_cached(LATEST_SEALED)?
        .query_row([dest_id], |row| {
            Ok(LatestVersion {
                version: row.get(0)?,
                completed_at: row.get(1)?,
            })
        })
        .optional()?)
}

/// A number that was given and has no row is a version that prune removed,
/// also in a recovered catalog, where `PrunedVersions` is empty.
pub(super) const VERSION_COUNTS: &str = "SELECT count(completed_at),
    coalesce((SELECT seq FROM sqlite_sequence WHERE name = 'Versions'), 0) - count(*) FROM Versions";

pub(super) const LATEST: &str = "SELECT version_id, completed_at FROM Versions
    WHERE completed_at IS NOT NULL ORDER BY version_id DESC LIMIT 1";

/// Each destination with its publication state, the newest completed version
/// it holds, and its newest pending publication. The newest sealed there is
/// asked apart ([`LATEST_SEALED`]), with its completion time.
pub(super) fn destinations_sql() -> String {
    format!(
        "SELECT d.dest_id, d.kind, d.target, d.ident, d.acked_gen, d.floor_gen,
                d.publication_fresh, {BARRIER_PENDING},
                (SELECT h.version_id FROM HeldVersions AS h
                 INDEXED BY idx_heldversions_destination
                 WHERE h.dest_id = d.dest_id AND EXISTS (
                     SELECT 1 FROM Versions AS v
                     WHERE v.version_id = h.version_id AND v.completed_at IS NOT NULL)
                 ORDER BY h.version_id DESC LIMIT 1),
                (SELECT p.gen FROM Format1PublicationHeads AS p
                 INDEXED BY idx_format1_pending
                 WHERE p.dest_id = d.dest_id AND p.state = 'pending'),
                d.s3_retention_mode, d.s3_retention_days
         FROM DestinationState AS d
         ORDER BY d.dest_id"
    )
}

pub(super) const COPIES: &str = "SELECT
        count(*) FILTER (WHERE pc.state IN ('uploaded', 'verified')),
        coalesce(sum(p.len) FILTER (WHERE pc.state IN ('uploaded', 'verified')), 0),
        count(*) FILTER (WHERE pc.state = 'retiring'),
        coalesce(sum(p.len) FILTER (WHERE pc.state = 'retiring'), 0)
    FROM PackCopies AS pc INDEXED BY idx_packcopies_destination
    CROSS JOIN Packs AS p USING (pack_id)
    WHERE pc.dest_id = ?1";

pub(super) const WRITES: &str = "SELECT
        count(*) FILTER (WHERE w.state = 'intended'),
        coalesce(sum(p.len) FILTER (WHERE w.state = 'intended'), 0),
        count(*) FILTER (WHERE w.state = 'conflict'),
        coalesce(sum(p.len) FILTER (WHERE w.state = 'conflict'), 0)
    FROM WriteIntents AS w INDEXED BY idx_writeintents_destination
    CROSS JOIN Packs AS p USING (pack_id)
    WHERE w.dest_id = ?1";

pub(super) const DELETES: &str = "SELECT count(*),
        count(reason) FILTER (WHERE wait_kind IS NOT 'timed' AND wait_kind IS NOT 'hold'),
        count(retry_at), min(retry_at), count(*) FILTER (WHERE retry_at <= ?2),
        count(*) FILTER (WHERE wait_kind = 'hold')
    FROM DeleteIntents INDEXED BY idx_delete_intents_page
    WHERE ident = ?1 AND active = 1 AND state = 'pending'";

pub(super) const REFUSALS: &str = "SELECT kind, reason, wait_kind, attempt, name
    FROM DeleteIntents INDEXED BY idx_delete_intents_page
    WHERE ident = ?1 AND active = 1 AND state = 'pending' AND reason IS NOT NULL
      AND wait_kind IS NOT 'timed' AND wait_kind IS NOT 'hold'
    ORDER BY intent_id LIMIT ?2";

/// The distinct chunks of the latest completed version and which have a
/// counted copy at `?1`. Deduplicate active contents before expanding their
/// manifests. Keep the aggregate from asking for the copy twice.
pub(super) const COVERAGE: &str = concat!(
    "WITH needed_contents AS MATERIALIZED (",
    super::contents::active_contents!(),
    "), needed_chunks AS (",
    super::contents::reached_chunks!(),
    ")
    SELECT count(*), coalesce(sum(size), 0),
        coalesce(sum(held), 0), coalesce(sum(size * held), 0)
    FROM (
        SELECT c.size AS size, EXISTS (
            SELECT 1 FROM Encodings AS enc
            CROSS JOIN PackEntries AS pe USING (enc_id)
            CROSS JOIN PackCopies AS pc USING (pack_id)
            WHERE enc.chunk_id = c.chunk_id AND pc.dest_id = ?1
              AND pc.state IN ('uploaded', 'verified')
        ) AS held
        FROM needed_chunks CROSS JOIN Chunks AS c USING (chunk_id)
        LIMIT -1
    )",
);

fn s3_bytes(
    conn: &Connection,
    dest_id: i64,
    enrolled: bool,
    packs: Tally,
    retiring: Tally,
) -> Result<u64> {
    // One manifest row for each head kept there.
    let (manifests, heads): (i64, i64) = conn.query_row(
        "SELECT coalesce(sum(len), 0), count(*) FROM CatalogObjects
         WHERE dest_id = ?1 AND kind = 'manifest'",
        [dest_id],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    let mut pieces = conn.prepare_cached(
        "SELECT max(len) FROM CatalogObjects
         WHERE dest_id = ?1 AND kind = 'piece' GROUP BY hash",
    )?;
    let mut rows = pieces.query([dest_id])?;
    let mut piece_bytes = 0_u64;
    while let Some(row) = rows.next()? {
        piece_bytes = piece_bytes.saturating_add(u64::try_from(row.get::<_, i64>(0)?)?);
    }
    Ok(packs
        .bytes
        .saturating_add(retiring.bytes)
        .saturating_add(u64::try_from(manifests)?)
        .saturating_add(piece_bytes)
        .saturating_add(u64::try_from(heads)?.saturating_mul(HEAD_LEN as u64))
        .saturating_add(if enrolled { MARKER_LEN as u64 } else { 0 }))
}

fn read_status(conn: &Connection, now: i64) -> Result<CatalogStatus> {
    let format = format_number(conn)?;
    let (completed, pruned) = conn.query_row(VERSION_COUNTS, [], |row| {
        Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?))
    })?;
    let latest = conn
        .query_row(LATEST, [], |row| {
            Ok(LatestVersion {
                version: row.get(0)?,
                completed_at: row.get(1)?,
            })
        })
        .optional()?;
    Ok(CatalogStatus {
        format,
        completed: u64::try_from(completed)?,
        pruned: u64::try_from(pruned)?,
        latest,
        history: latest
            .map(|row| super::history::version_details(conn, row.version))
            .transpose()?
            .flatten(),
        oldest_restorable: conn.query_row(
            "SELECT min(s.version_id) FROM VersionSeals AS s
             JOIN Versions AS v ON v.version_id = s.version_id
             JOIN Destinations AS d ON d.dest_id = s.dest_id
             WHERE v.completed_at IS NOT NULL AND d.kind != 'detached'",
            [],
            |row| row.get(0),
        )?,
        unreadable: latest.map_or_else(
            || Ok(UnreadPaths::default()),
            |latest| unreadable(conn, latest.version),
        )?,
        torn: if latest.is_some() {
            latest_torn_paths(conn)?
        } else {
            Sample::default()
        },
        given_up: Sample::default(),
        destinations: read_destinations(conn, now, latest)?,
    })
}

/// The published catalog at the destination of `row` (of
/// [`destinations_sql`]).
fn publication(row: &rusqlite::Row<'_>, owed: bool) -> Result<Publication> {
    let credited_gen = generation(row.get::<_, Option<i64>>(4)?.unwrap_or(0))?;
    let floor_gen = generation(row.get(5)?)?;
    Ok(Publication {
        credited_gen,
        floor_gen,
        pending_gen: row
            .get::<_, Option<i64>>(9)?
            .map(u64::try_from)
            .transpose()?,
        fresh_required: row.get::<_, Option<bool>>(6)?.unwrap_or(true),
        owed,
        prune_barrier_pending: row.get(7)?,
        recovered_gen: floor_gen.filter(|floor| credited_gen.is_none_or(|credit| *floor > credit)),
    })
}

/// A generation on record, where 0 is none.
fn generation(value: i64) -> Result<Option<u64>> {
    Ok((value > 0).then(|| u64::try_from(value)).transpose()?)
}

fn tallies(conn: &Connection, sql: &str, dest_id: i64) -> Result<(Tally, Tally)> {
    let (a, a_bytes, b, b_bytes): (i64, i64, i64, i64) =
        conn.prepare_cached(sql)?.query_row([dest_id], |row| {
            Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
        })?;
    Ok((
        Tally {
            count: u64::try_from(a)?,
            bytes: u64::try_from(a_bytes)?,
        },
        Tally {
            count: u64::try_from(b)?,
            bytes: u64::try_from(b_bytes)?,
        },
    ))
}

fn coverage(conn: &Connection, dest_id: i64) -> Result<Coverage> {
    let (chunks, bytes, held_chunks, held_bytes): (i64, i64, i64, i64) =
        conn.prepare_cached(COVERAGE)?.query_row([dest_id], |row| {
            Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
        })?;
    Ok(Coverage {
        owed_chunks: u64::try_from(chunks - held_chunks)?,
        owed_bytes: u64::try_from(bytes - held_bytes)?,
        held_chunks: u64::try_from(held_chunks)?,
        held_bytes: u64::try_from(held_bytes)?,
    })
}

/// The deletes pending at the destination whose marker identity is `ident`:
/// the journal is kept by marker, not by destination row.
fn deletes(conn: &Connection, ident: &[u8], now: i64) -> Result<Deletes> {
    let (pending, refused, timed, earliest_retry, overdue, held): (
        i64,
        i64,
        i64,
        Option<i64>,
        i64,
        i64,
    ) = conn
        .prepare_cached(DELETES)?
        .query_row(params![ident, now], |row| {
            Ok((
                row.get(0)?,
                row.get(1)?,
                row.get(2)?,
                row.get(3)?,
                row.get(4)?,
                row.get(5)?,
            ))
        })?;
    let refusals = conn
        .prepare_cached(REFUSALS)?
        .query_map(params![ident, i64::try_from(REFUSALS_SHOWN)?], |row| {
            if row.get::<_, Option<String>>(2)?.is_some() {
                return Ok(format!(
                    "{} (attempt {}): {}",
                    row.get::<_, String>(4)?,
                    row.get::<_, i64>(3)?,
                    row.get::<_, String>(1)?
                ));
            }
            Ok(format!(
                "{}: {}",
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?
            ))
        })?
        .collect::<rusqlite::Result<_>>()?;
    Ok(Deletes {
        pending: u64::try_from(pending)?,
        timed: u64::try_from(timed)?,
        held: u64::try_from(held)?,
        earliest_retry,
        overdue: u64::try_from(overdue)?,
        refused: u64::try_from(refused)?,
        refusals,
    })
}
