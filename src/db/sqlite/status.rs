//! What `status` reads of the catalog: the committed state of the backup and
//! of each destination, in one read.

use super::{
    BARRIER_PENDING, SqliteCatalog, format_number, joined_path, owed_publication_in,
    version_seals_in,
};
use crate::{
    engine::verify::Sample,
    storage::{DestinationKind, retention::Retention},
};
use anyhow::{Result, anyhow};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use std::{ffi::OsString, os::unix::ffi::OsStringExt, path::PathBuf};

#[cfg(test)]
mod tests;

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
    // A scan of `Destinations` with keyed lookups of the head and the
    // publication of each credit, as `verify` asks it.
    let inconsistent = SqliteCatalog::credited_in(conn)?.inconsistent;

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
        let (oldest_full_read, never): (Option<i64>, i64) = conn
            .prepare_cached(
                "SELECT min(r.read_at), count(*) FILTER (WHERE r.read_at IS NULL)
                 FROM PackCopies AS pc
                 LEFT JOIN PackReads AS r ON r.dest_id = pc.dest_id AND r.pack_id = pc.pack_id
                   AND r.read_at <= ?2
                 WHERE pc.dest_id = ?1 AND pc.state != 'deleted'",
            )?
            .query_one(params![dest_id, now], |row| Ok((row.get(0)?, row.get(1)?)))?;
        let (unconfirmed_writes, conflicts) = tallies(conn, WRITES, dest_id)?;
        let deletes = match &ident {
            Some(ident) => deletes(conn, ident, now)?,
            None => Deletes::default(),
        };
        let mut publication = publication(conn, row, owed.contains(&dest_id))?;
        publication.credit_without_evidence = inconsistent
            .iter()
            .find(|(id, _)| *id == dest_id)
            .map(|(_, generation)| *generation);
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
            packs_never_read: u64::try_from(never)?,
            publication,
            deletes,
            retention: row
                .get::<_, Option<String>>(11)?
                .zip(row.get::<_, Option<i64>>(12)?)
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
    /// The generation of the published catalog it has the credit of.
    pub credited_gen: Option<u64>,
    /// The newest head known to be there.
    pub floor_gen: Option<u64>,
    /// The newest publication sent there and not acknowledged.
    pub pending_gen: Option<u64>,
    /// The next publication there must not reuse what is there.
    pub fresh_required: bool,
    /// A catalog published now would give it credit it has not.
    pub owed: bool,
    /// Prune waits for a publication there before it removes anything.
    pub prune_barrier_pending: bool,
    /// The credited generation where no acknowledged head of it with the
    /// credited state digest is on record, which `verify` tells as
    /// inconsistent publication evidence ([`SqliteCatalog::credited_in`]).
    pub credit_without_evidence: Option<u64>,
    /// The generation of the published catalog this catalog was recovered
    /// from, where it has not published since: a recovery clears every
    /// credit and the mark of every head it retained, and only an
    /// acknowledged publication marks one again, while `verify` withdrawing
    /// credit leaves the mark.
    pub recovered_gen: Option<u64>,
}

impl Publication {
    /// A catalog was confirmed there (a floor) and no credit stands now,
    /// and not because the catalog was recovered: `verify` withdrew it after
    /// a loss.
    #[must_use]
    pub const fn credit_withdrawn(&self) -> bool {
        self.credited_gen.is_none() && self.floor_gen.is_some() && self.recovered_gen.is_none()
    }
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
        let conn = self.pool.get()?;
        let (packs, retiring) = tallies(&conn, COPIES, dest_id)?;
        s3_bytes(&conn, dest_id, enrolled, packs, retiring)
    }

    pub(crate) fn recent_growth(&self, dest_id: i64) -> Option<u64> {
        recent_growth(&*self.pool.get().ok()?, dest_id)
            .ok()
            .flatten()
    }

    pub(crate) fn status_at(&self, now: i64) -> Result<CatalogStatus> {
        let mut conn = self.pool.get()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Deferred)?;
        let status = read_status(&tx, now)?;
        tx.commit()?;
        Ok(status)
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

    /// The generation this catalog was recovered from, when the destination
    /// `dest_id` has had no publication of it since: no credit and no
    /// retained head, in a catalog that was recovered. It is the rule `status`
    /// tells it by ([`Publication::recovered_gen`]) but for the floor, which
    /// a destination lacks where the image recovered was made before any
    /// head was confirmed there.
    ///
    /// # Errors
    /// Returns an error if the catalog cannot be read.
    pub fn unpublished_since_recovery(&self, dest_id: i64) -> Result<Option<u64>> {
        let conn = self.pool.get()?;
        let waiting: Option<bool> = conn
            .prepare_cached(SINCE_RECOVERY)?
            .query_row([dest_id], |row| row.get(0))
            .optional()?;
        if waiting != Some(true) {
            return Ok(None);
        }
        Ok(conn
            .prepare_cached(RECOVERED)?
            .query_row([], |row| row.get::<_, i64>(0))
            .optional()?
            .map(u64::try_from)
            .transpose()?)
    }
}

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

/// Whether the destination `?1` has no credit and no retained head: what a
/// recovery leaves at every destination until a publication there is
/// acknowledged. One row by its key, and the retained heads by their index.
pub(super) const SINCE_RECOVERY: &str = "SELECT d.acked_gen = 0
        AND NOT EXISTS (SELECT 1 FROM PublicationHeads AS r
                        INDEXED BY idx_publicationheads_retained
                        WHERE r.dest_id = d.dest_id AND r.retained = 1)
    FROM DestinationState AS d WHERE d.dest_id = ?1";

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

pub(super) const VERSION_COUNTS: &str =
    "SELECT count(completed_at), (SELECT count(*) FROM PrunedVersions) FROM Versions";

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
                (SELECT max(p.gen) FROM PublicationHeads AS p
                 WHERE p.dest_id = d.dest_id AND p.state = 'pending'),
                EXISTS (SELECT 1 FROM PublicationHeads AS r
                        INDEXED BY idx_publicationheads_retained
                        WHERE r.dest_id = d.dest_id AND r.retained = 1),
                d.s3_retention_mode, d.s3_retention_days
         FROM DestinationState AS d
         ORDER BY d.dest_id"
    )
}

/// The generation this catalog was last recovered from, if it was:
/// `adopt_recovered` records the publication it came from. It goes back from
/// the newest generation (the key, so with no sort) to the first recovered;
/// there is one row per generation and no index on the mark, so it is asked
/// only where a destination has a floor, no credit and no retained head,
/// never on the path of a healthy backup.
pub(super) const RECOVERED: &str =
    "SELECT gen FROM Publications WHERE recovered = 1 ORDER BY gen DESC LIMIT 1";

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
    let (manifests, heads): (i64, i64) = conn.query_row(
        "SELECT coalesce(sum(len), 0), coalesce(sum(heads), 0) FROM (
            SELECT max(manifest_len) AS len, count(*) AS heads FROM PublicationHeads
            WHERE dest_id = ?1 AND state = 'acknowledged' GROUP BY manifest_digest
        )",
        [dest_id],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    let head_min = crate::engine::catalog_pages::head::head_len(0) as u64;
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
        .saturating_add(u64::try_from(heads)?.saturating_mul(head_min))
        .saturating_add(if enrolled {
            crate::engine::published::MARKER_LEN as u64
        } else {
            0
        }))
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
        destinations: read_destinations(conn, now, latest)?,
    })
}

/// The published catalog at the destination of `row` (of
/// [`destinations_sql`]). The generation the catalog was recovered from is
/// asked only for a destination with a floor, no credit and no retained head.
fn publication(conn: &Connection, row: &rusqlite::Row<'_>, owed: bool) -> Result<Publication> {
    let credit: Option<i64> = row.get(4)?;
    let credited_gen = generation(credit.unwrap_or(0))?;
    let floor_gen = generation(row.get(5)?)?;
    let retained: bool = row.get(10)?;
    let recovered_gen =
        if credit.is_some() && credited_gen.is_none() && floor_gen.is_some() && !retained {
            conn.prepare_cached(RECOVERED)?
                .query_row([], |row| row.get::<_, i64>(0))
                .optional()?
                .map(u64::try_from)
                .transpose()?
        } else {
            None
        };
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
        recovered_gen,
        credit_without_evidence: None,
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
