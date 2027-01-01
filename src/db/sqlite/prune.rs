use super::{DestinationKind, SqliteCatalog};
use crate::storage::PackHash;
use crate::{
    format1::{object_name::HeadName, text::WriterCredential},
    storage::ObjectKey,
    utils::hash::BlobDigest,
};
use anyhow::{Context, Result};
use rusqlite::{Connection, Transaction, params};

mod content;
mod listing;
mod retention;
pub(crate) use content::{PackChecks, PackRead};
pub(crate) use listing::PackListing;
mod retire_packs;
pub(crate) use retention::{OrphanSummary, RepackLimits, RetentionMark};
pub(crate) use retire_packs::PackRetirements;

pub(crate) struct PlannedPrune {
    pub(super) conn: Connection,
    work: bool,
    data_version: i64,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, serde::Serialize)]
pub(crate) struct SelectionSummary {
    pub removed_versions: u64,
    pub oldest_kept_version: Option<i64>,
    pub estimated_pack_bytes_freed_sum: u64,
    pub destinations: Vec<SelectionDestination>,
    pub last_whole_readings: LastWholeReadings,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, serde::Serialize)]
pub(crate) struct LastWholeReadings {
    pub count: u64,
    pub examples: Vec<WholeReading>,
}

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize)]
pub(crate) struct WholeReading {
    pub path: String,
    pub version: i64,
}

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize)]
pub(crate) struct SelectionDestination {
    pub id: i64,
    pub label: String,
    pub estimated_pack_bytes_freed: u64,
    pub pending_cleanup_bytes: u64,
}

fn check_kept_versions(conn: &Connection, ids: &[i64]) -> Result<()> {
    if !ids.is_empty() {
        let mut exists = conn.prepare(
            "SELECT EXISTS (
                SELECT 1 FROM Versions WHERE version_id = ?1 AND completed_at IS NOT NULL
            )",
        )?;
        for id in ids {
            anyhow::ensure!(
                exists.query_row([id], |row| row.get::<_, bool>(0))?,
                "Version {id} to keep is missing or was pruned"
            );
        }
    }
    Ok(())
}

// Retiring copies include a stopped mark that never reached dispatch. An
// intent for the same copy would otherwise count it twice. Heads have no
// recorded length in the delete journal.
const SELECTION_DESTINATIONS: &str = "SELECT d.dest_id, d.kind, d.target,
    coalesce((
        SELECT sum(p.len) FROM PackCopies AS pc JOIN Packs AS p USING (pack_id)
        WHERE pc.dest_id = d.dest_id AND pc.state = 'retiring'
    ), 0) + coalesce((
        SELECT sum(i.object_len) FROM DeleteIntents AS i
        WHERE i.ident = d.ident AND i.active = 1 AND i.state = 'pending'
          AND NOT (i.kind = 'pack' AND EXISTS (
              SELECT 1 FROM Packs AS p JOIN PackCopies AS pc USING (pack_id)
              WHERE p.hash = i.hash AND pc.dest_id = d.dest_id AND pc.state = 'retiring'
          ))
    ), 0)
    FROM Destinations AS d WHERE d.kind != 'detached' ORDER BY d.dest_id";

const SELECTION_PACK_BYTES: &str = "SELECT coalesce(sum(coalesce(m.dead, p.len)), 0)
    FROM mark.Retire AS r JOIN Packs AS p USING (pack_id)
    LEFT JOIN mark.Mixed AS m ON m.dest_id = r.dest_id AND m.pack_id = r.pack_id
    WHERE r.dest_id = ?1";

// The sparse scratch index gives the no-torn case without a second entry scan.
// Group by catalog path key, then seek within each candidate's history.
// An interval needs just one seek into the relevant set of completed versions.
const LAST_WHOLE_READINGS: &str = "
    WITH torn_paths AS (
        SELECT e.path_id, e.name
        FROM mark.LiveEntries AS live INDEXED BY live_torn
        CROSS JOIN Entries AS e USING (entry_id)
        WHERE live.torn = 1
        GROUP BY e.path_id, e.name
    ), whole AS MATERIALIZED (
        SELECT t.path_id, t.name, (
            SELECT max((
                SELECT expired.version_id FROM mark.Expired AS expired
                WHERE expired.version_id BETWEEN e.first_version
                      AND coalesce(x.last_version, 9223372036854775807)
                ORDER BY expired.version_id DESC LIMIT 1
            ))
            FROM Entries AS e INDEXED BY sqlite_autoindex_Entries_1
            LEFT JOIN Ends AS x USING (entry_id)
            WHERE e.path_id = t.path_id AND e.name = t.name AND e.kind = 'file' AND e.state NOT IN (1, 3)
        ) AS version
        FROM torn_paths AS t
        WHERE NOT EXISTS (
            SELECT 1 FROM Entries AS e INDEXED BY sqlite_autoindex_Entries_1
            LEFT JOIN Ends AS x USING (entry_id)
            WHERE e.path_id = t.path_id AND e.name = t.name AND e.kind = 'file' AND e.state NOT IN (1, 3)
              AND (SELECT k.version_id FROM mark.Kept AS k
                   WHERE k.version_id >= e.first_version ORDER BY k.version_id LIMIT 1)
                  <= coalesce(x.last_version, 9223372036854775807)
        )
    )
    SELECT p.path, w.name, w.version FROM whole AS w
    CROSS JOIN Paths AS p USING (path_id)
    WHERE w.version IS NOT NULL
    ORDER BY w.path_id, w.name";

fn last_whole_readings(conn: &Connection) -> Result<LastWholeReadings> {
    const EXAMPLES: usize = 5;
    let mut readings = LastWholeReadings::default();
    let mut stmt = conn.prepare(LAST_WHOLE_READINGS)?;
    let mut rows = stmt.query([])?;
    while let Some(row) = rows.next()? {
        readings.count += 1;
        if readings.examples.len() < EXAMPLES {
            let path = super::joined_path(row.get(0)?, row.get(1)?);
            readings.examples.push(WholeReading {
                path: crate::utils::format::escaped_path(&path),
                version: row.get(2)?,
            });
        }
    }
    Ok(readings)
}

fn selection_summary(conn: &Connection, planned: bool) -> Result<SelectionSummary> {
    let (removed, oldest) = if planned {
        conn.query_row(
            "SELECT (SELECT count(*) FROM mark.Expired), (SELECT min(version_id) FROM mark.Kept)",
            [],
            |r| Ok((r.get::<_, i64>(0)?, r.get(1)?)),
        )?
    } else {
        (
            0,
            conn.query_row(
                "SELECT min(version_id) FROM Versions WHERE completed_at IS NOT NULL",
                [],
                |r| r.get(0),
            )?,
        )
    };
    let mut selection = SelectionSummary {
        removed_versions: u64::try_from(removed)?,
        oldest_kept_version: oldest,
        last_whole_readings: if removed > 0 {
            last_whole_readings(conn)?
        } else {
            LastWholeReadings::default()
        },
        ..SelectionSummary::default()
    };
    let mut stmt = conn.prepare(SELECTION_DESTINATIONS)?;
    let mut rows = stmt.query([])?;
    while let Some(row) = rows.next()? {
        let id = row.get(0)?;
        let kind = DestinationKind::from_tag(row.get_ref(1)?.as_str()?)
            .context("Unknown destination kind in the catalog")?;
        let label = crate::storage::label(kind, id, row.get_ref(2)?.as_str()?);
        let estimated_pack_bytes_freed = if planned {
            u64::try_from(
                conn.prepare_cached(SELECTION_PACK_BYTES)?
                    .query_row([id], |row| row.get::<_, i64>(0))?,
            )?
        } else {
            0
        };
        selection.estimated_pack_bytes_freed_sum = selection
            .estimated_pack_bytes_freed_sum
            .checked_add(estimated_pack_bytes_freed)
            .context("Prune estimate exceeds the supported byte count")?;
        selection.destinations.push(SelectionDestination {
            id,
            label,
            estimated_pack_bytes_freed,
            pending_cleanup_bytes: u64::try_from(row.get::<_, i64>(3)?)?,
        });
    }
    Ok(selection)
}

impl PlannedPrune {
    pub(crate) fn record_witnessed_loss(&self, dest: i64, id: i64) -> Result<()> {
        self.conn.execute("INSERT OR IGNORE INTO mark.Accepted SELECT ?1,chunk_id FROM LostChunks WHERE chunk_id=?2",params![dest,id])?;
        Ok(())
    }
    pub(crate) fn forget_witnessed_losses(&self) -> Result<()> {
        self.conn.execute("DELETE FROM mark.Accepted", [])?;
        Ok(())
    }

    pub(crate) fn selection_summary(&self) -> Result<SelectionSummary> {
        let tx = self.conn.unchecked_transaction()?;
        selection_summary(&tx, true)
    }

    pub(crate) fn has_work(&self) -> bool {
        self.work
    }

    pub(crate) fn unchanged(&self) -> Result<bool> {
        Ok(plan_data_version(&self.conn)? == self.data_version)
    }
}

const PLAN_DATA_VERSION: &str = "PRAGMA catalog.data_version";

fn plan_data_version(conn: &Connection) -> Result<i64> {
    Ok(conn.query_row(PLAN_DATA_VERSION, [], |row| row.get(0))?)
}

const LATEST_COMPLETED: &str =
    "SELECT MAX(version_id) FROM Versions WHERE completed_at IS NOT NULL";

const VERSIONS_BY_COMPLETION: &str = "SELECT version_id, coalesce(as_of, completed_at), pinned
    FROM Versions INDEXED BY idx_versions_completed
    WHERE completed_at IS NOT NULL
    ORDER BY coalesce(as_of, completed_at) DESC, version_id DESC";

// A recorded credit names an exact acknowledged head. Showing it
// here needs no reads of the closure at the destination.
const DESTINATION_WORK: &str = "SELECT d.dest_id, d.kind, d.target, h.gen,
        (SELECT count(*) FROM WriteIntents w
         WHERE w.dest_id = d.dest_id AND w.state = 'intended'),
        (SELECT count(*) FROM Format1PublicationHeads p
         WHERE p.dest_id = d.dest_id AND p.state = 'pending'), d.prune_barrier_gen
    FROM DestinationState d
    LEFT JOIN Format1PublicationHeads h
      ON h.dest_id = d.dest_id AND h.gen = d.acked_gen AND h.state = 'acknowledged'
      AND h.head_hash = d.floor_head AND h.gen = d.floor_gen
    WHERE d.kind != 'detached'
    ORDER BY d.dest_id";

const PENDING_ARCHIVAL: &str = "SELECT EXISTS (
    SELECT 1 FROM DeleteIntents WHERE ident = ?1 AND active = 1 AND state = 'pending'
)";
const PENDING_PACK: &str = "SELECT prune_barrier_gen > 0 OR EXISTS (
    SELECT 1 FROM PackCopies WHERE dest_id = ?1 AND state = 'retiring'
) OR EXISTS (
    SELECT 1 FROM DeleteIntents WHERE ident = ?2 AND active = 1 AND state = 'pending' AND kind = 'pack'
) FROM DestinationState WHERE dest_id = ?1";
const PENDING_PRUNE_INPUT: &str = "SELECT
    EXISTS (SELECT 1 FROM WriteIntents WHERE dest_id = ?1 AND state = 'intended')
    OR EXISTS (SELECT 1 FROM Format1PublicationHeads WHERE dest_id = ?1 AND state = 'pending')";

// Count the intersection by pack identity. Each active name is unique,
// as is each pack hash. A stopped mark can have retiring copies for which
// dispatch never got as far as recording an intent.
// A protected head can keep packs without a pack intent. After cleanup
// the fresh proof must still account for each remaining retirement.
const ONLY_DATED_WAITS: &str = "SELECT count(*) > 0
    AND count(*) = count(*) FILTER (WHERE i.delete_mode = 's3-version'
        AND (i.wait_kind = 'timed' OR (i.kind = 'head' AND i.wait_kind = 'hold'))
        AND NOT i.confirmed AND NOT i.dispatch_started)
    AND count(pc.pack_id) = count(*) FILTER (WHERE i.kind = 'pack')
    AND (count(*) FILTER (WHERE i.kind = 'head') > 0 OR (
        count(pc.pack_id) = (SELECT count(*) FROM PackCopies
            WHERE dest_id = ?1 AND state = 'retiring')
        AND (count(pc.pack_id) > 0 OR (SELECT prune_barrier_gen = 0
            FROM DestinationState WHERE dest_id = ?1))))
    FROM DeleteIntents i
    LEFT JOIN Packs p ON i.kind = 'pack' AND p.hash = i.hash AND p.len = i.object_len
    LEFT JOIN PackCopies pc ON pc.pack_id = p.pack_id AND pc.dest_id = ?1 AND pc.state = 'retiring'
    WHERE i.ident = ?2 AND i.active = 1 AND i.state = 'pending'";

const NO_HISTORY_OR_HEADS: &str = "SELECT
    NOT EXISTS (SELECT 1 FROM Versions WHERE completed_at IS NOT NULL
                UNION ALL SELECT 1 FROM PrunedVersions)
    AND NOT EXISTS (SELECT 1 FROM Destinations WHERE floor_gen > 0)
    AND NOT EXISTS (SELECT 1 FROM Format1PublicationHeads)";

pub(crate) enum PruneRecord {
    Selection(SelectionSummary),
    RetentionWindow {
        total: i64,
        newest: Option<i64>,
    },
    Version {
        id: i64,
        completed_at: i64,
        latest: bool,
        pinned: bool,
    },
    PinnedVersion(i64),
    Destination {
        label: String,
        write_intents: i64,
        pending_heads: i64,
        acknowledged: Option<i64>,
        barrier: i64,
    },
    Unreferenced,
    OrphanCandidates(u64),
    PackRead(PackRead),
    Pack {
        label: String,
        hash: PackHash,
        len: u64,
        dead: u64,
        action: &'static str,
    },
    Intent {
        label: String,
        name: String,
        reason: Option<String>,
    },
    Closure {
        label: String,
        generation: u64,
        key: ObjectKey,
        evidence: &'static str,
    },
}

fn missing_coverage(name: HeadName) -> String {
    format!(
        "CatalogObjects does not cover {name}. Keep the journal. Run verify --deep, then retry prune at a terminal with the recovery words. If the record is damaged, recover from a trusted copy."
    )
}

impl SqliteCatalog {
    pub(crate) fn prune_writer(&self) -> Result<WriterCredential> {
        let writer = crate::engine::wkey::load_writer(&self.format1_key_path())?.into_current();
        self.check_prune_writer(&writer)?;
        Ok(writer)
    }

    pub(crate) fn check_prune_writer(&self, writer: &WriterCredential) -> Result<()> {
        let db = self.pool.get()?;
        let state = super::format1::State::require(&db)?.require_ready()?;
        anyhow::ensure!(
            state.matches(writer),
            "Writer file does not match this catalog"
        );
        super::format1::check_founder(&db, writer)
    }

    pub(crate) fn any_prune_loss(&self) -> Result<bool> {
        Ok(self
            .pool
            .get()?
            .query_one("SELECT EXISTS(SELECT 1 FROM LostChunks)", [], |r| r.get(0))?)
    }
    pub(crate) fn prune_loss(&self, chunk: i64) -> Result<bool> {
        Ok(self.pool.get()?.query_one(
            "SELECT EXISTS(SELECT 1 FROM LostChunks WHERE chunk_id=?)",
            [chunk],
            |r| r.get(0),
        )?)
    }
    /// Whether a head cancelled after it was sent is above the floor: it may
    /// have landed late, and a publication has to observe it first.
    pub(crate) fn prune_late_head(&self, dest: i64) -> Result<bool> {
        Ok(self.pool.get()?.query_one("SELECT EXISTS(SELECT 1 FROM Format1PublicationHeads h JOIN DestinationState d USING(dest_id) WHERE h.dest_id=? AND h.state='cancelled' AND h.sent=1 AND h.gen>d.floor_gen)",[dest],|r|r.get(0))?)
    }
    /// Whether a tip above the floor is the very head this catalog sent.
    pub(crate) fn prune_sent_tip(&self, dest: i64, name: HeadName, hash: [u8; 32]) -> Result<bool> {
        Ok(self.pool.get()?.query_one("SELECT EXISTS(SELECT 1 FROM Format1PublicationHeads WHERE dest_id=? AND gen=? AND head_hash=? AND (state='pending' OR (state='cancelled' AND sent=1)))",params![dest,i64::try_from(name.generation.get())?,hash],|r|r.get(0))?)
    }
    pub(crate) fn prune_known_name(&self, dest: i64, name: HeadName) -> Result<bool> {
        use crate::format1::tree::{Term, TermSalt};
        use rusqlite::OptionalExtension;
        let found=self.pool.get()?.query_row("SELECT p.term,p.term_salt FROM Format1PublicationHeads h JOIN Format1Publications p USING(gen) WHERE h.dest_id=?1 AND h.gen=?2 AND h.state IN ('acknowledged','adopted')",params![dest,i64::try_from(name.generation.get())?],|r|Ok((r.get::<_,u32>(0)?,r.get::<_,Option<[u8;32]>>(1)?))).optional()?;
        match found {
            Some((term, Some(salt))) => Ok(HeadName::new(
                Term::new(term)?,
                &TermSalt::parse(&salt)?,
                name.generation,
            ) == name),
            // Recovery does not invent salts for earlier terms. The caller
            // authenticates any present head and checks its manifest coverage.
            _ => Ok(false),
        }
    }
    pub(crate) fn check_ancestor_receipt(
        &self,
        dest: i64,
        name: HeadName,
        digest: [u8; 32],
        manifest: BlobDigest,
    ) -> Result<()> {
        let conflict = self.pool.get()?.query_one(
            "SELECT EXISTS(SELECT 1 FROM Format1PublicationHeads WHERE dest_id=? AND gen=?
               AND (head_hash!=? OR (manifest_hash IS NOT NULL AND
                    (manifest_hash!=? OR manifest_len!=?))))",
            params![
                dest,
                i64::try_from(name.generation.get())?,
                digest,
                manifest.hash,
                i64::try_from(manifest.len)?
            ],
            |r| r.get::<_, bool>(0),
        )?;
        anyhow::ensure!(!conflict, "Conflicting head bytes at {name}");
        Ok(())
    }

    pub(crate) fn recorded_prune_head(
        &self,
        dest: i64,
        generation: u64,
    ) -> Result<Option<[u8; 32]>> {
        use rusqlite::OptionalExtension;
        Ok(self
            .pool
            .get()?
            .query_row(
                "SELECT head_hash FROM Format1PublicationHeads WHERE dest_id=? AND gen=?",
                params![dest, i64::try_from(generation)?],
                |r| r.get(0),
            )
            .optional()?)
    }
    pub(crate) fn prune_acknowledged(
        &self,
        dest: i64,
        generation: u64,
        hash: [u8; 32],
    ) -> Result<bool> {
        Ok(self.pool.get()?.query_one("SELECT EXISTS(SELECT 1 FROM Format1PublicationHeads WHERE dest_id=? AND gen=? AND head_hash=? AND state='acknowledged')",params![dest,i64::try_from(generation)?,hash],|r|r.get(0))?)
    }
    pub(crate) fn prune_late_pins(
        &self,
        dest: i64,
        mut visit: impl FnMut(ObjectKey) -> Result<()>,
    ) -> Result<()> {
        let db = self.pool.get()?;
        let mut q=db.prepare_cached("SELECT 'manifest',manifest_hash,manifest_len FROM Format1PublicationHeads WHERE dest_id=?1 AND state='cancelled' AND sent=1
            UNION ALL SELECT 'piece',p.hash,p.len FROM Format1PublicationPieces p CROSS JOIN Format1PublicationHeads h USING(dest_id,gen)
            WHERE p.dest_id=?1 AND h.state='cancelled' AND h.sent=1")?;
        let mut rows = q.query([dest])?;
        while let Some(r) = rows.next()? {
            let digest = BlobDigest {
                hash: r.get(1)?,
                len: u64::try_from(r.get::<_, i64>(2)?)?,
            };
            visit(if r.get_ref(0)?.as_str()? == "manifest" {
                ObjectKey::CatalogManifest(digest)
            } else {
                ObjectKey::CatalogPiece(digest)
            })?;
        }
        Ok(())
    }
    pub(crate) fn prune_witnesses(&self, dest: i64) -> Result<Vec<(u64, [u8; 32])>> {
        let db = self.pool.get()?;
        let mut query = db.prepare_cached(
            "SELECT h.gen,h.head_hash FROM Format1PublicationHeads h
             JOIN Format1Publications p USING(gen)
             WHERE h.dest_id=? AND (h.state='adopted' OR (h.state='acknowledged' AND p.acknowledged))
             ORDER BY h.gen DESC LIMIT 2",
        )?;
        query
            .query_and_then([dest], |r| {
                Ok::<_, anyhow::Error>((u64::try_from(r.get::<_, i64>(0)?)?, r.get(1)?))
            })?
            .collect::<Result<_>>()
    }

    /// The manifest proves this exact generation is covered (§6.3). A
    /// dispatch fence need not enumerate every piece of it again.
    pub(crate) fn check_prune_manifest(
        &self,
        dest: i64,
        name: HeadName,
        manifest: BlobDigest,
    ) -> Result<()> {
        anyhow::ensure!(self.pool.get()?.query_one("SELECT EXISTS(SELECT 1 FROM CatalogObjects WHERE dest_id=?1 AND kind='manifest' AND hash=?2 AND len=?3 AND first_gen=?4 AND last_gen=?4)",params![dest,manifest.hash,i64::try_from(manifest.len)?,i64::try_from(name.generation.get())?],|r|r.get::<_,bool>(0))?,"{}", missing_coverage(name));
        Ok(())
    }
    /// Whether a manifest is on record for `generation` at `dest`, whatever it
    /// is: one that does not match a head is not the same as none.
    pub(crate) fn prune_manifest_recorded(&self, dest: i64, generation: u64) -> Result<bool> {
        Ok(self.pool.get()?.query_one(
            "SELECT EXISTS(SELECT 1 FROM CatalogObjects WHERE dest_id=?1 AND kind='manifest'
             AND first_gen<=?2 AND last_gen>=?2)",
            params![dest, i64::try_from(generation)?],
            |r| r.get(0),
        )?)
    }

    pub(crate) fn record_recovered_closure(
        &self,
        dest: i64,
        name: HeadName,
        manifest: BlobDigest,
        objects: &[ObjectKey],
    ) -> Result<()> {
        let mut conn = self.pool.get()?;
        let tx = conn.transaction()?;
        let generation = i64::try_from(name.generation.get())?;
        tx.execute(
            "INSERT INTO CatalogObjects(dest_id,kind,hash,len,first_gen,last_gen)
            VALUES(?1,'manifest',?2,?3,?4,?4)",
            params![
                dest,
                manifest.hash,
                i64::try_from(manifest.len)?,
                generation
            ],
        )?;
        for key in objects {
            if let ObjectKey::CatalogPiece(piece) = key {
                let present=tx.query_one("SELECT EXISTS(SELECT 1 FROM CatalogObjects
                    WHERE dest_id=? AND kind='piece' AND hash=? AND len=? AND ? BETWEEN first_gen AND last_gen)",
                    params![dest,piece.hash,i64::try_from(piece.len)?,generation],|r|r.get::<_,bool>(0))?;
                if !present {
                    super::record_catalog_pieces(
                        &tx,
                        dest,
                        generation,
                        std::iter::once(Ok(*piece)),
                    )?;
                }
            }
        }
        Ok(tx.commit()?)
    }

    pub(crate) fn prune_objects(
        &self,
        dest: i64,
        name: HeadName,
        manifest: BlobDigest,
        mut visit: impl FnMut(ObjectKey) -> Result<()>,
    ) -> Result<()> {
        let db = self.pool.get()?;
        let generation = i64::try_from(name.generation.get())?;
        let mut q = db.prepare_cached(super::CATALOG_RANGES_AT)?;
        let mut rows = q.query(params![dest, generation])?;
        let mut found = false;
        while let Some(row) = rows.next()? {
            let digest = BlobDigest {
                hash: row.get(1)?,
                len: u64::try_from(row.get::<_, i64>(2)?)?,
            };
            match row.get_ref(0)?.as_str()? {
                "manifest"
                    if digest == manifest
                        && row.get::<_, i64>(3)? == generation
                        && row.get::<_, i64>(4)? == generation =>
                {
                    found = true;
                    visit(ObjectKey::CatalogManifest(digest))?;
                }
                "piece" => visit(ObjectKey::CatalogPiece(digest))?,
                _ => anyhow::bail!(
                    "CatalogObjects does not match {name}. Keep the journal and run verify --deep before recovering from a trusted copy."
                ),
            }
        }
        anyhow::ensure!(found, "{}", missing_coverage(name));
        Ok(())
    }

    pub(crate) fn only_dated_waits(&self, dest: i64, ident: [u8; 16]) -> Result<bool> {
        Ok(self
            .pool
            .get()?
            .query_row(ONLY_DATED_WAITS, params![dest, ident], |r| r.get(0))?)
    }

    pub(crate) fn retiring_count(&self, dest: i64) -> Result<u64> {
        Ok(u64::try_from(self.pool.get()?.query_one(
            "SELECT count(*) FROM PackCopies WHERE dest_id=? AND state='retiring'",
            [dest],
            |r| r.get::<_, i64>(0),
        )?)?)
    }
    pub(crate) fn pack_cleanup_pending(&self, dest: i64, ident: [u8; 16]) -> Result<bool> {
        Ok(self
            .pool
            .get()?
            .query_row(PENDING_PACK, params![dest, ident.as_slice()], |r| r.get(0))?)
    }

    pub(crate) fn archival_pending(&self, ident: [u8; 16]) -> Result<bool> {
        Ok(self
            .pool
            .get()?
            .query_row(PENDING_ARCHIVAL, [ident.as_slice()], |r| r.get(0))?)
    }

    pub(crate) fn prune_work_pending(&self, dest: i64, ident: [u8; 16]) -> Result<bool> {
        Ok(self.archival_pending(ident)?
            || self.pack_cleanup_pending(dest, ident)?
            || self.prune_input_pending(dest)?)
    }

    pub(crate) fn prune_input_pending(&self, dest: i64) -> Result<bool> {
        Ok(self
            .pool
            .get()?
            .query_row(PENDING_PRUNE_INPUT, [dest], |r| r.get(0))?)
    }

    pub(crate) fn prune_versions(
        &self,
        mut visit: impl FnMut(PruneRecord) -> Result<()>,
    ) -> Result<()> {
        let mut conn = self.pool.get()?;
        let tx = conn.transaction()?;
        visit_versions(&tx, &mut visit)
    }

    pub(crate) fn check_kept_versions(&self, ids: &[i64]) -> Result<()> {
        if !ids.is_empty() {
            let conn = self.pool.get()?;
            check_kept_versions(&conn, ids)?;
        }
        Ok(())
    }

    pub(crate) fn retained_selection(&self) -> Result<SelectionSummary> {
        let conn = self.pool.get()?;
        let tx = conn.unchecked_transaction()?;
        selection_summary(&tx, false)
    }

    pub(crate) fn never_published(&self) -> Result<bool> {
        Ok(self
            .pool
            .get()?
            .query_row(NO_HISTORY_OR_HEADS, [], |r| r.get(0))?)
    }

    /// Plan once in scratch for a live prune that otherwise appears clean.
    pub(crate) fn plan_prune(
        &self,
        file: &std::path::Path,
        limits: &RepackLimits,
        mut keep: impl FnMut(i64, i64, bool) -> Result<bool>,
    ) -> Result<PlannedPrune> {
        let mut conn = Connection::open_in_memory()?;
        conn.execute(
            "ATTACH DATABASE ?1 AS catalog",
            [super::catalog_uri(&self.db_path, "?mode=ro")],
        )?;
        let data_version = plan_data_version(&conn)?;
        retention::prepare_mark(&conn, file)?;
        let tx = conn.transaction()?;
        retention::fill_mark(&tx, &mut keep)?;
        retention::plan_repack(&tx, limits)?;
        let work = tx.query_row(MARK_WORK, [], |r| r.get::<_, bool>(0))?
            || tx.query_row(UNREFERENCED, [], |r| r.get::<_, bool>(0))?;
        tx.commit()?;
        Ok(PlannedPrune {
            conn,
            work,
            data_version,
        })
    }

    /// The mark goes in a file of the caller's private scratch directory,
    /// never in the system's temporary directory: it grows with the catalog.
    pub(crate) fn preview_prune(
        &self,
        scratch: &std::path::Path,
        limits: Option<&RepackLimits>,
        kept_versions: &[i64],
        mut keep: impl FnMut(i64, i64, bool) -> Result<bool>,
        mut visit: impl FnMut(PruneRecord) -> Result<()>,
    ) -> Result<()> {
        let file = tempfile::NamedTempFile::new_in(scratch)?;
        let mut db = crate::db::sqlite::CatalogConnection::new(Connection::open_in_memory()?);
        self.attach_work(&mut db)?;
        retention::prepare_mark(&db, file.path())?;
        let tx = db.transaction()?;
        check_kept_versions(&tx, kept_versions)?;
        visit(tx.query_row(
            "SELECT count(*), max(coalesce(as_of, completed_at)) FROM Versions WHERE completed_at IS NOT NULL",
            [],
            |r| {
                Ok(PruneRecord::RetentionWindow {
                    total: r.get(0)?,
                    newest: r.get(1)?,
                })
            },
        )?)?;
        visit_versions(&tx, &mut |record| {
            if let PruneRecord::Version {
                id, pinned: true, ..
            } = record
            {
                visit(PruneRecord::PinnedVersion(id))?;
            }
            Ok(())
        })?;
        if let Some(limits) = limits {
            retention::fill_mark(&tx, &mut keep)?;
            retention::plan_repack(&tx, limits)?;
            let orphans: i64 =
                tx.query_row(retention::orphans::CANDIDATE_COUNT, [], |r| r.get(0))?;
            if orphans > 0 {
                visit(PruneRecord::OrphanCandidates(u64::try_from(orphans)?))?;
            }
            if tx.query_row(UNREFERENCED, [], |r| r.get::<_, bool>(0))? {
                visit(PruneRecord::Unreferenced)?;
            }
            visit_versions(&tx, &mut |record| {
                if let PruneRecord::Version { id, .. } = record
                    && tx.query_row(EXPIRED, [id], |r| r.get::<_, bool>(0))?
                {
                    visit(record)?;
                }
                Ok(())
            })?;
        }
        visit(PruneRecord::Selection(selection_summary(
            &tx,
            limits.is_some(),
        )?))?;
        visit_destinations(&tx, &mut visit)?;
        visit_details(&tx, limits.is_some(), &mut visit)?;
        let planned = limits.is_some()
            && (tx.query_row(MARK_WORK, [], |r| r.get::<_, bool>(0))?
                || tx.query_row(UNREFERENCED, [], |r| r.get::<_, bool>(0))?);
        let resuming = content::retiring_packs(&tx)?;
        if resuming {
            // Earlier cleanup must protect all versions still present.
            retention::mark_all(&tx)?;
        }
        for reads in content::read_costs(&tx, planned || resuming)? {
            visit(PruneRecord::PackRead(reads))?;
        }
        Ok(())
    }
}

fn visit_versions(
    tx: &Connection,
    visit: &mut impl FnMut(PruneRecord) -> Result<()>,
) -> Result<()> {
    let latest = tx.query_row(LATEST_COMPLETED, [], |row| row.get::<_, Option<i64>>(0))?;
    let Some(latest) = latest else {
        return Ok(());
    };
    let mut stmt = tx.prepare(VERSIONS_BY_COMPLETION)?;
    let mut rows = stmt.query([])?;
    while let Some(row) = rows.next()? {
        let id = row.get(0)?;
        visit(PruneRecord::Version {
            id,
            completed_at: row.get(1)?,
            latest: id == latest,
            pinned: row.get(2)?,
        })?;
    }
    Ok(())
}

fn visit_destinations(
    tx: &Transaction<'_>,
    visit: &mut impl FnMut(PruneRecord) -> Result<()>,
) -> Result<()> {
    let mut stmt = tx.prepare(DESTINATION_WORK)?;
    let mut rows = stmt.query([])?;
    while let Some(row) = rows.next()? {
        let kind = DestinationKind::from_tag(row.get_ref(1)?.as_str()?)
            .context("Unknown destination kind in the catalog")?;
        visit(PruneRecord::Destination {
            label: crate::storage::label(kind, row.get(0)?, row.get_ref(2)?.as_str()?),
            acknowledged: row.get(3)?,
            write_intents: row.get(4)?,
            pending_heads: row.get(5)?,
            barrier: row.get(6)?,
        })?;
    }
    Ok(())
}

const MARK_WORK: &str = "SELECT EXISTS (SELECT 1 FROM mark.Expired)
    OR EXISTS (SELECT 1 FROM mark.Retire)
    OR EXISTS (SELECT 1 FROM mark.Orphans)";
const UNREFERENCED: &str = "SELECT EXISTS (
    SELECT 1 FROM Contents AS c
    WHERE NOT EXISTS (SELECT 1 FROM mark.LiveContents AS live WHERE live.content_id = c.content_id)
) OR EXISTS (
    SELECT 1 FROM Entries AS e
    WHERE NOT EXISTS (SELECT 1 FROM mark.LiveEntries AS live WHERE live.entry_id = e.entry_id)
)";
const EXPIRED: &str = "SELECT EXISTS (SELECT 1 FROM mark.Expired WHERE version_id = ?1)";
const POLICY_PACKS: &str = "SELECT p.hash, p.len, coalesce(m.dead, p.len),
    CASE WHEN r.pack_id IS NULL THEN 'pinned by the repack limits'
         WHEN m.pack_id IS NULL THEN 'would retire'
         ELSE 'would repack and retire' END
    FROM mark.PackDead AS dead CROSS JOIN Packs AS p USING (pack_id)
    CROSS JOIN PackCopies AS pc USING (pack_id)
    LEFT JOIN mark.Mixed AS m ON m.dest_id = pc.dest_id AND m.pack_id = pc.pack_id
    LEFT JOIN mark.Retire AS r ON r.dest_id = pc.dest_id AND r.pack_id = pc.pack_id
    WHERE pc.dest_id = ?1 AND pc.state IN ('uploaded', 'verified')
      AND (r.pack_id IS NOT NULL OR m.pack_id IS NOT NULL)";
const SETTLEMENT_PACKS: &str = "SELECT p.hash, p.len, 0,
    CASE WHEN pc.state = 'retiring' THEN 'retirement pending' ELSE 'known orphan map pinned' END
    FROM PackCopies AS pc CROSS JOIN Packs AS p USING (pack_id)
    WHERE pc.dest_id = ?1 AND (pc.state = 'retiring' OR (pc.state = 'deleted' AND p.orphaned = 1))";
const PACK_WRITES: &str = "SELECT p.hash, p.len, 0,
    CASE WHEN w.state = 'intended' THEN 'pack write pending' ELSE 'pack key pinned by a conflict' END
    FROM WriteIntents AS w CROSS JOIN Packs AS p USING (pack_id) WHERE w.dest_id = ?1";
const INTENTS: &str = "SELECT name, reason FROM DeleteIntents
    WHERE ident = ?1 AND active = 1 AND state = 'pending' ORDER BY intent_id";
const CLOSURES: &str = "SELECT kind,hash,len,first_gen,'retained' FROM CatalogObjects WHERE dest_id=?1
    UNION ALL SELECT 'manifest',manifest_hash,manifest_len,gen,'pending' FROM Format1PublicationHeads
    WHERE dest_id=?1 AND state='pending'
    UNION ALL SELECT 'piece',hash,len,gen,'pending' FROM Format1PublicationPieces WHERE dest_id=?1";
const DETAILS_DESTS: &str =
    "SELECT dest_id, kind, target, ident FROM Destinations ORDER BY dest_id";

fn visit_details(
    tx: &Transaction<'_>,
    policy: bool,
    visit: &mut impl FnMut(PruneRecord) -> Result<()>,
) -> Result<()> {
    let mut query = tx.prepare(DETAILS_DESTS)?;
    let mut rows = query.query([])?;
    while let Some(row) = rows.next()? {
        let id = row.get(0)?;
        let kind = DestinationKind::from_tag(row.get_ref(1)?.as_str()?)
            .context("Unknown destination kind in the catalog")?;
        let label = crate::storage::label(kind, id, row.get_ref(2)?.as_str()?);
        visit_packs(tx, id, &label, SETTLEMENT_PACKS, visit)?;
        visit_packs(tx, id, &label, PACK_WRITES, visit)?;
        if let Some(ident) = row.get::<_, Option<Vec<u8>>>(3)? {
            let mut query = tx.prepare_cached(INTENTS)?;
            let mut intents = query.query([ident])?;
            while let Some(row) = intents.next()? {
                visit(PruneRecord::Intent {
                    label: label.clone(),
                    name: row.get(0)?,
                    reason: row.get(1)?,
                })?;
            }
        }
        visit_closures(tx, id, &label, visit)?;
        if policy {
            visit_packs(tx, id, &label, POLICY_PACKS, visit)?;
        }
    }
    Ok(())
}

fn visit_packs(
    tx: &Transaction<'_>,
    id: i64,
    label: &str,
    sql: &str,
    visit: &mut impl FnMut(PruneRecord) -> Result<()>,
) -> Result<()> {
    let mut query = tx.prepare_cached(sql)?;
    let mut rows = query.query([id])?;
    while let Some(row) = rows.next()? {
        visit(PruneRecord::Pack {
            label: label.into(),
            hash: PackHash::from_bytes(row.get(0)?),
            len: u64::try_from(row.get::<_, i64>(1)?)?,
            dead: u64::try_from(row.get::<_, i64>(2)?)?,
            action: match row.get_ref(3)?.as_str()? {
                "would retire" => "would retire",
                "would repack and retire" => "would repack and retire",
                "retirement pending" => "retirement pending",
                "pack write pending" => "pack write pending",
                "pack key pinned by a conflict" => "pack key pinned by a conflict",
                "known orphan map pinned" => "known orphan map pinned",
                _ => "pinned by the repack limits",
            },
        })?;
    }
    Ok(())
}

fn visit_closures(
    tx: &Transaction<'_>,
    dest: i64,
    label: &str,
    visit: &mut impl FnMut(PruneRecord) -> Result<()>,
) -> Result<()> {
    let mut query = tx.prepare_cached(CLOSURES)?;
    let mut rows = query.query([dest])?;
    while let Some(row) = rows.next()? {
        let digest = BlobDigest {
            hash: row.get(1)?,
            len: u64::try_from(row.get::<_, i64>(2)?)?,
        };
        let key = match row.get_ref(0)?.as_str()? {
            "manifest" => ObjectKey::CatalogManifest(digest),
            "piece" => ObjectKey::CatalogPiece(digest),
            _ => anyhow::bail!("Invalid catalog object kind"),
        };
        visit(PruneRecord::Closure {
            label: label.into(),
            generation: u64::try_from(row.get::<_, i64>(3)?)?,
            key,
            evidence: if row.get_ref(4)?.as_str()? == "pending" {
                "pending"
            } else {
                "retained"
            },
        })?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use rusqlite::Connection;

    #[test]
    fn prune_preview_queries_use_catalog_indexes_without_temporary_b_trees() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let path = tmp.path().join("t.db");
        drop(SqliteCatalog::initialize(&path)?);
        let reader = SqliteCatalog::open_to_read(&path)?;
        let conn = reader.pool.get()?;
        super::super::assert_indexed_queries(
            &conn,
            [
                ("latest completed ID", LATEST_COMPLETED),
                ("versions by completion", VERSIONS_BY_COMPLETION),
                ("recorded destination work", DESTINATION_WORK),
            ],
        )
    }

    #[test]
    fn prune_live_and_preview_details_use_indexes_without_temporary_b_trees() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let file = tempfile::NamedTempFile::new_in(tmp.path())?;
        let catalog = SqliteCatalog::initialize(&tmp.path().join("t.db"))?;
        let mut db = crate::db::sqlite::CatalogConnection::new(Connection::open_in_memory()?);
        catalog.attach_work(&mut db)?;
        retention::prepare_mark(&db, file.path())?;
        let tx = db.transaction()?;
        retention::plan_repack(&tx, &RepackLimits::default())?;
        super::super::assert_indexed_queries(
            &tx,
            [
                PENDING_PACK,
                PENDING_PRUNE_INPUT,
                PENDING_ARCHIVAL,
                NO_HISTORY_OR_HEADS,
                EXPIRED,
                UNREFERENCED,
                MARK_WORK,
                PLAN_DATA_VERSION,
                POLICY_PACKS,
                SETTLEMENT_PACKS,
                PACK_WRITES,
                INTENTS,
                CLOSURES,
                DETAILS_DESTS,
            ]
            .map(|sql| (sql, sql)),
        )
    }

    #[test]
    fn prune_preview_dates_versions_as_live_prune_does() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let path = tmp.path().join("t.db");
        let catalog = SqliteCatalog::initialize(&path)?;
        Connection::open(&path)?.execute_batch("INSERT INTO Versions (version_id, scanned_at, completed_at, as_of, created_gen, needs_gen, system) VALUES (1,10,100,11,1,1,'linux'), (2,15,15,NULL,1,1,'linux');")?;
        let mut date = None;
        catalog.preview_prune(
            tmp.path(),
            None,
            &[],
            |_, _, _| Ok(true),
            |row| {
                if let PruneRecord::RetentionWindow { newest, .. } = row {
                    date = newest;
                }
                Ok(())
            },
        )?;
        assert_eq!(date, Some(15));
        Ok(())
    }

    #[test]
    fn prune_preview_keeps_its_mark_in_the_scratch_it_is_given() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let scratch = tempfile::tempdir()?;
        let path = tmp.path().join("t.db");
        SqliteCatalog::initialize(&path)?;
        Connection::open(&path)?.execute(
            "INSERT INTO Destinations (dest_id, kind, target, ident)
             VALUES (1, 'filesystem', '/one', zeroblob(16))",
            [],
        )?;
        let entries = || Ok::<_, anyhow::Error>(std::fs::read_dir(scratch.path())?.count());
        let mut during = 0;
        SqliteCatalog::open_to_read(&path)?.preview_prune(
            scratch.path(),
            Some(&RepackLimits::default()),
            &[],
            |_, _, _| Ok(true),
            |_| {
                during = entries()?;
                Ok(())
            },
        )?;
        // The mark is a file of the caller's directory while the preview
        // reads, and is gone with it.
        assert_eq!(during, 1);
        assert_eq!(entries()?, 0);
        Ok(())
    }

    #[test]
    fn prune_preview_uses_one_snapshot_across_a_concurrent_commit() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let path = tmp.path().join("t.db");
        let writer = SqliteCatalog::initialize(&path)?;
        let conn = Connection::open(&path)?;
        conn.execute_batch(
            "INSERT INTO Versions (version_id, scanned_at, completed_at, created_gen, needs_gen, system) VALUES (1, 10, 10, 1, 1, 'linux'), (2, 15, 15, 1, 1, 'linux');
             INSERT INTO Destinations (dest_id, kind, target, ident)
             VALUES (1, 'filesystem', '/one', zeroblob(16));
             INSERT INTO Packs (pack_id, hash, len, body_len) VALUES (1, zeroblob(32), 1000, 1000);
             INSERT INTO WriteIntents (pack_id, dest_id, state, attempt)
             VALUES (1, 1, 'intended', 1);
             INSERT INTO Format1Publications (gen,term,term_salt,epoch,parent,published_at) VALUES(1,1,zeroblob(32),1,zeroblob(32),0);
             INSERT INTO Format1PublicationHeads(gen,dest_id,head,head_hash,state,manifest_len,manifest_hash,stage,baseline_hash)
             VALUES(1,1,zeroblob(8956),zeroblob(32),'pending',114,zeroblob(32),'stage',zeroblob(32));",
        )?;
        let reader = SqliteCatalog::open_to_read(&path)?;
        let mut destinations = Vec::new();
        reader.preview_prune(
            tmp.path(),
            Some(&RepackLimits::default()),
            &[],
            |_, _, _| Ok(false),
            |row| {
                match row {
                    PruneRecord::Version {
                        id: 1,
                        latest: false,
                        ..
                    } => conn.execute_batch(
                        "BEGIN;
                     INSERT INTO Versions (version_id, scanned_at, completed_at, created_gen, needs_gen, system) VALUES (3, 20, 20, 1, 1, 'linux');
                     INSERT INTO Destinations (kind, target, ident)
                     VALUES ('filesystem', '/two', randomblob(16));
                     UPDATE WriteIntents SET state = 'conflict';
                     DELETE FROM Format1PublicationHeads;
                     COMMIT;",
                    )?,
                    PruneRecord::Version { id, .. } => anyhow::bail!("Unexpected version {id}"),
                    PruneRecord::Destination {
                        label,
                        write_intents,
                        pending_heads,
                        ..
                    } => destinations.push((label, write_intents, pending_heads)),
                    _ => {}
                }
                Ok(())
            },
        )?;
        assert_eq!(destinations, [("/one".to_string(), 1, 1)]);
        assert_eq!(reader.latest_version()?, Some(3));
        drop(writer);
        Ok(())
    }
}
