//! Whole-pack proof of the chunks used by a retained history.

use super::{DestinationKind, PlannedPrune, RetentionMark, SqliteCatalog};
use crate::{
    db::sqlite::{PackToCheck, catalog_uri, joined_path},
    storage::PackHash,
};
use anyhow::{Context, Result};
use rusqlite::{Connection, params};
use std::path::Path;

const LIVE_PACK: &str = "EXISTS (
    SELECT 1 FROM PackEntries AS pe CROSS JOIN Encodings AS e USING (enc_id)
    CROSS JOIN mark.LiveChunks AS live USING (chunk_id) WHERE pe.pack_id = pc.pack_id
)";

const PENDING_PACKS: &str = "SELECT
    EXISTS (SELECT 1 FROM PackCopies WHERE state = 'retiring')
    OR EXISTS (SELECT 1 FROM DeleteIntents WHERE active = 1 AND state = 'pending' AND kind = 'pack')";

pub(super) fn retiring_packs(conn: &Connection) -> Result<bool> {
    Ok(conn.query_row(PENDING_PACKS, [], |r| r.get(0))?)
}

impl SqliteCatalog {
    pub(crate) fn retiring_packs(&self) -> Result<bool> {
        let conn = self.pool.get()?;
        retiring_packs(&conn)
    }
}

#[derive(Clone, Debug, serde::Serialize)]
pub(crate) struct PackRead {
    pub id: i64,
    pub label: String,
    pub packs: u64,
    pub bytes: u64,
}

pub(super) fn read_costs(conn: &Connection, planned: bool) -> Result<Vec<PackRead>> {
    costs(conn, planned, "")
}

fn costs(conn: &Connection, planned: bool, filter: &str) -> Result<Vec<PackRead>> {
    let mut totals = conn.prepare(&format!(
        "SELECT count(*), coalesce(sum(p.len), 0) FROM PackCopies AS pc
         CROSS JOIN Packs AS p USING (pack_id)
         WHERE pc.dest_id = ?1 AND pc.state IN ('uploaded', 'verified') AND {LIVE_PACK} {filter}"
    ))?;
    let mut places = conn.prepare(super::DETAILS_DESTS)?;
    let mut rows = places.query([])?;
    let mut result = Vec::new();
    while let Some(row) = rows.next()? {
        let kind = DestinationKind::from_tag(row.get_ref(1)?.as_str()?)
            .context("Unknown destination kind in the catalog")?;
        if kind == DestinationKind::Detached {
            continue;
        }
        let id = row.get(0)?;
        let (packs, bytes): (i64, i64) = if planned {
            totals.query_row([id], |r| Ok((r.get(0)?, r.get(1)?)))?
        } else {
            (0, 0)
        };
        result.push(PackRead {
            id,
            label: crate::storage::label(kind, id, row.get_ref(2)?.as_str()?),
            packs: u64::try_from(packs)?,
            bytes: u64::try_from(bytes)?,
        });
    }
    Ok(result)
}

// Check every counted candidate with live data, including a mixed pack that
// might supply a replacement. Retiring copies from an earlier mark never count.
const UNCHECKED: &str = "AND NOT EXISTS (
    SELECT 1 FROM pack_checks.Reads AS r
    WHERE r.dest_id = pc.dest_id AND r.hash = p.hash AND r.len = p.len
)";

const WITNESSES: &str = "EXISTS (
    SELECT 1 FROM Encodings AS e CROSS JOIN PackEntries AS pe USING (enc_id)
    CROSS JOIN PackCopies AS pc USING (pack_id)
    CROSS JOIN mark.CheckedCopies AS checked USING (dest_id, pack_id)
    WHERE e.chunk_id = cc.chunk_id AND (?1 IS NULL OR pc.dest_id = ?1)
)";

pub(crate) struct PackChecks {
    conn: Connection,
    file: std::path::PathBuf,
}

impl PackChecks {
    pub(crate) fn open(path: &Path) -> Result<Self> {
        let conn = Connection::open(path)?;
        conn.execute_batch(
            "PRAGMA journal_mode = OFF; PRAGMA synchronous = OFF; PRAGMA cache_size = -2048;
             CREATE TABLE Reads (dest_id INTEGER, hash BLOB, len INTEGER, healthy INTEGER,
             PRIMARY KEY (dest_id, hash, len)) WITHOUT ROWID;",
        )?;
        Ok(Self {
            conn,
            file: path.to_path_buf(),
        })
    }

    pub(crate) fn record(&self, dest: i64, hash: PackHash, len: u64, healthy: bool) -> Result<()> {
        self.conn
            .prepare_cached("INSERT OR REPLACE INTO Reads VALUES (?1, ?2, ?3, ?4)")?
            .execute(params![
                dest,
                hash.as_bytes().as_slice(),
                i64::try_from(len)?,
                healthy
            ])?;
        Ok(())
    }

    pub(super) fn attach(&self, conn: &Connection) -> Result<()> {
        conn.execute(
            "ATTACH DATABASE ?1 AS pack_checks",
            [catalog_uri(&self.file, "?mode=ro")],
        )?;
        Ok(())
    }

    pub(crate) fn collect(plan: &PlannedPrune) -> Result<()> {
        collect(&plan.conn)
    }

    pub(crate) fn use_for_retention(&self, mark: &RetentionMark) -> Result<()> {
        self.reuse(&mark.conn)
    }

    pub(crate) fn use_for_resume(&self, plan: &PlannedPrune) -> Result<()> {
        self.reuse(&plan.conn)
    }

    pub(crate) fn use_for_selection(&self, plan: &PlannedPrune) -> Result<()> {
        let unchecked = self.begin_plan(plan)?;
        Self::collect(plan)?;
        Self::end_plan(plan)?;
        if let Some(at) = unchecked.iter().find(|at| at.packs > 0) {
            let label = crate::utils::format::escaped_text(&at.label);
            anyhow::bail!(
                "Settling earlier work left {} unchecked pack(s) at {label}. Retry prune for a fresh content check.",
                at.packs
            );
        }
        Ok(())
    }

    fn reuse(&self, conn: &Connection) -> Result<()> {
        self.attach(conn)?;
        collect(conn)?;
        Ok(conn.execute_batch("DETACH DATABASE pack_checks")?)
    }

    pub(crate) fn begin_plan(&self, plan: &PlannedPrune) -> Result<Vec<PackRead>> {
        self.attach(&plan.conn)?;
        costs(&plan.conn, true, UNCHECKED)
    }

    pub(crate) fn page(plan: &PlannedPrune, dest: i64, after: i64) -> Result<Vec<PackToCheck>> {
        let mut stmt = plan.conn.prepare_cached(&format!(
            "SELECT pc.pack_id, p.hash, p.len FROM PackCopies AS pc
             CROSS JOIN Packs AS p USING (pack_id)
             WHERE pc.dest_id = ?1 AND pc.pack_id > ?2 AND pc.state IN ('uploaded', 'verified')
             AND {LIVE_PACK} {UNCHECKED}
             ORDER BY pc.pack_id LIMIT 128"
        ))?;
        Ok(stmt
            .query_map(params![dest, after], |r| {
                Ok(PackToCheck {
                    id: r.get(0)?,
                    hash: PackHash::from_bytes(r.get(1)?),
                    len: u64::from(r.get::<_, u32>(2)?),
                    recorded_gen: None,
                })
            })?
            .collect::<rusqlite::Result<_>>()?)
    }

    pub(crate) fn end_plan(plan: &PlannedPrune) -> Result<()> {
        plan.conn.flush_prepared_statement_cache();
        Ok(plan.conn.execute_batch("DETACH DATABASE pack_checks")?)
    }
}

fn collect(conn: &Connection) -> Result<()> {
    conn.execute_batch(&format!(
        "INSERT OR IGNORE INTO mark.CheckedCopies
         SELECT pc.dest_id, pc.pack_id FROM PackCopies AS pc CROSS JOIN Packs AS p USING (pack_id)
         CROSS JOIN pack_checks.Reads AS r ON r.dest_id = pc.dest_id AND r.hash = p.hash AND r.len = p.len
         WHERE pc.state IN ('uploaded', 'verified') AND r.healthy AND {LIVE_PACK}"
    ))?;
    Ok(())
}

// The inventory belongs to one destination. Match both parts of the object
// key before reusing a digest result from earlier in this invocation.
const UNLISTED_CHECKS: &str = "SELECT checked.pack_id FROM mark.CheckedCopies AS checked
    CROSS JOIN Packs AS p USING (pack_id)
    WHERE checked.dest_id = ?1 AND NOT EXISTS (
        SELECT 1 FROM mark.Inventory AS i WHERE i.hash = p.hash AND i.len = p.len
    )";

impl RetentionMark {
    pub(crate) fn require_listed_checks(&self, dest: i64) -> Result<()> {
        use rusqlite::OptionalExtension;

        let changed = self
            .conn
            .query_row(
                &format!(
                    "SELECT p.hash FROM ({UNLISTED_CHECKS}) AS unlisted
                     CROSS JOIN Packs AS p USING (pack_id) LIMIT 1"
                ),
                [dest],
                |r| Ok(PackHash::from_bytes(r.get(0)?)),
            )
            .optional()?;
        if let Some(hash) = changed {
            anyhow::bail!(
                "Checked pack {hash} no longer appears at its exact size. Check the destination and retry prune."
            );
        }
        Ok(())
    }
}

impl PlannedPrune {
    pub(crate) fn retain_listed_checks(&self, dest: i64) -> Result<()> {
        self.conn.execute(
            &format!(
                "DELETE FROM mark.CheckedCopies WHERE dest_id = ?1
                     AND pack_id IN ({UNLISTED_CHECKS})"
            ),
            [dest],
        )?;
        Ok(())
    }

    pub(crate) fn changes_history(&self) -> Result<bool> {
        let selection = self.conn.query_row(
            "SELECT EXISTS (SELECT 1 FROM mark.Expired) OR EXISTS (SELECT 1 FROM mark.Retire)",
            [],
            |r| r.get::<_, bool>(0),
        )?;
        Ok(selection || self.conn.query_row(super::UNREFERENCED, [], |r| r.get(0))?)
    }

    pub(crate) fn orphan_candidates(&self) -> Result<u64> {
        super::retention::orphans::candidate_count(&self.conn)
    }

    pub(crate) fn inventory(&self, file: &Path) -> Result<Connection> {
        super::retention::start_inventory(&self.conn, file)
    }

    pub(crate) fn identify_orphan_objects(&self, dest: i64) -> Result<()> {
        super::retention::orphans::identify_objects(&self.conn, dest)
    }

    pub(crate) fn orphan_summary(&self) -> Result<super::OrphanSummary> {
        super::retention::orphans::orphan_summary(&self.conn)
    }

    pub(crate) fn retires_orphans(&self) -> Result<bool> {
        Ok(self
            .conn
            .query_row(super::retention::orphans::HAS_RETIREMENTS, [], |r| r.get(0))?)
    }

    pub(crate) fn missing_content(
        &self,
        dest: Option<i64>,
    ) -> Result<Vec<(i64, std::path::PathBuf)>> {
        let mut stmt = self.conn.prepare(&format!(
            "WITH missing AS MATERIALIZED (
                 SELECT live.content_id FROM mark.LiveContents AS live WHERE EXISTS (
                     SELECT 1 FROM ContentMap AS cc WHERE cc.content_id = live.content_id
                     AND NOT ({WITNESSES})
                     AND NOT EXISTS(SELECT 1 FROM LostChunks l WHERE l.chunk_id=cc.chunk_id
                         AND NOT EXISTS(SELECT 1 FROM Destinations d WHERE (?1 IS NULL OR d.dest_id=?1)
                             AND NOT EXISTS(SELECT 1 FROM mark.Accepted a WHERE a.dest_id=d.dest_id AND a.chunk_id=l.chunk_id)))
                 )
             )
             SELECT k.version_id, p.path, e.name
             FROM missing CROSS JOIN EntryContents AS ec USING (content_id)
             CROSS JOIN Entries AS e USING (entry_id)
             CROSS JOIN Paths AS p USING (path_id)
             LEFT JOIN Ends AS x USING (entry_id)
             CROSS JOIN mark.Kept AS k
             WHERE k.version_id BETWEEN e.first_version AND coalesce(x.last_version, 9223372036854775807)
             LIMIT 101"
        ))?;
        Ok(stmt
            .query_map([dest], |r| {
                Ok((r.get(0)?, joined_path(r.get(1)?, r.get(2)?)))
            })?
            .collect::<rusqlite::Result<_>>()?)
    }
}
