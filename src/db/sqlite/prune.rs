use super::{DestinationKind, SqliteCatalog};
use anyhow::{Context, Result};
use rusqlite::Transaction;

#[cfg(test)]
mod retention;
#[cfg(test)]
mod retire_packs;
#[cfg(test)]
pub(crate) use retention::{RepackLimits, RetentionMark};
#[cfg(test)]
pub(crate) use retire_packs::PackRetirements;

const LATEST_COMPLETED: &str =
    "SELECT MAX(version_id) FROM Versions WHERE completed_at IS NOT NULL";

const VERSIONS_BY_COMPLETION: &str = "SELECT version_id, completed_at
    FROM Versions INDEXED BY idx_versions_completed
    WHERE completed_at IS NOT NULL
    ORDER BY completed_at DESC, version_id DESC";

// A recorded credit names an exact acknowledged head. Showing it
// here needs no reads of the closure at the destination.
const DESTINATION_WORK: &str = "SELECT d.dest_id, d.kind, d.target, h.gen,
        (SELECT count(*) FROM WriteIntents w
         WHERE w.dest_id = d.dest_id AND w.state = 'intended'),
        (SELECT count(*) FROM PublicationHeads p
         WHERE p.dest_id = d.dest_id AND p.state = 'pending')
    FROM Destinations d
    LEFT JOIN PublicationHeads h
      ON h.dest_id = d.dest_id AND h.gen = d.acked_gen AND h.state = 'acknowledged'
      AND h.state_digest = d.acked_state_digest
    WHERE d.kind != 'detached'
    ORDER BY d.dest_id";

pub(crate) enum PruneRecord {
    Version {
        id: i64,
        completed_at: i64,
        latest: bool,
    },
    Destination {
        label: String,
        write_intents: i64,
        pending_heads: i64,
        acknowledged: Option<i64>,
    },
}

impl SqliteCatalog {
    /// Stream preview records from one snapshot using the catalog indexes.
    pub(crate) fn visit_prune_snapshot(
        &self,
        select_versions: bool,
        mut visit: impl FnMut(PruneRecord) -> Result<()>,
    ) -> Result<()> {
        let mut conn = self.pool.get()?;
        let tx = conn.transaction()?;
        if select_versions {
            visit_versions(&tx, &mut visit)?;
        }
        visit_destinations(&tx, &mut visit)
    }
}

fn visit_versions(
    tx: &Transaction<'_>,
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
    fn prune_preview_uses_one_snapshot_across_a_concurrent_commit() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let path = tmp.path().join("t.db");
        let writer = SqliteCatalog::initialize(&path)?;
        let conn = Connection::open(&path)?;
        conn.execute_batch(
            "INSERT INTO Versions (version_id, completed_at, needs_gen) VALUES (1, 10, 1);
             INSERT INTO Destinations (dest_id, kind, target, ident)
             VALUES (1, 'filesystem', '/one', zeroblob(16));
             INSERT INTO Packs (pack_id, hash, len) VALUES (1, zeroblob(32), 1000);
             INSERT INTO WriteIntents (pack_id, dest_id, state, attempt)
             VALUES (1, 1, 'intended', 1);
             INSERT INTO Publications (gen, image_commitment, latest_version, state)
             VALUES (1, zeroblob(32), 1, 'pending');
             INSERT INTO PublicationHeads
                 (gen, dest_id, head_digest, state, manifest_len, manifest_digest, state_digest)
             VALUES (1, 1, zeroblob(32), 'pending', 100, zeroblob(32), zeroblob(32));",
        )?;
        let reader = SqliteCatalog::open_to_read(&path)?;
        let mut destinations = Vec::new();
        reader.visit_prune_snapshot(true, |row| {
            match row {
                PruneRecord::Version {
                    id: 1,
                    latest: true,
                    ..
                } => conn.execute_batch(
                    "BEGIN;
                     INSERT INTO Versions (version_id, completed_at, needs_gen) VALUES (2, 20, 1);
                     INSERT INTO Destinations (kind, target, ident)
                     VALUES ('filesystem', '/two', randomblob(16));
                     UPDATE WriteIntents SET state = 'conflict';
                     UPDATE PublicationHeads SET state = 'cancelled';
                     COMMIT;",
                )?,
                PruneRecord::Version { id, .. } => anyhow::bail!("Unexpected version {id}"),
                PruneRecord::Destination {
                    label,
                    write_intents,
                    pending_heads,
                    ..
                } => destinations.push((label, write_intents, pending_heads)),
            }
            Ok(())
        })?;
        assert_eq!(destinations, [("/one".to_string(), 1, 1)]);
        assert_eq!(reader.latest_version()?, Some(2));
        drop(writer);
        Ok(())
    }
}
