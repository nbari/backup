//! Synced intent records for archival object deletion.

use super::SqliteCatalog;
use crate::{
    storage::{Generation, ObjectKey, PackHash},
    utils::hash::BlobDigest,
};
use anyhow::{Result, anyhow, ensure};
use rusqlite::{OptionalExtension, Transaction, TransactionBehavior, params};

pub(super) const SCHEMA: &str = "
CREATE TABLE DeleteIntents (
    intent_id INTEGER PRIMARY KEY,
    ident BLOB NOT NULL CHECK (length(ident) = 16),
    kind TEXT NOT NULL CHECK (kind IN ('pack', 'head', 'manifest', 'piece')),
    hash BLOB NOT NULL CHECK (length(hash) = 32),
    object_len INTEGER NOT NULL CHECK (object_len >= 0),
    generation INTEGER NOT NULL CHECK (generation >= 0),
    attempt INTEGER NOT NULL CHECK (attempt >= 1),
    barrier_gen INTEGER NOT NULL CHECK (barrier_gen >= 0),
    state TEXT NOT NULL DEFAULT 'pending' CHECK (state IN ('pending', 'settled')),
    active INTEGER NOT NULL DEFAULT 1 CHECK (active IN (0, 1)),
    reason TEXT,
    UNIQUE (ident, kind, hash, object_len, generation, attempt),
    CHECK ((kind = 'head') = (generation > 0)),
    CHECK (kind = 'pack' OR object_len = 0)
) STRICT;
CREATE INDEX idx_delete_intents_page ON DeleteIntents(ident, active, state, intent_id);
CREATE INDEX idx_delete_intents_active ON DeleteIntents(active, state, ident);
CREATE TRIGGER archive_delete_intents BEFORE DELETE ON Destinations
WHEN OLD.ident IS NOT NULL BEGIN
    UPDATE DeleteIntents SET active = 0 WHERE ident = OLD.ident AND active = 1;
END;
";

/// One journal row. Its identity is stable across a stopped dispatch.
#[derive(Clone, Debug)]
pub(crate) struct DeleteIntent {
    pub id: i64,
    pub key: ObjectKey,
    pub attempt: i64,
    pub barrier: i64,
    pub reason: Option<String>,
}

fn fields(key: &ObjectKey) -> Result<(&'static str, [u8; 32], i64, i64)> {
    Ok(match key {
        ObjectKey::Pack(hash, len) => ("pack", *hash.as_bytes(), i64::try_from(*len)?, 0),
        ObjectKey::Head(generation) => ("head", [0; 32], 0, i64::try_from(generation.get())?),
        ObjectKey::CatalogManifest(digest) => ("manifest", digest.hash, 0, 0),
        ObjectKey::CatalogPiece(digest) => ("piece", digest.hash, 0, 0),
        _ => return Err(anyhow!("this object cannot be archived")),
    })
}

fn key(kind: &str, hash: Vec<u8>, len: i64, generation: i64) -> Result<ObjectKey> {
    let hash: [u8; 32] = hash
        .try_into()
        .map_err(|_| anyhow!("invalid delete hash"))?;
    Ok(match kind {
        "pack" => ObjectKey::Pack(PackHash::from_bytes(hash), u64::try_from(len)?),
        "head" => ObjectKey::Head(Generation::new(u64::try_from(generation)?)?),
        "manifest" => ObjectKey::CatalogManifest(BlobDigest { hash, len: 0 }),
        "piece" => ObjectKey::CatalogPiece(BlobDigest { hash, len: 0 }),
        _ => return Err(anyhow!("invalid delete kind")),
    })
}

impl SqliteCatalog {
    /// Commit a bounded batch before touching any object. The caller holds the catalog lock.
    pub(crate) fn record_delete_intents(
        &self,
        dest: i64,
        ident: [u8; 16],
        keys: &[ObjectKey],
        attempt: i64,
        barrier: i64,
    ) -> Result<()> {
        ensure!(
            !keys.is_empty() && keys.len() <= 1000,
            "delete batch must have 1..=1000 keys"
        );
        ensure!(
            attempt > 0 && barrier >= 0,
            "invalid delete attempt or barrier"
        );
        let mut conn = self.pool.get()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let enrolled: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM Destinations WHERE dest_id = ?1 AND ident = ?2 AND kind != 'detached')",
            params![dest, ident.as_slice()], |row| row.get(0)
        )?;
        ensure!(enrolled, "destination marker is not active");
        for object in keys {
            let (kind, hash, len, generation) = fields(object)?;
            if kind == "pack" {
                let retiring: bool = tx.query_row(
                    "SELECT EXISTS(SELECT 1 FROM PackCopies pc JOIN Packs p ON p.pack_id = pc.pack_id
                     WHERE pc.dest_id = ?1 AND p.hash = ?2 AND pc.state = 'retiring'
                       AND pc.retired_gen <= ?3)",
                    params![dest, hash.as_slice(), barrier], |row| row.get(0)
                )?;
                ensure!(retiring, "pack is not retired behind the barrier");
            }
            tx.execute(
                "INSERT INTO DeleteIntents (ident, kind, hash, object_len, generation, attempt, barrier_gen)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![ident.as_slice(), kind, hash.as_slice(), len, generation, attempt, barrier],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Read at most `limit` rows after a stable journal key.
    pub(crate) fn delete_intents_page(
        &self,
        ident: [u8; 16],
        state: &str,
        active: bool,
        after: i64,
        limit: i64,
    ) -> Result<Vec<DeleteIntent>> {
        ensure!(
            matches!(state, "pending" | "settled") && (1..=1000).contains(&limit),
            "invalid journal page"
        );
        let conn = self.pool.get()?;
        let mut query = conn.prepare_cached(
            "SELECT intent_id, kind, hash, object_len, generation, attempt, barrier_gen, reason
             FROM DeleteIntents WHERE ident = ?1 AND active = ?2 AND state = ?3 AND intent_id > ?4
             ORDER BY intent_id LIMIT ?5",
        )?;
        let rows = query.query_map(
            params![ident.as_slice(), active, state, after, limit],
            |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, Vec<u8>>(2)?,
                    row.get::<_, i64>(3)?,
                    row.get::<_, i64>(4)?,
                    row.get::<_, i64>(5)?,
                    row.get::<_, i64>(6)?,
                    row.get::<_, Option<String>>(7)?,
                ))
            },
        )?;
        rows.map(|row| {
            let (id, kind, hash, len, generation, attempt, barrier, reason) = row?;
            Ok(DeleteIntent {
                id,
                key: key(&kind, hash, len, generation)?,
                attempt,
                barrier,
                reason,
            })
        })
        .collect()
    }

    /// Record a refusal or uncertainty without changing a pending intent.
    pub(crate) fn note_delete_failure(&self, id: i64, reason: &str) -> Result<()> {
        self.pool.get()?.execute(
            "UPDATE DeleteIntents SET reason = ?2 WHERE intent_id = ?1 AND state = 'pending' AND active = 1",
            params![id, reason],
        )?;
        Ok(())
    }

    /// Settle only after the store has proved absence, while the marker is active.
    pub(crate) fn settle_delete_intent(&self, dest: i64, ident: [u8; 16], id: i64) -> Result<()> {
        let mut conn = self.pool.get()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let row: Option<(String, Vec<u8>)> = tx.query_row(
            "SELECT kind, hash FROM DeleteIntents WHERE intent_id = ?1 AND ident = ?2
             AND state = 'pending' AND active = 1
             AND EXISTS(SELECT 1 FROM Destinations WHERE dest_id = ?3 AND ident = ?2 AND kind != 'detached')",
            params![id, ident.as_slice(), dest], |row| Ok((row.get(0)?, row.get(1)?))
        ).optional()?;
        let Some((kind, hash)) = row else {
            return Err(anyhow!("delete intent is no longer active"));
        };
        if kind == "pack" {
            tx.execute(
                "UPDATE PackCopies SET state = 'deleted' WHERE dest_id = ?1 AND state = 'retiring'
                 AND pack_id = (SELECT pack_id FROM Packs WHERE hash = ?2)",
                params![dest, hash],
            )?;
        }
        tx.execute(
            "UPDATE DeleteIntents SET state = 'settled', reason = NULL WHERE intent_id = ?1",
            [id],
        )?;
        tx.commit()?;
        Ok(())
    }
}

pub(super) fn discard_recovered(tx: &Transaction<'_>) -> Result<()> {
    let mut after = 0;
    loop {
        let page = tx.prepare_cached(
            "SELECT intent_id FROM DeleteIntents WHERE intent_id > ?1 ORDER BY intent_id LIMIT 64"
        )?.query_map([after], |row| row.get::<_, i64>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        if page.is_empty() {
            break;
        }
        for id in page {
            tx.execute("DELETE FROM DeleteIntents WHERE intent_id = ?1", [id])?;
            after = id;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> Result<(tempfile::TempDir, SqliteCatalog, [u8; 16], PackHash)> {
        let dir = tempfile::tempdir()?;
        let catalog = SqliteCatalog::initialize(&dir.path().join("catalog.db"))?;
        let ident = [7; 16];
        let hash = PackHash::from_bytes([9; 32]);
        catalog.pool.get()?.execute(
            "INSERT INTO Destinations (dest_id, kind, target, ident) VALUES (1, 'filesystem', '/disk', ?1)",
            [ident.as_slice()],
        )?;
        catalog.pool.get()?.execute(
            "INSERT INTO Packs (pack_id, hash, len) VALUES (1, ?1, 100)",
            [hash.as_bytes().as_slice()],
        )?;
        catalog.pool.get()?.execute(
            "INSERT INTO PackCopies (pack_id, dest_id, state, recorded_gen, retired_gen)
             VALUES (1, 1, 'retiring', 1, 2)",
            [],
        )?;
        Ok((dir, catalog, ident, hash))
    }

    #[test]
    fn a_pending_delete_is_paged_and_only_absence_settles_it() -> Result<()> {
        let (_dir, catalog, ident, hash) = fixture()?;
        let keys = [
            ObjectKey::Pack(hash, 100),
            ObjectKey::Head(Generation::new(1)?),
        ];
        catalog.record_delete_intents(1, ident, &keys, 1, 2)?;
        let first = catalog.delete_intents_page(ident, "pending", true, 0, 1)?;
        assert_eq!(first.len(), 1);
        let id = first.first().ok_or_else(|| anyhow!("missing intent"))?.id;
        catalog.note_delete_failure(id, "denied")?;
        let first = catalog.delete_intents_page(ident, "pending", true, 0, 1)?;
        assert_eq!(
            first.first().and_then(|row| row.reason.as_deref()),
            Some("denied")
        );
        catalog.settle_delete_intent(1, ident, id)?;
        assert_eq!(
            catalog
                .delete_intents_page(ident, "pending", true, 0, 2)?
                .len(),
            1
        );
        assert_eq!(
            catalog
                .delete_intents_page(ident, "settled", true, 0, 2)?
                .len(),
            1
        );
        let state: String = catalog.pool.get()?.query_row(
            "SELECT state FROM PackCopies WHERE pack_id = 1 AND dest_id = 1",
            [],
            |row| row.get(0),
        )?;
        assert_eq!(state, "deleted");
        Ok(())
    }

    #[test]
    fn removal_archives_intents_and_recovery_drops_them_by_page() -> Result<()> {
        let (_dir, catalog, ident, _) = fixture()?;
        for number in 1..=130 {
            catalog.record_delete_intents(
                1,
                ident,
                &[ObjectKey::Head(Generation::new(number)?)],
                1,
                2,
            )?;
        }
        {
            let mut conn = catalog.pool.get()?;
            let tx = conn.transaction()?;
            discard_recovered(&tx)?;
            tx.commit()?;
        }
        assert!(
            catalog
                .delete_intents_page(ident, "pending", true, 0, 1000)?
                .is_empty()
        );
        assert!(catalog.settle_delete_intent(1, ident, 1).is_err());
        let state: String = catalog.pool.get()?.query_row(
            "SELECT state FROM PackCopies WHERE pack_id = 1 AND dest_id = 1",
            [],
            |row| row.get(0),
        )?;
        assert_eq!(state, "retiring");
        catalog.record_delete_intents(1, ident, &[ObjectKey::Head(Generation::new(1)?)], 2, 2)?;
        catalog
            .pool
            .get()?
            .execute("DELETE FROM Destinations WHERE dest_id = 1", [])?;
        assert!(
            catalog
                .delete_intents_page(ident, "pending", true, 0, 1000)?
                .is_empty()
        );
        assert_eq!(
            catalog
                .delete_intents_page(ident, "pending", false, 0, 1000)?
                .len(),
            1
        );
        Ok(())
    }

    #[test]
    fn an_edit_keeps_evidence_needed_by_another_pending_delete() -> Result<()> {
        let (_dir, catalog, ident, _) = fixture()?;
        catalog.pool.get()?.execute(
            "INSERT INTO Destinations (dest_id, kind, target, ident)
             VALUES (2, 'filesystem', '/other', ?1)",
            [[8; 16].as_slice()],
        )?;
        catalog.record_delete_intents(1, ident, &[ObjectKey::Head(Generation::new(1)?)], 1, 0)?;
        assert!(
            catalog
                .set_destinations(&["/disk".into()], &super::super::Idents::new())
                .is_err()
        );
        assert_eq!(catalog.destinations()?.len(), 2);
        catalog.set_destinations(&["/other".into()], &super::super::Idents::new())?;
        assert_eq!(
            catalog
                .delete_intents_page(ident, "pending", false, 0, 10)?
                .len(),
            1
        );
        Ok(())
    }

    #[test]
    fn journal_pages_use_indexes_without_a_sorter() -> Result<()> {
        let (_dir, catalog, _, _) = fixture()?;
        let conn = catalog.pool.get()?;
        super::super::assert_indexed_queries(
            &conn,
            [
                (
                    "journal page",
                    "SELECT intent_id, kind, hash FROM DeleteIntents
                     WHERE ident = ?1 AND active = ?2 AND state = ?3 AND intent_id > ?4
                     ORDER BY intent_id LIMIT ?5",
                ),
                (
                    "recovery page",
                    "SELECT intent_id FROM DeleteIntents WHERE intent_id > ?1
                     ORDER BY intent_id LIMIT 64",
                ),
            ],
        )
    }
}
