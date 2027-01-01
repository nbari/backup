use anyhow::{Result, ensure};
use rusqlite::{TransactionBehavior, params};

use super::super::{PackSource, SqliteCatalog, packs};
use crate::storage::PackHash;

impl SqliteCatalog {
    pub(crate) fn loss_candidates(&self, after: i64) -> Result<Vec<PackSource>> {
        let conn = self.pool.get()?;
        let mut query = conn.prepare_cached(
            "SELECT p.pack_id,p.hash,p.len FROM Packs p
             WHERE p.pack_id>?1 AND EXISTS (
               SELECT 1 FROM PackEntries pe CROSS JOIN Encodings e USING(enc_id)
               CROSS JOIN LostChunks l USING(chunk_id) WHERE pe.pack_id=p.pack_id
             ) ORDER BY p.pack_id LIMIT 128",
        )?;
        Ok(query
            .query_map([after], |row| {
                Ok(PackSource {
                    id: row.get(0)?,
                    hash: PackHash::from_bytes(row.get(1)?),
                    len: u64::from(row.get::<_, u32>(2)?),
                })
            })?
            .collect::<rusqlite::Result<_>>()?)
    }

    pub(crate) fn intend_found_copy(&self, pack: &PackSource, dest: i64) -> Result<()> {
        // The writer lock spans this check and the intent. Credit checks
        // again inside its transaction, after storage confirmation.
        Self::check_pack_delete(&*self.pool.get()?, dest, pack.hash, pack.len)?;
        let recorded: bool = self.pool.get()?.query_one(
            "SELECT EXISTS(SELECT 1 FROM PackCopies WHERE pack_id=?1 AND dest_id=?2)",
            params![pack.id, dest],
            |row| row.get(0),
        )?;
        if !recorded {
            self.intend_pack_write(pack.hash, dest)?;
        }
        Ok(())
    }

    pub(crate) fn confirm_found_copy(&self, pack: &PackSource, dest: i64) -> Result<()> {
        let mut db = self.pool.get()?;
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        ensure!(
            tx.query_one(
                "SELECT EXISTS(SELECT 1 FROM Packs p WHERE pack_id=?1 AND hash=?2 AND len=?3
                   AND (EXISTS(SELECT 1 FROM PackCopies WHERE pack_id=p.pack_id AND dest_id=?4)
                     OR EXISTS(SELECT 1 FROM WriteIntents WHERE pack_id=p.pack_id
                               AND dest_id=?4 AND state='intended')))",
                params![
                    pack.id,
                    pack.hash.as_bytes(),
                    i64::try_from(pack.len)?,
                    dest
                ],
                |row| row.get::<_, bool>(0),
            )?,
            "No intent or prior record for the found pack"
        );
        packs::count_found_copy(&tx, pack.id, dest)?;
        tx.commit()?;
        Ok(())
    }
}
