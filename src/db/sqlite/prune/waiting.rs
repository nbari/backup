//! A one-use scheduling hint, never evidence for a deletion. Only the
//! pass that actually withheld pack cleanup can issue it.

use super::{Connection, Result, SqliteCatalog};
use rusqlite::OptionalExtension;
use std::collections::BTreeSet;

// Fixed-width fields, in primary-key order within each destination.
// A receipt identifies an immutable attempt, including its version ID.
fn dated_head_wait(db: &Connection, r2: &BTreeSet<i64>) -> Result<Option<String>> {
    let mut hash = blake3::Hasher::new();
    let mut destinations = db.prepare(
        "SELECT dest_id, ident, prune_barrier_gen FROM DestinationState
         WHERE kind != 'detached' ORDER BY dest_id",
    )?;
    let mut copies = db.prepare(
        "SELECT pack_id, retired_gen FROM PackCopies
         WHERE dest_id = ?1 AND state = 'retiring' ORDER BY pack_id",
    )?;
    let mut intents = db.prepare(
        "SELECT receipt, kind = 'head', delete_mode = 's3-version'
             AND wait_kind IS 'timed' AND NOT confirmed AND NOT dispatch_started
             AND kind != 'pack'
         FROM DeleteIntents WHERE ident = ?1 AND active = 1 AND state = 'pending'
         ORDER BY intent_id",
    )?;
    let mut head = false;
    let mut sites = destinations.query([])?;
    while let Some(site) = sites.next()? {
        let id: i64 = site.get(0)?;
        let marker: [u8; 16] = site.get(1)?;
        let barrier: i64 = site.get(2)?;
        hash.update(b"D")
            .update(&marker)
            .update(&barrier.to_le_bytes());
        // R2 retries can replace receipts. Settlement checks the pending
        // keys against this pass's lock refusals, independently of the hint.
        if !r2.contains(&id) {
            let mut rows = intents.query([marker])?;
            while let Some(row) = rows.next()? {
                if !row.get::<_, bool>(2)? {
                    return Ok(None);
                }
                head |= row.get::<_, bool>(1)?;
                hash.update(b"I").update(&row.get::<_, [u8; 16]>(0)?);
            }
        }
        let mut rows = copies.query([id])?;
        while let Some(row) = rows.next()? {
            let pack: i64 = row.get(0)?;
            let retired: i64 = row.get(1)?;
            // Locked R2 heads keep their packs, also those of earlier marks.
            if retired != barrier && !(r2.contains(&id) && retired < barrier) {
                return Ok(None);
            }
            hash.update(b"P")
                .update(&pack.to_le_bytes())
                .update(&retired.to_le_bytes());
        }
    }
    Ok(head.then(|| hash.finalize().to_hex().to_string()))
}

impl SqliteCatalog {
    pub(crate) fn record_dated_head_wait(&self, r2: &BTreeSet<i64>) -> Result<()> {
        let conn = self.pool.get()?;
        if let Some(wait) = dated_head_wait(&conn, r2)? {
            conn.execute(
                "INSERT OR REPLACE INTO Config(name, value) VALUES ('prune_dated_head_wait', ?1)",
                [wait],
            )?;
        }
        Ok(())
    }

    // Consume before settlement. A stop partway through it must not
    // leave permission for another pass, even if no row changed yet.
    pub(crate) fn take_dated_head_wait(&self, r2: &BTreeSet<i64>) -> Result<bool> {
        let conn = self.pool.get()?;
        let saved: Option<String> = conn
            .query_row(
                "DELETE FROM Config WHERE name = 'prune_dated_head_wait' RETURNING value",
                [],
                |row| row.get(0),
            )
            .optional()?;
        Ok(saved.is_some() && saved == dated_head_wait(&conn, r2)?)
    }
}
