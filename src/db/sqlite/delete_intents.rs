//! Synced intent records for archival object deletion.

use super::SqliteCatalog;
use crate::{
    format1::object_name::{ArchiveName, ArchiveObject, HeadName},
    storage::{ObjectKey, PackHash},
    utils::hash::BlobDigest,
};
use anyhow::{Result, anyhow, ensure};
use rusqlite::{OptionalExtension, Transaction, TransactionBehavior, params};

pub(super) const SCHEMA: &str = "
CREATE TABLE DeleteAttemptCounter (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    next_attempt INTEGER NOT NULL CHECK (next_attempt > 0)
) STRICT;
INSERT INTO DeleteAttemptCounter VALUES (1, 1);
CREATE TABLE DeleteIntents (
    intent_id INTEGER PRIMARY KEY,
    ident BLOB NOT NULL CHECK (length(ident) = 16),
    kind TEXT NOT NULL CHECK (kind IN ('pack', 'head', 'manifest', 'piece')),
    name TEXT NOT NULL,
    receipt BLOB NOT NULL UNIQUE CHECK (length(receipt) = 16),
    hash BLOB NOT NULL CHECK (length(hash) = 32),
    object_len INTEGER NOT NULL CHECK (object_len >= 0),
    generation INTEGER NOT NULL CHECK (generation >= 0),
    attempt INTEGER NOT NULL CHECK (attempt >= 1),
    barrier_gen INTEGER NOT NULL CHECK (barrier_gen >= 0),
    state TEXT NOT NULL DEFAULT 'pending' CHECK (state IN ('pending', 'settled', 'cancelled')),
    confirmed INTEGER NOT NULL DEFAULT 0 CHECK (confirmed IN (0, 1)),
    active INTEGER NOT NULL DEFAULT 1 CHECK (active IN (0, 1)),
    reason TEXT,
    delete_mode TEXT NOT NULL CHECK (delete_mode IN ('disk', 's3-key-only', 's3-version')),
    version_id TEXT CHECK (version_id != '' AND version_id != 'null'
        AND version_id NOT GLOB '*[^!-~]*' AND instr(version_id, char(0)) = 0),
    dispatch_started INTEGER NOT NULL DEFAULT 0 CHECK (dispatch_started IN (0, 1)),
    wait_kind TEXT CHECK (wait_kind IN ('timed', 'hold', 'proof', 'mode-changed', 'uncertain')),
    retry_at INTEGER,
    head_wire BLOB CHECK(head_wire IS NULL OR (kind = 'head' AND length(head_wire) = 8956)),
    CHECK ((delete_mode = 's3-version') = (version_id IS NOT NULL)),
    CHECK ((wait_kind IS 'timed') = (retry_at IS NOT NULL)),
    CHECK (state != 'cancelled' OR active = 0),
    UNIQUE (ident, kind, name, attempt),
    CHECK ((kind = 'head') = (generation > 0)),
    CHECK (kind != 'head' OR object_len = 0)
) STRICT;
CREATE INDEX idx_delete_intents_page ON DeleteIntents(ident, active, state, intent_id);
CREATE INDEX idx_delete_intents_name ON DeleteIntents(ident, active, state, kind, name, intent_id);
CREATE INDEX idx_delete_intents_archive ON DeleteIntents(ident, active, intent_id);
CREATE INDEX idx_delete_intents_active ON DeleteIntents(active, state, kind, ident);
CREATE UNIQUE INDEX idx_delete_intents_one ON DeleteIntents(ident, kind, name)
    WHERE active = 1 AND state = 'pending';
";

mod progress;
pub(crate) use progress::{DeleteMode, DeleteWait};

/// One journal row. Its identity is stable across a stopped dispatch.
#[derive(Clone, Debug)]
pub(crate) struct DeleteIntent {
    pub id: i64,
    pub ident: [u8; 16],
    pub receipt: [u8; 16],
    pub name: String,
    pub key: ObjectKey,
    pub attempt: i64,
    pub barrier: i64,
    pub reason: Option<String>,
    pub confirmed: bool,
    pub mode: DeleteMode,
    pub started: bool,
    pub wait: Option<DeleteWait>,
}

fn fields(key: &ObjectKey) -> Result<(&'static str, [u8; 32], i64, i64)> {
    Ok(match key {
        ObjectKey::Pack(hash, len) => ("pack", *hash.as_bytes(), i64::try_from(*len)?, 0),
        ObjectKey::Format1Head(path) => (
            "head",
            [0; 32],
            0,
            i64::try_from(HeadName::parse(path.as_str())?.generation.get())?,
        ),
        ObjectKey::CatalogManifest(digest) => {
            ("manifest", digest.hash, i64::try_from(digest.len)?, 0)
        }
        ObjectKey::CatalogPiece(digest) => ("piece", digest.hash, i64::try_from(digest.len)?, 0),
        _ => return Err(anyhow!("this object cannot be archived")),
    })
}

fn key(name: &str, kind: &str, hash: [u8; 32], len: i64, generation: i64) -> Result<ObjectKey> {
    let object = match kind {
        "pack" => ObjectKey::Pack(PackHash::from_bytes(hash), u64::try_from(len)?),
        "head" => ObjectKey::Format1Head(HeadName::parse(name)?.into()),
        "manifest" => ObjectKey::CatalogManifest(BlobDigest {
            hash,
            len: u64::try_from(len)?,
        }),
        "piece" => ObjectKey::CatalogPiece(BlobDigest {
            hash,
            len: u64::try_from(len)?,
        }),
        _ => return Err(anyhow!("invalid delete kind")),
    };
    ensure!(
        fields(&object)? == (kind, hash, len, generation) && physical_name(&object)? == name,
        "delete intent does not match its physical name"
    );
    Ok(object)
}

pub(super) fn physical_name(key: &ObjectKey) -> Result<String> {
    let name: ArchiveName = match key {
        ObjectKey::Format1Head(path) => return Ok(HeadName::parse(path.as_str())?.to_string()),
        ObjectKey::Pack(hash, _) => ArchiveObject::Pack.name((*hash.as_bytes()).into()),
        ObjectKey::CatalogManifest(digest) => ArchiveObject::Manifest.name(digest.hash.into()),
        ObjectKey::CatalogPiece(digest) => ArchiveObject::Piece.name(digest.hash.into()),
        _ => anyhow::bail!("this object cannot be archived"),
    };
    Ok(name.to_string())
}

const PENDING_PACKS: &str = "SELECT count(*) FROM DeleteIntents
    WHERE ident = ?1 AND active = 1 AND state = 'pending' AND kind = 'pack'";

const DEACTIVATE_DELETE: &str = "UPDATE DeleteIntents SET active = 0, reason = ?10
    WHERE intent_id = ?1 AND ident = ?2 AND receipt = ?3 AND kind = ?4
      AND hash = ?5 AND object_len = ?6 AND generation = ?7 AND attempt = ?8
      AND state = 'pending' AND active = 1 AND name = ?9 AND delete_mode = ?11
      AND version_id IS NULL AND (delete_mode = 'disk' OR wait_kind IS NOT 'mode-changed')";

// A refused proof stops dispatch. It cannot recall a request already sent.
fn refuse_in(db: &rusqlite::Connection, row: &DeleteIntent, reason: &str) -> Result<bool> {
    match row.mode {
        DeleteMode::Version(_) => {
            progress::wait_in(db, row, Some(DeleteWait::Proof), Some(reason))?;
            return Ok(false);
        }
        DeleteMode::KeyOnly if row.wait == Some(DeleteWait::ModeChanged) => return Ok(false),
        DeleteMode::Disk | DeleteMode::KeyOnly => {}
    }
    let (kind, hash, len, generation) = fields(&row.key)?;
    let changed = db.execute(
        DEACTIVATE_DELETE,
        params![
            row.id,
            row.ident,
            row.receipt,
            kind,
            hash,
            len,
            generation,
            row.attempt,
            row.name,
            reason,
            row.mode.name()
        ],
    )?;
    ensure!(changed == 1, "delete intent changed before deactivation");
    Ok(true)
}

const CLEAR_PACK_BARRIER: &str = "UPDATE DestinationAttempts AS d SET prune_barrier_gen = 0
    WHERE dest_id = ?1 AND prune_barrier_gen > 0
      AND EXISTS (SELECT 1 FROM DestinationState WHERE dest_id = d.dest_id AND ident = ?2)
      AND NOT EXISTS (SELECT 1 FROM PackCopies WHERE dest_id = d.dest_id AND state = 'retiring')
      AND NOT EXISTS (SELECT 1 FROM DeleteIntents
          WHERE ident = ?2 AND active = 1 AND state = 'pending' AND kind = 'pack')";

impl SqliteCatalog {
    /// Use in the same transaction that records a rediscovered copy. A
    /// timed-out request may still land: no credit until prune has resolved it.
    pub(crate) fn cancel_unsent_pack_deletes(
        tx: &Transaction<'_>,
        dest: i64,
        hash: PackHash,
        len: u64,
    ) -> Result<()> {
        let (ident, name) = Self::check_pack_delete(tx, dest, hash, len)?;
        tx.execute("UPDATE DeleteIntents SET active=0,state='cancelled',reason='rediscovered confirmed copy' WHERE ident=? AND kind='pack' AND name=? AND active=1 AND state='pending' AND NOT dispatch_started",params![ident,name])?;
        Ok(())
    }

    /// A returned object may still be taken by a request sent before the
    /// destination was removed. Check without cancelling an unsent intent.
    pub(super) fn check_pack_delete(
        tx: &rusqlite::Connection,
        dest: i64,
        hash: PackHash,
        len: u64,
    ) -> Result<([u8; 16], String)> {
        let (ident,): ([u8; 16],) = tx.query_one(
            "SELECT ident FROM Destinations WHERE dest_id=? AND kind!='detached'",
            [dest],
            |r| Ok((r.get(0)?,)),
        )?;
        let name = physical_name(&ObjectKey::Pack(hash, len))?;
        ensure!(!tx.query_one("SELECT EXISTS(SELECT 1 FROM DeleteIntents WHERE ident=?1 AND kind='pack' AND name=?2 AND
            ((active=1 AND state='pending' AND (dispatch_started OR object_len!=?3 OR hash!=?4))
             OR (delete_mode='s3-key-only' AND dispatch_started=1 AND state!='settled')))",params![ident,name,i64::try_from(len)?,hash.as_bytes()],|r|r.get::<_,bool>(0))?,super::Refused(format!("A possible delete still owns rediscovered pack {hash}")));
        Ok((ident, name))
    }

    /// Pin the exact authenticated ancestor before the first send. A
    /// recovered catalog need not have a per-destination hash of that head.
    pub(crate) fn bind_prune_head(&self, row: &DeleteIntent, wire: &[u8]) -> Result<()> {
        ensure!(self.pool.get()?.execute("UPDATE DeleteIntents SET head_wire=?1 WHERE intent_id=?2 AND ident=?3 AND receipt=?4 AND name=?5 AND kind='head' AND active AND state='pending' AND (head_wire IS NULL OR head_wire=?1)",params![wire,row.id,row.ident,row.receipt,row.name])?==1,"Changed head receipt at {}",row.name);
        Ok(())
    }
    pub(crate) fn bound_prune_head(&self, row: &DeleteIntent) -> Result<Option<Vec<u8>>> {
        Ok(self.pool.get()?.query_one("SELECT head_wire FROM DeleteIntents WHERE intent_id=? AND ident=? AND receipt=? AND name=? AND kind='head' AND active AND state='pending'",params![row.id,row.ident,row.receipt,row.name],|r|r.get(0))?)
    }
    pub(crate) fn pending_pack_deletes(&self, ident: [u8; 16]) -> Result<u64> {
        let count: i64 = self
            .pool
            .get()?
            .query_row(PENDING_PACKS, [ident.as_slice()], |row| row.get(0))?;
        Ok(u64::try_from(count)?)
    }

    /// Count only disk and key-only pack intents actually given up on refusal.
    pub(crate) fn deactivate_pack_deletes(
        &self,
        page: &[DeleteIntent],
        reason: &str,
    ) -> Result<u64> {
        ensure!(page.len() <= 1000, "invalid pack intent page");
        let mut conn = self.pool.get()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let mut given_up = 0;
        for intent in page {
            ensure!(
                matches!(intent.key, ObjectKey::Pack(..)),
                "not a pack intent"
            );
            given_up += u64::from(refuse_in(&tx, intent, reason)?);
        }
        tx.commit()?;
        Ok(given_up)
    }

    pub(crate) fn clear_pack_barrier(&self, dest: i64, ident: [u8; 16]) -> Result<()> {
        self.pool
            .get()?
            .execute(CLEAR_PACK_BARRIER, params![dest, ident.as_slice()])?;
        Ok(())
    }

    /// Allocate a never-reused attempt and commit a batch before dispatch.
    pub(crate) fn record_archival_deletes(
        &self,
        dest: i64,
        ident: [u8; 16],
        keys: &[ObjectKey],
        barrier: i64,
    ) -> Result<i64> {
        self.record_attempt(dest, ident, keys, barrier, None, &[])
    }

    pub(crate) fn record_head_deletes(
        &self,
        dest: i64,
        ident: [u8; 16],
        heads: &[(ObjectKey, Vec<u8>)],
        barrier: i64,
    ) -> Result<i64> {
        let keys: Vec<_> = heads.iter().map(|(key, _)| key.clone()).collect();
        self.record_attempt(dest, ident, &keys, barrier, None, heads)
    }
    #[cfg(test)]
    pub(crate) fn record_version_delete(
        &self,
        dest: i64,
        ident: [u8; 16],
        key: &ObjectKey,
        barrier: i64,
        version: &str,
    ) -> Result<DeleteIntent> {
        self.record_bound_delete(dest, ident, key, barrier, version, &[])
    }
    pub(crate) fn record_bound_delete(
        &self,
        dest: i64,
        ident: [u8; 16],
        key: &ObjectKey,
        barrier: i64,
        version: &str,
        heads: &[(ObjectKey, Vec<u8>)],
    ) -> Result<DeleteIntent> {
        let attempt = self.record_attempt(
            dest,
            ident,
            std::slice::from_ref(key),
            barrier,
            Some(version),
            heads,
        )?;
        let (kind, ..) = fields(key)?;
        let row = self
            .pending_delete(ident, kind, &physical_name(key)?)?
            .ok_or_else(|| anyhow!("version binding missing"))?;
        ensure!(
            row.attempt == attempt,
            "name already bound to another delete"
        );
        Ok(row)
    }

    fn record_attempt(
        &self,
        dest: i64,
        ident: [u8; 16],
        keys: &[ObjectKey],
        barrier: i64,
        version: Option<&str>,
        heads: &[(ObjectKey, Vec<u8>)],
    ) -> Result<i64> {
        let mut conn = self.pool.get()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let attempt: i64 = tx.query_row(
            "UPDATE DeleteAttemptCounter SET next_attempt = next_attempt + 1
             WHERE singleton = 1 RETURNING next_attempt - 1",
            [],
            |row| row.get(0),
        )?;
        record_batch(&tx, dest, ident, keys, attempt, barrier, version)?;
        for (key, wire) in heads {
            ensure!(
                matches!(key, ObjectKey::Format1Head(_)),
                "Not a head intent"
            );
            ensure!(tx.execute("UPDATE DeleteIntents SET head_wire=?1 WHERE ident=?2 AND name=?3 AND attempt=?4 AND kind='head' AND active AND state='pending'",params![wire,ident,physical_name(key)?,attempt])?==1,"Could not bind authenticated head bytes");
        }
        tx.commit()?;
        Ok(attempt)
    }

    /// Active head deletions that a stopped cleanup can resume.
    pub(crate) fn pending_head_deletes(&self, ident: [u8; 16]) -> Result<u64> {
        let count: i64 = self.pool.get()?.query_row(
            "SELECT count(*) FROM DeleteIntents
             WHERE ident = ?1 AND active = 1 AND state = 'pending' AND kind = 'head'",
            [ident.as_slice()],
            |row| row.get(0),
        )?;
        u64::try_from(count).map_err(Into::into)
    }

    /// Refuse heads at or above the older witness. A parked row stays
    /// in the index, so page by ID.
    pub(crate) fn refuse_head_deletes(
        &self,
        ident: [u8; 16],
        older: u64,
        reason: &str,
    ) -> Result<u64> {
        let older = i64::try_from(older)?;
        let mut conn = self.pool.get()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let mut refused = 0_u64;
        let mut after = 0;
        loop {
            let page = tx
                .prepare_cached(
                    "SELECT * FROM DeleteIntents
                     WHERE ident = ?1 AND active = 1 AND state = 'pending' AND kind = 'head'
                       AND generation >= ?2 AND intent_id > ?3 ORDER BY intent_id LIMIT 64",
                )?
                .query_and_then(params![ident.as_slice(), older, after], progress::decode)?
                .collect::<Result<Vec<_>>>()?;
            if page.is_empty() {
                break;
            }
            for row in page {
                after = row.id;
                refuse_in(&tx, &row, reason)?;
                refused += 1;
            }
        }
        tx.commit()?;
        Ok(refused)
    }

    /// Stop a sweep intent whose name is now pinned or too young to delete.
    pub(crate) fn deactivate_sweep_intent(
        &self,
        intent: &DeleteIntent,
        reason: &str,
    ) -> Result<()> {
        ensure!(
            matches!(
                intent.key,
                ObjectKey::CatalogManifest(_) | ObjectKey::CatalogPiece(_)
            ),
            "not a sweep intent"
        );
        refuse_in(&*self.pool.get()?, intent, reason)?;
        Ok(())
    }

    pub(crate) fn pending_sweep_deletes(&self, ident: [u8; 16], kind: &str) -> Result<u64> {
        ensure!(kind == "manifest" || kind == "piece", "not a sweep family");
        let count: i64 = self.pool.get()?.query_row(
            "SELECT count(*) FROM DeleteIntents WHERE ident = ?1 AND active = 1
             AND state = 'pending' AND kind = ?2",
            params![ident.as_slice(), kind],
            |row| row.get(0),
        )?;
        u64::try_from(count).map_err(Into::into)
    }

    /// Commit a bounded batch before touching any object. The caller holds the catalog lock.
    #[cfg(test)]
    pub(crate) fn record_delete_intents(
        &self,
        dest: i64,
        ident: [u8; 16],
        keys: &[ObjectKey],
        attempt: i64,
        barrier: i64,
    ) -> Result<()> {
        let mut conn = self.pool.get()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        record_batch(&tx, dest, ident, keys, attempt, barrier, None)?;
        tx.execute(
            "UPDATE DeleteAttemptCounter SET next_attempt = max(next_attempt, ?1 + 1)
             WHERE singleton = 1",
            [attempt],
        )?;
        tx.commit()?;
        Ok(())
    }
}

fn record_batch(
    tx: &Transaction<'_>,
    dest: i64,
    ident: [u8; 16],
    keys: &[ObjectKey],
    attempt: i64,
    barrier: i64,
    version: Option<&str>,
) -> Result<()> {
    ensure!(
        !keys.is_empty() && keys.len() <= 1000,
        "delete batch must have 1..=1000 keys"
    );
    ensure!(
        attempt > 0 && barrier >= 0,
        "invalid delete attempt or barrier"
    );
    let mode: String = tx.query_row(
        "SELECT CASE kind WHEN 'filesystem' THEN 'disk' WHEN 's3' THEN 's3-key-only' END
         FROM Destinations WHERE dest_id = ?1 AND ident = ?2 AND kind != 'detached'",
        params![dest, ident.as_slice()],
        |row| row.get(0),
    )?;
    let mode = if version.is_some() {
        ensure!(
            mode == "s3-key-only" && keys.len() == 1,
            "expected one S3 object"
        );
        "s3-version"
    } else {
        &mode
    };
    for object in keys {
        let (kind, hash, len, generation) = fields(object)?;
        if kind == "pack" {
            let retiring: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM PackCopies pc JOIN Packs p ON p.pack_id = pc.pack_id
                     WHERE pc.dest_id = ?1 AND p.hash = ?2 AND p.len = ?4 AND pc.state = 'retiring'
                       AND pc.retired_gen <= ?3)",
                params![dest, hash.as_slice(), barrier, len],
                |row| row.get(0),
            )?;
            ensure!(retiring, "pack is not retired behind the barrier");
        }
        let name = physical_name(object)?;
        tx.execute(
            "UPDATE DeleteIntents SET active = 0, reason = 'superseded by a new attempt'
                 WHERE ident = ?1 AND kind = ?2 AND name = ?3 AND active = 1 AND state = 'pending'
                 AND delete_mode = ?4 AND version_id IS NULL AND wait_kind IS NULL AND dispatch_started = 0",
            params![ident.as_slice(), kind, name, mode],
        )?;
        tx.execute(
                "INSERT INTO DeleteIntents (ident, kind, name, receipt, hash, object_len, generation, attempt, barrier_gen, delete_mode, version_id)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
                 ON CONFLICT(ident, kind, name) WHERE active = 1 AND state = 'pending'
                 DO NOTHING",
                params![ident.as_slice(), kind, name,
                    rand::random::<[u8; 16]>().as_slice(), hash.as_slice(), len, generation, attempt, barrier, mode, version],
            )?;
    }
    Ok(())
}

impl SqliteCatalog {
    /// Read at most `limit` rows after a stable journal key.
    #[cfg(test)]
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
            "SELECT * FROM DeleteIntents WHERE ident = ?1 AND active = ?2 AND state = ?3 AND intent_id > ?4
             ORDER BY intent_id LIMIT ?5",
        )?;
        query
            .query_and_then(
                params![ident, active, state, after, limit],
                progress::decode,
            )?
            .collect()
    }

    /// Page active work in physical object-name order.
    pub(crate) fn delete_intents_name_page(
        &self,
        ident: [u8; 16],
        after: Option<(&str, &str, i64)>,
        limit: i64,
    ) -> Result<Vec<DeleteIntent>> {
        ensure!((1..=1000).contains(&limit), "invalid journal page");
        let (kind, name, id) = after.unwrap_or(("", "", 0));
        let conn = self.pool.get()?;
        let mut query = conn.prepare_cached(
            "SELECT * FROM DeleteIntents WHERE ident = ?1 AND active = 1 AND state = 'pending'
             AND (kind, name, intent_id) > (?2, ?3, ?4)
             ORDER BY kind, name, intent_id LIMIT ?5",
        )?;
        let mut page = query
            .query_and_then(params![ident, kind, name, id, limit], progress::decode)?
            .collect::<Result<Vec<_>>>()?;
        // A page is of one object family, so what it names is one contiguous
        // run at the destination: the cursor orders by family first, and the
        // rows of the next family wait for the next page.
        if let Some(family) = page
            .first()
            .map(|intent| std::mem::discriminant(&intent.key))
        {
            let end = page
                .iter()
                .position(|intent| std::mem::discriminant(&intent.key) != family)
                .unwrap_or(page.len());
            page.truncate(end);
        }
        Ok(page)
    }

    /// Record a refusal or uncertainty without changing a pending intent.
    #[cfg(test)]
    pub(crate) fn note_delete_failure(&self, intent: &DeleteIntent, reason: &str) -> Result<()> {
        self.note_delete_page(std::slice::from_ref(intent), reason)
    }

    /// Settle only after the store has proved absence, while the marker is active.
    #[cfg(test)]
    pub(crate) fn settle_delete_intent(&self, dest: i64, intent: &DeleteIntent) -> Result<()> {
        let mut conn = self.pool.get()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        settle_in(&tx, dest, intent)?;
        tx.commit()?;
        Ok(())
    }

    /// Commit one page of confirmed results in one synced transaction.
    pub(crate) fn settle_delete_page(
        &self,
        dest: i64,
        page: &[DeleteIntent],
        outcomes: &[bool],
    ) -> Result<()> {
        ensure!(
            page.len() == outcomes.len() && page.len() <= 1000,
            "invalid delete results"
        );
        let mut conn = self.pool.get()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        for (intent, confirmed) in page.iter().zip(outcomes) {
            if *confirmed {
                settle_in(&tx, dest, intent)?;
            } else if intent.reason.is_none() {
                // What the store said of this object stays on its row.
                note_in(&tx, intent, "the delete was denied or unacknowledged")?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    pub(crate) fn start_delete_page(&self, page: &[DeleteIntent]) -> Result<()> {
        let mut conn = self.pool.get()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        for row in page {
            ensure!(
                tx.execute(
                    "UPDATE DeleteIntents SET dispatch_started = 1, confirmed = 0
                 WHERE intent_id = ?1 AND ident = ?2 AND receipt = ?3 AND attempt = ?4
                 AND state = 'pending' AND active = 1 AND wait_kind IS NULL
                 AND delete_mode = ?5 AND version_id IS ?6",
                    params![
                        row.id,
                        row.ident,
                        row.receipt,
                        row.attempt,
                        row.mode.name(),
                        row.mode.version()
                    ],
                )? == 1,
                "delete changed or parked before dispatch"
            );
        }
        tx.commit()?;
        Ok(())
    }

    pub(crate) fn mark_delete_page(
        &self,
        page: &[DeleteIntent],
        outcomes: &[Option<String>],
    ) -> Result<()> {
        ensure!(
            page.len() == outcomes.len() && page.len() <= 1000,
            "invalid delete results"
        );
        let mut conn = self.pool.get()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        for (intent, reason) in page.iter().zip(outcomes) {
            let (kind, hash, len, generation) = fields(&intent.key)?;
            // A later absence or successful retry settles this retirement.
            // Neither answers an earlier request that could still arrive.
            if reason.is_none()
                && intent.started
                && !intent.confirmed
                && intent.mode == DeleteMode::KeyOnly
                && kind == "pack"
            {
                preserve_unanswered(&tx, intent.id)?;
            }
            let changed = tx.execute(
                "UPDATE DeleteIntents SET confirmed = ?3, reason = ?10
                 WHERE intent_id = ?1 AND receipt = ?2 AND ident = ?4 AND kind = ?5 AND hash = ?6
                   AND object_len = ?7 AND generation = ?8 AND attempt = ?9
                   AND state = 'pending' AND active = 1 AND delete_mode = ?11 AND version_id IS ?12",
                params![
                    intent.id,
                    intent.receipt.as_slice(),
                    reason.is_none(),
                    intent.ident.as_slice(),
                    kind,
                    hash.as_slice(),
                    len,
                    generation,
                    intent.attempt,
                    reason,
                    intent.mode.name(),
                    intent.mode.version()
                ],
            )?;
            ensure!(changed == 1, "delete intent changed during dispatch");
        }
        tx.commit()?;
        Ok(())
    }

    pub(crate) fn note_delete_page(&self, page: &[DeleteIntent], reason: &str) -> Result<()> {
        let mut conn = self.pool.get()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        for intent in page {
            note_in(&tx, intent, reason)?;
        }
        tx.commit()?;
        Ok(())
    }
}

// Leave an inactive receipt for the unanswered send. It can never be
// dispatched, but it still fences credit if the same name returns.
fn preserve_unanswered(tx: &Transaction<'_>, id: i64) -> Result<()> {
    let attempt: i64 = tx.query_one(
        "UPDATE DeleteAttemptCounter SET next_attempt = next_attempt + 1
         WHERE singleton = 1 RETURNING next_attempt - 1",
        [],
        |r| r.get(0),
    )?;
    tx.execute(
        "INSERT INTO DeleteIntents (ident,kind,name,receipt,hash,object_len,generation,
            attempt,barrier_gen,state,active,delete_mode,dispatch_started,reason)
         SELECT ident,kind,name,?2,hash,object_len,generation,?3,barrier_gen,
            'cancelled',0,delete_mode,1,'earlier key-only delete unanswered'
         FROM DeleteIntents WHERE intent_id=?1",
        params![id, rand::random::<[u8; 16]>(), attempt],
    )?;
    Ok(())
}

fn note_in(tx: &Transaction<'_>, intent: &DeleteIntent, reason: &str) -> Result<()> {
    let (kind, hash, len, generation) = fields(&intent.key)?;
    let changed = tx.execute(
        "UPDATE DeleteIntents SET reason = ?9 WHERE intent_id = ?1 AND ident = ?2
         AND receipt = ?3 AND kind = ?4 AND hash = ?5 AND object_len = ?6
         AND generation = ?7 AND attempt = ?8 AND state = 'pending' AND active = 1",
        params![
            intent.id,
            intent.ident.as_slice(),
            intent.receipt.as_slice(),
            kind,
            hash.as_slice(),
            len,
            generation,
            intent.attempt,
            reason
        ],
    )?;
    ensure!(
        changed == 1,
        "delete intent changed before failure was noted"
    );
    Ok(())
}

fn settle_in(tx: &Transaction<'_>, dest: i64, intent: &DeleteIntent) -> Result<()> {
    let (kind, hash, len, generation) = fields(&intent.key)?;
    let active: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM DeleteIntents WHERE intent_id = ?1 AND ident = ?2
         AND receipt = ?3 AND kind = ?4 AND hash = ?5 AND object_len = ?6
         AND generation = ?7 AND attempt = ?8 AND state = 'pending' AND active = 1
         AND delete_mode = ?10 AND version_id IS ?11 AND (version_id IS NULL OR confirmed))
         AND EXISTS(SELECT 1 FROM Destinations WHERE dest_id = ?9 AND ident = ?2 AND kind != 'detached')",
        params![intent.id, intent.ident.as_slice(), intent.receipt.as_slice(), kind,
            hash.as_slice(), len, generation, intent.attempt, dest, intent.mode.name(), intent.mode.version()], |row| row.get(0)
    )?;
    ensure!(active, "delete intent is no longer active");
    if kind == "pack" {
        let pack_id: Option<i64> = tx
            .query_row(
                "SELECT pack_id FROM Packs WHERE hash = ?1 AND len = ?2",
                params![hash.as_slice(), len],
                |row| row.get(0),
            )
            .optional()?;
        if let Some(pack_id) = pack_id {
            tx.execute("UPDATE PackCopies SET state = 'deleted' WHERE dest_id = ?1 AND pack_id = ?2 AND state = 'retiring'", params![dest, pack_id])?;
            // The deleted copy pins nothing. A live chunk without a counted
            // copy can still need this map and its keys.
            super::packs::drop_settled_pack(tx, pack_id)?;
        }
    } else if kind == "head" {
        // A head outside the local witness pair can still be present. Its
        // closure belongs to it until deletion was proved at this destination.
        super::forget_catalog_generation(tx, dest, generation)?;
    } else {
        tx.prepare_cached(
            "DELETE FROM CatalogObjects WHERE dest_id = ?1 AND kind = ?2 AND hash = ?3 AND len = ?4",
        )?.execute(params![dest, kind, hash.as_slice(), len])?;
    }
    tx.execute(
        "UPDATE DeleteIntents SET state = 'settled', head_wire=NULL, reason = NULL, wait_kind = NULL, retry_at = NULL WHERE intent_id = ?1",
        [intent.id],
    )?;
    Ok(())
}

#[cfg(test)]
fn discard_recovered(tx: &Transaction<'_>) -> Result<()> {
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

pub(super) fn archive_destination(tx: &Transaction<'_>, dest: i64) -> Result<()> {
    let ident: Option<Vec<u8>> = tx
        .query_row(
            "SELECT ident FROM Destinations WHERE dest_id = ?1",
            [dest],
            |row| row.get(0),
        )
        .optional()?
        .flatten();
    let Some(ident) = ident else {
        return Ok(());
    };
    let mut after = 0;
    loop {
        let page = tx.prepare_cached(
            "SELECT intent_id FROM DeleteIntents WHERE ident = ?1 AND active = 1 AND intent_id > ?2
             ORDER BY intent_id LIMIT 64"
        )?.query_map(params![ident.as_slice(), after], |row| row.get::<_, i64>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        if page.is_empty() {
            break;
        }
        for id in page {
            tx.execute(
                "UPDATE DeleteIntents SET active = 0 WHERE intent_id = ?1",
                [id],
            )?;
            after = id;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn head(generation: u64) -> Result<ObjectKey> {
        Ok(ObjectKey::Format1Head(
            HeadName::parse(&format!(
                "heads/0000000001-0011223344556677/{generation:020}"
            ))?
            .into(),
        ))
    }

    #[test]
    fn settled_retry_cannot_recall_an_unanswered_key_delete() -> Result<()> {
        let (_dir, db, ident, hash) = fixture()?;
        db.record_archival_deletes(1, ident, &[ObjectKey::Pack(hash, 100)], 2)?;
        db.pool
            .get()?
            .execute("UPDATE DeleteIntents SET delete_mode='s3-key-only'", [])?;
        let page = || db.delete_intents_page(ident, "pending", true, 0, 1);
        db.start_delete_page(&page()?)?;
        // Restart without an answer. The second request succeeds.
        db.start_delete_page(&page()?)?;
        db.mark_delete_page(&page()?, &[None])?;
        db.settle_delete_page(1, &page()?, &[true])?;
        let mut conn = db.pool.get()?;
        let tx = conn.transaction()?;
        assert!(
            SqliteCatalog::cancel_unsent_pack_deletes(&tx, 1, hash, 100).is_err(),
            "retry erased earlier uncertainty"
        );
        Ok(())
    }

    #[test]
    fn delayed_key_delete_blocks_a_new_write_receipt() -> Result<()> {
        let (_dir, db, ident, hash) = fixture()?;
        db.record_archival_deletes(1, ident, &[ObjectKey::Pack(hash, 100)], 2)?;
        db.pool.get()?.execute_batch(
            "UPDATE DeleteIntents SET delete_mode='s3-key-only',dispatch_started=1,active=0;
            DELETE FROM PackCopies;
            INSERT INTO WriteIntents(pack_id,dest_id,state,attempt) VALUES(1,1,'intended',1);",
        )?;
        assert!(
            db.record_pack_copy(hash, 1, 1).is_err(),
            "late key delete did not fence a fresh write"
        );
        Ok(())
    }

    #[test]
    fn started_key_delete_survives_refused_reproof() -> Result<()> {
        let (_dir, db, ident, hash) = fixture()?;
        db.record_archival_deletes(1, ident, &[ObjectKey::Pack(hash, 100)], 2)?;
        db.pool
            .get()?
            .execute("UPDATE DeleteIntents SET delete_mode='s3-key-only'", [])?;
        db.start_delete_page(&db.delete_intents_page(ident, "pending", true, 0, 1)?)?;
        db.deactivate_pack_deletes(
            &db.delete_intents_page(ident, "pending", true, 0, 1)?,
            "survivor missing",
        )?;
        let mut conn = db.pool.get()?;
        let tx = conn.transaction()?;
        assert!(
            SqliteCatalog::cancel_unsent_pack_deletes(&tx, 1, hash, 100).is_err(),
            "late delete can take credited copy"
        );
        Ok(())
    }

    #[test]
    fn confirmed_copy_cancels_only_an_unsent_exact_pack_intent() -> Result<()> {
        let (_dir, db, ident, hash) = fixture()?;
        let object = ObjectKey::Pack(hash, 100);
        db.record_archival_deletes(1, ident, std::slice::from_ref(&object), 2)?;
        {
            let mut conn = db.pool.get()?;
            let tx = conn.transaction()?;
            assert!(SqliteCatalog::cancel_unsent_pack_deletes(&tx, 1, hash, 99).is_err());
            SqliteCatalog::cancel_unsent_pack_deletes(&tx, 1, hash, 100)?;
            tx.rollback()?;
        }
        let rows = db.delete_intents_page(ident, "pending", true, 0, 1)?;
        assert_eq!(rows.len(), 1);
        {
            let mut conn = db.pool.get()?;
            let tx = conn.transaction()?;
            SqliteCatalog::cancel_unsent_pack_deletes(&tx, 1, hash, 100)?;
            tx.commit()?;
        }
        assert_eq!(db.pending_pack_deletes(ident)?, 0);
        db.record_archival_deletes(1, ident, &[object], 2)?;
        db.start_delete_page(&db.delete_intents_page(ident, "pending", true, 0, 1)?)?;
        {
            let mut conn = db.pool.get()?;
            let tx = conn.transaction()?;
            assert!(SqliteCatalog::cancel_unsent_pack_deletes(&tx, 1, hash, 100).is_err());
        }
        assert_eq!(db.pending_pack_deletes(ident)?, 1);
        Ok(())
    }

    #[test]
    fn a_receipt_identifies_the_full_head_name() -> Result<()> {
        let (_dir, catalog, ident, _) = fixture()?;
        let first = head(3)?;
        let other = ObjectKey::Format1Head(
            HeadName::parse("heads/0000000001-ffeeddccbbaa9988/00000000000000000003")?.into(),
        );
        let keys = [first, other];
        catalog.record_archival_deletes(1, ident, &keys, 5)?;
        let rows = catalog.delete_intents_page(ident, "pending", true, 0, 10)?;
        assert!(rows.iter().map(|row| &row.key).eq(&keys));
        catalog.pool.get()?.execute(
            "UPDATE DeleteIntents SET generation = 2 WHERE ident = ?1",
            [ident],
        )?;
        assert!(
            catalog
                .delete_intents_page(ident, "pending", true, 0, 10)
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn pack_delete_journal_checks_use_indexes() -> Result<()> {
        let (_dir, catalog, _, _) = fixture()?;
        let conn = catalog.pool.get()?;
        super::super::assert_indexed_queries(
            &conn,
            [
                ("pending packs", PENDING_PACKS),
                ("deactivate a pack delete", DEACTIVATE_DELETE),
                ("clear a settled barrier", CLEAR_PACK_BARRIER),
                (
                    "free an unreferenced chunk after settlement",
                    super::super::packs::DELETE_UNUSED_CHUNK,
                ),
            ],
        )
    }

    #[test]
    fn pack_length_and_catalog_key_length_are_preserved() -> Result<()> {
        let (_dir, catalog, ident, hash) = fixture()?;
        assert!(
            catalog
                .record_delete_intents(1, ident, &[ObjectKey::Pack(hash, 101)], 1, 2)
                .is_err()
        );
        assert!(
            catalog
                .delete_intents_page(ident, "pending", true, 0, 10)?
                .is_empty()
        );
        let piece = ObjectKey::CatalogPiece(BlobDigest {
            hash: [3; 32],
            len: 17,
        });
        catalog.record_delete_intents(1, ident, std::slice::from_ref(&piece), 1, 2)?;
        assert!(
            matches!(catalog.delete_intents_page(ident, "pending", true, 0, 10)?.as_slice(), [row] if row.key == piece)
        );
        let other_length = ObjectKey::CatalogPiece(BlobDigest {
            hash: [3; 32],
            len: 18,
        });
        assert!(
            catalog
                .record_delete_intents(1, ident, &[other_length], 1, 2)
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn pending_pages_follow_physical_names_across_insertion_batches() -> Result<()> {
        let (_dir, catalog, ident, _) = fixture()?;
        for number in (1..=24).rev() {
            let mut hash = [0; 32];
            hash[0] = number;
            catalog.record_delete_intents(
                1,
                ident,
                &[ObjectKey::CatalogPiece(BlobDigest { hash, len: 10 })],
                1,
                2,
            )?;
        }
        let mut after: Option<(String, String, i64)> = None;
        let mut names = Vec::new();
        loop {
            let page = catalog.delete_intents_name_page(
                ident,
                after
                    .as_ref()
                    .map(|(kind, name, id)| (kind.as_str(), name.as_str(), *id)),
                5,
            )?;
            let Some(last) = page.last() else {
                break;
            };
            after = Some(("piece".into(), last.name.clone(), last.id));
            names.extend(page.into_iter().map(|intent| intent.name));
        }
        assert_eq!(names.len(), 24);
        let mut sorted = names.clone();
        sorted.sort();
        assert_eq!(names, sorted);
        Ok(())
    }

    #[test]
    fn deleted_copy_does_not_pin_its_map() -> Result<()> {
        let (_dir, catalog, ident, hash) = fixture()?;
        catalog.pool.get()?.execute(
            "INSERT INTO Destinations (dest_id, kind, target, ident) VALUES (2, 'filesystem', '/other', ?1)",
            [[8; 16].as_slice()],
        )?;
        catalog.pool.get()?.execute(
            "INSERT INTO PackCopies (pack_id, dest_id, state, recorded_gen) VALUES (1, 2, 'verified', 1)",
            [],
        )?;
        catalog.record_delete_intents(1, ident, &[ObjectKey::Pack(hash, 100)], 1, 2)?;
        let row = catalog.delete_intents_page(ident, "pending", true, 0, 10)?;
        catalog.settle_delete_intent(1, row.first().ok_or_else(|| anyhow!("intent"))?)?;
        catalog.record_pack_lost(hash, 2)?;
        catalog.reclaim_orphan_pack(1)?;
        let count: i64 =
            catalog
                .pool
                .get()?
                .query_row("SELECT count(*) FROM Packs", [], |row| row.get(0))?;
        assert_eq!(count, 0);
        Ok(())
    }

    #[test]
    fn a_recovered_receipt_cannot_settle_a_new_row() -> Result<()> {
        let (_dir, catalog, ident, _) = fixture()?;
        catalog.record_delete_intents(1, ident, &[head(1)?], 1, 2)?;
        let old = catalog.delete_intents_page(ident, "pending", true, 0, 10)?;
        let old = old.first().ok_or_else(|| anyhow!("old intent"))?;
        {
            let mut conn = catalog.pool.get()?;
            let tx = conn.transaction()?;
            discard_recovered(&tx)?;
            tx.commit()?;
        }
        catalog.record_delete_intents(1, ident, &[head(2)?], 2, 2)?;
        assert!(catalog.settle_delete_intent(1, old).is_err());
        assert!(catalog.note_delete_failure(old, "stale").is_err());
        assert_eq!(
            catalog
                .delete_intents_page(ident, "pending", true, 0, 10)?
                .len(),
            1
        );
        assert!(
            catalog
                .delete_intents_page(ident, "pending", true, 0, 10)?
                .first()
                .is_some_and(|intent| intent.reason.is_none())
        );
        Ok(())
    }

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
            "INSERT INTO Packs (pack_id, hash, len, body_len) VALUES (1, ?1, 100, 100)",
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
        let keys = [ObjectKey::Pack(hash, 100), head(1)?];
        // Another destination still has the pack, retiring too.
        let other = [8; 16];
        catalog.pool.get()?.execute_batch(
            "INSERT INTO Destinations (dest_id, kind, target, ident)
                 VALUES (2, 'filesystem', '/other', x'08080808080808080808080808080808');
             INSERT INTO PackCopies (pack_id, dest_id, state, recorded_gen, retired_gen)
                 VALUES (1, 2, 'retiring', 1, 2);",
        )?;
        catalog.record_delete_intents(1, ident, &keys, 1, 2)?;
        let first = catalog.delete_intents_page(ident, "pending", true, 0, 1)?;
        assert_eq!(first.len(), 1);
        catalog.note_delete_failure(first.first().ok_or_else(|| anyhow!("intent"))?, "denied")?;
        let first = catalog.delete_intents_page(ident, "pending", true, 0, 1)?;
        assert_eq!(
            first.first().and_then(|row| row.reason.as_deref()),
            Some("denied")
        );
        catalog.settle_delete_intent(1, first.first().ok_or_else(|| anyhow!("intent"))?)?;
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
        // The copy is deleted on record while the other one keeps the map.
        let state: String = catalog.pool.get()?.query_row(
            "SELECT state FROM PackCopies WHERE pack_id = 1 AND dest_id = 1",
            [],
            |row| row.get(0),
        )?;
        assert_eq!(state, "deleted");
        // The last copy goes: the map goes with it, and both copy rows.
        catalog.record_delete_intents(2, other, &[ObjectKey::Pack(hash, 100)], 2, 2)?;
        let last = catalog.delete_intents_page(other, "pending", true, 0, 1)?;
        catalog.settle_delete_intent(2, last.first().ok_or_else(|| anyhow!("intent"))?)?;
        let left: (i64, i64) = catalog.pool.get()?.query_row(
            "SELECT (SELECT count(*) FROM Packs), (SELECT count(*) FROM PackCopies)",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
        assert_eq!(left, (0, 0));
        Ok(())
    }

    #[test]
    fn removal_archives_intents_and_recovery_drops_them_by_page() -> Result<()> {
        let (_dir, catalog, ident, _) = fixture()?;
        for number in 1..=130 {
            catalog.record_delete_intents(1, ident, &[head(number)?], 1, 2)?;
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
        assert!(
            catalog
                .delete_intents_page(ident, "pending", true, 0, 10)?
                .is_empty()
        );
        let state: String = catalog.pool.get()?.query_row(
            "SELECT state FROM PackCopies WHERE pack_id = 1 AND dest_id = 1",
            [],
            |row| row.get(0),
        )?;
        assert_eq!(state, "retiring");
        catalog.record_delete_intents(1, ident, &[head(1)?], 2, 2)?;
        {
            let mut conn = catalog.pool.get()?;
            let tx = conn.transaction()?;
            super::super::packs::delete_destination(&tx, 1)?;
            tx.commit()?;
        }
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
        let (_dir, catalog, ident, hash) = fixture()?;
        catalog.pool.get()?.execute(
            "INSERT INTO Destinations (dest_id, kind, target, ident)
             VALUES (2, 'filesystem', '/other', ?1)",
            [[8; 16].as_slice()],
        )?;
        catalog.pool.get()?.execute(
            "INSERT INTO PackCopies (pack_id, dest_id, state, recorded_gen)
             VALUES (1, 2, 'uploaded', 1)",
            [],
        )?;
        catalog.record_delete_intents(1, ident, &[ObjectKey::Pack(hash, 100)], 1, 2)?;
        let error = catalog
            .set_destinations(&["/disk".into()], &super::super::Idents::new())
            .err()
            .ok_or_else(|| anyhow!("edit should have been refused"))?;
        assert!(
            error.to_string().contains("pack needed as evidence"),
            "{error:#}"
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
    fn edit_can_remove_unrelated_disk_during_pending_head_delete() -> Result<()> {
        let (_dir, catalog, ident, _) = fixture()?;
        catalog.pool.get()?.execute(
            "INSERT INTO Destinations (dest_id, kind, target, ident) VALUES (2, 'filesystem', '/other', ?1)",
            [[8; 16].as_slice()],
        )?;
        catalog.record_delete_intents(1, ident, &[head(1)?], 1, 0)?;
        catalog.set_destinations(&["/disk".into()], &super::super::Idents::new())?;
        assert_eq!(catalog.destinations()?.len(), 1);
        Ok(())
    }

    #[test]
    fn edit_fence_index_selects_pending_pack_rows() -> Result<()> {
        let (_dir, catalog, _, _) = fixture()?;
        let conn = catalog.pool.get()?;
        let mut query = conn.prepare("PRAGMA index_info(idx_delete_intents_active)")?;
        let columns = query
            .query_map([], |row| row.get::<_, String>(2))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        assert_eq!(columns, ["active", "state", "kind", "ident"]);
        Ok(())
    }

    #[test]
    fn allocated_attempts_never_repeat_and_replace_pending_names() -> Result<()> {
        let (_dir, catalog, ident, _) = fixture()?;
        let first = head(10)?;
        catalog.record_delete_intents(1, ident, std::slice::from_ref(&first), 7, 0)?;
        let next = catalog.record_archival_deletes(1, ident, std::slice::from_ref(&first), 0)?;
        assert!(next > 7);
        assert_eq!(
            catalog
                .delete_intents_page(ident, "pending", true, 0, 10)?
                .len(),
            1
        );
        assert_eq!(
            catalog
                .delete_intents_page(ident, "pending", false, 0, 10)?
                .len(),
            1
        );
        let last = catalog.record_archival_deletes(1, ident, std::slice::from_ref(&first), 0)?;
        assert!(last > next);
        assert_eq!(
            catalog
                .delete_intents_page(ident, "pending", true, 0, 10)?
                .len(),
            1
        );
        assert_eq!(
            catalog
                .delete_intents_page(ident, "pending", false, 0, 10)?
                .len(),
            2
        );
        let later = head(11)?;
        assert!(catalog.record_archival_deletes(1, ident, &[later], 0)? > last);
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
                    "SELECT intent_id, kind, hash, object_len, generation, attempt, barrier_gen, reason, receipt, name, confirmed
                     FROM DeleteIntents
                     WHERE ident = ?1 AND active = ?2 AND state = ?3 AND intent_id > ?4
                     ORDER BY intent_id LIMIT ?5",
                    false,
                ),
                (
                    "name page",
                    "SELECT intent_id, kind, hash, object_len, generation, attempt, barrier_gen, reason, receipt, name, confirmed
                     FROM DeleteIntents WHERE ident = ?1
                     AND active = 1 AND state = 'pending' AND (kind, name, intent_id) > (?2, ?3, ?4)
                     ORDER BY kind, name, intent_id LIMIT ?5",
                    false,
                ),
                (
                    "recovery page",
                    "SELECT intent_id FROM DeleteIntents WHERE intent_id > ?1
                     ORDER BY intent_id LIMIT 64",
                    false,
                ),
                (
                    "archive page",
                    "SELECT intent_id FROM DeleteIntents WHERE ident = ?1 AND active = 1 AND intent_id > ?2
                     ORDER BY intent_id LIMIT 64",
                    false,
                ),
                (
                    "destination marker",
                    "SELECT ident FROM Destinations WHERE dest_id = ?1",
                    false,
                ),
                (
                    "enrollment",
                    "SELECT EXISTS(SELECT 1 FROM Destinations WHERE dest_id = ?1 AND ident = ?2 AND kind != 'detached')",
                    false,
                ),
                (
                    "superseded pending name",
                    "UPDATE DeleteIntents SET active = 0, reason = 'superseded by a new attempt'
                     WHERE ident = ?1 AND kind = ?2 AND name = ?3 AND active = 1 AND state = 'pending'",
                    true,
                ),
                (
                    "refused head page",
                    "SELECT * FROM DeleteIntents
                     WHERE ident = ?1 AND active = 1 AND state = 'pending' AND kind = 'head'
                       AND generation >= ?2 AND intent_id > ?3 ORDER BY intent_id LIMIT 64",
                    false,
                ),
                (
                    "refuse head delete",
                    DEACTIVATE_DELETE,
                    false,
                ),
                (
                    "pending head count",
                    "SELECT count(*) FROM DeleteIntents
                     WHERE ident = ?1 AND active = 1 AND state = 'pending' AND kind = 'head'",
                    false,
                ),
                (
                    "edit pending fence",
                    "SELECT EXISTS(SELECT 1 FROM DeleteIntents di JOIN Packs p ON p.hash = di.hash AND p.len = di.object_len JOIN PackCopies pc ON pc.pack_id = p.pack_id AND pc.dest_id = ?2 WHERE di.active = 1 AND di.state = 'pending' AND di.kind = 'pack' AND di.ident != ?1 AND pc.state IN ('uploaded', 'verified'))",
                    false,
                ),
                (
                    "retiring pack",
                    "SELECT EXISTS(SELECT 1 FROM PackCopies pc JOIN Packs p ON p.pack_id = pc.pack_id
                     WHERE pc.dest_id = ?1 AND p.hash = ?2 AND p.len = ?4 AND pc.state = 'retiring'
                     AND pc.retired_gen <= ?3)",
                    false,
                ),
                (
                    "settle receipt",
                    "SELECT EXISTS(SELECT 1 FROM DeleteIntents WHERE intent_id = ?1 AND ident = ?2
                     AND receipt = ?3 AND kind = ?4 AND hash = ?5 AND object_len = ?6
                     AND generation = ?7 AND attempt = ?8 AND state = 'pending' AND active = 1)
                     AND EXISTS(SELECT 1 FROM Destinations WHERE dest_id = ?9 AND ident = ?2 AND kind != 'detached')",
                    false,
                ),
                (
                    "pack identity",
                    "SELECT pack_id FROM Packs WHERE hash = ?1 AND len = ?2",
                    false,
                ),
                (
                    "pending sweep count",
                    "SELECT count(*) FROM DeleteIntents WHERE ident = ?1 AND active = 1
                     AND state = 'pending' AND kind = ?2",
                    false,
                ),
            ],
        )
    }

    #[test]
    fn journal_single_row_writes_use_indexes() -> Result<()> {
        let (_dir, catalog, _, _) = fixture()?;
        let conn = catalog.pool.get()?;
        super::super::assert_indexed_queries(
            &conn,
            [
                // Each write is limited to one row by VALUES or a primary-key seek.
                // SQLite may allocate a fixed-size uniqueness or FK workspace for it.
                (
                    "insert intent",
                    "INSERT INTO DeleteIntents (ident, kind, name, receipt, hash, object_len, generation, attempt, barrier_gen, delete_mode, version_id)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
                     ON CONFLICT(ident, kind, name) WHERE active = 1 AND state = 'pending' DO NOTHING",
                    true,
                ),
                (
                    "allocate attempt",
                    "UPDATE DeleteAttemptCounter SET next_attempt = next_attempt + 1
                     WHERE singleton = 1 RETURNING next_attempt - 1",
                    true,
                ),
                (
                    "mark result",
                    "UPDATE DeleteIntents SET confirmed = ?3, reason = ?10
                     WHERE intent_id = ?1 AND receipt = ?2 AND ident = ?4 AND kind = ?5 AND hash = ?6
                       AND object_len = ?7 AND generation = ?8 AND attempt = ?9
                       AND state = 'pending' AND active = 1",
                    true,
                ),
                (
                    "note failure",
                    "UPDATE DeleteIntents SET reason = ?9 WHERE intent_id = ?1 AND ident = ?2
                     AND receipt = ?3 AND kind = ?4 AND hash = ?5 AND object_len = ?6
                     AND generation = ?7 AND attempt = ?8 AND state = 'pending' AND active = 1",
                    true,
                ),
                (
                    "settle intent",
                    "UPDATE DeleteIntents SET state = 'settled', reason = NULL WHERE intent_id = ?1",
                    true,
                ),
                (
                    "archive intent",
                    "UPDATE DeleteIntents SET active = 0 WHERE intent_id = ?1",
                    true,
                ),
                (
                    "stop sweep intent",
                    DEACTIVATE_DELETE,
                    true,
                ),
                (
                    "discard intent",
                    "DELETE FROM DeleteIntents WHERE intent_id = ?1",
                    true,
                ),
                (
                    "settle pack copy",
                    "UPDATE PackCopies SET state = 'deleted' WHERE dest_id = ?1 AND pack_id = ?2 AND state = 'retiring'",
                    true,
                ),
            ],
        )
    }
}
