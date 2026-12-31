//! Pack maps and the writes that keep them on record.

use super::{
    IntentFound, Refused, SqliteCatalog, contents::record_chunk, digest_of,
    holding::lose_pack_holding, holds_records, note_copies_changed,
};
use crate::{
    storage::PackHash,
    utils::{
        chunk::{
            ChunkHash, KeyId, MAX_CHUNK_LEN, PACK_MAX_ENCODINGS, PackKeyWrap, valid_encoding_length,
        },
        hash::BlobDigest,
    },
};
use anyhow::{Context, Result, anyhow, ensure};
use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};
use std::collections::{HashMap, HashSet};
use x25519_dalek::PublicKey;

#[cfg(test)]
mod tests;

pub(super) const SCHEMA: &str = "
CREATE TABLE Recipients (
    recipient_id INTEGER PRIMARY KEY AUTOINCREMENT,
    public_key   BLOB NOT NULL UNIQUE,
    state        TEXT NOT NULL DEFAULT 'active',
    slot         BLOB,
    suite        INTEGER NOT NULL DEFAULT 0,
    role         INTEGER,
    name         TEXT,
    added_at     INTEGER NOT NULL DEFAULT (unixepoch()),
    CHECK (
        (suite = 0 AND recipient_id > 0 AND length(public_key) = 32
            AND state IN ('adding','active','removing')
            AND (slot IS NULL OR length(slot) = 186) AND role IS NULL AND name IS NULL)
        OR (suite = 1 AND length(public_key) = 1216 AND role IS NOT NULL AND (
            (recipient_id = 0 AND role = 0 AND state = 'active' AND slot IS NULL)
            OR (recipient_id > 0 AND role IN (1,2) AND (
                (state = 'active' AND slot IS NOT NULL AND length(slot) = 1241)
                OR (state IN ('pending','removing') AND slot IS NULL)
            ))
        ))
    )
) STRICT;

CREATE TABLE SessionIdents (
    ident BLOB PRIMARY KEY CHECK (length(ident) = 16)
) STRICT, WITHOUT ROWID;

CREATE TABLE Format1State (
    one INTEGER PRIMARY KEY CHECK (one = 1),
    backup_id BLOB NOT NULL CHECK (length(backup_id) = 32),
    term INTEGER NOT NULL CHECK (term BETWEEN 1 AND 4294967295),
    term_salt BLOB NOT NULL CHECK (length(term_salt) = 32),
    first_gen INTEGER NOT NULL CHECK (first_gen BETWEEN 1 AND 4611686018427387904),
    epoch INTEGER NOT NULL CHECK (epoch BETWEEN 1 AND 4294967295),
    writer_digest BLOB NOT NULL CHECK (length(writer_digest) = 32),
    open_ident BLOB REFERENCES SessionIdents(ident),
    seen_gen INTEGER NOT NULL DEFAULT 0 CHECK (seen_gen BETWEEN 0 AND 4611686018427387904),
    outranked INTEGER NOT NULL DEFAULT 0 CHECK (outranked IN (0, 1)),
    changing_recipient INTEGER REFERENCES Recipients(recipient_id) CHECK (changing_recipient > 0),
    changing_certificate BLOB CHECK (length(changing_certificate) = 32),
    CHECK ((changing_recipient IS NULL) = (changing_certificate IS NULL))
) STRICT;

CREATE TABLE Sessions (
    session_id INTEGER PRIMARY KEY AUTOINCREMENT CHECK (session_id > 0),
    ident BLOB NOT NULL UNIQUE REFERENCES SessionIdents(ident),
    created_at INTEGER NOT NULL,
    term INTEGER NOT NULL CHECK (term BETWEEN 1 AND 4294967295),
    epoch INTEGER NOT NULL CHECK (epoch BETWEEN 1 AND 4294967295)
) STRICT;

CREATE TABLE SessionWraps (
    session_id INTEGER NOT NULL REFERENCES Sessions(session_id),
    recipient_id INTEGER NOT NULL REFERENCES Recipients(recipient_id),
    enc BLOB NOT NULL CHECK (length(enc) = 1120),
    wrapped BLOB NOT NULL CHECK (length(wrapped) = 48),
    PRIMARY KEY (session_id, recipient_id)
) STRICT, WITHOUT ROWID;
CREATE INDEX idx_sessionwraps_recipient ON SessionWraps(recipient_id);

CREATE TABLE Keys (                -- one per pack key
    key_id INTEGER PRIMARY KEY AUTOINCREMENT CHECK (key_id > 0),
    ident  BLOB NOT NULL CHECK (length(ident) = 16),
    kind   TEXT NOT NULL CHECK (kind IN ('pack', 'catalog')),
    retired INTEGER NOT NULL DEFAULT 0 CHECK (retired IN (0, 1)),
    created_at INTEGER NOT NULL DEFAULT (unixepoch()),
    session_id INTEGER REFERENCES Sessions(session_id) CHECK (session_id IS NULL OR kind = 'pack'),
    UNIQUE (session_id, ident)
) STRICT;
CREATE UNIQUE INDEX idx_keys_without_session ON Keys(ident) WHERE session_id IS NULL;

CREATE TABLE KeyWraps (
    key_id INTEGER NOT NULL REFERENCES Keys(key_id),
    recipient_id INTEGER NOT NULL REFERENCES Recipients(recipient_id),
    ephemeral_public_key BLOB NOT NULL CHECK (length(ephemeral_public_key) = 32),
    wrapped BLOB NOT NULL CHECK (length(wrapped) = 61),
    PRIMARY KEY (key_id, recipient_id)
) STRICT, WITHOUT ROWID;
CREATE INDEX idx_keywraps_recipient ON KeyWraps(recipient_id);

CREATE TABLE Chunks (
    chunk_id INTEGER PRIMARY KEY AUTOINCREMENT CHECK (chunk_id > 0),
    hash BLOB NOT NULL CHECK (length(hash) = 32),
    size INTEGER NOT NULL CHECK (size BETWEEN 1 AND 4194304)
) STRICT;
CREATE UNIQUE INDEX idx_chunks_hash ON Chunks(hash);

CREATE TABLE Encodings (
    enc_id   INTEGER PRIMARY KEY AUTOINCREMENT CHECK (enc_id > 0),
    chunk_id INTEGER NOT NULL CHECK (chunk_id > 0),
    key_id   INTEGER NOT NULL CHECK (key_id > 0),
    seq      INTEGER NOT NULL CHECK (seq >= 0),
    codec    INTEGER NOT NULL CHECK (codec IN (0, 1)),
    enc_len  INTEGER NOT NULL CHECK (enc_len > 0),
    enc_hash BLOB NOT NULL CHECK (length(enc_hash) = 32),
    UNIQUE (key_id, seq)
) STRICT;
CREATE INDEX idx_encodings_chunk ON Encodings(chunk_id);

CREATE TABLE Packs (
    pack_id INTEGER PRIMARY KEY AUTOINCREMENT CHECK (pack_id > 0),
    hash BLOB NOT NULL CHECK (length(hash) = 32),
    len  INTEGER NOT NULL CHECK (len > 0 AND len <= 41943040),
    body_len INTEGER NOT NULL CHECK (body_len BETWEEN 16 AND len),
    orphaned INTEGER NOT NULL DEFAULT 0 CHECK (orphaned IN (0, 1))
) STRICT;
CREATE UNIQUE INDEX idx_packs_hash ON Packs(hash);
CREATE INDEX idx_packs_orphaned ON Packs(pack_id) WHERE orphaned = 1;

CREATE TABLE PackEntries (
    pack_id INTEGER NOT NULL REFERENCES Packs(pack_id),
    offset  INTEGER NOT NULL CHECK (offset >= 0),
    enc_id  INTEGER NOT NULL REFERENCES Encodings(enc_id),
    PRIMARY KEY (pack_id, offset)
) STRICT, WITHOUT ROWID;
CREATE UNIQUE INDEX idx_packentries_encoding ON PackEntries(enc_id, pack_id);

CREATE TABLE PackCopies (
    pack_id INTEGER NOT NULL REFERENCES Packs(pack_id),
    dest_id INTEGER NOT NULL REFERENCES Destinations(dest_id) ON DELETE CASCADE,
    state   TEXT NOT NULL CHECK (state IN ('uploaded', 'verified', 'retiring', 'deleted')),
    recorded_gen INTEGER NOT NULL CHECK (recorded_gen >= 1),
    retired_gen INTEGER CHECK (retired_gen BETWEEN recorded_gen AND 4611686018427387904),
    uploaded_at INTEGER, verified_at INTEGER,
    CHECK ((state IN ('retiring', 'deleted')) = (retired_gen IS NOT NULL)),
    PRIMARY KEY (pack_id, dest_id)
) STRICT, WITHOUT ROWID;
CREATE INDEX idx_packcopies_destination ON PackCopies(dest_id, pack_id);

CREATE TABLE WriteIntents (
    pack_id INTEGER NOT NULL REFERENCES Packs(pack_id),
    dest_id INTEGER NOT NULL REFERENCES Destinations(dest_id) ON DELETE CASCADE,
    state   TEXT NOT NULL CHECK (state IN ('intended', 'conflict')),
    attempt INTEGER NOT NULL,
    created_at INTEGER NOT NULL DEFAULT (unixepoch()),
    PRIMARY KEY (pack_id, dest_id)
) STRICT, WITHOUT ROWID;
CREATE INDEX idx_writeintents_destination ON WriteIntents(dest_id, pack_id);
";

/// One encoding in the pack, in order of its byte offset.
#[derive(Clone, Copy)]
pub struct PackEntry {
    pub chunk: ChunkHash,
    pub size: u64,
    pub key: KeyId,
    pub seq: u64,
    pub codec: u8,
    pub offset: u64,
    pub digest: BlobDigest,
}

/// The recipients a new pack key is wrapped to: each one being added or
/// active, by number. At most 16 rows, read whole.
pub(super) const WRAP_RECIPIENTS: &str = "SELECT recipient_id, public_key FROM Recipients
    WHERE suite = 0 AND state IN ('adding', 'active') ORDER BY recipient_id";
/// The first active recipient a reused key has no wrap for.
pub(super) const UNWRAPPED_RECIPIENT: &str = "SELECT r.recipient_id FROM Recipients AS r
    WHERE r.suite = 0 AND r.state = 'active' AND NOT EXISTS (
        SELECT 1 FROM KeyWraps AS w WHERE w.key_id = ?1 AND w.recipient_id = r.recipient_id
    ) ORDER BY r.recipient_id LIMIT 1";

/// A new pack key wrapped to one recipient.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RecipientWrap {
    /// The recipient the key is wrapped to.
    pub recipient: PublicKey,
    /// The wrap.
    pub wrap: PackKeyWrap,
}

/// An immutable map of a pack and the wraps of its new keys.
pub struct PackProposal {
    pub hash: PackHash,
    pub len: u64,
    pub entries: Vec<PackEntry>,
    pub wraps: Vec<RecipientWrap>,
}

/// A pack write as reconciliation found it on record.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WriteIntent {
    pub hash: PackHash,
    pub len: u64,
    pub dest_id: i64,
    pub attempt: i64,
    pub conflict: bool,
}

/// A counted pack copy, with the immutable name and length it was stored under.
pub(crate) struct PackToCheck {
    pub id: i64,
    pub hash: PackHash,
    pub len: u64,
    pub recorded_gen: Option<i64>,
}

type PackWork = (u64, u64);

/// An encoding's location in one pack, with the copies on record for it.
pub(crate) struct EncodingSource {
    pub cursor: (i64, i64),
    pub key_id: i64,
    pub seq: u64,
    pub pack: PackHash,
    pub pack_len: u64,
    pub offset: u64,
    pub digest: BlobDigest,
    pub holders: Vec<i64>,
}

impl SqliteCatalog {
    fn counted_pack_work(conn: &Connection, dest: i64, last: i64) -> Result<PackWork> {
        let (items, bytes) = conn.query_row(
            "SELECT count(*), coalesce(sum(p.len), 0)
             FROM PackCopies AS pc INDEXED BY idx_packcopies_destination
             CROSS JOIN Packs AS p USING (pack_id)
             WHERE pc.dest_id = ?1 AND pc.pack_id <= ?2
               AND pc.state IN ('uploaded', 'verified')",
            params![dest, last],
            |row| Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?)),
        )?;
        Ok((u64::try_from(items)?, u64::try_from(bytes)?))
    }

    pub(crate) fn last_counted_pack(&self, dest: i64) -> Result<i64> {
        let conn = self.pool.get()?;
        Ok(conn
            .prepare_cached(
                "SELECT coalesce(max(pack_id), 0) FROM PackCopies
             WHERE dest_id = ?1 AND state IN ('uploaded', 'verified')",
            )?
            .query_row([dest], |row| row.get(0))?)
    }

    pub(crate) fn packs_page(
        &self,
        dest_id: i64,
        first: i64,
        limit: usize,
    ) -> Result<Vec<PackToCheck>> {
        self.packs_page_with_total(dest_id, first, limit, None)
            .map(|(page, _)| page)
    }

    pub(crate) fn packs_page_with_total(
        &self,
        dest_id: i64,
        first: i64,
        limit: usize,
        total_through: Option<i64>,
    ) -> Result<(Vec<PackToCheck>, Option<PackWork>)> {
        let conn = self.pool.get()?;
        // For the display only: a copy recorded between the two reads is worth
        // no transaction here.
        let total =
            total_through.and_then(|last| Self::counted_pack_work(&conn, dest_id, last).ok());
        let mut stmt = conn.prepare_cached(
            "SELECT pc.pack_id, p.hash, p.len, pc.recorded_gen
             FROM PackCopies AS pc CROSS JOIN Packs AS p USING (pack_id)
             WHERE pc.dest_id = ?1 AND pc.pack_id >= ?2
               AND pc.state IN ('uploaded', 'verified')
             ORDER BY pc.pack_id LIMIT ?3",
        )?;
        let mut rows = stmt.query(params![dest_id, first, i64::try_from(limit)?])?;
        let mut page = Vec::new();
        while let Some(row) = rows.next()? {
            page.push(PackToCheck {
                id: row.get(0)?,
                hash: PackHash::from_bytes(digest_of(row.get(1)?)?),
                len: u64::try_from(row.get::<_, i64>(2)?)?,
                recorded_gen: Some(row.get(3)?),
            });
        }
        Ok((page, total))
    }

    pub(crate) fn copy_still_counted(&self, pack: &PackToCheck, dest: i64) -> Result<bool> {
        let Some(generation) = pack.recorded_gen else {
            return Ok(false);
        };
        let conn = self.pool.get()?;
        Ok(conn.query_row(
            "SELECT EXISTS (SELECT 1 FROM PackCopies WHERE pack_id = ?1 AND dest_id = ?2
             AND recorded_gen = ?3 AND state IN ('uploaded', 'verified'))",
            params![pack.id, dest, generation],
            |row| row.get(0),
        )?)
    }

    /// Page locations in present packs before joining their holders. A pack
    /// without a recorded copy may still be found at a destination.
    pub(crate) fn encoding_sources(
        &self,
        chunk: ChunkHash,
        after: (i64, i64),
    ) -> Result<Vec<EncodingSource>> {
        let conn = self.pool.get()?;
        let mut stmt = conn.prepare_cached(
            "WITH locations AS MATERIALIZED (
                 SELECT e.enc_id, pe.pack_id, e.key_id, e.seq, p.hash, p.len,
                        pe.offset, e.enc_len, e.enc_hash
                 FROM Chunks AS c
                 CROSS JOIN Encodings AS e USING (chunk_id)
                 CROSS JOIN PackEntries AS pe USING (enc_id)
                 CROSS JOIN Packs AS p USING (pack_id)
                 WHERE c.hash = ?1 AND (e.enc_id, pe.pack_id) > (?2, ?3)
                 ORDER BY e.enc_id, pe.pack_id LIMIT 16
             )
             SELECT l.enc_id, l.pack_id, l.key_id, l.seq, l.hash, l.len,
                    l.offset, l.enc_len, l.enc_hash, pc.dest_id
             FROM locations AS l
             LEFT JOIN PackCopies AS pc ON pc.pack_id = l.pack_id
                 AND pc.state IN ('uploaded', 'verified')
             ORDER BY l.enc_id, l.pack_id, pc.dest_id",
        )?;
        let mut rows = stmt.query(params![chunk.as_bytes().as_slice(), after.0, after.1])?;
        let mut sources: Vec<EncodingSource> = Vec::new();
        while let Some(row) = rows.next()? {
            let cursor = (row.get(0)?, row.get(1)?);
            let holder: Option<i64> = row.get(9)?;
            if let Some(source) = sources.last_mut().filter(|s| s.cursor == cursor) {
                source.holders.extend(holder);
                continue;
            }
            sources.push(EncodingSource {
                cursor,
                key_id: row.get(2)?,
                seq: u64::try_from(row.get::<_, i64>(3)?)?,
                pack: PackHash::from_bytes(row.get(4)?),
                pack_len: u64::from(row.get::<_, u32>(5)?),
                offset: u64::try_from(row.get::<_, i64>(6)?)?,
                digest: BlobDigest {
                    len: u64::try_from(row.get::<_, i64>(7)?)?,
                    hash: row.get(8)?,
                },
                holders: holder.into_iter().collect(),
            });
        }
        Ok(sources)
    }

    /// The public keys a new pack key is wrapped to: every recipient that is
    /// being added or is active, by number.
    ///
    /// # Errors
    /// Returns an error if the catalog cannot be read.
    pub(crate) fn wrap_recipients(&self) -> Result<Vec<PublicKey>> {
        Ok(wrapping_in(&*self.pool.get()?)?
            .into_iter()
            .map(|(_, key)| key)
            .collect())
    }

    pub(crate) fn pack_key_wrap(&self, key_id: i64, recipient: &PublicKey) -> Result<PackKeyWrap> {
        let conn = self.pool.get()?;
        conn.prepare_cached(
            "SELECT k.ident, w.ephemeral_public_key, w.wrapped
             FROM Keys AS k JOIN KeyWraps AS w USING (key_id)
             JOIN Recipients AS r USING (recipient_id)
             WHERE k.key_id = ?1 AND k.kind = 'pack' AND k.retired = 0 AND r.public_key = ?2",
        )?
        .query_one(params![key_id, recipient.as_bytes().as_slice()], |row| {
            Ok(PackKeyWrap {
                key_id: row.get(0)?,
                ephemeral_public_key: row.get(1)?,
                wrapped: row.get(2)?,
            })
        })
        .context("Cannot read the pack key wrap for the recipient")
    }

    /// Record a pack map, its keys and its initial write attempts together.
    ///
    /// # Errors
    /// Returns an error for an invalid map, an unavailable
    /// key or recipient, an unwritable destination, or a catalog write
    /// failure. The whole proposal is rolled back on error.
    pub fn propose_pack(&self, proposal: &PackProposal, dests: &[i64]) -> Result<Vec<WriteIntent>> {
        self.propose_pack_using(proposal, dests, false)
    }

    /// A repack can name only encodings and wraps already on record.
    pub(crate) fn propose_repack(&self, proposal: &PackProposal, dest: i64) -> Result<()> {
        ensure!(proposal.wraps.is_empty(), "A repack cannot bring key wraps");
        self.propose_pack_using(proposal, &[dest], true)?;
        Ok(())
    }

    fn propose_pack_using(
        &self,
        proposal: &PackProposal,
        dests: &[i64],
        reuse_only: bool,
    ) -> Result<Vec<WriteIntent>> {
        ensure!(!dests.is_empty(), "A pack proposal needs a destination");
        let wraps = validate_map(proposal)?;
        let mut conn = self.pool.get()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        super::check::pack_and_content_counters(&tx)?;
        let recipients = wrapping_in(&tx)?;
        let pack_id = record_pack(&tx, proposal.hash, proposal.len, proposal.len)?;
        let mut keys = HashMap::new();
        {
            let mut insert = tx.prepare_cached(
                "INSERT INTO PackEntries (pack_id, offset, enc_id) VALUES (?1, ?2, ?3)",
            )?;
            for entry in &proposal.entries {
                let key_id = match keys.entry(entry.key) {
                    std::collections::hash_map::Entry::Occupied(key) => *key.get(),
                    std::collections::hash_map::Entry::Vacant(key) => *key.insert(record_key(
                        &tx,
                        &recipients,
                        &entry.key,
                        wraps.get(&entry.key).map(Vec::as_slice),
                    )?),
                };
                let enc_id = record_encoding(&tx, key_id, entry, reuse_only)?;
                insert.execute(params![pack_id, i64::try_from(entry.offset)?, enc_id])?;
            }
        }
        let intents = record_intents(&tx, pack_id, proposal.hash, proposal.len, dests)?;
        tx.commit()?;
        Ok(intents)
    }

    /// Record a write of an existing pack, or return its pending attempt.
    ///
    /// # Errors
    /// Returns an error for an unknown pack, a copy or
    /// conflict already on record there, an unwritable destination, or a
    /// catalog write failure.
    pub fn intend_pack_write(&self, hash: PackHash, dest_id: i64) -> Result<i64> {
        let mut conn = self.pool.get()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        holds_records(&tx, dest_id)?;
        let (pack_id, _) = pack_at(&tx, hash)?;
        let counted: bool = tx.query_row(
            "SELECT EXISTS (SELECT 1 FROM PackCopies WHERE pack_id = ?1 AND dest_id = ?2
             AND state IN ('uploaded', 'verified'))",
            params![pack_id, dest_id],
            |row| row.get(0),
        )?;
        if counted {
            return Err(Refused(format!(
                "Cannot write pack {hash}: a copy is on record there"
            ))
            .into());
        }
        let reserved: bool = tx.query_row(
            "SELECT EXISTS (SELECT 1 FROM PackCopies WHERE pack_id = ?1 AND dest_id = ?2
             AND state IN ('retiring', 'deleted'))",
            params![pack_id, dest_id],
            |row| row.get(0),
        )?;
        if reserved {
            return Err(Refused(format!(
                "Cannot write pack {hash}: its old name is reserved there"
            ))
            .into());
        }
        let attempt = match intent_at(&tx, pack_id, dest_id)? {
            Some((attempt, false)) => attempt,
            Some((_, true)) => {
                return Err(Refused(format!(
                    "Cannot write pack {hash}: another object is at its name there, and is left as it is"
                ))
                .into());
            }
            None => insert_intent(&tx, pack_id, dest_id)?,
        };
        tx.commit()?;
        Ok(attempt)
    }

    pub(crate) fn pack_conflicted(&self, hash: PackHash, dest: i64) -> Result<bool> {
        let conn = self.pool.get()?;
        Ok(conn
            .prepare_cached(
                "SELECT EXISTS (SELECT 1 FROM Packs AS p JOIN WriteIntents AS w USING (pack_id)
             WHERE p.hash = ?1 AND w.dest_id = ?2 AND w.state = 'conflict')",
            )?
            .query_row(params![hash.as_bytes().as_slice(), dest], |row| row.get(0))?)
    }

    /// Count a durable copy and consume the write attempt that put it there.
    ///
    /// # Errors
    /// Returns an error for an absent, stale or conflicted
    /// attempt, or a failure to record the copy and its publication debt.
    pub fn record_pack_copy(&self, hash: PackHash, dest_id: i64, attempt: i64) -> Result<()> {
        let mut conn = self.pool.get()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        holds_records(&tx, dest_id)?;
        let (pack_id, _) = pack_at(&tx, hash)?;
        ensure!(
            intent_at(&tx, pack_id, dest_id)? == Some((attempt, false)),
            "Cannot record a copy of pack {hash}: that write was not intended there"
        );
        let inserted = tx.execute(
            "INSERT INTO PackCopies (pack_id, dest_id, state, recorded_gen, uploaded_at)
             SELECT ?1, ?2, 'uploaded', catalog_gen + 1, unixepoch() FROM Generations",
            params![pack_id, dest_id],
        )?;
        ensure!(inserted == 1, "Cannot record the generation of pack {hash}");
        super::contents::clear_confirmed_loss(&tx, pack_id)?;
        delete_intent(&tx, pack_id, dest_id)?;
        tx.prepare_cached("UPDATE Packs SET orphaned = 0 WHERE pack_id = ?1 AND orphaned = 1")?
            .execute([pack_id])?;
        tx.prepare_cached(
            "UPDATE DestinationAttempts SET pack_hold_dirty = 1 WHERE dest_id = ?1 AND pack_hold_dirty = 0",
        )?
        .execute([dest_id])?;
        note_copies_changed(&tx)?;
        tx.commit()?;
        Ok(())
    }

    /// Take a confirmed lost pack copy off record, with its holdings and seals.
    /// Keep its map until repair has checked for unrecorded copies.
    /// A copy already off record has no effect.
    ///
    /// # Errors
    /// Returns an error if the loss and its publication
    /// debt cannot be recorded.
    pub fn record_pack_lost(&self, hash: PackHash, dest_id: i64) -> Result<()> {
        let mut conn = self.pool.get()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let pack_id = tx
            .prepare_cached("SELECT pack_id FROM Packs WHERE hash = ?1")?
            .query_row([hash.as_bytes().as_slice()], |row| row.get::<_, i64>(0))
            .optional()?;
        if let Some(pack_id) = pack_id
            && tx.execute(
                "DELETE FROM PackCopies WHERE pack_id = ?1 AND dest_id = ?2
                   AND state IN ('uploaded', 'verified')",
                params![pack_id, dest_id],
            )? != 0
        {
            tx.prepare_cached("DELETE FROM PackReads WHERE pack_id = ?1 AND dest_id = ?2")?
                .execute(params![pack_id, dest_id])?;
            lose_pack_holding(&tx, pack_id, dest_id)?;
            retain_lost_map(&tx, pack_id)?;
            tx.execute("UPDATE Generations SET losses = losses + 1", [])?;
            note_copies_changed(&tx)?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Reclaim a pack after repair has checked every destination for its bytes.
    pub(crate) fn reclaim_orphan_pack(&self, pack_id: i64) -> Result<()> {
        let mut conn = self.pool.get()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        reclaim_pack(&tx, pack_id, false, true)?;
        tx.commit()?;
        Ok(())
    }

    /// List pending attempts and conflicts at the selected destinations.
    ///
    /// # Errors
    /// Returns an error if the catalog cannot be read.
    pub fn write_intents(&self, at: &[i64]) -> Result<Vec<WriteIntent>> {
        let conn = self.pool.get()?;
        let mut stmt = conn.prepare_cached(
            "SELECT Packs.hash, Packs.len, WriteIntents.attempt, WriteIntents.state = 'conflict'
             FROM WriteIntents JOIN Packs USING (pack_id)
             WHERE WriteIntents.dest_id = ?1 ORDER BY Packs.hash",
        )?;
        let mut intents = Vec::new();
        for &dest_id in at {
            let mut rows = stmt.query([dest_id])?;
            while let Some(row) = rows.next()? {
                intents.push(WriteIntent {
                    hash: PackHash::from_bytes(digest_of(row.get(0)?)?),
                    len: u64::try_from(row.get::<_, i64>(1)?)?,
                    dest_id,
                    attempt: row.get(2)?,
                    conflict: row.get(3)?,
                });
            }
        }
        Ok(intents)
    }

    pub(crate) fn intended_packs_page(
        &self,
        dest_id: i64,
        after: i64,
    ) -> Result<Vec<(i64, WriteIntent)>> {
        let conn = self.pool.get()?;
        let mut stmt = conn.prepare_cached(
            "SELECT w.pack_id, p.hash, p.len, w.attempt
             FROM WriteIntents AS w CROSS JOIN Packs AS p USING (pack_id)
             WHERE w.dest_id = ?1 AND w.pack_id > ?2 AND w.state = 'intended'
             ORDER BY w.pack_id LIMIT 128",
        )?;
        let rows = stmt.query_map(params![dest_id, after], |row| {
            Ok((
                row.get(0)?,
                WriteIntent {
                    hash: PackHash::from_bytes(row.get(1)?),
                    len: u64::from(row.get::<_, u32>(2)?),
                    dest_id,
                    attempt: row.get(3)?,
                    conflict: false,
                },
            ))
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Make a conflicted write pending again after finding the whole pack.
    ///
    /// # Errors
    /// Returns an error if the attempt has changed or the update fails.
    pub(crate) fn reopen_pack_intent(&self, intent: &WriteIntent) -> Result<()> {
        ensure!(
            intent.conflict,
            "The write of pack {} was not a conflict",
            intent.hash
        );
        let conn = self.pool.get()?;
        let updated = conn
            .prepare_cached(
                "UPDATE WriteIntents SET state = 'intended'
             WHERE pack_id = (SELECT pack_id FROM Packs WHERE hash = ?1 AND len = ?2)
               AND dest_id = ?3 AND attempt = ?4 AND state = 'conflict'",
            )?
            .execute(params![
                intent.hash.as_bytes().as_slice(),
                i64::try_from(intent.len)?,
                intent.dest_id,
                intent.attempt,
            ])?;
        ensure!(
            updated == 1,
            "The conflict for pack {} is not on record as it was found",
            intent.hash
        );
        Ok(())
    }

    /// Give up an absent write, or keep a foreign object on record as a conflict.
    ///
    /// # Errors
    /// Returns an error if the attempt has changed or the update fails.
    pub fn resolve_pack_intent(&self, intent: &WriteIntent, found: IntentFound) -> Result<()> {
        self.resolve_pack_attempt(intent, found, false)
    }

    pub(crate) fn resolve_pack_attempt(
        &self,
        intent: &WriteIntent,
        found: IntentFound,
        retain_map: bool,
    ) -> Result<()> {
        let mut conn = self.pool.get()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let (pack_id, len) = pack_at(&tx, intent.hash)?;
        ensure!(
            len == intent.len
                && intent_at(&tx, pack_id, intent.dest_id)?
                    == Some((intent.attempt, intent.conflict)),
            "The write of pack {} is not on record as it was found",
            intent.hash
        );
        match found {
            IntentFound::Absent => {
                delete_intent(&tx, pack_id, intent.dest_id)?;
                if retain_map {
                    retain_lost_map(&tx, pack_id)?;
                } else {
                    drop_orphan_pack(&tx, pack_id)?;
                }
            }
            IntentFound::Foreign => {
                tx.execute(
                    "UPDATE WriteIntents SET state = 'conflict' WHERE pack_id = ?1 AND dest_id = ?2",
                    params![pack_id, intent.dest_id],
                )?;
            }
        }
        tx.commit()?;
        Ok(())
    }
}

pub(super) fn record_pack(
    tx: &Transaction<'_>,
    hash: PackHash,
    len: u64,
    body_len: u64,
) -> Result<i64> {
    Ok(tx.query_row(
        "INSERT INTO Packs (hash, len, body_len) VALUES (?1, ?2, ?3) RETURNING pack_id",
        params![
            hash.as_bytes().as_slice(),
            i64::try_from(len)?,
            i64::try_from(body_len)?
        ],
        |row| row.get(0),
    )?)
}

pub(super) fn record_intents(
    tx: &Transaction<'_>,
    pack_id: i64,
    hash: PackHash,
    len: u64,
    dests: &[i64],
) -> Result<Vec<WriteIntent>> {
    ensure!(!dests.is_empty(), "A pack proposal needs a destination");
    dests
        .iter()
        .map(|&dest_id| {
            holds_records(tx, dest_id)?;
            let attempt = insert_intent(tx, pack_id, dest_id)?;
            Ok(WriteIntent {
                hash,
                len,
                dest_id,
                attempt,
                conflict: false,
            })
        })
        .collect()
}

fn validate_map(proposal: &PackProposal) -> Result<HashMap<KeyId, Vec<&RecipientWrap>>> {
    ensure!(!proposal.entries.is_empty(), "A pack needs an encoding");
    ensure!(
        proposal.entries.len() <= PACK_MAX_ENCODINGS,
        "A pack has too many encodings"
    );
    let mut offset = 16_u64;
    let mut used_keys = HashSet::new();
    for entry in &proposal.entries {
        let size = usize::try_from(entry.size)?;
        ensure!(
            (1..=MAX_CHUNK_LEN).contains(&size),
            "Invalid chunk size at offset {} in pack {}",
            entry.offset,
            proposal.hash
        );
        let len = usize::try_from(entry.digest.len)?;
        ensure!(
            entry.offset == offset && valid_encoding_length(entry.codec, size, len),
            "Invalid encoding extent at offset {} in pack {}",
            entry.offset,
            proposal.hash
        );
        offset = offset
            .checked_add(entry.digest.len)
            .ok_or_else(|| anyhow!("Pack extent overflows"))?;
        used_keys.insert(entry.key);
    }
    ensure!(offset == proposal.len, "Pack extents do not cover the pack");
    let mut wraps: HashMap<KeyId, Vec<&RecipientWrap>> = HashMap::new();
    for wrap in &proposal.wraps {
        ensure!(
            used_keys.contains(&wrap.wrap.key_id),
            "Pack has a wrap for an unused key"
        );
        let of_key = wraps.entry(wrap.wrap.key_id).or_default();
        ensure!(
            of_key
                .iter()
                .all(|other| other.recipient.as_bytes() != wrap.recipient.as_bytes()),
            "Pack has two wraps of one key for one recipient"
        );
        of_key.push(wrap);
    }
    Ok(wraps)
}

/// The recipients new keys are wrapped to, with their numbers.
fn wrapping_in(conn: &Connection) -> Result<Vec<(i64, PublicKey)>> {
    conn.prepare_cached(WRAP_RECIPIENTS)?
        .query_map([], |row| {
            Ok((row.get::<_, i64>(0)?, row.get::<_, Vec<u8>>(1)?))
        })?
        .map(|row| {
            let (id, key) = row?;
            let key: [u8; 32] = key
                .try_into()
                .map_err(|_| anyhow!("A recipient's public key is damaged"))?;
            Ok((id, PublicKey::from(key)))
        })
        .collect()
}

/// A reused key keeps its wraps, and has one for every active recipient. A
/// new key brings one for each recipient being added or active
/// (`recipients`), and none for another.
fn record_key(
    conn: &Connection,
    recipients: &[(i64, PublicKey)],
    key: &KeyId,
    wraps: Option<&[&RecipientWrap]>,
) -> Result<i64> {
    if let Some(wraps) = wraps {
        ensure!(
            wraps.iter().all(|wrap| recipients
                .iter()
                .any(|(_, recipient)| recipient.as_bytes() == wrap.recipient.as_bytes())),
            "Pack key has a wrap for a recipient that is neither being added nor active"
        );
        conn.prepare_cached(
            "INSERT INTO Keys (ident, kind)
             SELECT ?1, 'pack' WHERE NOT EXISTS (SELECT 1 FROM Keys WHERE ident = ?1 AND session_id IS NULL)",
        )?
        .execute([key.as_slice()])?;
    }
    let (id, retired): (i64, bool) = conn
        .prepare_cached("SELECT key_id, retired FROM Keys WHERE ident = ?1 AND session_id IS NULL AND kind = 'pack'")?
        .query_row([key.as_slice()], |row| Ok((row.get(0)?, row.get(1)?)))?;
    ensure!(!retired, "Pack key is retired");
    let Some(wraps) = wraps else {
        let unwrapped: Option<i64> = conn
            .prepare_cached(UNWRAPPED_RECIPIENT)?
            .query_row([id], |row| row.get(0))
            .optional()?;
        return match unwrapped {
            Some(recipient) => Err(anyhow!("Pack key has no wrap for recipient {recipient}")),
            None => Ok(id),
        };
    };
    for (recipient_id, recipient) in recipients {
        let wrap = wraps
            .iter()
            .find(|wrap| wrap.recipient.as_bytes() == recipient.as_bytes())
            .map(|wrap| &wrap.wrap)
            .with_context(|| format!("Pack key has no wrap for recipient {recipient_id}"))?;
        record_wrap(conn, id, *recipient_id, wrap)?;
    }
    Ok(id)
}

/// Record `wrap` of key `id` for a recipient, or find it on record already.
fn record_wrap(conn: &Connection, id: i64, recipient: i64, wrap: &PackKeyWrap) -> Result<()> {
    conn.prepare_cached(
        "INSERT INTO KeyWraps (key_id, recipient_id, ephemeral_public_key, wrapped)
         VALUES (?1, ?2, ?3, ?4) ON CONFLICT (key_id, recipient_id) DO NOTHING",
    )?
    .execute(params![
        id,
        recipient,
        wrap.ephemeral_public_key.as_slice(),
        wrap.wrapped
    ])?;
    let (ephemeral, wrapped): (Vec<u8>, Vec<u8>) = conn
        .prepare_cached(
            "SELECT ephemeral_public_key, wrapped FROM KeyWraps
             WHERE key_id = ?1 AND recipient_id = ?2",
        )?
        .query_row(params![id, recipient], |row| Ok((row.get(0)?, row.get(1)?)))?;
    ensure!(
        ephemeral == wrap.ephemeral_public_key && wrapped == wrap.wrapped,
        "Pack key wrap differs from the one on record"
    );
    Ok(())
}

/// A repack can reuse an encoding only with the same chunk and sealed bytes.
pub(super) fn record_encoding(
    conn: &Connection,
    key_id: i64,
    entry: &PackEntry,
    reuse_only: bool,
) -> Result<i64> {
    let seq = i64::try_from(entry.seq)?;
    let len = i64::try_from(entry.digest.len)?;
    let exists: bool = conn
        .prepare_cached("SELECT EXISTS (SELECT 1 FROM Encodings WHERE key_id = ?1 AND seq = ?2)")?
        .query_one(params![key_id, seq], |row| row.get(0))?;
    if !reuse_only && !exists {
        let chunk_id = record_chunk(conn, entry.chunk, entry.size)?;
        return Ok(conn
            .prepare_cached(
                "INSERT INTO Encodings (key_id, seq, chunk_id, codec, enc_len, enc_hash)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6) RETURNING enc_id",
            )?
            .query_one(
                params![
                    key_id,
                    seq,
                    chunk_id,
                    entry.codec,
                    len,
                    entry.digest.hash.as_slice()
                ],
                |row| row.get(0),
            )?);
    }
    conn.prepare_cached(
        "SELECT enc_id FROM Encodings AS e JOIN Chunks AS c USING (chunk_id)
         WHERE e.key_id = ?1 AND e.seq = ?2 AND c.hash = ?3 AND c.size = ?4
           AND e.codec = ?5 AND e.enc_len = ?6 AND e.enc_hash = ?7",
    )?
    .query_row(
        params![
            key_id,
            seq,
            entry.chunk.as_bytes().as_slice(),
            i64::try_from(entry.size)?,
            entry.codec,
            len,
            entry.digest.hash.as_slice()
        ],
        |row| row.get(0),
    )
    .optional()?
    .ok_or_else(|| {
        anyhow!("Pack encoding differs from the one on record for this key and sequence")
    })
}

fn pack_at(conn: &Connection, hash: PackHash) -> Result<(i64, u64)> {
    let (pack_id, len): (i64, i64) = conn
        .prepare_cached("SELECT pack_id, len FROM Packs WHERE hash = ?1")?
        .query_row([hash.as_bytes().as_slice()], |row| {
            Ok((row.get(0)?, row.get(1)?))
        })
        .optional()?
        .ok_or_else(|| Refused(format!("No pack {hash} is on record")))?;
    Ok((pack_id, u64::try_from(len)?))
}

fn intent_at(conn: &Connection, pack_id: i64, dest_id: i64) -> Result<Option<(i64, bool)>> {
    Ok(conn.prepare_cached(
        "SELECT attempt, state = 'conflict' FROM WriteIntents WHERE pack_id = ?1 AND dest_id = ?2",
    )?.query_row(params![pack_id, dest_id], |row| Ok((row.get(0)?, row.get(1)?))).optional()?)
}

fn insert_intent(conn: &Connection, pack_id: i64, dest_id: i64) -> Result<i64> {
    let attempt = rand::random::<i64>() & i64::MAX;
    conn.prepare_cached(
        "INSERT INTO WriteIntents (pack_id, dest_id, state, attempt) VALUES (?1, ?2, 'intended', ?3)",
    )?.execute(params![pack_id, dest_id, attempt])?;
    Ok(attempt)
}

fn delete_intent(conn: &Connection, pack_id: i64, dest_id: i64) -> Result<()> {
    conn.prepare_cached("DELETE FROM WriteIntents WHERE pack_id = ?1 AND dest_id = ?2")?
        .execute(params![pack_id, dest_id])?;
    Ok(())
}

pub(super) fn retain_lost_map(conn: &Connection, pack_id: i64) -> Result<()> {
    conn.prepare_cached(
        "UPDATE Packs SET orphaned = 1 WHERE pack_id = ?1 AND orphaned = 0
         AND NOT EXISTS (SELECT 1 FROM PackCopies WHERE pack_id = ?1 AND state != 'deleted')",
    )?
    .execute([pack_id])?;
    Ok(())
}

/// Copies, intents, and the need to check for surviving copies keep the map.
/// A copy deleted on purpose does not, and its row goes with the map.
pub(super) fn drop_orphan_pack(tx: &Transaction<'_>, pack_id: i64) -> Result<()> {
    reclaim_pack(tx, pack_id, false, false)
}

pub(super) fn drop_settled_pack(tx: &Transaction<'_>, pack_id: i64) -> Result<()> {
    reclaim_pack(tx, pack_id, true, false)
}

pub(super) const DELETE_UNUSED_CHUNK: &str = "DELETE FROM Chunks WHERE chunk_id = ?1
    AND NOT EXISTS (SELECT 1 FROM ContentChunks WHERE chunk_id = ?1)
    AND NOT EXISTS (SELECT 1 FROM Contents WHERE form = 1 AND chunk_id = ?1)
    AND NOT EXISTS (SELECT 1 FROM Encodings WHERE chunk_id = ?1)";

fn reclaim_pack(
    tx: &Transaction<'_>,
    pack_id: i64,
    settled: bool,
    checked_orphan: bool,
) -> Result<()> {
    let needed: bool = tx
        .prepare_cached(
            "SELECT NOT EXISTS (SELECT 1 FROM Packs WHERE pack_id = ?1 AND orphaned = ?2)
             OR EXISTS (SELECT 1 FROM PackCopies WHERE pack_id = ?1 AND state != 'deleted')
             OR EXISTS (SELECT 1 FROM WriteIntents WHERE pack_id = ?1)",
        )?
        .query_row(params![pack_id, checked_orphan], |row| row.get(0))?;
    if needed {
        return Ok(());
    }
    // Keep the last map of a live chunk even when its bytes are unavailable.
    // Start at this pack so each check only visits its own encodings and references.
    let last_location: bool = tx
        .prepare_cached(concat!(
            "SELECT EXISTS (
                SELECT 1 FROM PackEntries AS pe CROSS JOIN Encodings AS e USING (enc_id)
                WHERE pe.pack_id = ?1
                AND (?2 OR NOT EXISTS (SELECT 1 FROM LostChunks WHERE chunk_id = e.chunk_id))
                AND NOT EXISTS (
                    SELECT 1 FROM Encodings AS alternate
                    CROSS JOIN PackEntries AS mapped USING (enc_id)
                    CROSS JOIN Packs AS p USING (pack_id)
                    WHERE alternate.chunk_id = e.chunk_id AND p.pack_id != ?1
                    AND (NOT ?2 OR p.orphaned = 1 OR EXISTS (
                        SELECT 1 FROM PackCopies AS pc WHERE pc.pack_id = p.pack_id
                        AND pc.state IN ('uploaded', 'verified')
                    ))
                ) AND ",
            super::contents::chunk_reached!("", "e.chunk_id", super::contents::live_entry!("")),
            ")"
        ))?
        .query_one(params![pack_id, checked_orphan], |row| row.get(0))?;
    if last_location {
        retain_lost_map(tx, pack_id)?;
        return Ok(());
    }
    super::check::pack_and_content_counters(tx)?;
    super::images::expiry::pack_removed(tx, pack_id)?;
    let encodings = tx
        .prepare_cached("DELETE FROM PackEntries WHERE pack_id = ?1 RETURNING enc_id")?
        .query_map([pack_id], |row| row.get::<_, i64>(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    tx.prepare_cached("DELETE FROM PackCopies WHERE pack_id = ?1 AND state = 'deleted'")?
        .execute([pack_id])?;
    tx.prepare_cached("DELETE FROM Packs WHERE pack_id = ?1")?
        .execute([pack_id])?;
    let mut delete_encoding = tx.prepare_cached(
        "DELETE FROM Encodings WHERE enc_id = ?1
         AND NOT EXISTS (SELECT 1 FROM PackEntries WHERE enc_id = ?1)
         RETURNING key_id, chunk_id",
    )?;
    let mut keys = HashSet::new();
    let mut delete_chunk = tx.prepare_cached(DELETE_UNUSED_CHUNK)?;
    for encoding in encodings {
        if let Some((key_id, chunk_id)) = delete_encoding
            .query_row([encoding], |row| {
                Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?))
            })
            .optional()?
        {
            keys.insert(key_id);
            if settled {
                delete_chunk.execute([chunk_id])?;
            }
        }
    }
    for key_id in keys {
        // Keep the identifier so the key's sequence can never start over.
        let retired = tx
            .prepare_cached(
                "UPDATE Keys SET retired = 1 WHERE key_id = ?1
                 AND NOT EXISTS (SELECT 1 FROM Encodings WHERE key_id = ?1)",
            )?
            .execute([key_id])?;
        if retired != 0 {
            tx.prepare_cached("DELETE FROM KeyWraps WHERE key_id = ?1")?
                .execute([key_id])?;
        }
    }
    Ok(())
}

/// Give up a destination's records. A pack whose last counted copy goes
/// keeps its map for a repair to look for it elsewhere; one only intended
/// there is reclaimed.
pub(super) fn delete_destination(tx: &Transaction<'_>, dest_id: i64) -> Result<()> {
    let mut next = tx.prepare_cached(
        "SELECT pack_id FROM PackCopies WHERE dest_id = ?1 AND pack_id > ?2
         UNION
         SELECT pack_id FROM WriteIntents WHERE dest_id = ?1 AND pack_id > ?2
         ORDER BY pack_id LIMIT 128",
    )?;
    let mut copy =
        tx.prepare_cached("DELETE FROM PackCopies WHERE dest_id = ?1 AND pack_id = ?2")?;
    let mut after = 0;
    loop {
        let page = next
            .query_map(params![dest_id, after], |row| row.get::<_, i64>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let Some(&last) = page.last() else {
            break;
        };
        for pack_id in page {
            // A copy given up with its destination may have been the last
            // one counted, while another destination still holds the pack
            // without a record: the map stays until a repair has looked.
            if copy.execute(params![dest_id, pack_id])? != 0 {
                retain_lost_map(tx, pack_id)?;
            }
            delete_intent(tx, pack_id, dest_id)?;
            drop_orphan_pack(tx, pack_id)?;
        }
        after = last;
    }
    super::delete_intents::archive_destination(tx, dest_id)?;
    tx.execute("DELETE FROM Destinations WHERE dest_id = ?1", [dest_id])?;
    Ok(())
}
