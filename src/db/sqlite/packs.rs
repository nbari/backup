//! Pack maps and the writes that keep them on record.

use super::{
    IntentFound, Refused, SqliteCatalog, contents::record_chunk, digest_of,
    holding::lose_pack_holding, holds_records, note_copies_changed,
};
use crate::{
    format1::{
        chunk::{MAX_CHUNK_LEN, valid_encoding_length},
        hpke::SessionWrap,
        pack::PackExtent,
        tree::{KeyIdent, SessionIdent},
    },
    storage::PackHash,
    utils::{chunk::ChunkHash, hash::BlobDigest},
};
use anyhow::{Context, Result, anyhow, ensure};
use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};
use std::collections::{HashMap, HashSet};

#[cfg(test)]
mod tests;

pub(super) const SCHEMA: &str = "
CREATE TABLE Recipients (
    recipient_id INTEGER PRIMARY KEY AUTOINCREMENT,
    public_key   BLOB NOT NULL UNIQUE CHECK (length(public_key) = 1216),
    state        TEXT NOT NULL DEFAULT 'active',
    slot         BLOB,
    suite        INTEGER NOT NULL CHECK (suite = 1),
    role         INTEGER NOT NULL,
    name         TEXT,
    added_at     INTEGER NOT NULL DEFAULT (unixepoch()),
    CHECK (
        (recipient_id = 0 AND role = 0 AND state = 'active' AND slot IS NULL)
        OR (recipient_id > 0 AND role IN (1,2) AND (
            (state = 'active' AND slot IS NOT NULL AND length(slot) = 1241)
            OR (state IN ('pending','removing') AND slot IS NULL)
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

CREATE TABLE Keys (                -- one per pack key, derived from its session key
    key_id INTEGER PRIMARY KEY AUTOINCREMENT CHECK (key_id > 0),
    ident  BLOB NOT NULL CHECK (length(ident) = 16),
    session_id INTEGER NOT NULL REFERENCES Sessions(session_id),
    UNIQUE (session_id, ident)
) STRICT;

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
    len  INTEGER NOT NULL CHECK (len BETWEEN body_len AND 38797312),
    body_len INTEGER NOT NULL CHECK (body_len BETWEEN 33 AND 37749776),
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

/// One encoding in the pack, in order of its absolute byte offset. `key` is
/// the key ident, unique within the encoding's session.
#[derive(Clone, Copy)]
pub struct PackEntry {
    pub chunk: ChunkHash,
    pub size: u64,
    pub key: [u8; 16],
    pub seq: u64,
    pub codec: u8,
    pub offset: u64,
    pub digest: BlobDigest,
}

/// An immutable map of a padded pack and the session keys it brings.
pub struct PackProposal {
    pub hash: PackHash,
    /// The padded object length.
    pub len: u64,
    /// The salt and the encodings, without padding.
    pub body_len: u64,
    pub entries: Vec<PackEntry>,
    /// The keys first used by this pack. A repack brings none.
    pub keys: Option<super::format1::NewKeys>,
}

/// What opens the encodings of one pack key for one recipient.
pub(crate) struct KeyOpening {
    pub session: SessionIdent,
    pub key: KeyIdent,
    pub wrap: SessionWrap,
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
    pub codec: u8,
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
                        pe.offset, e.enc_len, e.enc_hash, e.codec
                 FROM Chunks AS c
                 CROSS JOIN Encodings AS e USING (chunk_id)
                 CROSS JOIN PackEntries AS pe USING (enc_id)
                 CROSS JOIN Packs AS p USING (pack_id)
                 WHERE c.hash = ?1 AND (e.enc_id, pe.pack_id) > (?2, ?3)
                 ORDER BY e.enc_id, pe.pack_id LIMIT 16
             )
             SELECT l.enc_id, l.pack_id, l.key_id, l.seq, l.hash, l.len,
                    l.offset, l.enc_len, l.enc_hash, pc.dest_id, l.codec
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
                codec: row.get(10)?,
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

    /// The wrap of recipient row `recipient` for the session of pack key
    /// `key_id`, with the idents that derive the pack key from the session key.
    ///
    /// # Errors
    /// Returns an error if the key or the recipient's wrap is not on record.
    pub(crate) fn key_opening(&self, key_id: i64, recipient: i64) -> Result<KeyOpening> {
        let conn = self.pool.get()?;
        let (session, key, enc, wrapped): (Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>) = conn
            .prepare_cached(
                "SELECT s.ident, k.ident, w.enc, w.wrapped
                 FROM Keys AS k CROSS JOIN Sessions AS s USING (session_id)
                 CROSS JOIN SessionWraps AS w USING (session_id)
                 WHERE k.key_id = ?1 AND w.recipient_id = ?2",
            )?
            .query_row(params![key_id, recipient], |row| {
                Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
            })
            .optional()?
            .context("The recipient has no session wrap for this pack key")?;
        Ok(KeyOpening {
            session: SessionIdent::parse(&session)?,
            key: KeyIdent::parse(&key)?,
            wrap: SessionWrap::parse(&[enc, wrapped].concat())?,
        })
    }

    /// Record a pack map, the session keys it brings and its initial write
    /// attempts together. An encoding under a key the pack does not bring
    /// must already be on record.
    ///
    /// # Errors
    /// Returns an error for an invalid map, a refused key, an encoding not
    /// on record, an unwritable destination, or a catalog write failure.
    /// The whole proposal is rolled back on error.
    pub fn propose_pack(&self, proposal: &PackProposal, dests: &[i64]) -> Result<Vec<WriteIntent>> {
        self.propose_pack_using(proposal, dests, |tx| {
            super::format1::record_new_keys(tx, proposal.keys.as_ref())
        })
    }

    /// A repack copies encodings on record unchanged and brings no key.
    pub(crate) fn propose_repack(&self, proposal: &PackProposal, dest: i64) -> Result<()> {
        ensure!(proposal.keys.is_none(), "A repack cannot bring keys");
        self.propose_pack_using(proposal, &[dest], |_| Ok(HashMap::new()))?;
        Ok(())
    }

    /// Record a map with any chunk hashes, as a session would: one new
    /// session with placeholder wraps, and one new key per key ident.
    #[cfg(test)]
    pub(crate) fn propose_test_pack(
        &self,
        proposal: &PackProposal,
        dests: &[i64],
    ) -> Result<Vec<WriteIntent>> {
        ensure!(proposal.keys.is_none(), "A test pack makes its own keys");
        self.propose_pack_using(proposal, dests, |tx| test_keys(tx, &proposal.entries))
    }

    fn propose_pack_using(
        &self,
        proposal: &PackProposal,
        dests: &[i64],
        new_keys: impl FnOnce(&Transaction<'_>) -> Result<HashMap<[u8; 16], i64>>,
    ) -> Result<Vec<WriteIntent>> {
        ensure!(!dests.is_empty(), "A pack proposal needs a destination");
        validate_map(proposal)?;
        let mut conn = self.pool.get()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        super::check::pack_and_content_counters(&tx)?;
        let keys = new_keys(&tx)?;
        let pack_id = record_pack(&tx, proposal.hash, proposal.len, proposal.body_len)?;
        {
            let mut insert = tx.prepare_cached(
                "INSERT INTO PackEntries (pack_id, offset, enc_id) VALUES (?1, ?2, ?3)",
            )?;
            for entry in &proposal.entries {
                let enc_id = match keys.get(&entry.key) {
                    Some(&key_id) => record_encoding(&tx, key_id, entry)?,
                    None => recorded_encoding(&tx, entry)?,
                };
                insert.execute(params![pack_id, i64::try_from(entry.offset)?, enc_id])?;
            }
        }
        #[cfg(test)]
        super::format1::probe(super::format1::Boundary::Map)?;
        let intents = record_intents(&tx, pack_id, proposal.hash, proposal.len, dests)?;
        #[cfg(test)]
        super::format1::probe(super::format1::Boundary::Intents)?;
        tx.commit()?;
        #[cfg(test)]
        super::format1::probe(super::format1::Boundary::Committed)?;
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

    pub(crate) fn recovery_intent(
        &self,
        hash: PackHash,
        dest_id: i64,
    ) -> Result<Option<WriteIntent>> {
        Ok(self
            .pool
            .get()?
            .query_row(
                "SELECT p.len,w.attempt FROM Packs p JOIN WriteIntents w USING(pack_id)
            WHERE p.hash=?1 AND w.dest_id=?2 AND w.state='intended'",
                params![hash.as_bytes().as_slice(), dest_id],
                |row| {
                    Ok(WriteIntent {
                        hash,
                        dest_id,
                        len: u64::from(row.get::<_, u32>(0)?),
                        attempt: row.get(1)?,
                        conflict: false,
                    })
                },
            )
            .optional()?)
    }

    pub(crate) fn recovery_counted(&self, hash: PackHash, dest: i64) -> Result<bool> {
        Ok(self.pool.get()?.query_one(
            "SELECT EXISTS(SELECT 1 FROM Packs p JOIN PackCopies pc USING(pack_id)
            WHERE p.hash=?1 AND pc.dest_id=?2 AND pc.state IN ('uploaded','verified'))",
            params![hash.as_bytes().as_slice(), dest],
            |row| row.get(0),
        )?)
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
        tx.execute(
            "INSERT INTO PackCopies (pack_id, dest_id, state, recorded_gen, uploaded_at)
             VALUES (?1, ?2, 'uploaded', ?3, unixepoch())",
            params![pack_id, dest_id, super::next_generation(&tx)?],
        )?;
        delete_intent(&tx, pack_id, dest_id)?;
        copy_counted(&tx, pack_id, dest_id)?;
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
        if let Some(pack_id) = pack_id {
            Self::lose_copy(&tx, pack_id, dest_id)?;
        }
        tx.commit()?;
        Ok(())
    }

    pub(super) fn lose_copy(tx: &Transaction<'_>, pack_id: i64, dest_id: i64) -> Result<()> {
        if tx.execute(
            "DELETE FROM PackCopies WHERE pack_id = ?1 AND dest_id = ?2
                   AND state IN ('uploaded', 'verified')",
            params![pack_id, dest_id],
        )? != 0
        {
            tx.prepare_cached("DELETE FROM PackReads WHERE pack_id = ?1 AND dest_id = ?2")?
                .execute(params![pack_id, dest_id])?;
            lose_pack_holding(tx, pack_id, dest_id)?;
            // A damaged object can still be there. Settling another disk's
            // retirement later proves nothing about this one.
            remember_pack(tx, pack_id)?;
            tx.execute("UPDATE Generations SET losses = losses + 1", [])?;
            note_copies_changed(tx)?;
            raise_loss_barrier(tx, dest_id)?;
        }
        Ok(())
    }

    pub(crate) fn reclaim_orphan_pack(&self, pack_id: i64) -> Result<()> {
        self.reclaim_orphan_packs(&[pack_id])
    }

    /// Each name was checked at every configured destination under the lock.
    pub(crate) fn reclaim_orphan_packs(&self, packs: &[i64]) -> Result<()> {
        let mut conn = self.pool.get()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        for &pack_id in packs {
            reclaim_pack(&tx, pack_id, Reclaim::AbsentOrphan)?;
        }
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
                let had_copy: bool = tx
                    .prepare_cached("SELECT EXISTS (SELECT 1 FROM PackCopies WHERE pack_id = ?1)")?
                    .query_one([pack_id], |r| r.get(0))?;
                if !had_copy {
                    reclaim_pack(&tx, pack_id, Reclaim::AbsentProposal)?;
                } else if retain_map {
                    remember_if_unheld(&tx, pack_id)?;
                } else {
                    reclaim_pack(&tx, pack_id, Reclaim::AbsentWrite)?;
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

fn validate_map(proposal: &PackProposal) -> Result<()> {
    ensure!(!proposal.entries.is_empty(), "A pack needs an encoding");
    for entry in &proposal.entries {
        let size = usize::try_from(entry.size)?;
        ensure!(
            (1..=MAX_CHUNK_LEN).contains(&size),
            "Invalid chunk size at offset {} in pack {}",
            entry.offset,
            proposal.hash
        );
        ensure!(
            valid_encoding_length(entry.codec, size, usize::try_from(entry.digest.len)?),
            "Invalid encoding extent at offset {} in pack {}",
            entry.offset,
            proposal.hash
        );
    }
    PackExtent::new(proposal.body_len, proposal.len)
        .with_context(|| format!("Invalid lengths of pack {}", proposal.hash))?
        .check_encodings(
            proposal
                .entries
                .iter()
                .map(|entry| entry.offset..entry.offset.saturating_add(entry.digest.len)),
        )
        .with_context(|| format!("Pack extents do not cover pack {}", proposal.hash))?;
    Ok(())
}

/// A new encoding under a key the pack brings.
pub(super) fn record_encoding(conn: &Connection, key_id: i64, entry: &PackEntry) -> Result<i64> {
    let chunk_id = record_chunk(conn, entry.chunk, entry.size)?;
    Ok(conn
        .prepare_cached(
            "INSERT INTO Encodings (key_id, seq, chunk_id, codec, enc_len, enc_hash)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6) RETURNING enc_id",
        )?
        .query_one(
            params![
                key_id,
                i64::try_from(entry.seq)?,
                chunk_id,
                entry.codec,
                i64::try_from(entry.digest.len)?,
                entry.digest.hash.as_slice()
            ],
            |row| row.get(0),
        )?)
}

/// An encoding on record with the same chunk, key ident, sequence and
/// sealed bytes. Two such rows would hold the same bytes, so either serves.
fn recorded_encoding(conn: &Connection, entry: &PackEntry) -> Result<i64> {
    conn.prepare_cached(
        "SELECT e.enc_id FROM Chunks AS c CROSS JOIN Encodings AS e USING (chunk_id)
         CROSS JOIN Keys AS k USING (key_id)
         WHERE c.hash = ?1 AND c.size = ?2 AND k.ident = ?3 AND e.seq = ?4
           AND e.codec = ?5 AND e.enc_len = ?6 AND e.enc_hash = ?7
         LIMIT 1",
    )?
    .query_row(
        params![
            entry.chunk.as_bytes().as_slice(),
            i64::try_from(entry.size)?,
            entry.key.as_slice(),
            i64::try_from(entry.seq)?,
            entry.codec,
            i64::try_from(entry.digest.len)?,
            entry.digest.hash.as_slice()
        ],
        |row| row.get(0),
    )
    .optional()?
    .ok_or_else(|| anyhow!("Pack encoding at offset {} is not on record", entry.offset))
}

/// One new session of the current term and epoch, with placeholder wraps
/// for the active recipients.
#[cfg(test)]
fn test_session(conn: &Connection) -> Result<i64> {
    let ident: [u8; 16] = rand::random();
    conn.execute("INSERT INTO SessionIdents VALUES (?1)", [ident.as_slice()])?;
    let session: i64 = conn.query_row(
        "INSERT INTO Sessions (ident, created_at, term, epoch)
         SELECT ?1, 0, coalesce(max(term), 1), coalesce(max(epoch), 1) FROM Format1State
         RETURNING session_id",
        [ident.as_slice()],
        |row| row.get(0),
    )?;
    conn.execute(
        "INSERT INTO SessionWraps SELECT ?1, recipient_id, zeroblob(1120), zeroblob(48)
         FROM Recipients WHERE state = 'active'",
        [session],
    )?;
    Ok(session)
}

/// A test session with one key for each key ident of `entries`.
#[cfg(test)]
fn test_keys(tx: &Transaction<'_>, entries: &[PackEntry]) -> Result<HashMap<[u8; 16], i64>> {
    let session = test_session(tx)?;
    let mut keys = HashMap::new();
    for entry in entries {
        if let std::collections::hash_map::Entry::Vacant(key) = keys.entry(entry.key) {
            key.insert(tx.query_row(
                "INSERT INTO Keys (ident, session_id) VALUES (?1, ?2) RETURNING key_id",
                params![entry.key.as_slice(), session],
                |row| row.get(0),
            )?);
        }
    }
    Ok(keys)
}

/// Pack key number `key_id` with `ident`, in a test session of its own, for
/// tests that write pack maps directly.
#[cfg(test)]
pub(crate) fn insert_test_key(conn: &Connection, key_id: i64, ident: [u8; 16]) -> Result<()> {
    let session = test_session(conn)?;
    conn.execute(
        "INSERT INTO Keys (key_id, ident, session_id) VALUES (?1, ?2, ?3)",
        params![key_id, ident.as_slice(), session],
    )?;
    Ok(())
}

/// Install the first writer of a fixed founder, as `new` does, so that the
/// catalog has a term, an epoch and its founding recipient.
#[cfg(test)]
pub(crate) fn initialize_test_writer(catalog: &SqliteCatalog) -> Result<()> {
    use crate::format1::{
        text::SecretText,
        tree::{FounderRoot, Generation, Term, TermSalt},
        words::Words,
    };
    let path = catalog.db_path();
    let dir = path.parent().context("The catalog has no directory")?;
    let name = path
        .file_stem()
        .and_then(std::ffi::OsStr::to_str)
        .context("The catalog has no name")?;
    let lock = crate::engine::lock::CatalogLock::try_acquire(dir, name)?;
    let words = Words::parse(SecretText::new(["abandon"; 23].join(" ") + " art"))?;
    let writer = FounderRoot::from_words(words)?.issue_writer(
        Term::new(1)?,
        TermSalt::parse(&[1; 32])?,
        Generation::new(1)?,
    )?;
    catalog.initialize_format1(&lock, writer, 0)
}

/// The salt plus `encodings`, and the padded length of that body.
#[cfg(test)]
pub(crate) fn test_extent(encodings: u64) -> Result<(u64, u64)> {
    let body_len = 16 + encodings;
    Ok((body_len, crate::format1::padding::padme(body_len)?))
}

/// Count a copy that a probe under the writer lock read whole and verified
/// at `dest_id`: one on record stays, one being retired or deleted counts
/// again from the next generation, and an absent one is added. Both write
/// and rediscovery check unresolved deletes before the transaction commits.
pub(super) fn count_found_copy(tx: &Transaction<'_>, pack_id: i64, dest_id: i64) -> Result<()> {
    holds_records(tx, dest_id)?;
    ensure!(
        intent_at(tx, pack_id, dest_id)?.is_none_or(|(_, conflict)| !conflict),
        "Another object is at the name of pack {pack_id} there, and is left as it is"
    );
    delete_intent(tx, pack_id, dest_id)?;
    tx.prepare_cached(
        "INSERT INTO PackCopies (pack_id, dest_id, state, recorded_gen, verified_at)
         VALUES (?1, ?2, 'verified', ?3, unixepoch())
         ON CONFLICT (pack_id, dest_id) DO UPDATE SET
             recorded_gen = CASE WHEN state IN ('retiring', 'deleted')
                 THEN excluded.recorded_gen ELSE recorded_gen END,
             state = 'verified', retired_gen = NULL, verified_at = excluded.verified_at",
    )?
    .execute(params![pack_id, dest_id, super::next_generation(tx)?])?;
    copy_counted(tx, pack_id, dest_id)
}

/// A counted copy clears the accepted losses of its chunks, keeps its map
/// and owes the destination's holdings and a publication.
fn copy_counted(tx: &Transaction<'_>, pack_id: i64, dest_id: i64) -> Result<()> {
    let (hash, len) = tx.query_one(
        "SELECT hash,len FROM Packs WHERE pack_id=?",
        [pack_id],
        |r| Ok((PackHash::from_bytes(r.get(0)?), r.get::<_, u32>(1)?)),
    )?;
    SqliteCatalog::cancel_unsent_pack_deletes(tx, dest_id, hash, u64::from(len))?;
    super::contents::clear_confirmed_loss(tx, pack_id)?;
    tx.prepare_cached(
        "UPDATE Packs SET orphaned = 0 WHERE pack_id = ?1 AND orphaned = 1
        AND NOT EXISTS (SELECT 1 FROM Destinations d WHERE NOT EXISTS (
            SELECT 1 FROM PackCopies pc WHERE pc.pack_id = ?1 AND pc.dest_id = d.dest_id
            AND pc.state IN ('uploaded','verified')))",
    )?
    .execute([pack_id])?;
    tx.prepare_cached(
        "UPDATE DestinationAttempts SET pack_hold_dirty = 1 WHERE dest_id = ?1 AND pack_hold_dirty = 0",
    )?
    .execute([dest_id])?;
    note_copies_changed(tx)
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

fn remember_pack(conn: &Connection, pack_id: i64) -> Result<()> {
    conn.prepare_cached("UPDATE Packs SET orphaned = 1 WHERE pack_id = ?1 AND orphaned = 0")?
        .execute([pack_id])?;
    Ok(())
}

fn remember_if_unheld(conn: &Connection, pack_id: i64) -> Result<()> {
    conn.prepare_cached(
        "UPDATE Packs SET orphaned = 1 WHERE pack_id = ?1 AND orphaned = 0
         AND NOT EXISTS (SELECT 1 FROM PackCopies WHERE pack_id = ?1 AND state != 'deleted')",
    )?
    .execute([pack_id])?;
    Ok(())
}

#[derive(Clone, Copy)]
enum Reclaim {
    AbsentProposal,
    AbsentWrite,
    AbsentOrphan,
    Settled,
    DestinationRemoved,
}

pub(super) fn drop_settled_pack(tx: &Transaction<'_>, pack_id: i64) -> Result<()> {
    reclaim_pack(tx, pack_id, Reclaim::Settled)
}

pub(super) const DELETE_UNUSED_CHUNK: &str = "DELETE FROM Chunks WHERE chunk_id = ?1
    AND NOT EXISTS (SELECT 1 FROM ContentChunks WHERE chunk_id = ?1)
    AND NOT EXISTS (SELECT 1 FROM Contents WHERE form = 1 AND chunk_id = ?1)
    AND NOT EXISTS (SELECT 1 FROM Encodings WHERE chunk_id = ?1)";

fn reclaim_pack(tx: &Transaction<'_>, pack_id: i64, reason: Reclaim) -> Result<()> {
    let pinned: bool = tx
        .prepare_cached(
            "SELECT NOT EXISTS (SELECT 1 FROM Packs WHERE pack_id = ?1 AND orphaned = ?2)
             OR EXISTS (SELECT 1 FROM PackCopies WHERE pack_id = ?1 AND state != 'deleted')
             OR EXISTS (SELECT 1 FROM WriteIntents WHERE pack_id = ?1)",
        )?
        .query_one(
            params![pack_id, matches!(reason, Reclaim::AbsentOrphan)],
            |row| row.get(0),
        )?;
    // A removed destination may have taken the write. Remember that even
    // if another copy or attempt still pins the map today.
    let unchecked = matches!(reason, Reclaim::DestinationRemoved);
    if pinned && !unchecked {
        return Ok(());
    }
    // An absent proposal with no copy history was never a known place.
    // Even then, leave a location for every live chunk without an accepted loss.
    let proposal = matches!(reason, Reclaim::AbsentProposal);
    let keep_map: bool = tx
        .prepare_cached(concat!(
            "SELECT EXISTS (
                SELECT 1 FROM PackEntries AS pe CROSS JOIN Encodings AS e USING (enc_id)
                WHERE pe.pack_id = ?1
                AND (?2 OR CASE WHEN ?3 THEN
                    NOT EXISTS (SELECT 1 FROM LostChunks WHERE chunk_id = e.chunk_id)
                    AND NOT EXISTS (
                        SELECT 1 FROM Encodings AS alternate
                        CROSS JOIN PackEntries AS mapped USING (enc_id)
                        WHERE alternate.chunk_id = e.chunk_id AND mapped.pack_id != ?1
                    )
                ELSE NOT EXISTS (
                    SELECT 1 FROM Encodings AS alternate
                    CROSS JOIN PackEntries AS mapped USING (enc_id)
                    CROSS JOIN PackCopies AS pc USING (pack_id)
                    WHERE alternate.chunk_id = e.chunk_id
                      AND pc.state IN ('uploaded', 'verified')
                ) END) AND ",
            super::contents::chunk_reached!("", "e.chunk_id", super::contents::live_entry!("")),
            ")"
        ))?
        .query_one(params![pack_id, unchecked, proposal], |row| row.get(0))?;
    if keep_map {
        return remember_pack(tx, pack_id);
    }
    if pinned {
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
            if matches!(reason, Reclaim::Settled) {
                delete_chunk.execute([chunk_id])?;
            }
        }
    }
    for key_id in keys {
        drop_unused_key(tx, key_id)?;
    }
    Ok(())
}

/// A key without encodings goes, and a session without keys goes with its
/// wraps. `SessionIdents` keeps the ident, so no other session reuses it.
pub(super) fn drop_unused_key(tx: &Transaction<'_>, key_id: i64) -> Result<()> {
    let session: Option<i64> = tx
        .prepare_cached(
            "DELETE FROM Keys WHERE key_id = ?1
             AND NOT EXISTS (SELECT 1 FROM Encodings WHERE key_id = ?1)
             RETURNING session_id",
        )?
        .query_row([key_id], |row| row.get(0))
        .optional()?;
    let Some(session) = session else {
        return Ok(());
    };
    let unused = tx
        .prepare_cached("SELECT NOT EXISTS (SELECT 1 FROM Keys WHERE session_id = ?1)")?
        .query_one([session], |row| row.get::<_, bool>(0))?;
    if unused {
        tx.prepare_cached("DELETE FROM SessionWraps WHERE session_id = ?1")?
            .execute([session])?;
        tx.prepare_cached("DELETE FROM Sessions WHERE session_id = ?1")?
            .execute([session])?;
    }
    Ok(())
}

fn raise_loss_barrier(tx: &Transaction<'_>, dest: i64) -> Result<()> {
    // The older of two distinct heads can never reach the last generation.
    // At exhaustion that barrier still stops all deletes, without losing
    // the loss record to the column's upper bound.
    tx.execute(
        "UPDATE DestinationAttempts SET prune_barrier_gen=max(prune_barrier_gen,?2)
                WHERE dest_id=?1",
        params![dest, super::next_generation(tx)?.min(super::GENERATION_MAX)],
    )?;
    Ok(())
}

/// Give up a destination's records. A pack whose last counted copy goes
/// keeps its map for repair. An intended write may also have landed.
pub(super) fn delete_destination(tx: &Transaction<'_>, dest_id: i64) -> Result<()> {
    if tx.query_one("SELECT EXISTS(SELECT 1 FROM PackCopies WHERE dest_id=? AND state IN ('uploaded','verified'))",
                    [dest_id],|row|row.get::<_,bool>(0))? {
        raise_loss_barrier(tx,dest_id)?;
    }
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
                remember_if_unheld(tx, pack_id)?;
            }
            delete_intent(tx, pack_id, dest_id)?;
            reclaim_pack(tx, pack_id, Reclaim::DestinationRemoved)?;
        }
        after = last;
    }
    super::delete_intents::archive_destination(tx, dest_id)?;
    tx.execute("DELETE FROM Destinations WHERE dest_id = ?1", [dest_id])?;
    Ok(())
}
