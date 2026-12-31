use std::io::Write;

use anyhow::{Result, ensure};
use rusqlite::{Connection, OptionalExtension as _, Transaction, params};

use super::{Format1Writer, people::insert_wrap};
use crate::{
    db::sqlite::{PackEntry, WriteIntent, packs},
    format1::{
        chunk::ChunkSealer,
        hpke::{MAX_SESSION_KEYS, Session},
        kem::RecipientKey,
        pack::{PackDigest, PackWriter},
        tree::{ChunkIdKey, KeyIdent, SessionIdent},
    },
    storage::PackHash,
    utils::{chunk::ChunkHash, hash::BlobDigest},
};

/// An open sealing session. Its secret and next sequence live only here.
pub struct Format1Session<'a, 'catalog> {
    writer: &'a Format1Writer<'catalog>,
    session: Session,
    naming_key: ChunkIdKey,
    created_at: i64,
}

/// A pack under one freshly allocated key and one sealing sequence.
pub struct Format1PackWriter<'a, 'catalog, W> {
    writer: &'a Format1Writer<'catalog>,
    pack: PackWriter<W>,
    sealer: ChunkSealer<'a>,
    naming_key: &'a ChunkIdKey,
    entries: Vec<PackEntry>,
    session: SessionIdent,
}

/// A sealed pack proposal tied to the open session that made it.
pub struct Format1Pack {
    session: SessionIdent,
    key: KeyIdent,
    digest: PackDigest,
    entries: Vec<PackEntry>,
}

impl Format1Writer<'_> {
    /// Open a fresh session. A previous session is ended even when it had no
    /// successful pack proposal. A stopped process never resumes its sealer.
    ///
    /// # Errors
    /// Returns an error if key generation or reservation fails.
    pub fn open_session(&self, now: i64) -> Result<Format1Session<'_, '_>> {
        let (session, naming_key) = self.transaction(|tx, _| {
            let session = self.credential.new_session()?;
            let naming_key = self.credential.backup_keys().chunk_id_key()?;
            tx.execute(
                "INSERT INTO SessionIdents VALUES(?1)",
                [session.ident().as_bytes()],
            )?;
            tx.execute(
                "UPDATE Format1State SET open_ident=?1",
                [session.ident().as_bytes()],
            )?;
            Ok((session, naming_key))
        })?;
        Ok(Format1Session {
            writer: self,
            session,
            naming_key,
            created_at: now,
        })
    }

    /// End any open session, including one that never committed a proposal.
    ///
    /// # Errors
    /// Returns a stale credential or catalog write error.
    pub fn end_session(&self) -> Result<()> {
        self.transaction(|tx, _| {
            tx.execute("UPDATE Format1State SET open_ident=NULL", [])?;
            Ok(())
        })
    }
}

impl<'catalog> Format1Session<'_, 'catalog> {
    #[must_use]
    pub fn ident(&self) -> &SessionIdent {
        self.session.ident()
    }

    /// Start a pack with a fresh key. A failed or abandoned pack spends that
    /// key and any sequences already reserved for it.
    ///
    /// # Errors
    /// Refuses an ended or exhausted session, or a failure to begin the pack.
    pub fn begin_pack<W: Write>(
        &mut self,
        output: W,
    ) -> Result<Format1PackWriter<'_, 'catalog, W>> {
        let session = *self.session.ident();
        let sealer = self.writer.transaction(|tx, _| {
            require_open(tx, &session)?;
            Ok(self.session.chunk_sealer()?)
        })?;
        Ok(Format1PackWriter {
            writer: self.writer,
            pack: PackWriter::new(output)?,
            sealer,
            naming_key: &self.naming_key,
            entries: Vec::new(),
            session,
        })
    }

    /// Record the session, its wraps, the key, pack map and write intents in
    /// a single transaction. Upload only after this transaction commits.
    ///
    /// # Errors
    /// Refuses a pack from another or ended session, a repeated key, a bad
    /// destination or failure to save the proposal.
    pub fn propose(&self, pack: &Format1Pack, dests: &[i64]) -> Result<Vec<WriteIntent>> {
        self.propose_with(pack, dests, |_| Ok(()))
    }

    fn propose_with(
        &self,
        pack: &Format1Pack,
        dests: &[i64],
        mut checkpoint: impl FnMut(Boundary) -> Result<()>,
    ) -> Result<Vec<WriteIntent>> {
        let intents = self.writer.transaction(|tx, state| {
            ensure!(
                &pack.session == self.ident(),
                "Pack belongs to a different format 1 session"
            );
            require_open(tx, &pack.session)?;
            super::super::check::pack_and_content_counters(tx)?;
            let session: Option<i64> = tx
                .query_row(
                    "SELECT session_id FROM Sessions WHERE ident=?1",
                    [pack.session.as_bytes()],
                    |row| row.get(0),
                )
                .optional()?;
            let session = if let Some(id) = session {
                id
            } else {
                let id = tx.query_row(
                    "INSERT INTO Sessions(ident,created_at,term,epoch)
                         VALUES(?1,?2,?3,?4) RETURNING session_id",
                    params![
                        pack.session.as_bytes(),
                        self.created_at,
                        state.term.get(),
                        state.epoch.get()
                    ],
                    |row| row.get(0),
                )?;
                checkpoint(Boundary::Session)?;
                self.wrap(tx, id)?;
                checkpoint(Boundary::Wraps)?;
                id
            };
            let key = tx.query_row(
                "INSERT INTO Keys(ident,kind,session_id) SELECT ?1,'pack',?2
                 WHERE (SELECT count(*) FROM Keys WHERE session_id=?2)<?3 RETURNING key_id",
                params![
                    pack.key.as_bytes(),
                    session,
                    i64::try_from(MAX_SESSION_KEYS)?
                ],
                |row| row.get(0),
            )?;
            checkpoint(Boundary::Key)?;
            let extent = pack.digest.extent;
            let hash = pack.hash();
            let pack_id = packs::record_pack(tx, hash, extent.object_len(), extent.body_len())?;
            let mut insert = tx.prepare_cached(
                "INSERT INTO PackEntries(pack_id,offset,enc_id) VALUES(?1,?2,?3)",
            )?;
            for entry in &pack.entries {
                let encoding = packs::record_encoding(tx, key, entry, false)?;
                insert.execute(params![pack_id, i64::try_from(entry.offset)?, encoding])?;
            }
            checkpoint(Boundary::Map)?;
            let intents = packs::record_intents(tx, pack_id, hash, extent.object_len(), dests)?;
            checkpoint(Boundary::Intents)?;
            Ok(intents)
        })?;
        checkpoint(Boundary::Committed)?;
        Ok(intents)
    }

    fn wrap(&self, tx: &Transaction<'_>, session: i64) -> Result<()> {
        super::check_founder(tx, &self.writer.credential)?;
        let mut stmt = tx.prepare_cached(
            "SELECT recipient_id,public_key FROM Recipients
             WHERE suite=1 AND state='active' ORDER BY recipient_id",
        )?;
        let mut rows = stmt.query([])?;
        while let Some(row) = rows.next()? {
            let recipient = RecipientKey::parse(row.get_ref(1)?.as_blob()?)?;
            let wrap = self
                .writer
                .credential
                .seal_session(&recipient, &self.session)?;
            insert_wrap(tx, session, row.get(0)?, &wrap)?;
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Boundary {
    Session,
    Wraps,
    Key,
    Map,
    Intents,
    Committed,
}

impl<W: Write> Format1PackWriter<'_, '_, W> {
    fn require_open(&self) -> Result<()> {
        let db = self.writer.catalog.pool.get()?;
        self.writer.state(&db)?;
        require_open(&db, &self.session)
    }

    #[must_use]
    pub fn is_full(&self) -> bool {
        self.pack.is_full()
    }

    /// Reserve a sequence and write one chunk.
    ///
    /// # Errors
    /// Refuses an invalid chunk or full pack, or returns a sealing or I/O error.
    pub fn append(&mut self, bytes: &[u8]) -> Result<()> {
        self.require_open()?;
        ensure!(!self.pack.is_full(), "Format 1 pack is full");
        let chunk = self.sealer.seal(bytes, self.naming_key)?;
        let extent = self.pack.append(&chunk.bytes)?;
        let encoding = chunk.encoding;
        self.entries.push(PackEntry {
            chunk: ChunkHash::from_bytes(*encoding.id.as_bytes()),
            size: u64::try_from(encoding.plain_len)?,
            key: self.sealer.key_ident().as_bytes().try_into()?,
            seq: encoding.sequence,
            codec: encoding.codec as u8,
            offset: extent.start,
            digest: BlobDigest {
                len: extent.end - extent.start,
                hash: *encoding.hash.as_bytes(),
            },
        });
        Ok(())
    }

    /// Finish padding and return the sealed output with its proposal.
    ///
    /// # Errors
    /// Refuses an empty or failed pack, or returns an output error.
    pub fn finish(self) -> Result<(W, Format1Pack)> {
        self.require_open()?;
        let (output, digest) = self.pack.finish()?;
        Ok((
            output,
            Format1Pack {
                session: self.session,
                key: *self.sealer.key_ident(),
                digest,
                entries: self.entries,
            },
        ))
    }
}

impl Format1Pack {
    #[must_use]
    pub fn hash(&self) -> PackHash {
        PackHash::from_bytes(*self.digest.hash.as_bytes())
    }
}

fn require_open(db: &Connection, ident: &SessionIdent) -> Result<()> {
    let open: bool = db.query_row(
        "SELECT EXISTS(SELECT 1 FROM Format1State WHERE open_ident=?1)",
        [ident.as_bytes()],
        |row| row.get(0),
    )?;
    ensure!(open, "Format 1 sealing session has ended");
    Ok(())
}

pub(super) fn check(db: &Connection) -> Result<()> {
    for (sql, message) in [
        ("SELECT 1 FROM Sessions s LEFT JOIN Format1State f ON f.one=1
          WHERE f.one IS NULL OR s.term>f.term OR s.epoch>f.epoch
             OR (s.ident=f.open_ident AND (s.term!=f.term OR s.epoch!=f.epoch))",
         "Format 1 session term or epoch is invalid"),
        ("SELECT 1 FROM Sessions s WHERE (SELECT count(*) FROM Keys k
          WHERE k.session_id=s.session_id) NOT BETWEEN 1 AND ?1",
         "Format 1 session has an invalid number of pack keys"),
        ("SELECT 1 FROM SessionWraps w JOIN Recipients r USING(recipient_id)
          WHERE r.suite!=1 OR r.state='removing'",
         "Format 1 session has a wrap for an ineligible recipient"),
        ("SELECT 1 FROM Sessions s CROSS JOIN Recipients r
          WHERE r.suite=1 AND r.state='active' AND NOT EXISTS (
           SELECT 1 FROM SessionWraps w WHERE w.session_id=s.session_id AND w.recipient_id=r.recipient_id)",
         "Format 1 session is missing an active recipient's wrap"),
        ("SELECT 1 FROM KeyWraps w JOIN Keys k USING(key_id) JOIN Recipients r USING(recipient_id)
          WHERE k.session_id IS NOT NULL OR r.suite!=0",
         "Per-key wrap refers to format 1 state"),
    ] {
        let mut stmt = db.prepare(sql)?;
        if stmt.parameter_count() != 0 {
            stmt.raw_bind_parameter(1, i64::try_from(MAX_SESSION_KEYS)?)?;
        }
        ensure!(stmt.raw_query().next()?.is_none(), "{message}");
    }
    Ok(())
}

#[cfg(test)]
mod tests;
