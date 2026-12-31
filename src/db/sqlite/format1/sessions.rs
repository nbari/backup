//! Sealing sessions: fresh pack keys for a run and the rows that record them.

use std::{
    collections::HashMap,
    sync::{Arc, Mutex, PoisonError},
};

use anyhow::{Result, ensure};
use rusqlite::{Connection, OptionalExtension as _, Transaction, TransactionBehavior, params};

use super::{Format1Writer, State, people::insert_wrap};
use crate::{
    db::sqlite::SqliteCatalog,
    engine::lock::CatalogLock,
    format1::{
        chunk::ChunkSealer,
        hpke::{MAX_SESSION_KEYS, Session, SessionWrap},
        kem::RecipientKey,
        text::WriterCredential,
        tree::{Epoch, KeyIdent, SessionIdent, Term, TermSalt},
    },
};

/// What a session's first pack proposal records: its row and its wraps,
/// sealed when the session opened for the recipients active then.
pub struct SessionRecord {
    ident: SessionIdent,
    created_at: i64,
    term: Term,
    salt: TermSalt,
    epoch: Epoch,
    writer: blake3::Hash,
    wraps: Vec<(RecipientKey, SessionWrap)>,
    line: Arc<Line>,
}

/// Every session one sealer opened, in order. A key of any of them can be
/// proposed while the open session of the catalog is one of them: ending
/// the session, a new sealer, a new epoch or a new term ends them all.
#[derive(Default)]
struct Line {
    opened: Mutex<Vec<SessionIdent>>,
}

impl Line {
    fn push(&self, ident: SessionIdent) {
        self.opened
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(ident);
    }

    fn require_open(&self, db: &Connection) -> Result<()> {
        let open: Option<Vec<u8>> = db.query_row(
            "SELECT open_ident FROM Format1State WHERE one=1",
            [],
            |row| row.get(0),
        )?;
        let opened = self.opened.lock().unwrap_or_else(PoisonError::into_inner);
        ensure!(
            open.is_some_and(|open| opened.iter().any(|ident| ident.as_bytes() == open)),
            "Format 1 sealing session has ended"
        );
        Ok(())
    }
}

/// The pack keys a proposal brings, all of one session. Every other
/// encoding of the proposal must already be on record.
#[derive(Clone)]
pub struct NewKeys {
    session: Arc<SessionRecord>,
    keys: Vec<KeyIdent>,
}

impl NewKeys {
    #[must_use]
    pub fn session(&self) -> &SessionIdent {
        &self.session.ident
    }

    #[must_use]
    pub fn keys(&self) -> &[KeyIdent] {
        &self.keys
    }

    #[must_use]
    pub fn of_same_session(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.session, &other.session)
    }

    /// Add the keys of another pack of the same session, as a merge does.
    ///
    /// # Errors
    /// Refuses keys of another session.
    pub fn extend(&mut self, other: Self) -> Result<()> {
        ensure!(
            self.of_same_session(&other),
            "Cannot merge packs of two sealing sessions"
        );
        self.keys.extend(other.keys);
        Ok(())
    }
}

/// One fresh pack key with its own sequences, and the session it belongs to.
pub struct PackKeySealer {
    sealer: ChunkSealer,
    session: Arc<SessionRecord>,
}

impl PackKeySealer {
    #[must_use]
    pub fn sealer(&mut self) -> &mut ChunkSealer {
        &mut self.sealer
    }

    #[must_use]
    pub fn key_ident(&self) -> &KeyIdent {
        self.sealer.key_ident()
    }

    /// The key as a proposal names it.
    #[must_use]
    pub fn new_keys(&self) -> NewKeys {
        NewKeys {
            session: Arc::clone(&self.session),
            keys: vec![*self.sealer.key_ident()],
        }
    }
}

/// The open session of a writer. It hands out fresh pack keys from any
/// thread and opens the next session after the last key of one. It holds
/// the backup's lock for as long as any task can still seal or propose with
/// it. Its secrets live only in memory: a stopped process never resumes a
/// session.
pub struct SessionSealer {
    catalog: SqliteCatalog,
    credential: WriterCredential,
    lock: Arc<CatalogLock>,
    line: Arc<Line>,
    open: Mutex<Open>,
}

struct Open {
    session: Session,
    record: Arc<SessionRecord>,
    drawn: usize,
}

impl Format1Writer<'_> {
    /// Open a fresh session, ending any earlier one, even one that never
    /// recorded a pack. `lock` is the very lock this writer was opened
    /// with; the sealer keeps a share of it.
    ///
    /// # Errors
    /// Refuses another lock, a stale writer, or a failure to draw, seal or
    /// reserve.
    pub fn session_sealer(&self, lock: &Arc<CatalogLock>, now: i64) -> Result<Arc<SessionSealer>> {
        ensure!(
            std::ptr::eq(Arc::as_ptr(lock), self.lock),
            "A sealing session needs the lock its writer holds"
        );
        let line = Arc::new(Line::default());
        let open =
            self.transaction(|tx, state| open_in(tx, state, &self.credential, &line, now))?;
        Ok(Arc::new(SessionSealer {
            catalog: self.catalog.clone(),
            credential: WriterCredential::parse(self.credential.to_text()?)?,
            lock: Arc::clone(lock),
            line,
            open: Mutex::new(open),
        }))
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

fn open_in(
    tx: &Transaction<'_>,
    state: State,
    credential: &WriterCredential,
    line: &Arc<Line>,
    now: i64,
) -> Result<Open> {
    super::check_founder(tx, credential)?;
    let session = credential.new_session()?;
    let mut wraps = Vec::new();
    let mut active = tx.prepare_cached(
        "SELECT public_key FROM Recipients WHERE suite=1 AND state IN ('active','pending')
         ORDER BY recipient_id",
    )?;
    let mut rows = active.query([])?;
    while let Some(row) = rows.next()? {
        let recipient = RecipientKey::parse(row.get_ref(0)?.as_blob()?)?;
        let wrap = credential.seal_session(&recipient, &session)?;
        wraps.push((recipient, wrap));
    }
    tx.execute(
        "INSERT INTO SessionIdents VALUES(?1)",
        [session.ident().as_bytes()],
    )?;
    tx.execute(
        "UPDATE Format1State SET open_ident=?1",
        [session.ident().as_bytes()],
    )?;
    let record = Arc::new(SessionRecord {
        ident: *session.ident(),
        created_at: now,
        term: state.term,
        salt: state.salt,
        epoch: state.epoch,
        writer: state.writer_digest,
        wraps,
        line: Arc::clone(line),
    });
    // An ident that never commits is never the open one.
    line.push(record.ident);
    Ok(Open {
        session,
        record,
        drawn: 0,
    })
}

impl SessionSealer {
    /// The session new pack keys come from now.
    #[must_use]
    pub fn ident(&self) -> SessionIdent {
        self.lock().record.ident
    }

    /// Draw a fresh pack key while the session is open. After the last key
    /// of a session, end it and open the next one. A key whose pack is never
    /// proposed is spent. Keys drawn earlier stay valid for their proposals
    /// until the term or epoch changes.
    ///
    /// # Errors
    /// Refuses a superseded writer or an ended session, or returns a
    /// failure to draw or reserve.
    pub fn pack_key(&self) -> Result<PackKeySealer> {
        let mut open = self.lock();
        {
            let db = self.catalog.pool.get()?;
            self.require_live(&db)?;
        }
        if open.drawn == MAX_SESSION_KEYS {
            *open = self.reopen(&open.record)?;
        }
        let sealer = open.session.chunk_sealer()?;
        open.drawn += 1;
        Ok(PackKeySealer {
            sealer,
            session: Arc::clone(&open.record),
        })
    }

    /// The writer lock is held, no term change is unfinished, the writer
    /// is current and this sealer's session is the open one.
    fn require_live(&self, db: &Connection) -> Result<State> {
        self.catalog.ensure_writer_lock(&self.lock)?;
        let state = State::require(db)?.require_ready()?;
        ensure!(
            state.matches(&self.credential),
            "Format 1 writer term has changed"
        );
        self.line.require_open(db)?;
        Ok(state)
    }

    fn reopen(&self, previous: &SessionRecord) -> Result<Open> {
        let mut db = self.catalog.pool.get()?;
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let state = self.require_live(&tx)?;
        let open = open_in(
            &tx,
            state,
            &self.credential,
            &self.line,
            previous.created_at,
        )?;
        tx.commit()?;
        Ok(open)
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Open> {
        self.open.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Record the keys a pack proposal brings, inside the proposal's
/// transaction: the session row and its wraps with the session's first
/// pack, then each key. Returns the row of each key by its ident.
///
/// # Errors
/// Refuses an unfinished term change, a session of another term, epoch or
/// writer, a session line that is no longer open, wraps that no longer
/// match the active recipients, more keys than a session may have, or a key
/// already on record.
pub(in crate::db::sqlite) fn record_new_keys(
    tx: &Transaction<'_>,
    new: Option<&NewKeys>,
) -> Result<HashMap<[u8; 16], i64>> {
    let Some(new) = new else {
        return Ok(HashMap::new());
    };
    let record = &new.session;
    let state = State::require(tx)?.require_ready()?;
    ensure!(
        state.term == record.term
            && state.salt == record.salt
            && state.epoch == record.epoch
            && state.writer_digest == record.writer,
        "Format 1 sealing session has ended"
    );
    let reserved: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM SessionIdents WHERE ident=?1)",
        [record.ident.as_bytes()],
        |row| row.get(0),
    )?;
    ensure!(reserved, "Format 1 sealing session was never opened");
    record.line.require_open(tx)?;
    let existing: Option<i64> = tx
        .query_row(
            "SELECT session_id FROM Sessions WHERE ident=?1",
            [record.ident.as_bytes()],
            |row| row.get(0),
        )
        .optional()?;
    let session = if let Some(id) = existing {
        id
    } else {
        let id = tx.query_row(
            "INSERT INTO Sessions(ident,created_at,term,epoch)
             VALUES(?1,?2,?3,?4) RETURNING session_id",
            params![
                record.ident.as_bytes(),
                record.created_at,
                record.term.get(),
                record.epoch.get()
            ],
            |row| row.get(0),
        )?;
        #[cfg(test)]
        probe(Boundary::Session)?;
        insert_wraps(tx, id, &record.wraps)?;
        #[cfg(test)]
        probe(Boundary::Wraps)?;
        id
    };
    let mut keys = HashMap::with_capacity(new.keys.len());
    let mut insert = tx.prepare_cached(
        "INSERT INTO Keys(ident,session_id) SELECT ?1,?2
         WHERE NOT EXISTS (SELECT 1 FROM Keys WHERE session_id=?2 AND ident=?1)
           AND (SELECT count(*) FROM Keys WHERE session_id=?2)<?3 RETURNING key_id",
    )?;
    for key in &new.keys {
        let id: Option<i64> = insert
            .query_row(
                params![key.as_bytes(), session, i64::try_from(MAX_SESSION_KEYS)?],
                |row| row.get(0),
            )
            .optional()?;
        let id = id.ok_or_else(|| {
            anyhow::anyhow!("Format 1 pack key is already on record or its session is full")
        })?;
        keys.insert(key.as_bytes().try_into()?, id);
    }
    #[cfg(test)]
    probe(Boundary::Key)?;
    Ok(keys)
}

/// Insert one wrap for each recipient, also one still being added, and
/// refuse wraps that no longer match them.
fn insert_wraps(
    tx: &Transaction<'_>,
    session: i64,
    wraps: &[(RecipientKey, SessionWrap)],
) -> Result<()> {
    let mut active = tx.prepare_cached(
        "SELECT recipient_id,public_key FROM Recipients
         WHERE suite=1 AND state IN ('active','pending') ORDER BY recipient_id",
    )?;
    let mut rows = active.query([])?;
    let mut count = 0;
    while let Some(row) = rows.next()? {
        let key = row.get_ref(1)?.as_blob()?;
        let (_, wrap) = wraps
            .iter()
            .find(|(recipient, _)| recipient.as_bytes() == key)
            .ok_or_else(|| anyhow::anyhow!("Format 1 session has no wrap for a recipient"))?;
        insert_wrap(tx, session, row.get(0)?, wrap)?;
        count += 1;
    }
    ensure!(
        count == wraps.len(),
        "Format 1 session has a wrap for an ineligible recipient"
    );
    Ok(())
}

/// The points of a pack proposal where the crash tests stop the process:
/// the first three in `record_new_keys`, the rest in `packs::propose_pack`.
#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::db::sqlite) enum Boundary {
    Session,
    Wraps,
    Key,
    Map,
    Intents,
    Committed,
}

#[cfg(test)]
pub(in crate::db::sqlite) fn probe(at: Boundary) -> Result<()> {
    tests::checkpoint(at)
}

/// A pack written straight to `W` under one fresh key, for tests that need
/// a recorded pack without a run. Unlike a run's builder it checks before
/// every chunk and at the end that its session can still be used.
#[cfg(test)]
pub struct Format1PackWriter<'a, W> {
    sessions: &'a SessionSealer,
    pack: crate::format1::pack::PackWriter<W>,
    key: PackKeySealer,
    naming: crate::format1::tree::ChunkIdKey,
    entries: Vec<crate::db::sqlite::PackEntry>,
}

/// A finished test pack with the keys its proposal brings.
#[cfg(test)]
pub struct Format1Pack {
    pub keys: NewKeys,
    pub digest: crate::format1::pack::PackDigest,
    pub entries: Vec<crate::db::sqlite::PackEntry>,
}

#[cfg(test)]
impl SessionSealer {
    /// The key of a pack sealed in the current session, to open it again.
    ///
    /// # Errors
    /// Returns a failure to derive the key.
    pub fn test_pack_key(&self, ident: &KeyIdent) -> Result<crate::format1::tree::PackKey> {
        Ok(self.lock().session.pack_key(ident)?)
    }

    /// # Errors
    /// Refuses an ended session or a failure to start the pack.
    pub fn begin_pack<W: std::io::Write>(&self, output: W) -> Result<Format1PackWriter<'_, W>> {
        Ok(Format1PackWriter {
            sessions: self,
            key: self.pack_key()?,
            pack: crate::format1::pack::PackWriter::new(output)?,
            naming: self.credential.backup_keys().chunk_id_key()?,
            entries: Vec::new(),
        })
    }

    /// # Errors
    /// Returns the refusal of the proposal.
    pub fn propose(
        &self,
        pack: &Format1Pack,
        dests: &[i64],
    ) -> Result<Vec<crate::db::sqlite::WriteIntent>> {
        self.catalog.propose_pack(&pack.proposal(), dests)
    }
}

#[cfg(test)]
impl<W: std::io::Write> Format1PackWriter<'_, W> {
    fn require_live(&self) -> Result<()> {
        let db = self.sessions.catalog.pool.get()?;
        self.sessions.require_live(&db)?;
        Ok(())
    }

    /// # Errors
    /// Refuses an ended session, an invalid chunk or a full pack.
    pub fn append(&mut self, bytes: &[u8]) -> Result<()> {
        self.require_live()?;
        ensure!(!self.pack.is_full(), "Format 1 pack is full");
        let chunk = self.key.sealer().seal(bytes, &self.naming)?;
        let extent = self.pack.append(&chunk.bytes)?;
        self.entries.push(crate::engine::pack::entry(
            &chunk.encoding,
            self.key.key_ident(),
            extent.start,
        )?);
        Ok(())
    }

    /// # Errors
    /// Refuses an ended session, or an empty or failed pack.
    pub fn finish(self) -> Result<(W, Format1Pack)> {
        self.require_live()?;
        let (output, digest) = self.pack.finish()?;
        Ok((
            output,
            Format1Pack {
                keys: self.key.new_keys(),
                digest,
                entries: self.entries,
            },
        ))
    }
}

#[cfg(test)]
impl Format1Pack {
    #[must_use]
    pub fn hash(&self) -> crate::storage::PackHash {
        crate::storage::PackHash::from_bytes(*self.digest.hash.as_bytes())
    }

    #[must_use]
    pub fn proposal(&self) -> crate::db::sqlite::PackProposal {
        crate::db::sqlite::PackProposal {
            hash: self.hash(),
            len: self.digest.extent.object_len(),
            body_len: self.digest.extent.body_len(),
            entries: self.entries.clone(),
            keys: Some(self.keys.clone()),
        }
    }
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
