use std::collections::BTreeMap;

use anyhow::{Result, ensure};
use rusqlite::{Connection, Transaction, TransactionBehavior, params};

use super::{
    FINISH_TERM, Format1Writer, LOST_IN_TERM_CHANGE, MAX_RECIPIENTS, OUTRANKED, State, TermChange,
};
use crate::format1::{
    hpke::{Role, SessionWrap, Slot},
    kem::RecipientKey,
    sign::BackupId,
    text::{Fingerprint, KeyFile, WriterCredential},
    tree::{Epoch, FounderRoot, Generation, SessionIdent},
};

/// Membership state of a recipient in the working catalog.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecipientState {
    Adding,
    Active,
    Removing,
}

impl RecipientState {
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Adding => "being added",
            Self::Active => "active",
            Self::Removing => "being removed",
        }
    }
}

pub(crate) struct Person {
    pub id: i64,
    pub key: RecipientKey,
    pub role: Option<Role>,
    pub state: RecipientState,
    pub slot: Option<Slot>,
}

impl super::super::SqliteCatalog {
    /// Whether the words can make the missing writer file again.
    ///
    /// # Errors
    /// Refuses an outranked writer, and a stopped change of the term: only the
    /// file could finish that.
    pub(crate) fn can_replace_writer(&self) -> Result<()> {
        let state = State::require(&*self.pool.get()?)?;
        ensure!(state.change.is_none(), "{LOST_IN_TERM_CHANGE}");
        state.require_ready()?;
        Ok(())
    }

    pub(crate) fn people(&self) -> Result<Vec<Person>> {
        let db = self.pool.get()?;
        let mut stmt = db.prepare_cached(
            "SELECT recipient_id,public_key,role,state,slot FROM Recipients ORDER BY recipient_id",
        )?;
        let mut rows = stmt.query([])?;
        let mut result = Vec::new();
        while let Some(row) = rows.next()? {
            let id = row.get(0)?;
            let role = row.get::<_, u8>(2)?;
            let state = match row.get_ref(3)?.as_str()? {
                "active" => RecipientState::Active,
                "pending" => RecipientState::Adding,
                "removing" => RecipientState::Removing,
                _ => anyhow::bail!("Invalid recipient state"),
            };
            let role = if id == 0 {
                ensure!(
                    role == 0 && state == RecipientState::Active,
                    "Invalid founding recipient"
                );
                None
            } else {
                Some(recipient_role(role)?)
            };
            result.push(Person {
                id,
                role,
                state,
                key: RecipientKey::parse(row.get_ref(1)?.as_blob()?)?,
                slot: row
                    .get::<_, Option<Vec<u8>>>(4)?
                    .as_deref()
                    .map(Slot::parse)
                    .transpose()?,
            });
        }
        Ok(result)
    }
}

/// Rewrap answer fields already decoded by the caller. The host can check
/// their coverage and binding. The recipient's test restore checks the wraps.
pub struct SessionGrant<'a> {
    pub backup: &'a BackupId,
    pub recipient: &'a Fingerprint,
    pub wraps: &'a [(SessionIdent, SessionWrap)],
}

/// A session to rewrap and the founder and active co-owner wraps that can
/// open it. The recipient key comes from the person receiving the grant.
pub struct MissingSession {
    pub ident: SessionIdent,
    pub sources: Vec<(Fingerprint, SessionWrap)>,
}

const MISSING: &str = "SELECT s.ident,s.session_id FROM Sessions s
    WHERE NOT EXISTS (SELECT 1 FROM SessionWraps w
        WHERE w.session_id=s.session_id AND w.recipient_id=?1)
    ORDER BY s.ident";

impl Format1Writer<'_> {
    /// Add a pending reader or co-owner. They get their slot on confirmation.
    ///
    /// # Errors
    /// Refuses duplicate public keys, a full recipient table or a write failure.
    pub fn add_recipient(
        &self,
        key: &RecipientKey,
        role: Role,
        name: Option<&str>,
        now: i64,
    ) -> Result<i64> {
        self.transaction(|tx, _| {
            let count: i64 =
                tx.query_row("SELECT count(*) FROM Recipients WHERE suite=1", [], |row| {
                    row.get(0)
                })?;
            ensure!(
                usize::try_from(count)? < MAX_RECIPIENTS,
                "Format 1 allows at most {MAX_RECIPIENTS} recipients"
            );
            Ok(tx.query_row(
                "INSERT INTO Recipients(suite,public_key,role,name,added_at,state)
                 VALUES(1,?1,?2,?3,?4,'pending') RETURNING recipient_id",
                params![key.as_bytes(), role as u8, name, now],
                |row| row.get(0),
            )?)
        })
    }

    /// Read the sessions missing a wrap for a pending recipient, by session
    /// identifier. Callers match the returned fingerprint to the recipient key
    /// supplied separately before rewrapping on the machine holding the words.
    ///
    /// # Errors
    /// Refuses a stale writer, a recipient that is not pending, or unavailable
    /// founder or co-owner wraps.
    pub fn sessions_to_rewrap(&self, id: i64) -> Result<(Fingerprint, Vec<MissingSession>)> {
        self.missing_page(id, i64::MAX)
    }

    pub(crate) fn missing_page(
        &self,
        id: i64,
        limit: i64,
    ) -> Result<(Fingerprint, Vec<MissingSession>)> {
        let mut db = self.catalog.pool.get()?;
        let tx = db.transaction()?;
        self.state(&tx)?;
        let (key, _) = pending(&tx, id)?;
        let mut missing = tx.prepare_cached(&format!("{MISSING} LIMIT ?2"))?;
        let mut sessions = missing.query([id, limit])?;
        let mut wraps = tx.prepare_cached(
            "SELECT r.public_key,w.enc,w.wrapped FROM Recipients r
             LEFT JOIN SessionWraps w ON w.recipient_id=r.recipient_id AND w.session_id=?1
             WHERE r.suite=1 AND r.state='active' AND r.role IN (0,1) ORDER BY r.recipient_id",
        )?;
        let mut out = Vec::new();
        while let Some(row) = sessions.next()? {
            let ident = SessionIdent::parse(row.get_ref(0)?.as_blob()?)?;
            let mut sources = Vec::new();
            let mut records = wraps.query([row.get::<_, i64>(1)?])?;
            while let Some(record) = records.next()? {
                let source = RecipientKey::parse(record.get_ref(0)?.as_blob()?)?;
                let enc = record.get_ref(1)?.as_blob()?;
                let wrapped = record.get_ref(2)?.as_blob()?;
                sources.push((
                    source.fingerprint(),
                    SessionWrap::parse(&[enc, wrapped].concat())?,
                ));
            }
            ensure!(!sources.is_empty(), "Missing format 1 session wrap sources");
            out.push(MissingSession { ident, sources });
        }
        Ok((key.fingerprint(), out))
    }

    /// Import exactly the missing wraps and activate the recipient in a new epoch.
    /// A co-owner gets the term's owner secret, which opens every manifest and
    /// authenticates and signs that term's heads. To keep earlier manifests
    /// private from a new co-owner, start a new term and grant co-ownership
    /// before its first manifest.
    ///
    /// # Errors
    /// Refuses a wrong backup, recipient, state, incomplete or extra wraps,
    /// or a failure to seal the slot or commit.
    pub fn confirm_recipient(&self, id: i64, grant: &SessionGrant<'_>) -> Result<()> {
        self.transaction(|tx, state| {
            let (key, _) = pending(tx, id)?;
            ensure!(
                state.backup.matches(grant.backup)
                    && key.fingerprint().as_bytes() == grant.recipient.as_bytes(),
                "Rewrap answer names a different backup or recipient"
            );
            let mut missing = tx
                .prepare_cached(MISSING)?
                .query_map([id], |row| {
                    Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, i64>(1)?))
                })?
                .collect::<rusqlite::Result<BTreeMap<_, _>>>()?;
            for (ident, wrap) in grant.wraps {
                let session = missing.remove(ident.as_bytes()).ok_or_else(|| {
                    anyhow::anyhow!("Rewrap answer has an extra or repeated session")
                })?;
                insert_wrap(tx, session, id, wrap)?;
            }
            ensure!(missing.is_empty(), "Rewrap answer omits a session");
            rotate(tx, state, &self.credential, Some(id))?;
            Ok(())
        })
    }

    /// Save a page under the writer lock without granting the pending recipient a slot.
    pub(crate) fn save_wrap_page(
        &self,
        id: i64,
        page: &[(SessionIdent, SessionWrap)],
    ) -> Result<()> {
        self.transaction(|tx, _| {
            pending(tx, id)?;
            let mut session =
                tx.prepare_cached("SELECT session_id FROM Sessions WHERE ident=?1")?;
            for (ident, wrap) in page {
                let session = session.query_one([ident.as_bytes()], |r| r.get(0))?;
                insert_wrap(tx, session, id, wrap)?;
            }
            Ok(())
        })
    }

    /// Issue the next term even when retrying an interrupted co-owner removal.
    pub(crate) fn replacement(&self, founder: &FounderRoot) -> Result<WriterCredential> {
        let db = self.catalog.pool.get()?;
        let state = State::require(&db)?.require_unblocked()?;
        ensure!(
            state.matches(&self.credential) && !self.outranked,
            "{OUTRANKED}"
        );
        ensure!(
            state.backup.matches(founder.identity()?.backup()),
            "Removing a co-owner requires the founding recovery phrase"
        );
        let high: i64 =
            db.query_one(super::publications::GENERATION_HIGHWATER, [], |r| r.get(0))?;
        let first = Generation::new(state.first.get().max(u64::try_from(high)?))?.next()?;
        Ok(founder.issue_writer(
            state.term.next()?,
            crate::format1::random::term_salt()?,
            first,
        )?)
    }

    /// Rotate the catalog keys and reissue slots for all active recipients.
    ///
    /// # Errors
    /// Returns an error if the epoch is exhausted or the change cannot commit.
    pub fn rotate_epoch(&self) -> Result<Epoch> {
        self.transaction(|tx, state| rotate(tx, state, &self.credential, None))
    }

    /// Remove a recipient and revoke their session wraps and slot. A co-owner
    /// removal requires the next certified writer and installs its key file.
    ///
    /// # Errors
    /// Refuses removal of the founder, a missing recipient, an invalid next
    /// term or a failure to save the slot, key file, or catalog change.
    pub fn remove_recipient(&self, id: i64, next: Option<WriterCredential>) -> Result<Epoch> {
        self.remove_with(id, next, || Ok(()))
    }

    pub(super) fn remove_with(
        &self,
        id: i64,
        next: Option<WriterCredential>,
        after_key_file: impl FnOnce() -> Result<()>,
    ) -> Result<Epoch> {
        let Some(next) = next else {
            return self.transaction(|tx, state| {
                ensure!(
                    removal_role(tx, id)? == Role::Reader,
                    "Removing a co-owner requires the next certified term"
                );
                mark_removing(tx, id, state.epoch.next()?)?;
                rotate(tx, state, &self.credential, None)
            });
        };
        ensure!(!self.outranked, "{OUTRANKED}");
        self.catalog.ensure_writer_lock(self.lock)?;
        let mut db = self.catalog.pool.get()?;
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let state = State::require(&tx)?.require_unblocked()?;
        ensure!(
            state.matches(&self.credential),
            "Format 1 writer term has changed"
        );
        let path = self.catalog.format1_key_path();
        ensure!(
            state.matches(KeyFile::load(&path)?.current()),
            "{FINISH_TERM}"
        );
        validate_replacement(&tx, state, id, &next)?;
        let change = TermChange::new(id, &next);
        ensure!(
            state.change.is_none_or(|pending| pending.recipient == id),
            "{FINISH_TERM}"
        );
        let previous = WriterCredential::parse(self.credential.to_text()?)?;
        let file = KeyFile::new(next, Some(previous))?;
        tx.execute(
            "UPDATE Format1State SET changing_recipient=?1,changing_certificate=?2 WHERE one=1",
            params![id, change.certificate.as_bytes()],
        )?;
        tx.commit()?;

        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let epoch = finish_term(&tx, State::require(&tx)?, id, file.current())?;
        file.save(&path)?;
        after_key_file()?;
        tx.commit()?;
        Ok(epoch)
    }
}

fn removal_role(db: &Connection, id: i64) -> Result<Role> {
    let role = db.query_row(
        "SELECT role FROM Recipients
         WHERE recipient_id=?1 AND suite=1 AND recipient_id>0 AND state!='removing'",
        [id],
        |row| row.get(0),
    )?;
    recipient_role(role)
}

fn mark_removing(tx: &Transaction<'_>, id: i64, epoch: Epoch) -> Result<()> {
    tx.execute("DELETE FROM SessionWraps WHERE recipient_id=?1", [id])?;
    tx.execute(
        "INSERT INTO Format1Removals VALUES(?1,?2)",
        params![id, epoch.get()],
    )?;
    tx.execute(
        "UPDATE Recipients SET state='removing',slot=NULL,name=NULL WHERE recipient_id=?1",
        [id],
    )?;
    Ok(())
}

fn validate_replacement(
    db: &Connection,
    state: State,
    id: i64,
    next: &WriterCredential,
) -> Result<State> {
    ensure!(
        removal_role(db, id)? == Role::CoOwner,
        "A replacement writer is only needed to remove a co-owner"
    );
    let new = State::from_writer(next, state.epoch);
    ensure!(
        state.backup.matches(&new.backup)
            && new.term == state.term.next()?
            && new.salt != state.salt
            && new.first > state.first,
        "The replacement writer needs the next term, a fresh salt and a later first generation"
    );
    let latest: i64 = db.query_one(super::publications::GENERATION_HIGHWATER, [], |row| {
        row.get(0)
    })?;
    ensure!(
        new.first.get() > u64::try_from(latest)?,
        "The replacement writer must start after every publication and destination floor"
    );
    state.epoch.next()?;
    Ok(new)
}

pub(super) fn finish_term(
    tx: &Transaction<'_>,
    state: State,
    id: i64,
    next: &WriterCredential,
) -> Result<Epoch> {
    ensure!(
        state.change == Some(TermChange::new(id, next)),
        "{FINISH_TERM}"
    );
    let new = validate_replacement(tx, state, id, next)?;
    mark_removing(tx, id, state.epoch.next()?)?;
    rotate(tx, new, next, None)
}

fn pending(db: &Connection, id: i64) -> Result<(RecipientKey, Role)> {
    let (key, role): (Vec<u8>, u8) = db.query_row(
        "SELECT public_key,role FROM Recipients
         WHERE recipient_id=?1 AND suite=1 AND state='pending'",
        [id],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    Ok((RecipientKey::parse(&key)?, recipient_role(role)?))
}

fn rotate(
    tx: &Transaction<'_>,
    state: State,
    writer: &WriterCredential,
    activating: Option<i64>,
) -> Result<Epoch> {
    let epoch = state.epoch.next()?;
    let mut active = tx.prepare_cached(
        "SELECT recipient_id, public_key, role FROM Recipients
         WHERE suite=1 AND recipient_id>0 AND (state='active' OR recipient_id=?1)
         ORDER BY recipient_id",
    )?;
    let mut update =
        tx.prepare_cached("UPDATE Recipients SET state='active',slot=?2 WHERE recipient_id=?1")?;
    let mut rows = active.query([activating])?;
    while let Some(row) = rows.next()? {
        let key = RecipientKey::parse(row.get_ref(1)?.as_blob()?)?;
        let slot = writer.seal_slot(&key, recipient_role(row.get(2)?)?, epoch)?;
        update.execute(params![row.get::<_, i64>(0)?, slot.as_bytes()])?;
    }
    super::install_certificate(tx, writer.certificate(), epoch)?;
    super::super::images::invalidate_grants(tx)?;
    Ok(epoch)
}

fn recipient_role(role: u8) -> Result<Role> {
    match role {
        1 => Ok(Role::CoOwner),
        2 => Ok(Role::Reader),
        _ => anyhow::bail!("Invalid format 1 recipient role"),
    }
}

pub(super) fn insert_wrap(
    tx: &Transaction<'_>,
    session: i64,
    id: i64,
    wrap: &SessionWrap,
) -> Result<()> {
    let (enc, wrapped) = wrap.as_bytes().split_at(1120);
    tx.execute(
        "INSERT INTO SessionWraps VALUES(?1,?2,?3,?4)",
        params![session, id, enc, wrapped],
    )?;
    Ok(())
}

pub(super) fn check(db: &Connection, initialized: bool) -> Result<()> {
    let mut stmt = db.prepare(
        "SELECT recipient_id,public_key FROM Recipients WHERE suite=1 ORDER BY recipient_id",
    )?;
    let mut rows = stmt.query([])?;
    let mut count = 0;
    while let Some(row) = rows.next()? {
        ensure!(count < MAX_RECIPIENTS, "Too many format 1 recipients");
        if count == 0 {
            ensure!(
                row.get::<_, i64>(0)? == 0,
                "Format 1 founder row is missing"
            );
        }
        RecipientKey::parse(row.get_ref(1)?.as_blob()?)?;
        count += 1;
    }
    ensure!(
        !db.query_one(
            "SELECT EXISTS(
                SELECT 1 FROM Recipients r LEFT JOIN Format1Removals m USING(recipient_id)
                WHERE r.suite=1 AND ((r.state='removing')!=(m.epoch IS NOT NULL)
                  OR m.epoch>(SELECT epoch FROM Format1State WHERE one=1))
            )",
            [],
            |row| row.get::<_, bool>(0),
        )?,
        "Format 1 recipient removal has inconsistent publication evidence",
    );
    ensure!(
        initialized == (count > 0),
        "Format 1 writer state and recipients disagree"
    );
    Ok(())
}
