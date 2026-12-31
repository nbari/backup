//! Format 1 writer state beside the running CLI's existing format.

mod people;
pub(crate) mod publications;
mod sessions;

use std::path::PathBuf;

use anyhow::{Result, ensure};
use rusqlite::{Connection, OptionalExtension as _, Transaction, TransactionBehavior, params};

use super::SqliteCatalog;
use crate::{
    engine::lock::CatalogLock,
    format1::{
        sign::BackupId,
        text::{KeyFile, WriterCredential},
        tree::{Epoch, Generation, Term, TermSalt},
    },
};

pub use people::{MissingSession, SessionGrant};
pub use sessions::{Format1Pack, Format1PackWriter, Format1Session};

pub(super) const MAX_RECIPIENTS: usize = 16;

#[derive(Clone, Copy)]
pub(super) struct State {
    pub backup: BackupId,
    pub term: Term,
    pub salt: TermSalt,
    pub first: Generation,
    pub epoch: Epoch,
    writer_digest: blake3::Hash,
    change: Option<TermChange>,
    outranked: bool,
}

const FINISH_TERM: &str =
    "Repeat the removal of the co-owner to finish the term change before writing.";
const OUTRANKED: &str = "Ask the founder to recover the backup before writing.";

#[derive(Clone, Copy, PartialEq, Eq)]
struct TermChange {
    recipient: i64,
    certificate: blake3::Hash,
}

impl TermChange {
    fn new(recipient: i64, writer: &WriterCredential) -> Self {
        Self {
            recipient,
            certificate: blake3::hash(writer.certificate().signature().as_bytes()),
        }
    }
}

impl State {
    pub(super) fn read(db: &Connection) -> Result<Option<Self>> {
        let mut query = db.prepare_cached(
            "SELECT backup_id,term,term_salt,first_gen,epoch,writer_digest,
             changing_recipient,changing_certificate,outranked FROM Format1State WHERE one=1",
        )?;
        let mut rows = query.query([])?;
        let Some(row) = rows.next()? else {
            return Ok(None);
        };
        let change = if let Some(recipient) = row.get::<_, Option<i64>>(6)? {
            Some(TermChange {
                recipient,
                certificate: blake3::Hash::from_bytes(row.get_ref(7)?.as_blob()?.try_into()?),
            })
        } else {
            None
        };
        Ok(Some(Self {
            backup: BackupId::parse(row.get_ref(0)?.as_blob()?)?,
            term: Term::new(row.get(1)?)?,
            salt: TermSalt::parse(row.get_ref(2)?.as_blob()?)?,
            first: Generation::new(u64::try_from(row.get::<_, i64>(3)?)?)?,
            epoch: Epoch::new(row.get(4)?)?,
            writer_digest: blake3::Hash::from_bytes(row.get_ref(5)?.as_blob()?.try_into()?),
            change,
            outranked: row.get(8)?,
        }))
    }

    pub(super) fn require(db: &Connection) -> Result<Self> {
        Self::read(db)?.ok_or_else(|| anyhow::anyhow!("Format 1 writer state is missing"))
    }

    fn require_unblocked(self) -> Result<Self> {
        ensure!(!self.outranked, "{OUTRANKED}");
        Ok(self)
    }

    pub(super) fn require_ready(self) -> Result<Self> {
        ensure!(self.change.is_none(), "{FINISH_TERM}");
        self.require_unblocked()
    }

    pub(super) fn matches(self, writer: &WriterCredential) -> bool {
        self.backup.matches(writer.backup())
            && self.term == writer.term()
            && &self.salt == writer.certificate().salt()
            && self.first == writer.certificate().first_generation()
            && self.writer_digest == writer_digest(writer)
    }

    fn from_writer(writer: &WriterCredential, epoch: Epoch) -> Self {
        Self {
            backup: *writer.backup(),
            term: writer.term(),
            salt: *writer.certificate().salt(),
            first: writer.certificate().first_generation(),
            epoch,
            writer_digest: writer_digest(writer),
            change: None,
            outranked: false,
        }
    }

    fn write(self, tx: &Transaction<'_>) -> Result<()> {
        tx.execute(
            "INSERT INTO Format1State(one,backup_id,term,term_salt,first_gen,epoch,writer_digest)
             VALUES(1,?1,?2,?3,?4,?5,?6)
             ON CONFLICT(one) DO UPDATE SET term=excluded.term,term_salt=excluded.term_salt,
               first_gen=excluded.first_gen,epoch=excluded.epoch,writer_digest=excluded.writer_digest,
               open_ident=NULL,changing_recipient=NULL,changing_certificate=NULL",
            params![
                self.backup.as_bytes(),
                self.term.get(),
                self.salt.as_bytes(),
                i64::try_from(self.first.get())?,
                self.epoch.get(),
                self.writer_digest.as_bytes(),
            ],
        )?;
        Ok(())
    }
}

fn writer_digest(writer: &WriterCredential) -> blake3::Hash {
    blake3::hash(writer.certificate().writer_key().as_bytes())
}

impl SqliteCatalog {
    /// Install the first certified writer and its founding recipient under the backup lock.
    ///
    /// # Errors
    /// Refuses an initialized catalog, a noninitial credential, a conflicting
    /// key file, or failure to save the file or catalog.
    pub fn initialize_format1(
        &self,
        lock: &CatalogLock,
        writer: WriterCredential,
        now: i64,
    ) -> Result<()> {
        self.initialize_format1_with(lock, writer, now, || Ok(()))
    }

    fn initialize_format1_with(
        &self,
        lock: &CatalogLock,
        writer: WriterCredential,
        now: i64,
        after_key_file: impl FnOnce() -> Result<()>,
    ) -> Result<()> {
        self.ensure_writer_lock(lock)?;
        let state = State::from_writer(&writer, Epoch::new(1)?);
        ensure!(
            state.term.get() == 1 && state.first.get() == 1,
            "Expected the first format 1 term"
        );
        let mut db = self.pool.get()?;
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        ensure!(
            State::read(&tx)?.is_none(),
            "Format 1 writer state already exists"
        );
        let path = self.format1_key_path();
        match path.symlink_metadata() {
            Ok(_) => {
                let existing = KeyFile::load(&path)?;
                ensure!(
                    state.matches(existing.current()),
                    "A different format 1 key file exists"
                );
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
        tx.execute(
            "INSERT INTO Recipients(recipient_id, suite, public_key, role, added_at)
             VALUES(0,1,?1,0,?2)",
            params![
                writer.certificate().identity().recipient_key().as_bytes(),
                now
            ],
        )?;
        state.write(&tx)?;
        KeyFile::new(writer, None)?.save(&path)?;
        after_key_file()?;
        tx.commit()?;
        Ok(())
    }

    /// Open the writer under the backup lock and finish an interrupted term
    /// change if the catalog records the intent for the installed credential.
    ///
    /// # Errors
    /// Refuses an uncovered catalog, incorrect key file, or unmatched term.
    pub fn format1_writer<'a>(&'a self, lock: &'a CatalogLock) -> Result<Format1Writer<'a>> {
        self.ensure_writer_lock(lock)?;
        let mut db = self.pool.get()?;
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let state = State::require(&tx)?;
        let path = self.format1_key_path();
        let file = KeyFile::load(&path)?;
        let (current, previous) = file.into_credentials();
        let (credential, outranked) = if state.matches(&current) {
            (current, false)
        } else {
            let old = previous.filter(|old| state.matches(old)).ok_or_else(|| {
                anyhow::anyhow!("The key file has no credential for the committed term")
            })?;
            if let Some(change) = state.change
                && change == TermChange::new(change.recipient, &current)
            {
                people::finish_term(&tx, state, change.recipient, &current)?;
                KeyFile::sync_parent(&path)?;
                (current, false)
            } else {
                (old, true)
            }
        };
        check_founder(&tx, &credential)?;
        tx.commit()?;
        Ok(Format1Writer {
            catalog: self,
            credential,
            outranked,
            lock,
        })
    }

    /// Location of this catalog's private format 1 writer file.
    #[must_use]
    pub fn format1_key_path(&self) -> PathBuf {
        self.db_path.with_extension("writer")
    }

    pub(super) fn ensure_writer_lock(&self, lock: &CatalogLock) -> Result<()> {
        let covered = self
            .db_path
            .parent()
            .zip(self.db_path.file_stem().and_then(std::ffi::OsStr::to_str));
        ensure!(
            covered.is_some_and(|(parent, name)| lock.ensure_covers(parent, name).is_ok()),
            "Operation needs the backup's writer lock"
        );
        Ok(())
    }
}

pub(super) fn check_founder(db: &Connection, writer: &WriterCredential) -> Result<()> {
    let founder: Option<Vec<u8>> = db
        .query_row(
            "SELECT public_key FROM Recipients WHERE recipient_id=0 AND suite=1",
            [],
            |row| row.get(0),
        )
        .optional()?;
    ensure!(
        founder.as_deref() == Some(writer.certificate().identity().recipient_key().as_bytes()),
        "Format 1 founder does not match the certified writer"
    );
    Ok(())
}

/// Library writer bound to a locked catalog and a checked term credential.
pub struct Format1Writer<'a> {
    catalog: &'a SqliteCatalog,
    credential: WriterCredential,
    outranked: bool,
    lock: &'a CatalogLock,
}

impl Format1Writer<'_> {
    /// Get the credential only while this writer can write.
    ///
    /// # Errors
    /// Refuses an outranked or superseded writer or an unfinished term change.
    pub fn credential(&self) -> Result<&WriterCredential> {
        self.epoch()?;
        Ok(&self.credential)
    }

    /// Read the current epoch, refusing a superseded writer.
    ///
    /// # Errors
    /// Returns a catalog or credential binding error.
    pub fn epoch(&self) -> Result<Epoch> {
        let db = self.catalog.pool.get()?;
        Ok(self.state(&db)?.epoch)
    }

    fn state(&self, db: &Connection) -> Result<State> {
        ensure!(!self.outranked, "{OUTRANKED}");
        let state = State::require(db)?.require_ready()?;
        ensure!(
            state.matches(&self.credential),
            "Format 1 writer term has changed"
        );
        Ok(state)
    }

    fn transaction<T>(
        &self,
        write: impl FnOnce(&Transaction<'_>, State) -> Result<T>,
    ) -> Result<T> {
        self.catalog.ensure_writer_lock(self.lock)?;
        let mut db = self.catalog.pool.get()?;
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let out = write(&tx, self.state(&tx)?)?;
        tx.commit()?;
        Ok(out)
    }
}

pub(super) fn check(db: &Connection) -> Result<()> {
    people::check(db, State::read(db)?.is_some())?;
    sessions::check(db)
}

#[cfg(test)]
mod tests;
