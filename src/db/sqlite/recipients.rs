//! The recipients of a backup and their wraps: adding one (its row, then the
//! wraps of every live key, page by page, then its activation), and removing
//! one (its state, then its wraps, page by page, then its row). Each step is
//! one transaction and can be taken again: a stopped add or remove goes on
//! where it stopped.

use super::{SqliteCatalog, finish_publications};
use crate::utils::chunk::PackKeyWrap;
use anyhow::{Context as _, Result, anyhow, bail, ensure};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use x25519_dalek::PublicKey;

#[cfg(test)]
mod tests;

/// The most recipients a backup has: the founding one and 15 more.
pub(crate) const MAX_RECIPIENTS: usize = 16;
/// The length of a recipient's slot.
const SLOT_LEN: usize = 186;

/// Every recipient, by number. At most 16 rows, read whole.
pub(super) const RECIPIENTS: &str = "SELECT recipient_id, public_key, state, slot FROM Recipients WHERE suite = 0 ORDER BY recipient_id";
/// The recipient of a public key.
pub(super) const RECIPIENT_OF: &str = "SELECT recipient_id, public_key, state, slot FROM Recipients WHERE suite = 0 AND public_key = ?1";
/// The next live keys after `?1` that have no wrap for the recipient `?3`,
/// with the wrap of each for the recipient `?2` (none when it has none).
pub(super) const UNWRAPPED_PAGE: &str =
    "SELECT k.key_id, k.ident, w.ephemeral_public_key, w.wrapped
    FROM Keys AS k NOT INDEXED
    LEFT JOIN KeyWraps AS w ON w.key_id = k.key_id AND w.recipient_id = ?2
    WHERE k.key_id > ?1 AND k.session_id IS NULL AND k.retired = 0 AND NOT EXISTS (
        SELECT 1 FROM KeyWraps AS b WHERE b.key_id = k.key_id AND b.recipient_id = ?3
    )
    ORDER BY k.key_id LIMIT ?4";
/// The first live key without a wrap for the recipient `?1`.
pub(super) const FIRST_UNWRAPPED: &str = "SELECT k.key_id FROM Keys AS k NOT INDEXED
    WHERE k.session_id IS NULL AND k.retired = 0 AND NOT EXISTS (
        SELECT 1 FROM KeyWraps AS w WHERE w.key_id = k.key_id AND w.recipient_id = ?1
    )
    ORDER BY k.key_id LIMIT 1";
/// The last key of the page of `?2` keys after `?1`.
pub(super) const KEY_PAGE_END: &str =
    "SELECT max(key_id) FROM (SELECT key_id FROM Keys WHERE key_id > ?1 ORDER BY key_id LIMIT ?2)";
/// The wraps of the recipient `?1` of the keys after `?2` up to `?3`.
pub(super) const DELETE_WRAPS: &str =
    "DELETE FROM KeyWraps WHERE recipient_id = ?1 AND key_id > ?2 AND key_id <= ?3";
const DROP_RECIPIENT: &str = "DELETE FROM Recipients WHERE recipient_id = ?1 AND suite = 0";
/// The destinations a publication can be owed to: enrolled, not detached.
pub(super) const PUBLISHED_TO: &str =
    "SELECT dest_id FROM Destinations WHERE ident IS NOT NULL AND kind != 'detached'";
/// Every destination with an identity, where a publication can be pending.
pub(super) const WITH_HEADS: &str = "SELECT dest_id FROM Destinations WHERE ident IS NOT NULL";
const CANCEL_PENDING: &str = "UPDATE PublicationHeads SET state = 'cancelled'
    WHERE dest_id = ?1 AND state = 'pending'";
const REQUIRE_FRESH: &str =
    "UPDATE DestinationAttempts SET publication_fresh = 1 WHERE dest_id = ?1";
const CREDITED_CLOSURE_INVALID: &str = "UPDATE PublicationHeads SET closure_valid = 0
    WHERE dest_id = ?1 AND gen = (SELECT acked_gen FROM DestinationState WHERE dest_id = ?1)";

/// Where a recipient is.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RecipientState {
    /// Its wraps are being made; new keys are wrapped to it already.
    Adding,
    /// It is given every key, catalog and head.
    Active,
    /// Its wraps are being removed; it is given nothing new.
    Removing,
}

impl RecipientState {
    fn of(text: &str) -> Result<Self> {
        Ok(match text {
            "adding" => Self::Adding,
            "active" => Self::Active,
            "removing" => Self::Removing,
            other => bail!("A recipient's state is damaged: {}", other.escape_debug()),
        })
    }

    /// How the state is told.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Adding => "being added",
            Self::Active => "active",
            Self::Removing => "being removed",
        }
    }
}

/// A recipient on record.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Recipient {
    pub id: i64,
    pub public_key: PublicKey,
    pub state: RecipientState,
    /// Its slot: none for the founding recipient, whose phrase derives the
    /// keys a slot carries.
    pub slot: Option<[u8; SLOT_LEN]>,
}

impl Recipient {
    /// Whether it is the founding recipient.
    #[must_use]
    pub const fn founding(&self) -> bool {
        self.slot.is_none()
    }
}

/// A live key that the recipient being added has no wrap of yet, with the
/// wrap of the recipient whose phrase opens it.
pub struct Unwrapped {
    pub key_id: i64,
    /// The wrap of the key for the recipient whose phrase was given; none
    /// when it has none.
    pub wrap: Option<PackKeyWrap>,
}

/// What [`SqliteCatalog::begin_adding`] found or made.
#[derive(Debug, Eq, PartialEq)]
pub enum Begun {
    /// The row was made, in state 'adding', with the slot given.
    Made(i64),
    /// The row was there in state 'adding' (a stopped add), and keeps its
    /// slot.
    Resumed(i64),
}

impl Begun {
    #[must_use]
    pub const fn id(&self) -> i64 {
        match self {
            Self::Made(id) | Self::Resumed(id) => *id,
        }
    }
}

fn recipient_of_row(row: &rusqlite::Row<'_>) -> Result<Recipient> {
    let key: Vec<u8> = row.get(1)?;
    let key: [u8; 32] = key
        .try_into()
        .map_err(|_| anyhow!("A recipient's public key is damaged"))?;
    let state: String = row.get(2)?;
    let slot = row
        .get::<_, Option<Vec<u8>>>(3)?
        .map(|slot| {
            <[u8; SLOT_LEN]>::try_from(slot).map_err(|_| anyhow!("A recipient's slot is damaged"))
        })
        .transpose()?;
    Ok(Recipient {
        id: row.get(0)?,
        public_key: PublicKey::from(key),
        state: RecipientState::of(&state)?,
        slot,
    })
}

fn recipients_in(conn: &Connection) -> Result<Vec<Recipient>> {
    let mut stmt = conn.prepare_cached(RECIPIENTS)?;
    let mut rows = stmt.query([])?;
    let mut recipients = Vec::new();
    while let Some(row) = rows.next()? {
        recipients.push(recipient_of_row(row)?);
    }
    Ok(recipients)
}

fn recipient_in(conn: &Connection, public_key: &PublicKey) -> Result<Option<Recipient>> {
    let mut stmt = conn.prepare_cached(RECIPIENT_OF)?;
    let mut rows = stmt.query([public_key.as_bytes().as_slice()])?;
    rows.next()?.map(recipient_of_row).transpose()
}

impl SqliteCatalog {
    /// Every recipient, by number.
    ///
    /// # Errors
    /// Returns an error if the catalog cannot be read.
    pub fn recipients(&self) -> Result<Vec<Recipient>> {
        recipients_in(&*self.pool.get()?)
    }

    /// The recipient whose public key is `public_key`, if there is one.
    ///
    /// # Errors
    /// Returns an error if the catalog cannot be read.
    pub fn recipient(&self, public_key: &PublicKey) -> Result<Option<Recipient>> {
        recipient_in(&*self.pool.get()?, public_key)
    }

    /// What a publication is sealed to: the active recipients, the founding
    /// one first, and the slots of the others in their order, from one read.
    ///
    /// # Errors
    /// Returns an error if the catalog cannot be read or has no founding
    /// recipient that is active.
    pub(crate) fn publication_recipients(&self) -> Result<(Vec<PublicKey>, Vec<[u8; SLOT_LEN]>)> {
        let mut conn = self.pool.get()?;
        let tx = conn.transaction()?;
        let active: Vec<Recipient> = recipients_in(&tx)?
            .into_iter()
            .filter(|recipient| recipient.state == RecipientState::Active)
            .collect();
        let founding = active
            .iter()
            .find(|recipient| recipient.founding())
            .context("The catalog has no active founding recipient")?;
        let mut keys = vec![founding.public_key];
        let mut slots = Vec::new();
        for recipient in &active {
            if let Some(slot) = recipient.slot {
                keys.push(recipient.public_key);
                slots.push(slot);
            }
        }
        Ok((keys, slots))
    }

    /// Begin to add the recipient `public_key` with `slot`, in one
    /// transaction: its row is made in state 'adding', or found so (a stopped
    /// add, whose slot is kept).
    ///
    /// # Errors
    /// Returns an error if the recipient is on record otherwise (the founding
    /// one, active, or being removed), the backup has its 16 recipients, or
    /// the catalog cannot be written.
    pub fn begin_adding(&self, public_key: &PublicKey, slot: &[u8; SLOT_LEN]) -> Result<Begun> {
        let mut conn = self.pool.get()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let recipients = recipients_in(&tx)?;
        if let Some(found) = recipients
            .iter()
            .find(|recipient| recipient.public_key.as_bytes() == public_key.as_bytes())
        {
            return match found.state {
                _ if found.founding() => Err(anyhow!(
                    "This is the founding recipient of the backup: its phrase is the backup's \
                     own, and it is a recipient already"
                )),
                RecipientState::Adding => Ok(Begun::Resumed(found.id)),
                RecipientState::Active => Err(anyhow!(
                    "This recipient is a recipient of the backup already"
                )),
                RecipientState::Removing => Err(anyhow!(
                    "This recipient is being removed: run `backup edit` with --rm-recipient \
                     and it again to finish that first"
                )),
            };
        }
        ensure!(
            recipients.len() < MAX_RECIPIENTS,
            "The backup has {} recipients, the most it can have (the founding one and {} more): \
             remove one first",
            recipients.len(),
            MAX_RECIPIENTS - 1
        );
        let id = tx.query_row(
            "INSERT INTO Recipients (public_key, state, slot) VALUES (?1, 'adding', ?2)
             RETURNING recipient_id",
            params![public_key.as_bytes().as_slice(), slot.as_slice()],
            |row| row.get(0),
        )?;
        tx.commit()?;
        Ok(Begun::Made(id))
    }

    /// The next live keys after `after`, at most `limit` of them, that the
    /// recipient `adding` has no wrap of, each with its wrap for the
    /// recipient `holder`.
    ///
    /// # Errors
    /// Returns an error if the catalog cannot be read.
    pub fn unwrapped_page(
        &self,
        (holder, adding): (i64, i64),
        after: i64,
        limit: usize,
    ) -> Result<Vec<Unwrapped>> {
        let conn = self.pool.get()?;
        let mut stmt = conn.prepare_cached(UNWRAPPED_PAGE)?;
        let mut rows = stmt.query(params![after, holder, adding, i64::try_from(limit)?])?;
        let mut page = Vec::with_capacity(limit);
        while let Some(row) = rows.next()? {
            let wrap = match (row.get::<_, Option<Vec<u8>>>(2)?, row.get(3)?) {
                (Some(ephemeral), Some(wrapped)) => Some(PackKeyWrap {
                    key_id: row.get(1)?,
                    ephemeral_public_key: ephemeral
                        .try_into()
                        .map_err(|_| anyhow!("A key wrap is damaged"))?,
                    wrapped,
                }),
                _ => None,
            };
            page.push(Unwrapped {
                key_id: row.get(0)?,
                wrap,
            });
        }
        Ok(page)
    }

    /// Record the wraps of a page of keys for the recipient `adding`, which
    /// must still be being added, in one transaction. A wrap on record
    /// already is kept.
    ///
    /// # Errors
    /// Returns an error if the recipient is not being added any more, or
    /// the catalog cannot be written.
    pub fn record_wraps(&self, adding: i64, wraps: &[(i64, PackKeyWrap)]) -> Result<()> {
        let mut conn = self.pool.get()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        still_in(&tx, adding, RecipientState::Adding)?;
        {
            let mut insert = tx.prepare_cached(
                "INSERT INTO KeyWraps (key_id, recipient_id, ephemeral_public_key, wrapped)
                 VALUES (?1, ?2, ?3, ?4) ON CONFLICT (key_id, recipient_id) DO NOTHING",
            )?;
            for (key_id, wrap) in wraps {
                insert.execute(params![
                    key_id,
                    adding,
                    wrap.ephemeral_public_key.as_slice(),
                    wrap.wrapped
                ])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// Make the recipient `adding` active, in one transaction, once every
    /// live key has its wrap: from then on every publication carries its
    /// slot and is wrapped to it. Every destination is owed a fresh
    /// publication (one that inherits nothing it could not open), and every
    /// pending publication, sealed without it, is given up.
    ///
    /// # Errors
    /// Returns an error if the recipient is not being added, a live key has
    /// no wrap for it, or the catalog cannot be written.
    pub fn activate(&self, adding: i64) -> Result<()> {
        let mut conn = self.pool.get()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        still_in(&tx, adding, RecipientState::Adding)?;
        let unwrapped: Option<i64> = tx
            .prepare_cached(FIRST_UNWRAPPED)?
            .query_row([adding], |row| row.get(0))
            .optional()?;
        if let Some(key) = unwrapped {
            bail!("Key {key} has no wrap for the recipient being added yet");
        }
        tx.execute(
            "UPDATE Recipients SET state = 'active' WHERE recipient_id = ?1 AND suite = 0",
            [adding],
        )?;
        for dest_id in ids(&tx, PUBLISHED_TO)? {
            tx.prepare_cached(REQUIRE_FRESH)?.execute([dest_id])?;
            tx.prepare_cached(CREDITED_CLOSURE_INVALID)?
                .execute([dest_id])?;
        }
        cancel_pending(&tx)?;
        tx.commit()?;
        Ok(())
    }

    /// Begin to remove the recipient `public_key`, in one transaction: it is
    /// set 'removing', and from then on nothing new is wrapped to it. When
    /// it was active, every pending publication (wrapped to it, with its
    /// slot) is given up. A recipient being removed already is found so.
    ///
    /// # Errors
    /// Returns an error if it is not on record, is the founding recipient,
    /// or is the last active one, or the catalog cannot be written.
    pub fn begin_removing(&self, public_key: &PublicKey) -> Result<i64> {
        let mut conn = self.pool.get()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let found = recipient_in(&tx, public_key)?
            .context("This recipient is not a recipient of the backup: nothing was removed")?;
        ensure!(
            !found.founding(),
            "This is the founding recipient: its phrase is the backup's identity and derives the \
             keys every recipient holds, so it cannot be removed. Make a new backup instead"
        );
        let active = recipients_in(&tx)?
            .iter()
            .filter(|recipient| recipient.state == RecipientState::Active)
            .count();
        ensure!(
            found.state != RecipientState::Active || active > 1,
            "This is the last active recipient of the backup: it cannot be removed"
        );
        if found.state != RecipientState::Removing {
            tx.execute(
                "UPDATE Recipients SET state = 'removing' WHERE recipient_id = ?1 AND suite = 0",
                [found.id],
            )?;
            if found.state == RecipientState::Active {
                cancel_pending(&tx)?;
            }
        }
        tx.commit()?;
        Ok(found.id)
    }

    /// Remove the wraps of the recipient `removing` of the next `limit` keys
    /// after `after`, in one transaction. Returns the last key of the page,
    /// or none when there was no key after `after`.
    ///
    /// # Errors
    /// Returns an error if the recipient is not being removed, or the
    /// catalog cannot be written.
    pub fn remove_wraps_page(
        &self,
        removing: i64,
        after: i64,
        limit: usize,
    ) -> Result<Option<i64>> {
        let mut conn = self.pool.get()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        still_in(&tx, removing, RecipientState::Removing)?;
        let end: Option<i64> = tx
            .prepare_cached(KEY_PAGE_END)?
            .query_row(params![after, i64::try_from(limit)?], |row| row.get(0))?;
        if let Some(end) = end {
            tx.prepare_cached(DELETE_WRAPS)?
                .execute(params![removing, after, end])?;
        }
        tx.commit()?;
        Ok(end)
    }

    /// Remove the row of the recipient `removing` once its wraps are gone.
    ///
    /// # Errors
    /// Returns an error if it is not being removed, a wrap of it is left,
    /// or the catalog cannot be written.
    pub fn drop_recipient(&self, removing: i64) -> Result<()> {
        let mut conn = self.pool.get()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        still_in(&tx, removing, RecipientState::Removing)?;
        tx.execute(DROP_RECIPIENT, [removing])
            .context("The recipient still has wraps")?;
        tx.commit()?;
        Ok(())
    }
}

/// Refuse unless the recipient `id` is in `state`.
fn still_in(conn: &Connection, id: i64, state: RecipientState) -> Result<()> {
    let found: Option<String> = conn
        .prepare_cached("SELECT state FROM Recipients WHERE recipient_id = ?1 AND suite = 0")?
        .query_row([id], |row| row.get(0))
        .optional()?;
    match found {
        Some(found) if RecipientState::of(&found)? == state => Ok(()),
        Some(found) => bail!(
            "The recipient is {}, not {}",
            RecipientState::of(&found)?.word(),
            state.word()
        ),
        None => bail!("The recipient is not on record any more"),
    }
}

fn ids(conn: &Connection, sql: &str) -> Result<Vec<i64>> {
    conn.prepare_cached(sql)?
        .query_map([], |row| row.get(0))?
        .collect::<rusqlite::Result<_>>()
        .map_err(Into::into)
}

/// Give up every pending publication: its head and objects were sealed for
/// recipients that are not those on record now. Its generation is not used
/// again, and its head evidence stays.
fn cancel_pending(tx: &rusqlite::Transaction<'_>) -> Result<()> {
    for dest_id in ids(tx, WITH_HEADS)? {
        tx.prepare_cached(CANCEL_PENDING)?.execute([dest_id])?;
    }
    finish_publications(tx)?;
    Ok(())
}
