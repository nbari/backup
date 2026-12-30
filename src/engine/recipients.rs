//! The recipients of a backup (design of issue #45, §5).
//!
//! Every recipient is a co-owner: its phrase opens every pack key and every
//! catalog published while it is active, and its slot gives it the naming key
//! and the catalog key, with which it can run the backup, publish its
//! catalog and add or remove recipients. The founding recipient's phrase is
//! the backup's identity: it derives those keys, and it cannot be removed.
//!
//! Adding a recipient takes the phrase of a recipient that is active (to
//! unwrap the pack keys), never the new recipient's: its row is made with
//! its slot in state 'adding' (one transaction), every live key is wrapped to
//! it a page at a time (one transaction a page), and it is made active
//! (one transaction) once every live key has its wrap, which owes every
//! destination a fresh publication. Removing one sets it 'removing' (one
//! transaction), removes its wraps a page at a time, then its row. A stop at
//! any point leaves what was committed; the same command again goes on from
//! there. Removing is not revocation: what was published before stays
//! readable with the removed phrase, which keeps the naming key and the
//! catalog key.

use crate::{
    db::sqlite::{Recipient, RecipientState, SqliteCatalog, admission},
    engine::{catalog_pages::slot::Slot, lock::CatalogLock, wkey},
    storage::Namespace,
    utils::{
        chunk::PackKey,
        crypto::{BackupKeys, Identity, backup_keys, content_keypair},
        recipient::{Reference, parse_new_recipient, parse_recipient, recipient_string},
    },
};
use anyhow::{Context as _, Result, anyhow, bail, ensure};
use bip39::{Language, Mnemonic};
use std::path::{Path, PathBuf};
use x25519_dalek::PublicKey;
use zeroize::Zeroizing;

pub(crate) const ENTER_COMPLETE_PHRASE: &str = "enter the complete phrase, all its words in order";

pub(crate) fn parse_phrase(phrase: &str) -> Result<Mnemonic> {
    Mnemonic::parse_in_normalized(Language::English, phrase.trim()).map_err(|_| {
        anyhow!("Invalid recovery mnemonic. Rerun the command and {ENTER_COMPLETE_PHRASE}.")
    })
}

#[cfg(test)]
pub(crate) mod tests;

/// Keys per page of a rewrap or a removal: what a page holds in memory, and
/// what one transaction writes.
#[cfg(not(test))]
pub(crate) const PAGE: usize = 1024;
#[cfg(test)]
pub(crate) const PAGE: usize = 64;

/// What a removal is told as, whenever it is made: removing is not
/// revocation.
pub const NOT_REVOCATION: &str = "Newly sealed chunks and new catalogs are not sealed to that \
     entry. Reused pack keys and inherited catalog pieces can still be readable. Removing is \
     not revocation: a recipient keeps the keys they obtained and can still open what was \
     sealed to them. Use a new phrase for a separate backup with different keys.";

/// The keys a phrase unlocks a backup with, and the recipient it is of.
pub struct Unlocked {
    /// The backup's identity, and the recipient's own private key.
    pub keys: BackupKeys,
    /// The public key of the phrase that was given: the recipient's own,
    /// which a wrap is selected by. The founding one is also the backup's
    /// identity.
    pub own: PublicKey,
    /// The number of its recipient.
    pub recipient: i64,
}

/// The keys the phrase `mnemonic` unlocks backup `name` with: the founding
/// phrase derives them; the phrase of another recipient that is active opens
/// its slot for the naming key and the catalog key. Only the recipient's own
/// keypair is derived from such a phrase.
///
/// # Errors
/// Returns an error if the phrase is not of a recipient of the backup, is of
/// one that is being added or removed, or its slot does not open with it.
pub fn unlock(catalog: &SqliteCatalog, mnemonic: &Mnemonic, name: &str) -> Result<Unlocked> {
    let public_key = catalog.public_key()?;
    let (private_key, own) = content_keypair(mnemonic)?;
    let wrong_phrase = || {
        anyhow!(
            "Incorrect mnemonic for backup \"{name}\". Use an active recipient's phrase: \
             rerun the command and {ENTER_COMPLETE_PHRASE}."
        )
    };
    let recipient = catalog.recipient(&own)?.ok_or_else(wrong_phrase)?;
    let Some(slot) = recipient.slot else {
        // The founding recipient, whose phrase derives the keys. The bytes are
        // compared with the backup's public key: two encodings of one point
        // compare equal as keys, and a key is wrapped to the bytes on record.
        ensure!(own.as_bytes() == public_key.as_bytes(), wrong_phrase());
        return Ok(Unlocked {
            keys: backup_keys(mnemonic)?,
            own,
            recipient: recipient.id,
        });
    };
    match recipient.state {
        RecipientState::Active => {}
        RecipientState::Adding => bail!(
            "This phrase is of a recipient of backup \"{name}\" that is still being added: it \
             unlocks the backup once the add is finished (`backup edit {name} --add-recipient` \
             again, with the phrase of an active recipient)"
        ),
        RecipientState::Removing => bail!(
            "This phrase is of a recipient of backup \"{name}\" that is being removed: it is no \
             longer given new keys, and does not unlock the backup"
        ),
    }
    let opened = Slot(slot)
        .open(&private_key, &Namespace::of(&public_key))
        .with_context(|| {
            format!("The slot of this recipient of backup \"{name}\" does not open with its phrase")
        })?;
    Ok(Unlocked {
        keys: BackupKeys {
            identity: Identity {
                public_key,
                naming_key: opened.naming_key,
                catalog_key: opened.catalog_key,
            },
            private_key,
        },
        own,
        recipient: recipient.id,
    })
}

/// A recipient as it is listed: by its recipient string, never by key
/// material.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Listed {
    pub string: String,
    pub state: RecipientState,
    pub founding: bool,
}

impl From<&Recipient> for Listed {
    fn from(recipient: &Recipient) -> Self {
        Self {
            string: recipient_string(&recipient.public_key),
            state: recipient.state,
            founding: recipient.founding(),
        }
    }
}

/// The recipients of the backup of `catalog`, by number.
///
/// # Errors
/// Returns an error if the catalog cannot be read.
pub fn listing(catalog: &SqliteCatalog) -> Result<Vec<Listed>> {
    Ok(catalog.recipients()?.iter().map(Listed::from).collect())
}

/// The reference of backup `name`, from its key cache: none when there is no
/// cache.
///
/// # Errors
/// Returns an error if the catalog or the cache cannot be read, or the cache
/// is refused.
pub fn reference(config_dir: &Path, name: &str, catalog: &SqliteCatalog) -> Result<Option<String>> {
    let public_key = catalog.public_key()?;
    Ok(wkey::load_keys(config_dir, name, &public_key)?.map(|keys| {
        Reference::of(&Identity {
            public_key,
            naming_key: keys.naming_key,
            catalog_key: keys.catalog_key,
        })
        .to_string()
    }))
}

/// Asks for a phrase.
pub type AskPhrase = Box<dyn FnOnce() -> Result<Zeroizing<String>>>;

/// What [`add`] did.
#[derive(Debug)]
pub struct Added {
    /// The recipient string of the recipient added.
    pub string: String,
    /// The reference to give it with its phrase.
    pub reference: String,
    /// Whether an add that was stopped was taken up again.
    pub resumed: bool,
    /// How many keys were wrapped to it by this command.
    pub wrapped: u64,
    /// The length of the catalog: about what each destination is sent again.
    pub catalog_len: u64,
}

/// Lock backup `name` in `config_dir` for a change of its recipients and
/// admit its catalog before opening it.
fn locked(config_dir: &Path, name: &str) -> Result<(CatalogLock, SqliteCatalog, PathBuf)> {
    let config_dir = std::path::absolute(config_dir)?;
    let db_path = config_dir.join(format!("{name}.db"));
    super::ownership::writer(&config_dir, name)?;
    admission::refuse_unsupported_if_known(&db_path)?;
    let lock = CatalogLock::try_acquire_existing(&config_dir, name)?;
    admission::admit_writer(&db_path, &lock)?;
    crate::db::sqlite::pack_reads::ingest(&db_path);
    let catalog = SqliteCatalog::open(&db_path)?;
    Ok((lock, catalog, config_dir))
}

/// Add the recipient whose recipient string is `string` to backup `name`,
/// with the phrase of an active recipient that `ask` gives; or go on with
/// an add of it that was stopped. `progress` is told zero when wrapping
/// starts, then how many keys were wrapped after each page.
///
/// # Errors
/// Returns an error if the string is not one `backup recipient` makes, the backup is
/// busy ([`crate::engine::lock::CatalogBusy`]), the phrase is not one of an
/// active recipient or gives other keys than the key cache, the recipient is
/// the founding one, active or being removed, the backup has 16 recipients,
/// a key cannot be unwrapped, or the catalog cannot be written.
pub fn add(
    (config_dir, name): (&Path, &str),
    string: &str,
    ask: AskPhrase,
    progress: &dyn Fn(u64),
) -> Result<Added> {
    let recipient = parse_new_recipient(string)?;
    let (_lock, catalog, config_dir) = locked(config_dir, name)?;
    let phrase = ask()?;
    let mnemonic = parse_phrase(&phrase)?;
    drop(phrase);
    let unlocked = unlock(&catalog, &mnemonic, name)?;
    let keys = &unlocked.keys;
    if let Some(cached) = wkey::load_keys(&config_dir, name, &keys.public_key)? {
        ensure!(
            *cached.naming_key == *keys.naming_key
                && cached.catalog_key.as_bytes() == keys.catalog_key.as_bytes(),
            "The key cache of \"{name}\" holds other keys than this phrase gives: nothing was \
             changed"
        );
    }
    let slot = Slot::seal(
        &recipient,
        &keys.naming_key,
        &keys.catalog_key,
        &Namespace::of(&keys.public_key),
    )?;
    let begun = catalog.begin_adding(&recipient, &slot.0)?;
    #[cfg(test)]
    stop(Stop::Begun)?;
    progress(0);
    let wrapped = rewrap(&catalog, &unlocked, begun.id(), progress)?;
    #[cfg(test)]
    stop(Stop::Wrapped)?;
    let catalog_len = std::fs::metadata(catalog.db_path())?.len();
    catalog.activate(begun.id())?;
    Ok(Added {
        string: recipient_string(&recipient),
        reference: Reference::of(&keys.identity).to_string(),
        resumed: matches!(begun, crate::db::sqlite::Begun::Resumed(_)),
        wrapped,
        catalog_len,
    })
}

/// Wrap every live key that the recipient `adding` has no wrap of to it, a
/// page at a time, each page in one transaction: the keys are unwrapped
/// with the private key of `unlocked`.
fn rewrap(
    catalog: &SqliteCatalog,
    unlocked: &Unlocked,
    adding: i64,
    progress: &dyn Fn(u64),
) -> Result<u64> {
    let to = catalog
        .recipients()?
        .into_iter()
        .find(|recipient| recipient.id == adding)
        .context("The recipient being added is not on record")?
        .public_key;
    let (mut after, mut wrapped) = (0, 0_u64);
    #[cfg(test)]
    let mut pages = 0;
    loop {
        let page = catalog.unwrapped_page((unlocked.recipient, adding), after, PAGE)?;
        let Some(last) = page.last() else {
            return Ok(wrapped);
        };
        after = last.key_id;
        let mut wraps = Vec::with_capacity(page.len());
        for key in &page {
            let wrap = key
                .wrap
                .as_ref()
                .with_context(|| format!("Key {} has no wrap for this phrase", key.key_id))?;
            let opened = PackKey::unwrap(wrap, &unlocked.keys.private_key)
                .with_context(|| format!("Key {} does not open with this phrase", key.key_id))?;
            wraps.push((key.key_id, opened.wrap(&to)?));
        }
        catalog.record_wraps(adding, &wraps)?;
        wrapped += u64::try_from(page.len())?;
        progress(wrapped);
        #[cfg(test)]
        {
            pages += 1;
            stop(Stop::Pages(pages))?;
        }
    }
}

/// What [`remove`] did.
#[derive(Debug)]
pub struct Removed {
    /// The recipient string of the recipient removed.
    pub string: String,
}

/// Remove the recipient whose recipient string is `string` from backup
/// `name`, or go on with a removal of it that was stopped. No phrase is
/// needed: only rows are removed.
///
/// # Errors
/// Returns an error if the string is not a recipient string, the backup is
/// busy, the recipient is not on record, is the founding one or the last
/// active one, or the catalog cannot be written.
pub fn remove((config_dir, name): (&Path, &str), string: &str) -> Result<Removed> {
    let recipient = parse_recipient(string)?;
    let (_lock, catalog, _) = locked(config_dir, name)?;
    let removing = catalog.begin_removing(&recipient)?;
    #[cfg(test)]
    stop(Stop::Removing)?;
    let mut after = 0;
    #[cfg(test)]
    let mut pages = 0;
    while let Some(end) = catalog.remove_wraps_page(removing, after, PAGE)? {
        after = end;
        #[cfg(test)]
        {
            pages += 1;
            stop(Stop::Pages(pages))?;
        }
    }
    #[cfg(test)]
    stop(Stop::Cleared)?;
    catalog.drop_recipient(removing)?;
    Ok(Removed {
        string: recipient_string(&recipient),
    })
}

/// Where a test stops an add or a removal, as a crash would.
#[cfg(test)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Stop {
    /// Once the row is made or set.
    Begun,
    Removing,
    /// Once this many pages are committed.
    Pages(usize),
    /// Once every live key has its wrap, before the recipient is made
    /// active.
    Wrapped,
    /// Once every wrap of the recipient is removed, before its row is.
    Cleared,
}

#[cfg(test)]
thread_local! {
    pub(crate) static STOP_AT: std::cell::Cell<Option<Stop>> = const { std::cell::Cell::new(None) };
}

#[cfg(test)]
fn stop(at: Stop) -> Result<()> {
    if STOP_AT.get() == Some(at) {
        STOP_AT.set(None);
        bail!("stopped at {at:?}");
    }
    Ok(())
}
