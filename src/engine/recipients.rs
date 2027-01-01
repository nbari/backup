//! Grants and removals for format 1 sessions and certified writer terms.
use crate::{
    db::sqlite::{
        SqliteCatalog, admission,
        format1::{Format1Writer, RecipientState, SessionGrant},
    },
    engine::{lock::CatalogLock, wkey},
    format1::{
        hpke::{BackupKeys, Member, Role},
        kem::RecipientKey,
        text::{SecretText, WriterCredential},
        tree::{FounderRoot, Root},
        words::Words,
    },
};
use anyhow::{Context as _, Result, anyhow, bail, ensure};
use std::{path::Path, sync::Arc};
use zeroize::Zeroizing;

pub(crate) const ENTER_COMPLETE_PHRASE: &str = "enter the complete phrase, all its words in order";

pub(crate) fn parse_phrase(phrase: &str) -> Result<Words> {
    Words::parse(SecretText::new(phrase.to_owned())).map_err(|_| {
        anyhow!("The 24 recovery words are invalid. Rerun the command and {ENTER_COMPLETE_PHRASE}.")
    })
}

#[cfg(test)]
pub(crate) mod tests;

#[cfg(not(test))]
pub(crate) const PAGE: usize = 256;
#[cfg(test)]
pub(crate) const PAGE: usize = 16;

pub const NOT_REVOCATION: &str = "Removing is not revocation: a recipient keeps the keys they obtained and can still open what was sealed to them. Use a new phrase for a separate backup with different keys.";

/// Session access for one recipient. The local writer file never supplies the private key.
pub struct Unlocked {
    pub root: Root,
    pub recipient: i64,
    member: Member,
    founder: Option<FounderRoot>,
}

impl Unlocked {
    /// Opening a publication as the founder needs no slot, including in earlier terms.
    #[must_use]
    pub fn credential(&self) -> crate::engine::format1::ReadCredential<'_> {
        use crate::engine::format1::ReadCredential;
        if let Some(founder) = &self.founder {
            return ReadCredential::Founder(founder);
        }
        match &self.member {
            Member::CoOwner(writer) => ReadCredential::Writer(writer),
            Member::Reader(_) => ReadCredential::Member(&self.root),
        }
    }

    #[must_use]
    pub fn backup_keys(&self) -> &BackupKeys {
        match &self.member {
            Member::CoOwner(w) => w.backup_keys(),
            Member::Reader(r) => r.backup_keys(),
        }
    }

    pub(crate) fn into_writer(self) -> Result<WriterCredential> {
        match self.member {
            Member::CoOwner(w) => Ok(*w),
            Member::Reader(_) => bail!("A reader cannot write to this backup"),
        }
    }
}

/// Open only the slot belonging to these words in the catalog's certified epoch.
///
/// # Errors
/// Refuses an inactive recipient, wrong phrase, or a slot not bound to the recorded term.
pub fn unlock(catalog: &SqliteCatalog, words: Words, name: &str) -> Result<Unlocked> {
    let text = words.to_text()?;
    let root = Root::from_words(words)?;
    let own = root.recipient_key()?;
    let person = catalog.people()?.into_iter().find(|r| r.key.as_bytes() == own.as_bytes())
        .ok_or_else(|| anyhow!("These 24 recovery words do not match backup \"{name}\". Use an active recipient's phrase: rerun the command and {ENTER_COMPLETE_PHRASE}."))?;
    match person.state {
        RecipientState::Active => {}
        RecipientState::Adding => bail!(
            "This recipient of {name} is still being added; repeat the add with an active co-owner's words"
        ),
        RecipientState::Removing => {
            bail!("This phrase belongs to a recipient of {name} that is being removed")
        }
    }
    let (cert, epoch) = catalog.certificate()?;
    let (member, founder) = if let Some(role) = person.role {
        let slot = person
            .slot
            .context("The active recipient's slot is missing")?;
        (root.open_slot(&slot, &cert, epoch, role)?, None)
    } else {
        let founder = FounderRoot::from_words(Words::parse(text)?)?;
        (
            Member::CoOwner(Box::new(founder.recover_writer(&cert)?)),
            Some(founder),
        )
    };
    Ok(Unlocked {
        root,
        recipient: person.id,
        member,
        founder,
    })
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Listed {
    pub string: String,
    pub state: RecipientState,
    pub founding: bool,
}

/// # Errors
/// Returns an error if a recipient cannot be read or encoded.
pub fn listing(catalog: &SqliteCatalog) -> Result<Vec<Listed>> {
    catalog
        .people()?
        .into_iter()
        .map(|p| {
            Ok(Listed {
                string: p.key.to_recipient_text()?,
                state: p.state,
                founding: p.id == 0,
            })
        })
        .collect()
}

/// # Errors
/// Refuses a catalog with no format 1 identity.
pub fn reference(_: &Path, _: &str, catalog: &SqliteCatalog) -> Result<Option<String>> {
    Ok(Some(catalog.backup_id()?.to_reference_text()?))
}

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
    /// Publication outcomes, including disks that did not receive the grant.
    pub publication: Vec<String>,
}

/// Lock backup `name` in `config_dir` for a change of its recipients and
/// admit its catalog before opening it.
fn locked(config_dir: &Path, name: &str) -> Result<(Arc<CatalogLock>, SqliteCatalog)> {
    let config_dir = std::path::absolute(config_dir)?;
    let db_path = config_dir.join(format!("{name}.db"));
    super::ownership::writer(&config_dir, name)?;
    admission::refuse_unsupported_if_known(&db_path)?;
    let lock = CatalogLock::try_acquire_existing(&config_dir, name)?;
    admission::admit_writer(&db_path, &lock)?;
    crate::db::sqlite::pack_reads::ingest(&db_path);
    let catalog = SqliteCatalog::open(&db_path)?;
    Ok((Arc::new(lock), catalog))
}

fn parse_recipient(string: &str) -> Result<RecipientKey> {
    ensure!(
        !string.trim().starts_with("backup-ref-"),
        "This is a backup reference, not a recipient string"
    );
    RecipientKey::from_recipient_text(string)
        .context("This recipient string was not made by `backup recipient`")
}

/// Add or resume a co-owner without rewriting packs. Only complete session coverage activates the slot.
///
/// # Errors
/// Refuses invalid keys, non-writers, damaged wraps or a busy catalog.
pub fn add(
    (config_dir, name): (&Path, &str),
    string: &str,
    ask: AskPhrase,
    progress: &dyn Fn(u64),
) -> Result<Added> {
    let key = parse_recipient(string)?;
    let (lock, catalog) = locked(config_dir, name)?;
    let phrase = ask()?;
    let unlocked = unlock(&catalog, parse_phrase(&phrase)?, name)?;
    let Member::CoOwner(owner) = &unlocked.member else {
        bail!("Adding a recipient requires founder or co-owner words")
    };
    let writer = wkey::ensure_writer(&catalog, &lock, name, || Ok(phrase))?;
    // Validate that the slot's shared secret is the one used by this writer, even when no sessions exist yet.
    let check = |k: &BackupKeys| -> Result<_> {
        Ok(k.content_id_key()?.identify(b"check recipient grant"))
    };
    ensure!(
        check(owner.backup_keys())? == check(writer.credential()?.backup_keys())?,
        "Writer file and phrase give different backup keys"
    );
    let existing = catalog
        .people()?
        .into_iter()
        .find(|p| p.key.as_bytes() == key.as_bytes());
    let resumed = existing.is_some();
    let id = if let Some(p) = existing {
        ensure!(p.id != 0, "This is the founding recipient of the backup");
        ensure!(
            p.state == RecipientState::Adding && p.role == Some(Role::CoOwner),
            "This recipient is a recipient of the backup already"
        );
        p.id
    } else {
        writer.add_recipient(
            &key,
            Role::CoOwner,
            None,
            crate::db::sqlite::history::unix_seconds(std::time::SystemTime::now()),
        )?
    };
    #[cfg(test)]
    stop(Stop::Begun)?;
    progress(0);
    let wrapped = rewrap(&writer, &unlocked, &key, id, progress)?;
    #[cfg(test)]
    stop(Stop::Wrapped)?;
    writer.confirm_recipient(
        id,
        &SessionGrant {
            backup: owner.backup(),
            recipient: &key.fingerprint(),
            wraps: &[],
        },
    )?;
    Ok(Added {
        string: key.to_recipient_text()?,
        reference: owner.backup().to_reference_text()?,
        resumed,
        wrapped,
        publication: super::edit::publish_edit(&catalog, &lock, true)?,
    })
}

fn rewrap(
    writer: &Format1Writer<'_>,
    unlocked: &Unlocked,
    key: &RecipientKey,
    id: i64,
    progress: &dyn Fn(u64),
) -> Result<u64> {
    let own = unlocked.root.recipient_key()?.fingerprint();
    let credential = writer.credential()?;
    let mut total = 0;
    #[cfg(test)]
    let mut pages = 0;
    loop {
        let (to, page) = writer.missing_page(id, i64::try_from(PAGE)?)?;
        ensure!(
            to.as_bytes() == key.fingerprint().as_bytes(),
            "Session grant names a different recipient"
        );
        if page.is_empty() {
            return Ok(total);
        }
        let wraps = page
            .into_iter()
            .map(|item| {
                let (_, source) = item
                    .sources
                    .into_iter()
                    .find(|(f, _)| f.as_bytes() == own.as_bytes())
                    .context("Session is missing the active co-owner's wrap")?;
                Ok((
                    item.ident,
                    credential.rewrap_session(&unlocked.root, key, &item.ident, &source)?,
                ))
            })
            .collect::<Result<Vec<_>>>()?;
        writer.save_wrap_page(id, &wraps)?;
        total += u64::try_from(wraps.len())?;
        progress(total);
        #[cfg(test)]
        {
            pages += 1;
            stop(Stop::Pages(pages))?;
        }
    }
}

#[derive(Debug)]
pub struct Removed {
    pub string: String,
    pub publication: Vec<String>,
}

/// Remove a reader or start a new certified term to remove a co-owner.
///
/// # Errors
/// Refuses the founder, unknown recipients, or an unauthorized term change.
pub fn remove((config_dir, name): (&Path, &str), string: &str, ask: AskPhrase) -> Result<Removed> {
    let key = parse_recipient(string)?;
    let (lock, catalog) = locked(config_dir, name)?;
    let ask = wkey::restored_writer(&catalog, &lock, name, ask)?;
    let writer = catalog.format1_writer(&lock)?;
    let p = catalog
        .people()?
        .into_iter()
        .find(|p| p.key.as_bytes() == key.as_bytes())
        .context("This is not a recipient of the backup")?;
    let role = p
        .role
        .context("This is the founding recipient of the backup")?;
    if p.state != RecipientState::Removing {
        let next = if role == Role::CoOwner {
            let founder = FounderRoot::from_words(parse_phrase(&ask()?)?)?;
            Some(writer.replacement(&founder)?)
        } else {
            None
        };
        writer.remove_recipient(p.id, next)?;
        #[cfg(test)]
        stop(Stop::Removing)?;
    }
    Ok(Removed {
        string: key.to_recipient_text()?,
        publication: super::edit::publish_edit(&catalog, &lock, true)
            .map_err(|err| anyhow!("{err:#}. {NOT_REVOCATION}"))?,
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
