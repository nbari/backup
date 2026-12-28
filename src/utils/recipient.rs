//! The two strings a recipient of a backup deals in.
//!
//! A **recipient string** is what a recipient gives the owner of a backup:
//! `backup-recipient-` ‖ hex(public key) ‖ hex(4-byte check). The public key
//! is the X25519 key that [`backup_keys`] derives from the recipient's own
//! phrase; the check, BLAKE3 in key-derivation mode over the key, catches a
//! mistyped string. It tells only that public key.
//!
//! A **backup reference** is what the owner gives a recipient, to keep with
//! their phrase: `backup-ref-` ‖ hex(founding public key) ‖ hex(16-byte
//! commitment) ‖ hex(4-byte check). The founding public key is the backup's
//! identity (it gives its namespace at a destination); the commitment, BLAKE3
//! in key-derivation mode over that key, the naming key and the catalog key,
//! lets a recipient tell the keys a destination offers them for the genuine
//! backup's, which nobody who does not hold those keys can make match. It
//! tells the founding public key and nothing of the two keys.
//!
//! Both are public by design. Neither is ever taken for the other.
//!
//! [`backup_keys`]: crate::utils::crypto::backup_keys

use super::crypto::{Identity, encrypt};
use anyhow::{Result, anyhow, bail};
use std::fmt;
use x25519_dalek::PublicKey;

/// The start of a recipient string.
pub const RECIPIENT_PREFIX: &str = "backup-recipient-";
/// The start of a backup reference.
pub const REFERENCE_PREFIX: &str = "backup-ref-";
const RECIPIENT_CHECK: &str = "backup 2026-12-19 recipient string v1";
const COMMITMENT: &str = "backup 2026-12-19 backup reference v1";
const REFERENCE_CHECK: &str = "backup 2026-12-19 reference string v1";
const CHECK_LEN: usize = 4;
const COMMITMENT_LEN: usize = 16;
/// The length of a recipient string.
const RECIPIENT_LEN: usize = RECIPIENT_PREFIX.len() + 2 * (32 + CHECK_LEN);
/// The length of a backup reference.
const REFERENCE_LEN: usize = REFERENCE_PREFIX.len() + 2 * (32 + COMMITMENT_LEN + CHECK_LEN);

fn derived<const N: usize>(context: &str, parts: &[&[u8]]) -> [u8; N] {
    let mut hasher = blake3::Hasher::new_derive_key(context);
    for part in parts {
        hasher.update(part);
    }
    let mut out = [0; N];
    hasher.finalize_xof().fill(&mut out);
    out
}

/// The recipient string of `public_key`.
#[must_use]
pub fn recipient_string(public_key: &PublicKey) -> String {
    let check: [u8; CHECK_LEN] = derived(RECIPIENT_CHECK, &[public_key.as_bytes()]);
    format!(
        "{RECIPIENT_PREFIX}{}{}",
        hex::encode(public_key.as_bytes()),
        hex::encode(check)
    )
}

/// The public key a recipient string gives.
///
/// # Errors
/// Returns an error, which never quotes what was given (it may be anything
/// pasted by mistake, a phrase included), if `text` is a backup reference,
/// does not start as a recipient string, is not of its length or not
/// hexadecimal, is mistyped (its check does not match), or gives a key that
/// nothing can be wrapped to.
pub fn parse_recipient(text: &str) -> Result<PublicKey> {
    let text = text.trim();
    if text.starts_with(REFERENCE_PREFIX) {
        bail!(
            "This is a backup reference, not a recipient string: a recipient string starts \
             with \"{RECIPIENT_PREFIX}\", and the recipient makes it with `backup recipient`"
        );
    }
    let bytes = decoded(text, RECIPIENT_PREFIX, RECIPIENT_LEN, "A recipient string")?;
    let (key, check) = bytes
        .split_first_chunk::<32>()
        .ok_or_else(|| anyhow!("A recipient string is cut short"))?;
    let public_key = PublicKey::from(*key);
    if derived::<CHECK_LEN>(RECIPIENT_CHECK, &[key]).as_slice() != check {
        bail!("This recipient string is mistyped: its check does not match. Copy it again");
    }
    wrappable(&public_key, "recipient string")?;
    Ok(public_key)
}

/// The public key a recipient string to add gives: [`parse_recipient`], and
/// the key must be written the one way `backup recipient` writes it.
///
/// X25519 takes other spellings of the same key (a value of 2^255 - 19 or
/// more, or the top bit set), but a wrap is bound to the bytes it was made
/// for: the phrase gives the canonical ones, and could not open it. Removing
/// a recipient takes [`parse_recipient`] alone, so that one added under such
/// a spelling by an earlier release can still be removed.
///
/// # Errors
/// Returns an error as [`parse_recipient`] does, or if the key is written in
/// another way.
pub fn parse_new_recipient(text: &str) -> Result<PublicKey> {
    let public_key = parse_recipient(text)?;
    if !canonical(public_key.as_bytes()) {
        bail!(
            "This recipient string was not made by `backup recipient`: its key is written in a \
             way the recipient's phrase could not open. Ask them for the string that \
             `backup recipient` prints. If this one is listed as being added, take it out \
             with `--rm-recipient`"
        );
    }
    Ok(public_key)
}

/// Whether `key` is less than 2^255 - 19, as X25519 writes every public key.
fn canonical(key: &[u8; 32]) -> bool {
    /// 2^255 - 19, little endian.
    const PRIME: [u8; 32] = {
        let mut prime = [0xff; 32];
        prime[0] = 0xed;
        prime[31] = 0x7f;
        prime
    };
    key.iter().rev().lt(PRIME.iter().rev())
}

/// The hexadecimal after `prefix` of `text`, which must be `len` long.
fn decoded(text: &str, prefix: &str, len: usize, what: &str) -> Result<Vec<u8>> {
    let Some(rest) = text.strip_prefix(prefix) else {
        bail!("{what} starts with \"{prefix}\"; this does not");
    };
    if text.len() != len {
        bail!(
            "{what} is {len} characters long; this is {}",
            text.chars().count()
        );
    }
    hex::decode(rest).map_err(|_| anyhow!("{what} is hexadecimal after \"{prefix}\"; this is not"))
}

/// Refuse a public key that nothing can be wrapped to (a point of low order,
/// whose shared secret would be known to anyone): a trial wrap tells, before
/// anything is written.
fn wrappable(public_key: &PublicKey, what: &str) -> Result<()> {
    encrypt(&[0; 32], public_key, b"backup recipient string trial")
        .map(drop)
        .map_err(|_| {
            anyhow!("The key of this {what} is not one a key can be wrapped to: it is refused")
        })
}

/// A backup reference: the backup's founding public key and the commitment
/// to its naming key and catalog key.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Reference {
    public_key: PublicKey,
    commitment: [u8; COMMITMENT_LEN],
}

impl Reference {
    /// The reference of the backup of `identity`.
    #[must_use]
    pub fn of(identity: &Identity) -> Self {
        Self {
            public_key: identity.public_key,
            commitment: commitment(
                &identity.public_key,
                &identity.naming_key,
                identity.catalog_key.as_bytes(),
            ),
        }
    }

    /// The reference a string gives.
    ///
    /// # Errors
    /// Returns an error, which never quotes what was given, if `text` is a
    /// recipient string, does not start as a reference, is not of its length
    /// or not hexadecimal, is mistyped, or gives a key that nothing can be
    /// wrapped to.
    pub fn parse(text: &str) -> Result<Self> {
        let text = text.trim();
        if text.starts_with(RECIPIENT_PREFIX) {
            bail!(
                "This is a recipient string, not a backup reference: a backup reference starts \
                 with \"{REFERENCE_PREFIX}\", and the owner of the backup gives it when the \
                 recipient is added"
            );
        }
        let bytes = decoded(text, REFERENCE_PREFIX, REFERENCE_LEN, "A backup reference")?;
        let (key, rest) = bytes
            .split_first_chunk::<32>()
            .ok_or_else(|| anyhow!("A backup reference is cut short"))?;
        let (commitment, check) = rest
            .split_first_chunk::<COMMITMENT_LEN>()
            .ok_or_else(|| anyhow!("A backup reference is cut short"))?;
        if derived::<CHECK_LEN>(REFERENCE_CHECK, &[key, commitment]).as_slice() != check {
            bail!("This backup reference is mistyped: its check does not match. Copy it again");
        }
        let public_key = PublicKey::from(*key);
        wrappable(&public_key, "backup reference")?;
        Ok(Self {
            public_key,
            commitment: *commitment,
        })
    }

    /// The backup's founding public key: its identity.
    #[must_use]
    pub const fn public_key(&self) -> &PublicKey {
        &self.public_key
    }

    /// Whether `naming_key` and `catalog_key` are the keys of this backup.
    #[must_use]
    pub fn matches(&self, naming_key: &[u8; 32], catalog_key: &[u8; 32]) -> bool {
        let found = commitment(&self.public_key, naming_key, catalog_key);
        // Compared whole, without a shortcut at the first difference.
        found
            .iter()
            .zip(self.commitment)
            .fold(0, |acc, (a, b)| acc | (a ^ b))
            == 0
    }
}

fn commitment(
    public_key: &PublicKey,
    naming_key: &[u8; 32],
    catalog_key: &[u8; 32],
) -> [u8; COMMITMENT_LEN] {
    derived(
        COMMITMENT,
        &[public_key.as_bytes(), naming_key, catalog_key],
    )
}

impl fmt::Display for Reference {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let check: [u8; CHECK_LEN] = derived(
            REFERENCE_CHECK,
            &[self.public_key.as_bytes(), &self.commitment],
        );
        write!(
            f,
            "{REFERENCE_PREFIX}{}{}{}",
            hex::encode(self.public_key.as_bytes()),
            hex::encode(self.commitment),
            hex::encode(check)
        )
    }
}

#[cfg(test)]
mod tests;
