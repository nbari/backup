//! A recipient's slot: the naming key and the catalog key of a backup, each
//! wrapped to the recipient's public key, so that a recipient who holds no
//! founding phrase can authenticate and read the backup.
//!
//! The 186 bytes are `ephemeral (32) ‖ wrapped naming key (61) ‖ ephemeral
//! (32) ‖ wrapped catalog key (61)`, two wraps of version 2. The associated
//! data of each is `"backup recipient slot v1" ‖ kind ‖ namespace`, kind 1
//! for the naming key and 2 for the catalog key: the namespace binds the
//! backup's identity. A slot names no recipient; the recipient finds theirs
//! by the wrap that opens.

#[cfg(test)]
use crate::storage::Namespace;
#[cfg(test)]
use crate::utils::{
    crypto::{encrypt, unwrap_key},
    tag::CatalogKey,
};
#[cfg(test)]
use anyhow::{Context as _, Result};
#[cfg(test)]
use x25519_dalek::{PublicKey, StaticSecret};
#[cfg(test)]
use zeroize::Zeroizing;

/// The length of a slot.
pub(crate) const SLOT_LEN: usize = 2 * (32 + WRAPPED_LEN);
const WRAPPED_LEN: usize = super::WRAPPED_LEN;
#[cfg(test)]
const LABEL: &[u8] = b"backup recipient slot v1";
#[cfg(test)]
const NAMING: u8 = 1;
#[cfg(test)]
const CATALOG: u8 = 2;

/// A sealed slot, as the catalog keeps it and a head carries it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct Slot(pub(crate) [u8; SLOT_LEN]);

/// The keys a slot gives its recipient.
#[cfg(test)]
pub(crate) struct SlotKeys {
    pub(crate) naming_key: Zeroizing<[u8; 32]>,
    pub(crate) catalog_key: CatalogKey,
}

#[cfg(test)]
fn aad(kind: u8, namespace: &Namespace) -> Vec<u8> {
    let mut aad = Vec::with_capacity(LABEL.len() + 1 + namespace.as_str().len());
    aad.extend_from_slice(LABEL);
    aad.push(kind);
    aad.extend_from_slice(namespace.as_str().as_bytes());
    aad
}

// Only tests seal and open slots until a recipient can be added.
#[cfg(test)]
impl Slot {
    /// Seal the naming key and the catalog key of the backup whose namespace
    /// is `namespace` to `recipient`.
    pub(crate) fn seal(
        recipient: &PublicKey,
        naming_key: &[u8; 32],
        catalog_key: &CatalogKey,
        namespace: &Namespace,
    ) -> Result<Self> {
        let mut bytes = [0; SLOT_LEN];
        let mut at = 0;
        for (kind, key) in [(NAMING, naming_key), (CATALOG, catalog_key.as_bytes())] {
            let (wrapped, ephemeral) = encrypt(key, recipient, &aad(kind, namespace))?;
            for part in [ephemeral.as_slice(), wrapped.as_slice()] {
                bytes
                    .get_mut(at..at + part.len())
                    .context("slot wrap of another length")?
                    .copy_from_slice(part);
                at += part.len();
            }
        }
        anyhow::ensure!(at == SLOT_LEN, "slot of another length");
        Ok(Self(bytes))
    }

    /// The keys the slot gives the holder of `private_key`, or an error when
    /// it is not theirs (or not of this namespace).
    pub(crate) fn open(
        &self,
        private_key: &StaticSecret,
        namespace: &Namespace,
    ) -> Result<SlotKeys> {
        let key = |kind: u8| -> Result<Zeroizing<[u8; 32]>> {
            let start = usize::from(kind - 1) * (32 + WRAPPED_LEN);
            let ephemeral: [u8; 32] = self
                .0
                .get(start..start + 32)
                .context("short slot")?
                .try_into()?;
            let wrapped = self
                .0
                .get(start + 32..start + 32 + WRAPPED_LEN)
                .context("short slot")?;
            let opened = unwrap_key(wrapped, &ephemeral, private_key, &aad(kind, namespace))?;
            Ok(Zeroizing::new(opened.as_slice().try_into()?))
        };
        let naming_key = key(NAMING).context("the slot does not open with this key")?;
        let catalog_key = CatalogKey::from(key(CATALOG).context("the slot is damaged")?);
        Ok(SlotKeys {
            naming_key,
            catalog_key,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::catalog_pages::testing::{FOUNDING_PHRASE, OTHER_PHRASE, keys as phrase};

    /// A slot sealed once by this implementation to the public key of
    /// [`OTHER_PHRASE`], carrying the naming key 7…7 and the catalog key 9…9 of the
    /// backup of the all-"abandon" phrase, still opens with the private key
    /// of [`OTHER_PHRASE`]: the format is what it was.
    const KNOWN_SLOT: &str = concat!(
        "f3a77d7e5a5382c71409ed4b7617bb700ea81aaa822d413d2c6895593b3a8f6f02dc3c3e1a6541aed7655365b5d60b2f",
        "03abdf18fee559343252f1e5916253f08c4bca5b26e86a48b69acb582957d1e05b8bff940e0a27844f71d1b3af4d1c0e",
        "af35546fe7d95e814dd717fca58f5ffb5e9907a913e5565f0ab5ac410502697900c02bfbe67f116b3a95bb11bf64e5c4",
        "97a88a32f93e83a40bd229f065a5c06ebcc716631fac3ad481141594204e3d73776679755095d86a688a",
    );

    #[test]
    fn a_slot_opens_for_its_recipient_and_its_backup_only() -> Result<()> {
        let founder = phrase(FOUNDING_PHRASE)?;
        let recipient = phrase(OTHER_PHRASE)?;
        let namespace = Namespace::of(&founder.public_key);
        assert_eq!(aad(NAMING, &namespace).len(), 24 + 1 + 33);
        let slot = Slot::seal(
            &recipient.public_key,
            &[7; 32],
            &CatalogKey::from(Zeroizing::new([9; 32])),
            &namespace,
        )?;
        let keys = slot.open(&recipient.private_key, &namespace)?;
        assert_eq!(*keys.naming_key, [7; 32]);
        assert_eq!(keys.catalog_key.as_bytes(), &[9; 32]);
        // Not the founder's, and not of another backup.
        assert!(slot.open(&founder.private_key, &namespace).is_err());
        let elsewhere = Namespace::of(&recipient.public_key);
        assert!(slot.open(&recipient.private_key, &elsewhere).is_err());
        // Every byte counts: a flipped one in either wrap is refused.
        for at in [0, 40, 93, 150, SLOT_LEN - 1] {
            let mut damaged = slot.clone();
            *damaged.0.get_mut(at).context("short slot")? ^= 1;
            assert!(
                damaged.open(&recipient.private_key, &namespace).is_err(),
                "{at}"
            );
        }
        Ok(())
    }

    #[test]
    fn a_known_slot_opens() -> Result<()> {
        let founder = phrase(FOUNDING_PHRASE)?;
        let recipient = phrase(OTHER_PHRASE)?;
        let namespace = Namespace::of(&founder.public_key);
        let slot = Slot(hex::decode(KNOWN_SLOT)?.as_slice().try_into()?);
        let keys = slot.open(&recipient.private_key, &namespace)?;
        assert_eq!(*keys.naming_key, [7; 32]);
        assert_eq!(keys.catalog_key.as_bytes(), &[9; 32]);
        Ok(())
    }
}
