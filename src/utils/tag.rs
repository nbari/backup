//! Tags that show who made a catalog that comes back from a destination.
//!
//! A catalog is sealed to the backup's public key, which is not a secret, so
//! anyone can seal one. What tells a genuine catalog apart is a tag made with
//! the catalog key: it is derived from the recovery phrase
//! ([`backup_keys`](super::crypto::backup_keys)) and kept only in the key cache
//! of the host that runs the backup, so a destination, or anyone who holds only
//! the public key, cannot make one. A new machine derives the key again from
//! the phrase and checks the tag before it trusts anything in the catalog.
//!
//! A tag is keyed BLAKE3 over an unambiguous transcript: every field is
//! preceded by its length (8 bytes, big-endian), the first field names what is
//! tagged, and each kind of tag has a fixed list of fields, so no two different
//! inputs give the same transcript. Tags are compared in constant time.

use anyhow::{Result, anyhow};
use zeroize::Zeroizing;

/// What the marker of a destination is tagged as.
const MARKER_DOMAIN: &[u8] = b"backup destination v1";

/// The key that authenticates the catalogs of a backup. It is never printed.
pub struct CatalogKey(Zeroizing<[u8; 32]>);

impl From<Zeroizing<[u8; 32]>> for CatalogKey {
    fn from(key: Zeroizing<[u8; 32]>) -> Self {
        Self(key)
    }
}

impl CatalogKey {
    /// The bytes of the key, to keep it in the key cache.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    pub(crate) fn hasher(&self, domain: &[u8]) -> blake3::Hasher {
        let mut hasher = blake3::Hasher::new_keyed(&self.0);
        field(&mut hasher, domain);
        hasher
    }

    /// The tag of the marker of the destination `destination`.
    #[must_use]
    pub fn marker_tag(&self, destination: &[u8; 16]) -> Tag {
        let mut hasher = self.hasher(MARKER_DOMAIN);
        field(&mut hasher, destination);
        Tag(hasher.finalize())
    }

    /// Check the tag of the marker of a destination.
    ///
    /// # Errors
    /// Returns an error if the tag was not made with this key for this
    /// destination.
    pub fn verify_marker(&self, destination: &[u8; 16], tag: &Tag) -> Result<()> {
        self.marker_tag(destination).verify(tag)
    }
}

/// The length of a field, then the field.
pub(crate) fn field(hasher: &mut blake3::Hasher, bytes: &[u8]) {
    hasher.update(&(bytes.len() as u64).to_be_bytes());
    hasher.update(bytes);
}

/// A tag. Tags are compared in constant time through [`Tag::verify`].
#[derive(Clone, Debug)]
pub struct Tag(blake3::Hash);

impl Tag {
    /// The tag that is stored as these 32 bytes.
    #[must_use]
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(blake3::Hash::from_bytes(bytes))
    }

    /// The bytes to store.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; 32] {
        self.0.as_bytes()
    }

    pub(crate) fn verify(&self, given: &Self) -> Result<()> {
        // `blake3::Hash` compares in constant time.
        if self.0 == given.0 {
            Ok(())
        } else {
            Err(anyhow!(
                "the tag does not match: not made with this backup's key"
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn moving_a_field_boundary_changes_the_tag() {
        let key = CatalogKey::from(Zeroizing::new([1; 32]));
        let mut first = key.hasher(b"ab");
        field(&mut first, b"c");
        let mut second = key.hasher(b"a");
        field(&mut second, b"bc");
        assert_ne!(first.finalize(), second.finalize());
    }
}
