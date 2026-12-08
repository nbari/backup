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
use std::io;
use zeroize::Zeroizing;

/// What a head is tagged as.
const HEAD_DOMAIN: &[u8] = b"backup head v2";
/// What a sealed catalog is tagged as.
const CATALOG_DOMAIN: &[u8] = b"backup catalog v1";
/// What the marker of a destination is tagged as.
const MARKER_DOMAIN: &[u8] = b"backup destination v1";

/// What a head says, all of it under its tag.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HeadFields {
    /// The generation of the publication.
    pub generation: u64,
    /// The latest completed version that its catalog holds.
    pub version: u64,
    /// The destination it was published at.
    pub destination: [u8; 16],
    /// The length of the sealed catalog as it is stored, its tag included.
    pub catalog_len: u64,
    /// The plain BLAKE3 of the sealed catalog as it is stored, its tag
    /// included.
    pub catalog_digest: [u8; 32],
}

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

    fn hasher(&self, domain: &[u8]) -> blake3::Hasher {
        let mut hasher = blake3::Hasher::new_keyed(&self.0);
        field(&mut hasher, domain);
        hasher
    }

    /// The tag of a head: each of its fields, in their order.
    #[must_use]
    pub fn head_tag(&self, head: &HeadFields) -> Tag {
        let mut hasher = self.hasher(HEAD_DOMAIN);
        field(&mut hasher, &head.generation.to_be_bytes());
        field(&mut hasher, &head.version.to_be_bytes());
        field(&mut hasher, &head.destination);
        field(&mut hasher, &head.catalog_len.to_be_bytes());
        field(&mut hasher, &head.catalog_digest);
        Tag(hasher.finalize())
    }

    /// Check the tag of a head.
    ///
    /// # Errors
    /// Returns an error if the tag was not made with this key for this head.
    pub fn verify_head(&self, head: &HeadFields, tag: &Tag) -> Result<()> {
        self.head_tag(head).verify(tag)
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

    /// Start the tag of a sealed catalog of `len` bytes, which are then
    /// written to the returned [`CatalogTagger`] as they are read.
    #[must_use]
    pub fn catalog_tagger(&self, len: u64) -> CatalogTagger {
        let mut hasher = self.hasher(CATALOG_DOMAIN);
        hasher.update(&len.to_be_bytes());
        CatalogTagger {
            hasher,
            len,
            taken: 0,
            overrun: false,
        }
    }
}

/// The length of a field, then the field.
fn field(hasher: &mut blake3::Hasher, bytes: &[u8]) {
    hasher.update(&(bytes.len() as u64).to_be_bytes());
    hasher.update(bytes);
}

/// The tag of a sealed catalog, taken as its bytes go by, so that a catalog
/// of any size is tagged without being held. Its length is said first, and
/// [`finish`](Self::finish) refuses other bytes than that many: once more were
/// offered, it gives no tag at all.
pub struct CatalogTagger {
    hasher: blake3::Hasher,
    len: u64,
    taken: u64,
    overrun: bool,
}

impl io::Write for CatalogTagger {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let taken = u64::try_from(bytes.len())
            .ok()
            .and_then(|len| self.taken.checked_add(len))
            .filter(|taken| *taken <= self.len);
        let Some(taken) = taken else {
            self.overrun = true;
            return Err(io::Error::other("the catalog is longer than it said"));
        };
        self.taken = taken;
        self.hasher.update(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl CatalogTagger {
    /// The tag of the catalog.
    ///
    /// # Errors
    /// Returns an error if other than the length said was written.
    pub fn finish(self) -> Result<Tag> {
        if self.overrun {
            Err(anyhow!(
                "the catalog is longer than it said: {} bytes",
                self.len
            ))
        } else if self.taken == self.len {
            Ok(Tag(self.hasher.finalize()))
        } else {
            Err(anyhow!(
                "the catalog is shorter than it said: {} of {} bytes",
                self.taken,
                self.len
            ))
        }
    }

    /// Check the tag of the catalog.
    ///
    /// # Errors
    /// Returns an error if not all the bytes were written, or if the tag was
    /// not made with this key for these bytes.
    pub fn verify(self, tag: &Tag) -> Result<()> {
        self.finish()?.verify(tag)
    }
}

/// A tag. Tags are only compared by [`CatalogKey::verify_head`],
/// [`CatalogKey::verify_marker`] and [`CatalogTagger::verify`], in constant
/// time.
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

    fn verify(&self, given: &Self) -> Result<()> {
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
    use std::io::Write;

    fn key(byte: u8) -> CatalogKey {
        CatalogKey::from(Zeroizing::new([byte; 32]))
    }

    fn catalog_tag(key: &CatalogKey, bytes: &[u8]) -> Result<Tag> {
        let mut tagger = key.catalog_tagger(bytes.len() as u64);
        tagger.write_all(bytes)?;
        tagger.finish()
    }

    fn head() -> HeadFields {
        HeadFields {
            generation: 7,
            version: 3,
            destination: [5; 16],
            catalog_len: 1234,
            catalog_digest: *blake3::hash(b"sealed catalog").as_bytes(),
        }
    }

    #[test]
    fn a_head_tag_holds_for_its_own_fields_and_key_only() -> Result<()> {
        let tag = key(1).head_tag(&head());
        key(1).verify_head(&head(), &tag)?;
        assert!(key(2).verify_head(&head(), &tag).is_err());

        // Any field that is not the same is another head.
        let others = [
            HeadFields {
                generation: 8,
                ..head()
            },
            HeadFields {
                version: 4,
                ..head()
            },
            HeadFields {
                destination: [6; 16],
                ..head()
            },
            HeadFields {
                catalog_len: 1235,
                ..head()
            },
            HeadFields {
                catalog_digest: *blake3::hash(b"another catalog").as_bytes(),
                ..head()
            },
        ];
        for other in others {
            assert!(key(1).verify_head(&other, &tag).is_err(), "{other:?}");
        }
        let mut bytes = *tag.as_bytes();
        bytes[0] ^= 1;
        assert!(
            key(1)
                .verify_head(&head(), &Tag::from_bytes(bytes))
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn a_marker_tag_holds_for_its_own_destination_and_key_only() -> Result<()> {
        let tag = key(1).marker_tag(&[5; 16]);
        key(1).verify_marker(&[5; 16], &tag)?;
        assert!(key(2).verify_marker(&[5; 16], &tag).is_err());
        assert!(key(1).verify_marker(&[6; 16], &tag).is_err());
        Ok(())
    }

    #[test]
    fn a_catalog_tag_holds_for_its_own_bytes_and_key_only() -> Result<()> {
        let tag = catalog_tag(&key(1), b"sealed catalog")?;
        let mut tagger = key(1).catalog_tagger(14);
        tagger.write_all(b"sealed ")?;
        tagger.write_all(b"catalog")?;
        tagger.verify(&tag)?;

        assert!(
            catalog_tag(&key(2), b"sealed catalog")?
                .verify(&tag)
                .is_err()
        );
        assert!(
            catalog_tag(&key(1), b"sealed catalob")?
                .verify(&tag)
                .is_err()
        );
        assert!(
            catalog_tag(&key(1), b"sealed catalog!")?
                .verify(&tag)
                .is_err()
        );

        // Fewer or more bytes than said are refused.
        let mut short = key(1).catalog_tagger(15);
        short.write_all(b"sealed catalog")?;
        assert!(short.finish().is_err());
        let mut long = key(1).catalog_tagger(13);
        assert!(long.write_all(b"sealed catalog").is_err());
        assert!(long.finish().is_err());
        // Whole, then one byte more: no tag for the first part either.
        for finish_with_verify in [false, true] {
            let mut longer = key(1).catalog_tagger(14);
            longer.write_all(b"sealed catalog")?;
            assert!(longer.write_all(b"!").is_err());
            if finish_with_verify {
                assert!(longer.verify(&tag).is_err());
            } else {
                assert!(longer.finish().is_err());
            }
        }
        Ok(())
    }

    #[test]
    fn the_kinds_of_tags_and_their_fields_do_not_run_into_each_other() -> Result<()> {
        let key = key(1);
        let digest = blake3::hash(b"x");

        // A catalog whose bytes are the fields of a head does not get its tag,
        // nor a head the tag of a marker.
        let mut head_fields = Vec::new();
        head_fields.extend_from_slice(&8u64.to_be_bytes());
        head_fields.extend_from_slice(&7u64.to_be_bytes());
        head_fields.extend_from_slice(&32u64.to_be_bytes());
        head_fields.extend_from_slice(digest.as_bytes());
        assert!(
            catalog_tag(&key, &head_fields)?
                .verify(&key.head_tag(&head()))
                .is_err()
        );
        assert!(
            key.head_tag(&head())
                .verify(&key.marker_tag(&[5; 16]))
                .is_err()
        );

        // Moving a boundary between the domain and what follows changes the
        // transcript: ("ab", "c") is not ("a", "bc").
        let mut one = blake3::Hasher::new_keyed(key.as_bytes());
        field(&mut one, b"ab");
        field(&mut one, b"c");
        let mut other = blake3::Hasher::new_keyed(key.as_bytes());
        field(&mut other, b"a");
        field(&mut other, b"bc");
        assert_ne!(one.finalize(), other.finalize());
        Ok(())
    }

    /// The head tag of [`head`] and the marker tag of `[5; 16]` under the key
    /// of 32 bytes of 9, by the portable C implementation of BLAKE3.
    const HEAD_TAG_C: &str = "85a1f14714681bc45fa2bc3e1f65c44a2c681f3fc0f19470a5c8323d7c79d759";
    const MARKER_TAG_C: &str = "faf0c9e31e58c75be396d78aa4fb80d991c229a619c1bd6b29a2133990eb7482";

    /// The transcripts, spelled out byte by byte and computed with the
    /// one-call BLAKE3 keyed hash, so a change of the encoding is seen.
    #[test]
    fn the_transcripts_are_the_documented_bytes() -> Result<()> {
        let key = key(9);
        let digest = blake3::hash(b"sealed catalog");

        let fields = head();
        let mut transcript = Vec::new();
        for part in [
            HEAD_DOMAIN,
            &7u64.to_be_bytes(),
            &3u64.to_be_bytes(),
            &[5; 16],
            &1234u64.to_be_bytes(),
            digest.as_bytes(),
        ] {
            transcript.extend_from_slice(&(part.len() as u64).to_be_bytes());
            transcript.extend_from_slice(part);
        }
        assert_eq!(
            blake3::keyed_hash(key.as_bytes(), &transcript).as_bytes(),
            key.head_tag(&fields).as_bytes()
        );

        let mut marker = Vec::new();
        for part in [MARKER_DOMAIN, &[5; 16]] {
            marker.extend_from_slice(&(part.len() as u64).to_be_bytes());
            marker.extend_from_slice(part);
        }
        assert_eq!(
            blake3::keyed_hash(key.as_bytes(), &marker).as_bytes(),
            key.marker_tag(&[5; 16]).as_bytes()
        );

        let mut catalog = Vec::new();
        catalog.extend_from_slice(&(CATALOG_DOMAIN.len() as u64).to_be_bytes());
        catalog.extend_from_slice(CATALOG_DOMAIN);
        catalog.extend_from_slice(&14u64.to_be_bytes());
        catalog.extend_from_slice(b"sealed catalog");
        assert_eq!(
            blake3::keyed_hash(key.as_bytes(), &catalog).as_bytes(),
            catalog_tag(&key, b"sealed catalog")?.as_bytes()
        );

        // The same tags, computed apart from this crate (the portable C
        // implementation of BLAKE3), so the domains cannot change unseen.
        assert_eq!(hex::encode(key.head_tag(&fields).as_bytes()), HEAD_TAG_C);
        assert_eq!(
            hex::encode(key.marker_tag(&[5; 16]).as_bytes()),
            MARKER_TAG_C
        );
        assert_eq!(
            hex::encode(catalog_tag(&key, b"sealed catalog")?.as_bytes()),
            "5af19caaa2e950f7076217877d0e79b325d186eec5c8fe2dc2cc4601cf8eaedd"
        );
        Ok(())
    }
}
