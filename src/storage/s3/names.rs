//! The names of a backup's objects in a bucket: everything under
//! `<prefix>/<namespace>/`, a blob named by its id and the BLAKE3 of its
//! encoding (`blobs/<id>.<hash>`), catalogs and heads by their generation,
//! and the marker. Only these names are made, and only these are read back
//! from a listing.

use crate::storage::{BlobId, Generation, Namespace, Numbered, ObjectKey};
use anyhow::{Result, anyhow};

const BLOBS: &str = "blobs/";
const CATALOGS: &str = "catalog/";
const HEADS: &str = "heads/";
const MARKER: &str = "destination";

/// Where a backup's objects are in a bucket.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Root(String);

impl Root {
    /// The objects of the backup of `namespace` under `prefix` (none: the
    /// top of the bucket). The prefix is a checked one (`S3Target`).
    #[must_use]
    pub fn new(prefix: Option<&str>, namespace: &Namespace) -> Self {
        Self(match prefix {
            Some(prefix) => format!("{prefix}/{namespace}/"),
            None => format!("{namespace}/"),
        })
    }

    /// The prefix that every name of the backup has.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The object name of `key`.
    #[must_use]
    pub fn name(&self, key: &ObjectKey) -> String {
        let root = &self.0;
        match key {
            ObjectKey::Blob(id, digest) => {
                format!("{root}{BLOBS}{id}.{}", hex::encode(digest.hash))
            }
            ObjectKey::Catalog(generation) => format!("{root}{CATALOGS}{generation}"),
            ObjectKey::Head(generation) => format!("{root}{HEADS}{generation}"),
            ObjectKey::Marker => format!("{root}{MARKER}"),
        }
    }

    /// The prefix that every blob name has.
    #[must_use]
    pub fn blobs(&self) -> String {
        format!("{}{BLOBS}", self.0)
    }

    /// The prefix that every name of `numbered` has.
    #[must_use]
    pub fn numbered(&self, numbered: Numbered) -> String {
        let dir = match numbered {
            Numbered::Heads => HEADS,
            Numbered::Catalogs => CATALOGS,
        };
        format!("{}{dir}", self.0)
    }

    /// Whether `name` is one this store makes: a multipart upload at it can
    /// only be a stopped write of this backup.
    #[must_use]
    pub fn is_ours(&self, name: &str) -> bool {
        name == self.name(&ObjectKey::Marker)
            || self.blob(name).is_some()
            || [Numbered::Heads, Numbered::Catalogs]
                .into_iter()
                .any(|numbered| self.generation(numbered, name).is_ok())
    }

    /// The content id and the hash of the encoding that the blob name `name`
    /// spells, or `None` for any other name: a stray name under `blobs/` is
    /// not a blob, as a stray file is not on disk.
    #[must_use]
    pub fn blob(&self, name: &str) -> Option<(BlobId, [u8; 32])> {
        let rest = name.strip_prefix(&self.blobs())?;
        let (id, hash) = rest.split_once('.')?;
        let mut bytes = [0_u8; 32];
        let lowercase = hash
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte));
        if !lowercase || hex::decode_to_slice(hash, &mut bytes).is_err() {
            return None;
        }
        Some((BlobId::new(id).ok()?, bytes))
    }

    /// The generation that the name `name` of `numbered` spells.
    ///
    /// # Errors
    /// Returns an error if `name` is not under the prefix of `numbered`, or
    /// is not that of a generation: something else is kept where only
    /// generations are, which fails closed.
    pub fn generation(&self, numbered: Numbered, name: &str) -> Result<Generation> {
        let prefix = self.numbered(numbered);
        let rest = name
            .strip_prefix(&prefix)
            .ok_or_else(|| anyhow!("an object listed outside of where it was asked for"))?;
        Generation::from_name(rest)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::utils::hash::BlobDigest;

    fn root(prefix: Option<&str>) -> Root {
        let namespace = Namespace::of(&x25519_dalek::PublicKey::from([7_u8; 32]));
        Root::new(prefix, &namespace)
    }

    #[test]
    fn every_key_has_its_name_under_the_root() -> Result<()> {
        let root = root(Some("backups/home"));
        let id = BlobId::new("abcd1234")?;
        let digest = BlobDigest::of(b"sealed");
        let blob = root.name(&ObjectKey::Blob(id.clone(), digest));
        assert!(blob.starts_with("backups/home/"));
        assert!(blob.ends_with(&format!("/blobs/abcd1234.{}", hex::encode(digest.hash))));
        assert_eq!(root.blob(&blob), Some((id, digest.hash)));
        let five = Generation::new(5)?;
        let catalog = root.name(&ObjectKey::Catalog(five));
        assert!(catalog.ends_with("/catalog/5"));
        assert_eq!(root.generation(Numbered::Catalogs, &catalog)?, five);
        assert!(root.name(&ObjectKey::Head(five)).ends_with("/heads/5"));
        assert!(root.name(&ObjectKey::Marker).ends_with("/destination"));
        assert!(root.is_ours(&blob) && root.is_ours(&catalog));
        Ok(())
    }

    #[test]
    fn a_root_without_a_prefix_is_the_namespace() {
        let root = root(None);
        assert!(!root.0.starts_with('/'));
        assert_eq!(root.0.matches('/').count(), 1);
    }

    #[test]
    fn a_name_that_is_not_one_of_ours_is_not_read_as_one() {
        let root = root(Some("p"));
        let blobs = root.blobs();
        let hash = "a".repeat(64);
        for stray in [
            format!("{blobs}abcd"),
            format!("{blobs}abcd.{}", "a".repeat(63)),
            format!("{blobs}abcd.{}", "A".repeat(64)),
            format!("{blobs}ab.{hash}"),
            format!("{blobs}abcd.{hash}.tmp"),
            format!("{blobs}sub/abcd.{hash}"),
        ] {
            assert_eq!(root.blob(&stray), None, "{stray}");
            assert!(!root.is_ours(&stray), "{stray}");
        }
        let heads = root.numbered(Numbered::Heads);
        for stray in [
            format!("{heads}05"),
            format!("{heads}0"),
            format!("{heads}x"),
        ] {
            assert!(root.generation(Numbered::Heads, &stray).is_err(), "{stray}");
        }
        assert!(root.generation(Numbered::Heads, "other/5").is_err());
        assert!(!root.is_ours(&format!("{}destination.bak", root.0)));
    }
}
