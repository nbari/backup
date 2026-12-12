//! The names of a backup's objects in a bucket: everything under
//! `<prefix>/<namespace>/`, a blob named by its id and the BLAKE3 of its
//! encoding (`blobs/<id>.<hash>`), a pack by its BLAKE3 (`packs/<ab>/<hash>`),
//! catalogs and heads by their generation,
//! the marker, and the probes of an enrollment (`.tmp/probe-<128 bits in
//! hex>`). Only these names are made, and only these are read back from a
//! listing.

use crate::storage::{BlobId, Generation, Namespace, Numbered, ObjectKey, PackHash};
use anyhow::{Result, anyhow};

const BLOBS: &str = "blobs/";
const PACKS: &str = "packs/";
const CATALOGS: &str = "catalog/";
const HEADS: &str = "heads/";
const MARKER: &str = "destination";
const PROBES: &str = ".tmp/probe-";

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
            ObjectKey::Pack(hash, _) => {
                let name = hash.to_hex();
                let shard = name.get(..2).unwrap_or_default();
                format!("{root}{PACKS}{shard}/{name}")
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

    /// The prefix that every pack name has.
    #[must_use]
    pub fn packs(&self) -> String {
        format!("{}{PACKS}", self.0)
    }

    /// The hash spelled by a pack name under its own shard.
    #[must_use]
    pub fn pack(&self, name: &str) -> Option<PackHash> {
        let rest = name.strip_prefix(&self.packs())?;
        let (shard, hash) = rest.split_once('/')?;
        if Some(shard) != hash.get(..2) {
            return None;
        }
        PackHash::from_name(hash)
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

    /// The prefix that every probe name has.
    #[must_use]
    pub fn probes(&self) -> String {
        format!("{}{PROBES}", self.0)
    }

    /// The name of the probe `nonce`.
    #[must_use]
    pub fn probe(&self, nonce: u128) -> String {
        format!("{}{nonce:032x}", self.probes())
    }

    /// Whether `name` is that of a probe: the probe prefix and 32 lowercase
    /// hex digits, nothing else.
    #[must_use]
    pub fn is_probe(&self, name: &str) -> bool {
        name.strip_prefix(&self.probes()).is_some_and(|nonce| {
            nonce.len() == 32
                && nonce
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        })
    }

    /// Whether `name` is one this store makes: a multipart upload at it can
    /// only be a stopped write of this backup.
    #[must_use]
    pub fn is_ours(&self, name: &str) -> bool {
        name == self.name(&ObjectKey::Marker)
            || self.is_probe(name)
            || self.blob(name).is_some()
            || self.pack(name).is_some()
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
    fn a_pack_name_round_trips_under_its_shard() {
        let root = root(Some("backups/home"));
        let hash = PackHash::from_bytes([0xab; 32]);
        let hex = "ab".repeat(32);
        let prefix = root.packs();
        let name = root.name(&ObjectKey::Pack(hash, 42));
        assert_eq!(name, format!("{prefix}ab/{hex}"));
        assert_eq!(root.pack(&name), Some(hash));
        assert!(root.is_ours(&name));
        for stray in [
            format!("{prefix}{hex}"),
            format!("{prefix}ac/{hex}"),
            format!("{prefix}ab/{}", hex.to_uppercase()),
            format!("{prefix}ab/{hex}.tmp"),
            format!("{prefix}ab/sub/{hex}"),
        ] {
            assert_eq!(root.pack(&stray), None);
            assert!(!root.is_ours(&stray));
        }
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

    /// A probe's name is ours, and only one of 32 lowercase hex digits.
    #[test]
    fn a_probe_is_named_under_tmp() {
        let root = root(Some("p"));
        let probe = root.probe(0xab);
        assert!(probe.starts_with(&format!("{}.tmp/probe-", root.as_str())));
        assert!(root.is_probe(&probe) && root.is_ours(&probe));
        for not in [
            format!("{probe}0"),
            probe.to_uppercase(),
            format!("{}.tmp/probe-", root.as_str()),
            format!("{}probe-{:032x}", root.as_str(), 1),
        ] {
            assert!(!root.is_probe(&not), "{not}");
        }
    }
}
