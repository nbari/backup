//! The names of a backup's objects in a bucket: archival objects under
//! `<prefix>/<namespace>/`, with packs named by BLAKE3 (`packs/<ab>/<hash>`),
//! catalog pieces and manifests by BLAKE3 in their own sharded directories,
//! heads by generation and the marker. Temporary probes have a sibling
//! prefix at R2 and live under the namespace elsewhere.

use crate::storage::{CatalogObjects, Generation, Namespace, ObjectKey, PACK_DIR};
use anyhow::Result;

const HEADS: &str = "heads/";
const MARKER: &str = "destination";

/// Where a backup's objects are in a bucket.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Root {
    archive: String,
    sibling: Option<String>,
}

impl Root {
    /// The objects of the backup of `namespace` under `prefix` (none: the
    /// top of the bucket). The prefix is a checked one (`S3Target`).
    #[must_use]
    pub fn new(prefix: Option<&str>, namespace: &Namespace) -> Self {
        let root = match prefix {
            Some(prefix) => format!("{prefix}/{namespace}/"),
            None => format!("{namespace}/"),
        };
        Self {
            archive: root,
            sibling: None,
        }
    }

    /// A rule on `prefix/` must not retain temporary writes. Keep probes
    /// of different backups separate even when they use the same prefix.
    pub(crate) fn r2(prefix: Option<&str>, namespace: &Namespace) -> Self {
        let mut root = Self::new(prefix, namespace);
        root.sibling = Some(match prefix {
            Some(prefix) => format!("{prefix}.tmp/{namespace}/"),
            None => format!("{namespace}.tmp/"),
        });
        root
    }

    /// The prefix of the backup's archival objects.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.archive
    }

    /// The object name of `key`.
    #[must_use]
    pub fn name(&self, key: &ObjectKey) -> String {
        let root = &self.archive;
        let sharded = |dir: &str, name: String| {
            let shard = name.get(..2).unwrap_or_default();
            format!("{root}{dir}/{shard}/{name}")
        };
        match key {
            ObjectKey::Pack(hash, _) => sharded(PACK_DIR, hash.to_hex()),
            ObjectKey::PruneCanary(digest) => match &self.sibling {
                Some(prefix) => format!("{prefix}{}.canary", hex::encode(digest.hash)),
                None => format!("{}.canary", sharded(PACK_DIR, hex::encode(digest.hash))),
            },
            ObjectKey::CatalogPiece(digest) => {
                sharded(CatalogObjects::Pieces.directory(), hex::encode(digest.hash))
            }
            ObjectKey::CatalogManifest(digest) => sharded(
                CatalogObjects::Manifests.directory(),
                hex::encode(digest.hash),
            ),
            ObjectKey::Head(generation) => format!("{root}{HEADS}{generation}"),
            ObjectKey::Format1Head(path) => format!("{root}{}", path.as_str()),
            ObjectKey::Format1Marker | ObjectKey::Marker => format!("{root}{MARKER}"),
        }
    }

    #[cfg(test)]
    pub(super) fn packs(&self) -> String {
        self.sharded_prefix(PACK_DIR)
    }

    pub(super) fn sharded_prefix(&self, dir: &str) -> String {
        format!("{}{dir}/", self.archive)
    }

    /// The digest spelled by a name under its own shard and prefix.
    pub(super) fn sharded_hash(prefix: &str, name: &str) -> Option<[u8; 32]> {
        let rest = name.strip_prefix(prefix)?;
        let (shard, hash) = rest.split_once('/')?;
        if Some(shard) != hash.get(..2) {
            return None;
        }
        crate::storage::digest_from_name(hash)
    }

    /// The prefix that every head name has.
    #[must_use]
    pub fn heads(&self) -> String {
        format!("{}{HEADS}", self.archive)
    }

    pub(super) fn listing_prefix(&self, name: &str) -> &str {
        self.sibling
            .as_deref()
            .filter(|prefix| name.starts_with(prefix))
            .unwrap_or(&self.archive)
    }

    /// The prefix that every probe name has.
    #[must_use]
    pub fn probes(&self) -> String {
        match &self.sibling {
            Some(prefix) => format!("{prefix}probe-"),
            None => format!("{}.tmp/probe-", self.archive),
        }
    }

    /// The name of the probe `nonce`.
    #[must_use]
    pub fn probe(&self, nonce: u128) -> String {
        format!("{}{nonce:032x}", self.probes())
    }

    /// A name in the archival directory `dir` (`heads` or a sharded one)
    /// that no object of the backup has or ever will: `protection-` and the
    /// nonce in hex is outside every family's grammar. `verify --protection`
    /// asks for a delete there to learn whether the keys may delete in that
    /// directory, without risking an object of the backup.
    #[must_use]
    pub fn delete_probe(&self, dir: &str, nonce: u128) -> String {
        let hex = format!("{nonce:032x}");
        if format!("{dir}/") == HEADS {
            return format!("{}protection-{hex}", self.heads());
        }
        let shard = hex.get(..2).unwrap_or_default();
        format!("{}{shard}/protection-{hex}", self.sharded_prefix(dir))
    }

    /// Accept only the exact spelling the diagnostic would have written.
    pub(super) fn is_head_delete_probe(&self, name: &str) -> bool {
        name.rsplit_once('-')
            .and_then(|(_, suffix)| u128::from_str_radix(suffix, 16).ok())
            .is_some_and(|nonce| self.delete_probe("heads", nonce) == name)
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
            || [
                PACK_DIR,
                CatalogObjects::Pieces.directory(),
                CatalogObjects::Manifests.directory(),
            ]
            .into_iter()
            .any(|dir| Self::sharded_hash(&self.sharded_prefix(dir), name).is_some())
            || self.generation(name).is_ok()
    }

    /// The generation that the head name `name` spells.
    ///
    /// # Errors
    /// Returns an error if `name` is not under the heads prefix, or
    /// is not that of a generation: something else is kept where only
    /// generations are, which fails closed.
    pub fn generation(&self, name: &str) -> Result<Generation> {
        let prefix = self.heads();
        let rest = name
            .strip_prefix(&prefix)
            .ok_or_else(|| anyhow::anyhow!("an object listed outside of where it was asked for"))?;
        Generation::from_name(rest)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn root(prefix: Option<&str>) -> Root {
        let namespace = Namespace::of(&x25519_dalek::PublicKey::from([7_u8; 32]));
        Root::new(prefix, &namespace)
    }

    #[test]
    fn every_key_has_its_name_under_the_root() -> Result<()> {
        let root = root(Some("backups/home"));
        assert!(root.as_str().starts_with("backups/home/"));
        let five = Generation::new(5)?;
        assert!(root.name(&ObjectKey::Head(five)).ends_with("/heads/5"));
        assert!(root.name(&ObjectKey::Marker).ends_with("/destination"));
        Ok(())
    }

    #[test]
    fn a_pack_name_round_trips_under_its_shard() {
        let root = root(Some("backups/home"));
        let hash = crate::storage::PackHash::from_bytes([0xab; 32]);
        let hex = "ab".repeat(32);
        let prefix = root.packs();
        let name = root.name(&ObjectKey::Pack(hash, 42));
        assert_eq!(name, format!("{prefix}ab/{hex}"));
        assert_eq!(Root::sharded_hash(&prefix, &name), Some(*hash.as_bytes()));
        assert!(root.is_ours(&name));
        for stray in [
            format!("{prefix}{hex}"),
            format!("{prefix}ac/{hex}"),
            format!("{prefix}ab/{}", hex.to_uppercase()),
            format!("{prefix}ab/{hex}.tmp"),
            format!("{prefix}ab/sub/{hex}"),
        ] {
            assert_eq!(Root::sharded_hash(&prefix, &stray), None);
            assert!(!root.is_ours(&stray));
        }
    }

    #[test]
    fn a_root_without_a_prefix_is_the_namespace() {
        let root = root(None);
        assert!(!root.as_str().starts_with('/'));
        assert_eq!(root.as_str().matches('/').count(), 1);
    }

    #[test]
    fn a_name_that_is_not_one_of_ours_is_not_read_as_one() {
        let root = root(Some("p"));
        let heads = root.heads();
        for stray in [
            format!("{heads}05"),
            format!("{heads}0"),
            format!("{heads}x"),
        ] {
            assert!(root.generation(&stray).is_err(), "{stray}");
        }
        assert!(root.generation("other/5").is_err());
        assert!(!root.is_ours(&format!("{}destination.bak", root.as_str())));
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

    /// A delete probe is in the directory of its family, and is no name
    /// of the backup: not a head, not a sharded digest, not a probe.
    #[test]
    fn a_delete_probe_is_in_its_family_and_no_name_of_ours() {
        let root = root(Some("p"));
        let nonce = 0xab00_0000_0000_0000_0000_0000_0000_0001_u128;
        for dir in [
            PACK_DIR,
            CatalogObjects::Pieces.directory(),
            CatalogObjects::Manifests.directory(),
        ] {
            let name = root.delete_probe(dir, nonce);
            assert!(
                name.starts_with(&format!("{}ab/", root.sharded_prefix(dir))),
                "{name}"
            );
            assert_eq!(Root::sharded_hash(&root.sharded_prefix(dir), &name), None);
            assert!(!root.is_ours(&name) && !root.is_probe(&name), "{name}");
        }
        let head = root.delete_probe("heads", nonce);
        assert!(head.starts_with(&root.heads()), "{head}");
        assert!(root.generation(&head).is_err() && !root.is_ours(&head));
        assert_ne!(root.delete_probe("heads", 2), root.delete_probe("heads", 3));
    }
}
