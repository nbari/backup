//! The paged head is 145 bytes. It starts with the existing head magic and
//! format 2, followed by generation, version, destination identity, sealed
//! manifest length and digest, image commitment, and the catalog-key tag.
//! Numbers are u64 big-endian. The tag covers the preceding bytes.

use super::{array, manifest::check_sealed_len};
use crate::{
    storage::Generation,
    utils::{
        hash::BlobDigest,
        tag::{CatalogKey, Tag, field},
    },
};
use anyhow::{Result, ensure};

const MAGIC: [u8; 8] = *b"backuph\0";
const FORMAT: u8 = 2;
const BODY_LEN: usize = 113;
pub(crate) const HEAD_LEN: usize = BODY_LEN + 32;
const HEAD_DOMAIN: &[u8] = b"backup paged head v1";
const IMAGE_DOMAIN: &[u8] = b"backup catalog image v1";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Head {
    pub(crate) generation: Generation,
    pub(crate) version: u64,
    pub(crate) destination: [u8; 16],
    pub(crate) manifest: BlobDigest,
    pub(crate) image_commitment: [u8; 32],
}

pub(crate) struct AuthenticatedHead<'a>(&'a [u8]);

impl Head {
    pub(crate) fn commit_image(
        key: &CatalogKey,
        generation: Generation,
        image_digest: &[u8; 32],
    ) -> [u8; 32] {
        *image_tag(key, generation, image_digest).as_bytes()
    }

    pub(crate) fn verify_image(&self, key: &CatalogKey, image_digest: &[u8; 32]) -> Result<()> {
        image_tag(key, self.generation, image_digest)
            .verify(&Tag::from_bytes(self.image_commitment))
    }

    pub(crate) fn encode(self, key: &CatalogKey) -> Result<Vec<u8>> {
        self.check()?;
        let mut bytes = Vec::with_capacity(HEAD_LEN);
        bytes.extend_from_slice(&MAGIC);
        bytes.push(FORMAT);
        bytes.extend_from_slice(&self.generation.get().to_be_bytes());
        bytes.extend_from_slice(&self.version.to_be_bytes());
        bytes.extend_from_slice(&self.destination);
        bytes.extend_from_slice(&self.manifest.len.to_be_bytes());
        bytes.extend_from_slice(&self.manifest.hash);
        bytes.extend_from_slice(&self.image_commitment);
        let tag = tag_fields(key, HEAD_DOMAIN, &[&bytes]);
        bytes.extend_from_slice(tag.as_bytes());
        Ok(bytes)
    }

    pub(crate) fn decode(
        key: &CatalogKey,
        bytes: &[u8],
        named: Generation,
        destination: [u8; 16],
    ) -> Result<Self> {
        Self::authenticate(key, bytes)?.bind(named, destination)
    }

    pub(crate) fn authenticate<'a>(
        key: &CatalogKey,
        bytes: &'a [u8],
    ) -> Result<AuthenticatedHead<'a>> {
        ensure!(bytes.len() == HEAD_LEN, "invalid paged head length");
        let (body, mut tag) = bytes.split_at(BODY_LEN);
        tag_fields(key, HEAD_DOMAIN, &[body]).verify(&Tag::from_bytes(array(&mut tag)?))?;
        Ok(AuthenticatedHead(body))
    }

    fn check(self) -> Result<()> {
        ensure!(
            (1..=i64::MAX.unsigned_abs()).contains(&self.version),
            "invalid version in paged head"
        );
        check_sealed_len(self.manifest.len)
    }
}

impl AuthenticatedHead<'_> {
    pub(crate) fn bind(self, named: Generation, destination: [u8; 16]) -> Result<Head> {
        let mut body = self.0;
        ensure!(
            array::<8>(&mut body)? == MAGIC && array::<1>(&mut body)? == [FORMAT],
            "unexpected paged head format"
        );
        ensure!(
            u64::from_be_bytes(array(&mut body)?) == named.get(),
            "paged head names another generation"
        );
        let head = Head {
            generation: named,
            version: u64::from_be_bytes(array(&mut body)?),
            destination: array(&mut body)?,
            manifest: BlobDigest {
                len: u64::from_be_bytes(array(&mut body)?),
                hash: array(&mut body)?,
            },
            image_commitment: array(&mut body)?,
        };
        ensure!(
            head.destination == destination,
            "head {named} was published at another destination of this backup"
        );
        head.check()?;
        Ok(head)
    }
}

fn image_tag(key: &CatalogKey, generation: Generation, digest: &[u8; 32]) -> Tag {
    tag_fields(
        key,
        IMAGE_DOMAIN,
        &[&generation.get().to_be_bytes(), digest],
    )
}

fn tag_fields(key: &CatalogKey, domain: &[u8], fields: &[&[u8]]) -> Tag {
    let mut hasher = key.hasher(domain);
    for bytes in fields {
        field(&mut hasher, bytes);
    }
    Tag::from_bytes(*hasher.finalize().as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::catalog_pages::{MANIFEST_MAX, MANIFEST_MIN};
    use anyhow::Context as _;
    use zeroize::Zeroizing;

    #[test]
    fn correctly_tagged_heads_still_require_valid_version_and_manifest_length() -> Result<()> {
        let key = CatalogKey::from(Zeroizing::new([11; 32]));
        let head = Head {
            generation: Generation::new(7)?,
            version: 3,
            destination: [17; 16],
            manifest: BlobDigest {
                len: 200,
                hash: [8; 32],
            },
            image_commitment: [3; 32],
        };
        let valid = head.encode(&key)?;
        for (version, len, problem) in [
            (0, head.manifest.len, "invalid version"),
            (
                i64::MAX.unsigned_abs() + 1,
                head.manifest.len,
                "invalid version",
            ),
            (
                head.version,
                MANIFEST_MIN - 1,
                "invalid sealed manifest length",
            ),
            (
                head.version,
                MANIFEST_MAX + 1,
                "invalid sealed manifest length",
            ),
        ] {
            let invalid = Head {
                version,
                manifest: BlobDigest {
                    len,
                    ..head.manifest
                },
                ..head
            };
            assert!(invalid.encode(&key).is_err());
            let mut forged = valid.clone();
            forged
                .get_mut(17..25)
                .context("missing version")?
                .copy_from_slice(&version.to_be_bytes());
            forged
                .get_mut(41..49)
                .context("missing manifest length")?
                .copy_from_slice(&len.to_be_bytes());
            let (body, tag) = forged.split_at_mut(BODY_LEN);
            tag.copy_from_slice(tag_fields(&key, HEAD_DOMAIN, &[body]).as_bytes());
            let err = Head::decode(&key, &forged, head.generation, head.destination)
                .err()
                .context("accepted an out-of-range head")?;
            assert!(err.to_string().contains(problem), "{err:#}");
        }
        Ok(())
    }
}
