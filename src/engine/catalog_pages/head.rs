//! A paged head starts with the head magic and its format (3), followed by
//! generation, version, destination identity, sealed manifest length and
//! digest, and image commitment. Numbers are u64 big-endian. Then come the
//! number of slots (one byte, at most 15), the slots of the recipients who
//! hold no founding phrase, and the tag: 146 + 186 bytes per slot. The tag
//! covers every byte before it.
//!
//! Readers bound the lengths they fetch. Once fetched, an unsupported
//! format byte is reported before decoding checks the current head length.

use super::{
    array,
    manifest::check_sealed_len,
    slot::{SLOT_LEN, Slot},
};
use crate::{
    storage::{BlobStore, Generation, ObjectKey},
    utils::{
        hash::BlobDigest,
        tag::{CatalogKey, Tag, field},
    },
};
use anyhow::{Context as _, Result, ensure};

const MAGIC: [u8; 8] = *b"backuph\0";
const FORMAT: u8 = 3;
const BODY_LEN: usize = 113;
const TAG_LEN: usize = 32;
/// The most slots a head carries: one per recipient but the founding one.
pub(crate) const MAX_SLOTS: usize = 15;
/// The longest head.
pub(crate) const HEAD_MAX: usize = head_len(MAX_SLOTS);
/// Every length a head can have, shortest first.
pub(crate) const HEAD_LENGTHS: [u64; MAX_SLOTS + 1] = [
    146, 332, 518, 704, 890, 1076, 1262, 1448, 1634, 1820, 2006, 2192, 2378, 2564, 2750, 2936,
];
/// The length of a head of format 2, which an earlier release wrote. It is
/// read by recovery only to be refused by its format, so that the refusal
/// names it rather than a length.
pub(crate) const EARLIER_FORMAT_LEN: u64 = 145;
const HEAD_DOMAIN: &[u8] = b"backup paged head with recipients v1";
const IMAGE_DOMAIN: &[u8] = b"backup catalog image v1";

/// The length of a head with `slots` slots.
pub(crate) const fn head_len(slots: usize) -> usize {
    BODY_LEN + 1 + SLOT_LEN * slots + TAG_LEN
}

/// Whether a head can be `len` bytes long.
pub(crate) fn is_head_len(len: u64) -> bool {
    HEAD_LENGTHS.contains(&len)
}

/// The length of the object at a head's name as the store tells it, when it
/// is one a head can have, for the exact read that follows. Any other
/// answer (another length, no object, a failed look) gives the length of a
/// head without slots: the read then finds the object of another length,
/// absent or unreadable, and says so itself.
pub(crate) async fn stored_len(store: &impl BlobStore, key: &ObjectKey) -> u64 {
    match store.head(key).await {
        Ok(Some(meta)) if is_head_len(meta.size) => meta.size,
        _ => head_len(0) as u64,
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Head {
    pub(crate) generation: Generation,
    pub(crate) version: u64,
    pub(crate) destination: [u8; 16],
    pub(crate) manifest: BlobDigest,
    pub(crate) image_commitment: [u8; 32],
}

/// A head whose tag checked: its fixed fields (`body`); its slots are read
/// with [`unauthenticated_slots`] before the key that checks the tag is known.
pub(crate) struct AuthenticatedHead<'a> {
    body: &'a [u8],
}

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

    /// The head, carrying `slots` in their order.
    pub(crate) fn encode(self, key: &CatalogKey, slots: &[Slot]) -> Result<Vec<u8>> {
        self.check()?;
        ensure!(slots.len() <= MAX_SLOTS, "too many slots for a head");
        let mut bytes = Vec::with_capacity(head_len(slots.len()));
        bytes.extend_from_slice(&MAGIC);
        bytes.push(FORMAT);
        bytes.extend_from_slice(&self.generation.get().to_be_bytes());
        bytes.extend_from_slice(&self.version.to_be_bytes());
        bytes.extend_from_slice(&self.destination);
        bytes.extend_from_slice(&self.manifest.len.to_be_bytes());
        bytes.extend_from_slice(&self.manifest.hash);
        bytes.extend_from_slice(&self.image_commitment);
        bytes.push(u8::try_from(slots.len())?);
        for slot in slots {
            bytes.extend_from_slice(&slot.0);
        }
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
        check_format(bytes)?;
        ensure!(is_head_len(bytes.len() as u64), "invalid paged head length");
        let (tagged, mut tag) = bytes.split_at(bytes.len() - TAG_LEN);
        tag_fields(key, HEAD_DOMAIN, &[tagged]).verify(&Tag::from_bytes(array(&mut tag)?))?;
        unauthenticated_slots(bytes)?;
        Ok(AuthenticatedHead {
            body: tagged
                .get(..BODY_LEN)
                .context("the paged head is cut short")?,
        })
    }

    fn check(self) -> Result<()> {
        ensure!(
            (1..=i64::MAX.unsigned_abs()).contains(&self.version),
            "invalid version in paged head"
        );
        check_sealed_len(self.manifest.len)
    }
}

/// Refuse what does not start with the head magic and format 3. A head of
/// another format is told by its number: one of an earlier release is not
/// read by this one.
fn check_format(bytes: &[u8]) -> Result<()> {
    let (magic, rest) = bytes
        .split_first_chunk::<8>()
        .context("invalid paged head length")?;
    let format = rest.first().context("invalid paged head length")?;
    ensure!(*magic == MAGIC, "unexpected paged head format");
    ensure!(
        *format == FORMAT,
        "a paged head of format {format} is not supported by this release of backup, which reads \
         format {FORMAT} only. A backup made by an earlier release cannot be opened by this one: \
         make it again with `backup new`."
    );
    Ok(())
}

impl AuthenticatedHead<'_> {
    pub(crate) fn bind(self, named: Generation, destination: [u8; 16]) -> Result<Head> {
        // The magic and the format were checked before the tag.
        let mut body = self
            .body
            .get(MAGIC.len() + 1..)
            .context("short paged head")?;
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

/// The slots a head carries, read before the head is authenticated: a
/// recipient who holds no founding phrase needs the catalog key one of them
/// gives to authenticate the head. Nothing in them is trusted until the
/// head's tag checks with that key, and the keys are checked against the
/// recipient's backup reference.
///
/// # Errors
/// Returns an error if the bytes are not of a length a head has, not of
/// format 3, or count other slots than they hold.
pub(crate) fn unauthenticated_slots(bytes: &[u8]) -> Result<Vec<Slot>> {
    ensure!(is_head_len(bytes.len() as u64), "invalid paged head length");
    ensure!(
        bytes.get(..MAGIC.len()) == Some(MAGIC.as_slice())
            && bytes.get(MAGIC.len()) == Some(&FORMAT),
        "unexpected paged head format"
    );
    let (count, slots) = bytes
        .get(BODY_LEN..bytes.len() - TAG_LEN)
        .and_then(<[u8]>::split_first)
        .context("the paged head is cut short")?;
    ensure!(
        slots.len() == usize::from(*count) * SLOT_LEN,
        "the slot count of the paged head differs from its length"
    );
    let (slots, _) = slots.as_chunks::<SLOT_LEN>();
    Ok(slots.iter().map(|slot| Slot(*slot)).collect())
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
    use zeroize::Zeroizing;

    fn key() -> CatalogKey {
        CatalogKey::from(Zeroizing::new([11; 32]))
    }

    fn head() -> Result<Head> {
        Ok(Head {
            generation: Generation::new(7)?,
            version: 3,
            destination: [17; 16],
            manifest: BlobDigest {
                len: 200,
                hash: [8; 32],
            },
            image_commitment: [3; 32],
        })
    }

    /// Tag `bytes` again after they were changed, as the holder of the key
    /// can: what the tag does not refuse, the rest of the reading must.
    fn retag(bytes: &mut [u8], domain: &[u8]) {
        let at = bytes.len() - TAG_LEN;
        let (tagged, tag) = bytes.split_at_mut(at);
        tag.copy_from_slice(tag_fields(&key(), domain, &[tagged]).as_bytes());
    }

    #[test]
    fn correctly_tagged_heads_still_require_valid_version_and_manifest_length() -> Result<()> {
        let key = key();
        let head = head()?;
        let valid = head.encode(&key, &[])?;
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
            assert!(invalid.encode(&key, &[]).is_err());
            let mut forged = valid.clone();
            forged
                .get_mut(17..25)
                .context("missing version")?
                .copy_from_slice(&version.to_be_bytes());
            forged
                .get_mut(41..49)
                .context("missing manifest length")?
                .copy_from_slice(&len.to_be_bytes());
            retag(&mut forged, HEAD_DOMAIN);
            let err = Head::decode(&key, &forged, head.generation, head.destination)
                .err()
                .context("accepted an out-of-range head")?;
            assert!(err.to_string().contains(problem), "{err:#}");
        }
        Ok(())
    }

    /// Every length a head can have is listed, from no slot to fifteen.
    #[test]
    fn every_length_of_a_head_is_listed() {
        let lengths: Vec<u64> = (0..=MAX_SLOTS)
            .map(|slots| head_len(slots) as u64)
            .collect();
        assert_eq!(HEAD_LENGTHS.as_slice(), lengths.as_slice());
        assert!(!is_head_len(EARLIER_FORMAT_LEN));
        assert_eq!(HEAD_MAX, 2936);
    }

    #[test]
    fn a_head_carries_its_slots_in_their_order() -> Result<()> {
        let head = head()?;
        let slots = [Slot([1; SLOT_LEN]), Slot([2; SLOT_LEN])];
        let bytes = head.encode(&key(), &slots)?;
        assert_eq!(bytes.len(), head_len(2));
        assert_eq!(bytes.get(8), Some(&FORMAT));
        let authenticated = Head::authenticate(&key(), &bytes)?;
        assert_eq!(unauthenticated_slots(&bytes)?, slots.as_slice());
        assert_eq!(authenticated.bind(head.generation, head.destination)?, head);
        // The slots are read before the head is authenticated, as a recipient
        // reads them.
        let mut miscounted = bytes.clone();
        *miscounted.get_mut(BODY_LEN).context("short head")? = 1;
        assert!(unauthenticated_slots(&miscounted).is_err());
        assert!(unauthenticated_slots(bytes.get(1..).context("short head")?).is_err());
        assert!(
            head.encode(&key(), &vec![Slot([0; SLOT_LEN]); MAX_SLOTS + 1])
                .is_err()
        );
        Ok(())
    }

    /// A head of format 2 (145 bytes, tagged under its own domain, as an
    /// earlier release wrote it) and one of any other format are refused by
    /// their format, which the error names; so is a head of format 3 cut to
    /// a length no head has.
    #[test]
    fn a_head_of_another_format_is_refused_by_its_format() -> Result<()> {
        let head = head()?;
        let decode = |bytes: &[u8]| Head::decode(&key(), bytes, head.generation, head.destination);
        let mut earlier = head.encode(&key(), &[])?;
        earlier.truncate(BODY_LEN);
        *earlier.get_mut(8).context("short head")? = 2;
        earlier.extend_from_slice(&[0; TAG_LEN]);
        retag(&mut earlier, b"backup paged head v1");
        assert_eq!(earlier.len() as u64, EARLIER_FORMAT_LEN);
        let err = decode(&earlier).err().context("accepted format 2")?;
        assert!(
            err.to_string()
                .contains("paged head of format 2 is not supported"),
            "{err:#}"
        );
        assert!(err.to_string().contains("backup new"), "{err:#}");

        let mut later = head.encode(&key(), &[])?;
        *later.get_mut(8).context("short head")? = 4;
        retag(&mut later, HEAD_DOMAIN);
        let err = decode(&later).err().context("accepted format 4")?;
        assert!(err.to_string().contains("format 4"), "{err:#}");

        let mut other = head.encode(&key(), &[])?;
        *other.first_mut().context("short head")? ^= 1;
        let err = decode(&other).err().context("accepted another magic")?;
        assert!(
            err.to_string().contains("unexpected paged head format"),
            "{err:#}"
        );

        let new = head.encode(&key(), &[Slot([1; SLOT_LEN])])?;
        let err = decode(new.get(..new.len() - 1).context("short head")?)
            .err()
            .context("accepted a short head")?;
        assert!(err.to_string().contains("length"), "{err:#}");
        Ok(())
    }

    /// The slots of a head as the bytes of the head carry them.
    fn slots_of(bytes: &[u8]) -> Result<Vec<[u8; SLOT_LEN]>> {
        let slots = bytes
            .get(BODY_LEN + 1..bytes.len() - TAG_LEN)
            .context("short head")?;
        let (slots, rest) = slots.as_chunks::<SLOT_LEN>();
        ensure!(rest.is_empty(), "cut slots");
        Ok(slots.to_vec())
    }

    /// The head of `bytes` with `slots` in place of its own and its count
    /// made theirs, the tag left as it was.
    fn with_slots(bytes: &[u8], slots: &[[u8; SLOT_LEN]]) -> Result<Vec<u8>> {
        let mut changed = bytes.get(..BODY_LEN).context("short head")?.to_vec();
        changed.push(u8::try_from(slots.len())?);
        for slot in slots {
            changed.extend_from_slice(slot);
        }
        changed.extend_from_slice(bytes.get(bytes.len() - TAG_LEN..).context("short head")?);
        Ok(changed)
    }

    /// The tag covers the count and every slot in its order: a slot
    /// changed, removed, added, put in another order, or moved from another
    /// head of this backup (another generation and slots) or of another
    /// backup (another catalog key), is refused by the tag. A slot count
    /// that is not the head's, under a tag made again by the holder of the
    /// key, is refused by the count.
    #[test]
    fn a_slot_changed_removed_added_reordered_or_moved_is_refused() -> Result<()> {
        let head = head()?;
        let slots = [
            Slot([1; SLOT_LEN]),
            Slot([2; SLOT_LEN]),
            Slot([3; SLOT_LEN]),
        ];
        let bytes = head.encode(&key(), &slots)?;
        let own = slots_of(&bytes)?;
        let [first, second, third] = own.as_slice() else {
            anyhow::bail!("three slots");
        };
        let decode = |bytes: &[u8]| Head::decode(&key(), bytes, head.generation, head.destination);
        let sibling = Head {
            generation: Generation::new(8)?,
            ..head
        }
        .encode(&key(), &[Slot([4; SLOT_LEN])])?;
        let from_sibling = *slots_of(&sibling)?.first().context("one slot")?;
        let other_key = CatalogKey::from(Zeroizing::new([12; 32]));
        let elsewhere = head.encode(&other_key, &[Slot([5; SLOT_LEN])])?;
        let from_elsewhere = *slots_of(&elsewhere)?.first().context("one slot")?;
        let mut changed = *first;
        *changed.get_mut(100).context("short slot")? ^= 1;
        for (what, slots) in [
            ("changed", vec![changed, *second, *third]),
            ("removed", vec![*first, *third]),
            ("added", vec![*first, *second, *third, *first]),
            ("reordered", vec![*second, *first, *third]),
            (
                "moved from another head",
                vec![*first, from_sibling, *third],
            ),
            (
                "moved from another backup",
                vec![*first, *second, from_elsewhere],
            ),
        ] {
            let err = decode(&with_slots(&bytes, &slots)?)
                .err()
                .with_context(|| format!("accepted a slot {what}"))?;
            assert!(
                err.to_string().contains("the tag does not match"),
                "{what}: {err:#}"
            );
        }
        // A head of the other backup is refused with its slot here too.
        assert!(decode(&elsewhere).is_err());

        let mut count = bytes.clone();
        *count.get_mut(BODY_LEN).context("short head")? = 2;
        retag(&mut count, HEAD_DOMAIN);
        let err = decode(&count)
            .err()
            .context("accepted a wrong slot count")?;
        assert!(err.to_string().contains("slot count"), "{err:#}");
        Ok(())
    }

    /// A head of format 3 as this implementation writes it, with the key
    /// 11…11 and the slots 1…1 and 2…2: the format is what it was.
    const KNOWN_HEAD: &str = concat!(
        "6261636b7570680003000000000000000700000000000000031111111111111111111111111111111100000000000000",
        "c80808080808080808080808080808080808080808080808080808080808080808030303030303030303030303030303",
        "030303030303030303030303030303030302010101010101010101010101010101010101010101010101010101010101",
        "010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101",
        "010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101",
        "010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101010101",
        "010101010101010101010101020202020202020202020202020202020202020202020202020202020202020202020202",
        "020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202",
        "020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202",
        "020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202020202",
        "020202020202d419e958300b13b3688743ecdc2f9a1694fb3c5e386bbd6581918b0fe47f4d04",
    );

    #[test]
    fn a_head_of_format_3_is_the_known_answer() -> Result<()> {
        let head = head()?;
        let slots = [Slot([1; SLOT_LEN]), Slot([2; SLOT_LEN])];
        let bytes = head.encode(&key(), &slots)?;
        assert_eq!(hex::encode(&bytes), KNOWN_HEAD);
        Ok(())
    }
}
