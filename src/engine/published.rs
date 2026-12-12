//! The objects that a publication of the sealed catalog puts at a destination,
//! as bytes (DESIGN §7): the marker of the destination, the sealed catalog,
//! and its head. Each is tagged with the catalog key, which only the mnemonic
//! gives, so the store, or anyone who holds only the public key, cannot make
//! one; and each is checked, its tag first, before anything in it is used.
//!
//! - Marker, 57 bytes: `"backupd\0" ‖ 1 ‖ destination id (16) ‖ tag (32)`.
//! - Head, 113 bytes: `"backuph\0" ‖ 1 ‖ generation ‖ version ‖ destination
//!   id (16) ‖ catalog length ‖ catalog BLAKE3 (32) ‖ tag (32)`, the numbers as
//!   eight bytes, big-endian. The length and the hash are of the sealed
//!   catalog as it is stored, its tag included.
//! - Sealed catalog: `"backupc\0" ‖ 1 ‖ generation ‖ ephemeral public key (32)
//!   ‖ wrapped key (61) ‖ the SQLite file as a blob of version 2 ‖ tag (32)`,
//!   the tag over everything before it, its length first. The key of the blob
//!   is new for each catalog and wrapped to the public key, both under the
//!   content id `catalog <generation>`.

use crate::{
    storage::{
        Generation,
        spool::{Scratch, Spooled},
    },
    utils::{
        crypto::unwrap_key,
        sealing::{Opener, Sealer, wrapped_key_context},
        tag::{CatalogKey, CatalogTagger, HeadFields, Tag},
    },
};
use anyhow::{Result, anyhow};
use std::io::{self, Read, Write};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

/// How long a marker is.
pub const MARKER_LEN: usize = 57;
/// How long a head is.
pub const HEAD_LEN: usize = 113;
/// The longest sealed catalog a head may name: a bound on what recovery
/// fetches before it can check it (1 TiB).
pub const CATALOG_LEN_MAX: u64 = 1 << 40;

const MARKER_MAGIC: &[u8; 8] = b"backupd\0";
const HEAD_MAGIC: &[u8; 8] = b"backuph\0";
const CATALOG_MAGIC: &[u8; 8] = b"backupc\0";
/// The format of each of the three.
const FORMAT: u8 = 1;
/// How long a wrapped key is: its version, its nonce and the sealed key.
const WRAPPED_LEN: usize = 61;
/// What comes before the blob in a sealed catalog.
const CATALOG_PREFIX_LEN: usize = 8 + 1 + 8 + 32 + WRAPPED_LEN;
const TAG_LEN: usize = 32;

/// The largest version a catalog keeps.
const VERSION_MAX: u64 = i64::MAX.unsigned_abs();

/// The marker of the destination `destination`.
#[must_use]
pub fn marker(key: &CatalogKey, destination: &[u8; 16]) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(MARKER_LEN);
    bytes.extend_from_slice(MARKER_MAGIC);
    bytes.push(FORMAT);
    bytes.extend_from_slice(destination);
    bytes.extend_from_slice(key.marker_tag(destination).as_bytes());
    bytes
}

/// The destination that the marker `bytes` names, once its tag holds.
///
/// # Errors
/// Returns an error if `bytes` is not a marker of this format, or its tag was
/// not made with `key`.
pub fn read_marker(key: &CatalogKey, bytes: &[u8]) -> Result<[u8; 16]> {
    let mut reader = Fields::of(bytes, MARKER_LEN, "marker")?;
    reader.magic(*MARKER_MAGIC)?;
    let destination = reader.array::<16>()?;
    let tag = Tag::from_bytes(reader.array::<TAG_LEN>()?);
    key.verify_marker(&destination, &tag)
        .map_err(|_| anyhow!("the marker of the destination is not this backup's"))?;
    Ok(destination)
}

/// A head: which sealed catalog a publication put at a destination.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Head {
    /// The generation of the publication.
    pub generation: Generation,
    /// The latest completed version that its catalog holds.
    pub version: u64,
    /// The destination it was published at.
    pub destination: [u8; 16],
    /// The length of the sealed catalog as it is stored.
    pub catalog_len: u64,
    /// The plain BLAKE3 of the sealed catalog as it is stored.
    pub catalog_digest: [u8; 32],
}

impl Head {
    fn fields(&self) -> HeadFields {
        HeadFields {
            generation: self.generation.get(),
            version: self.version,
            destination: self.destination,
            catalog_len: self.catalog_len,
            catalog_digest: self.catalog_digest,
        }
    }

    /// The head as it is stored, tagged with `key`.
    ///
    /// # Errors
    /// Returns an error if a number is out of what a head can say: a version
    /// of 0 or past what a catalog keeps, or a catalog that is not between
    /// the shortest one there can be and [`CATALOG_LEN_MAX`].
    pub fn encode(&self, key: &CatalogKey) -> Result<Vec<u8>> {
        self.check()?;
        let mut bytes = Vec::with_capacity(HEAD_LEN);
        bytes.extend_from_slice(HEAD_MAGIC);
        bytes.push(FORMAT);
        bytes.extend_from_slice(&self.generation.get().to_be_bytes());
        bytes.extend_from_slice(&self.version.to_be_bytes());
        bytes.extend_from_slice(&self.destination);
        bytes.extend_from_slice(&self.catalog_len.to_be_bytes());
        bytes.extend_from_slice(&self.catalog_digest);
        bytes.extend_from_slice(key.head_tag(&self.fields()).as_bytes());
        Ok(bytes)
    }

    /// The head that `bytes` are, stored under the generation `named`, once
    /// its tag holds.
    ///
    /// # Errors
    /// Returns an error if `bytes` is not a head of this format, its tag was
    /// not made with `key`, it is of another generation than its name says,
    /// or a number in it is out of what a head can say.
    pub fn decode(key: &CatalogKey, bytes: &[u8], named: Generation) -> Result<Self> {
        let mut reader = Fields::of(bytes, HEAD_LEN, "head")?;
        reader.magic(*HEAD_MAGIC)?;
        let generation = reader.number()?;
        let version = reader.number()?;
        let destination = reader.array::<16>()?;
        let catalog_len = reader.number()?;
        let catalog_digest = reader.array::<32>()?;
        let tag = Tag::from_bytes(reader.array::<TAG_LEN>()?);

        let fields = HeadFields {
            generation,
            version,
            destination,
            catalog_len,
            catalog_digest,
        };
        key.verify_head(&fields, &tag)
            .map_err(|_| anyhow!("head {named} is not this backup's"))?;
        if generation != named.get() {
            return Err(anyhow!(
                "head {named} is the head of generation {generation}"
            ));
        }
        let head = Self {
            generation: named,
            version,
            destination,
            catalog_len,
            catalog_digest,
        };
        head.check()?;
        Ok(head)
    }

    fn check(&self) -> Result<()> {
        let shortest = u64::try_from(CATALOG_PREFIX_LEN + TAG_LEN)?;
        if self.version == 0 || self.version > VERSION_MAX {
            return Err(anyhow!("a head names version {}", self.version));
        }
        if self.catalog_len < shortest || self.catalog_len > CATALOG_LEN_MAX {
            return Err(anyhow!(
                "a head names a catalog of {} bytes",
                self.catalog_len
            ));
        }
        Ok(())
    }
}

/// The content id that the key and the blob of the catalog of `generation`
/// are sealed under.
fn catalog_content_id(generation: Generation) -> String {
    format!("catalog {generation}")
}

/// Seal the SQLite file that `snapshot` reads as the catalog of `generation`:
/// to `public_key`, under a key of its own, and tagged with `key`. The blob is
/// spooled in `scratch` once, and the sealed catalog in a second spool, so a
/// catalog of any size takes no more memory than a spool keeps.
///
/// # Errors
/// Returns an error if the snapshot cannot be read, or the catalog cannot be
/// sealed or spooled.
pub fn seal_catalog<R: Read>(
    snapshot: &mut R,
    public_key: &PublicKey,
    key: &CatalogKey,
    generation: Generation,
    scratch: &Scratch,
) -> Result<Spooled> {
    let content_id = catalog_content_id(generation);
    let mut sealer = Sealer::new(scratch.spool(), public_key, &content_id)?;
    io::copy(snapshot, &mut sealer)?;
    let (body, wrapped) = sealer.finish()?;
    let body = body.finish();
    if wrapped.wrapped.len() != WRAPPED_LEN {
        return Err(anyhow!("a wrapped key of {} bytes", wrapped.wrapped.len()));
    }

    let mut prefix = Vec::with_capacity(CATALOG_PREFIX_LEN);
    prefix.extend_from_slice(CATALOG_MAGIC);
    prefix.push(FORMAT);
    prefix.extend_from_slice(&generation.get().to_be_bytes());
    prefix.extend_from_slice(&wrapped.ephemeral_public_key);
    prefix.extend_from_slice(&wrapped.wrapped);

    let tagged_len = u64::try_from(prefix.len())?
        .checked_add(body.digest().len)
        .ok_or_else(|| anyhow!("the catalog is too long"))?;
    let mut out = Tee {
        spool: scratch.spool(),
        tagger: key.catalog_tagger(tagged_len),
    };
    out.write_all(&prefix)?;
    body.write_to(&mut out)?;
    let Tee { mut spool, tagger } = out;
    spool.write_all(tagger.finish()?.as_bytes())?;

    let catalog = spool.finish();
    if catalog.digest().len > CATALOG_LEN_MAX {
        return Err(anyhow!(
            "the sealed catalog is {} bytes long, more than a head can name",
            catalog.digest().len
        ));
    }
    Ok(catalog)
}

/// Writes what it is given to a spool and to the tagger of what is spooled.
struct Tee {
    spool: crate::storage::spool::Spool,
    tagger: CatalogTagger,
}

impl Write for Tee {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.tagger.write_all(bytes)?;
        self.spool.write_all(bytes)?;
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Open the sealed catalog `sealed`, which is the catalog of `generation`,
/// into `out`, once its tag holds: the SQLite file, which counts only when
/// this returns. The tag is checked before anything else of it is looked at,
/// and the key is unwrapped with `private_key` only after.
///
/// # Errors
/// Returns an error if the catalog is not tagged with `key`, is not a sealed
/// catalog of this format and generation, or does not open whole with the key
/// it carries.
pub fn open_catalog<W: Write>(
    sealed: &Spooled,
    private_key: &StaticSecret,
    key: &CatalogKey,
    generation: Generation,
    out: W,
) -> Result<W> {
    let len = sealed.digest().len;
    let shortest = u64::try_from(CATALOG_PREFIX_LEN + TAG_LEN)?;
    if len < shortest {
        return Err(anyhow!("a sealed catalog of {len} bytes is too short"));
    }
    let tagged_len = len - u64::try_from(TAG_LEN)?;

    // First the tag, and what comes before the blob.
    let mut parts = Parts {
        tagged_len,
        at: 0,
        prefix: Vec::with_capacity(CATALOG_PREFIX_LEN),
        tagger: key.catalog_tagger(tagged_len),
        tag: Vec::with_capacity(TAG_LEN),
    };
    sealed.write_to(&mut parts)?;
    let Parts {
        prefix,
        tagger,
        tag,
        ..
    } = parts;
    let tag: [u8; TAG_LEN] = tag
        .try_into()
        .map_err(|_| anyhow!("the tag of the catalog is cut short"))?;
    tagger
        .verify(&Tag::from_bytes(tag))
        .map_err(|_| anyhow!("the sealed catalog is not this backup's, or was changed"))?;

    let mut fields = Fields::of(&prefix, CATALOG_PREFIX_LEN, "sealed catalog")?;
    fields.magic(*CATALOG_MAGIC)?;
    let named = fields.number()?;
    if named != generation.get() {
        return Err(anyhow!(
            "the catalog of generation {generation} is the catalog of generation {named}"
        ));
    }
    let ephemeral = fields.array::<32>()?;
    let wrapped = fields.array::<WRAPPED_LEN>()?;

    let content_id = catalog_content_id(generation);
    let content_key = unwrap_key(
        &wrapped,
        &ephemeral,
        private_key,
        &wrapped_key_context(&content_id),
    )?;
    let content_key: Zeroizing<[u8; 32]> = Zeroizing::new(
        content_key
            .as_slice()
            .try_into()
            .map_err(|_| anyhow!("the key of the catalog is not 32 bytes"))?,
    );

    // Then the blob, between the two.
    let mut body = Body {
        start: u64::try_from(CATALOG_PREFIX_LEN)?,
        end: tagged_len,
        at: 0,
        opener: Opener::new(out, &content_id, &content_key),
    };
    sealed.write_to(&mut body)?;
    body.opener.finish()
}

/// Takes a sealed catalog apart as it goes by: what comes before the blob,
/// everything before the tag into the tagger, and the tag.
struct Parts {
    tagged_len: u64,
    at: u64,
    prefix: Vec<u8>,
    tagger: CatalogTagger,
    tag: Vec<u8>,
}

impl Write for Parts {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let before_tag = usize::try_from(self.tagged_len.saturating_sub(self.at))
            .unwrap_or(usize::MAX)
            .min(bytes.len());
        let (tagged, tag) = bytes.split_at(before_tag);
        if !tagged.is_empty() {
            let wanted = CATALOG_PREFIX_LEN.saturating_sub(self.prefix.len());
            self.prefix
                .extend_from_slice(tagged.get(..wanted.min(tagged.len())).unwrap_or_default());
            self.tagger.write_all(tagged)?;
        }
        if self.tag.len() + tag.len() > TAG_LEN {
            return Err(io::Error::other("the sealed catalog goes on past its tag"));
        }
        self.tag.extend_from_slice(tag);
        self.at = self
            .at
            .saturating_add(u64::try_from(bytes.len()).unwrap_or(u64::MAX));
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Hands the blob of a sealed catalog, the bytes from `start` up to `end`, to
/// the opener.
struct Body<W: Write> {
    start: u64,
    end: u64,
    at: u64,
    opener: Opener<W>,
}

impl<W: Write> Write for Body<W> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        let (from, to) = (self.at, self.at.saturating_add(len));
        let first = self.start.clamp(from, to) - from;
        let last = self.end.clamp(from, to) - from;
        let part = usize::try_from(first)
            .ok()
            .zip(usize::try_from(last).ok())
            .and_then(|(first, last)| bytes.get(first..last))
            .unwrap_or_default();
        self.opener.write_all(part)?;
        self.at = to;
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Reads the fixed fields of an object of exactly `len` bytes, in order.
struct Fields<'a> {
    rest: &'a [u8],
    what: &'static str,
}

impl<'a> Fields<'a> {
    fn of(bytes: &'a [u8], len: usize, what: &'static str) -> Result<Self> {
        if bytes.len() != len {
            return Err(anyhow!("a {what} of {} bytes, not {len}", bytes.len()));
        }
        Ok(Self { rest: bytes, what })
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        let (field, rest) = self
            .rest
            .split_first_chunk::<N>()
            .ok_or_else(|| anyhow!("the {} is cut short", self.what))?;
        self.rest = rest;
        Ok(*field)
    }

    fn number(&mut self) -> Result<u64> {
        Ok(u64::from_be_bytes(self.array::<8>()?))
    }

    /// The magic of the object, and its format.
    fn magic(&mut self, magic: [u8; 8]) -> Result<()> {
        if self.array::<8>()? != magic {
            return Err(anyhow!("not a {}", self.what));
        }
        let [format] = self.array::<1>()?;
        if format != FORMAT {
            return Err(anyhow!("a {} of format {format}, not {FORMAT}", self.what));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HEAD_C: &str = "6261636b7570680001000000000000000700000000000000030505050505050505050505050505050500000000000004d29a5f4ef1031dc3bf5937e456203aaa70dbebfbfe4bdbe8a2cb7ef86474179e5b85a1f14714681bc45fa2bc3e1f65c44a2c681f3fc0f19470a5c8323d7c79d759";
    const MARKER_C: &str = "6261636b757064000105050505050505050505050505050505faf0c9e31e58c75be396d78aa4fb80d991c229a619c1bd6b29a2133990eb7482";

    fn key(byte: u8) -> CatalogKey {
        CatalogKey::from(Zeroizing::new([byte; 32]))
    }

    fn generation(number: u64) -> Result<Generation> {
        Generation::new(number)
    }

    fn head() -> Result<Head> {
        Ok(Head {
            generation: generation(7)?,
            version: 3,
            destination: [5; 16],
            catalog_len: 1234,
            catalog_digest: *blake3::hash(b"sealed catalog").as_bytes(),
        })
    }

    /// The bytes of a head and a marker are the documented ones: the same
    /// objects, laid out and tagged by the C implementation of BLAKE3.
    #[test]
    fn heads_and_markers_are_the_documented_bytes() -> Result<()> {
        let encoded = head()?.encode(&key(9))?;
        assert_eq!(encoded.len(), HEAD_LEN);
        assert_eq!(hex::encode(&encoded), HEAD_C);
        let encoded = marker(&key(9), &[5; 16]);
        assert_eq!(encoded.len(), MARKER_LEN);
        assert_eq!(hex::encode(&encoded), MARKER_C);
        Ok(())
    }

    /// A marker is read back under its own key only, and as it was written.
    #[test]
    fn a_marker_is_read_only_as_it_was_written() -> Result<()> {
        let bytes = marker(&key(1), &[5; 16]);
        assert_eq!(read_marker(&key(1), &bytes)?, [5; 16]);
        assert!(read_marker(&key(2), &bytes).is_err());
        for index in 0..bytes.len() {
            let mut changed = bytes.clone();
            if let Some(byte) = changed.get_mut(index) {
                *byte ^= 1;
            }
            assert!(read_marker(&key(1), &changed).is_err(), "byte {index}");
        }
        for len in [0, MARKER_LEN - 1, MARKER_LEN + 1] {
            let mut resized = bytes.clone();
            resized.resize(len, 0);
            assert!(read_marker(&key(1), &resized).is_err(), "{len}");
        }
        Ok(())
    }

    /// A head is read back under its own key and name only, as it was
    /// written, with numbers that a head can say.
    #[test]
    fn a_head_is_read_only_as_it_was_written() -> Result<()> {
        let bytes = head()?.encode(&key(1))?;
        assert_eq!(Head::decode(&key(1), &bytes, generation(7)?)?, head()?);
        assert!(Head::decode(&key(2), &bytes, generation(7)?).is_err());
        // A genuine head under the name of another generation.
        assert!(Head::decode(&key(1), &bytes, generation(8)?).is_err());
        for index in 0..bytes.len() {
            let mut changed = bytes.clone();
            if let Some(byte) = changed.get_mut(index) {
                *byte ^= 0x80;
            }
            assert!(
                Head::decode(&key(1), &changed, generation(7)?).is_err(),
                "byte {index}"
            );
        }
        for len in [0, HEAD_LEN - 1, HEAD_LEN + 1] {
            let mut resized = bytes.clone();
            resized.resize(len, 0);
            assert!(Head::decode(&key(1), &resized, generation(7)?).is_err());
        }

        // What a head cannot say is neither written nor read, tag or not.
        let shortest = u64::try_from(CATALOG_PREFIX_LEN + TAG_LEN)?;
        for out_of_range in [
            Head {
                version: 0,
                ..head()?
            },
            Head {
                version: VERSION_MAX + 1,
                ..head()?
            },
            Head {
                catalog_len: shortest - 1,
                ..head()?
            },
            Head {
                catalog_len: CATALOG_LEN_MAX + 1,
                ..head()?
            },
        ] {
            assert!(out_of_range.encode(&key(1)).is_err(), "{out_of_range:?}");
            let mut forged = Vec::new();
            forged.extend_from_slice(HEAD_MAGIC);
            forged.push(FORMAT);
            forged.extend_from_slice(&7_u64.to_be_bytes());
            forged.extend_from_slice(&out_of_range.version.to_be_bytes());
            forged.extend_from_slice(&[5; 16]);
            forged.extend_from_slice(&out_of_range.catalog_len.to_be_bytes());
            forged.extend_from_slice(&out_of_range.catalog_digest);
            forged.extend_from_slice(key(1).head_tag(&out_of_range.fields()).as_bytes());
            assert!(Head::decode(&key(1), &forged, generation(7)?).is_err());
        }
        Ok(())
    }

    /// A backup's keys, made from bytes.
    fn keypair(byte: u8) -> (StaticSecret, PublicKey) {
        let private_key = StaticSecret::from([byte; 32]);
        let public_key = PublicKey::from(&private_key);
        (private_key, public_key)
    }

    fn sqlite_file() -> Vec<u8> {
        // Not a real SQLite file (what is sealed is bytes), and one that does
        // not compress: its blob is several frames long.
        let mut bytes = vec![0_u8; 200_000];
        blake3::Hasher::new()
            .update(b"a catalog")
            .finalize_xof()
            .fill(&mut bytes);
        bytes
    }

    fn sealed_bytes(sealed: &Spooled) -> Result<Vec<u8>> {
        let mut bytes = Vec::new();
        sealed.write_to(&mut bytes)?;
        Ok(bytes)
    }

    fn open(
        bytes: &[u8],
        private_key: &StaticSecret,
        key: &CatalogKey,
        number: u64,
    ) -> Result<Vec<u8>> {
        open_catalog(
            &Spooled::of(bytes.to_vec()),
            private_key,
            key,
            generation(number)?,
            Vec::new(),
        )
    }

    /// A catalog sealed once, by the first version of this format, to the
    /// keys of `keypair(3)` and `key(1)` as generation 5: what is stored keeps
    /// opening, whatever becomes of the code that seals.
    const FROZEN_CATALOG: &str = concat!(
        "6261636b75706300010000000000000005f449d593e42241e6b89bd9c24598cb",
        "bc34ecfa5df2a0daa49039d6c5e5d1fc7402656a93111f2ce50c88ba71241040",
        "0ef387542038f6aff4ac9ba302b4b5a3e06bdc99ef4c78335a665191d7b56fdf",
        "cad85e2a14fe0c31fa4ebd5858b602011cf58f9bbd4501b465dc8949dbff28ff",
        "dbdf25da9bfb8dedafc0088b885273a753b4fd374d1adb481082a6047f10ba4d",
        "01dfdefaa6d74f6eaa5aa6ff4ec97f25ee5e4495072cd88b0c81e0914a46e533",
        "4c2b283885f0",
    );

    /// The frozen catalog opens to what was sealed, and its prefix is laid out
    /// as documented: magic, format, generation.
    #[test]
    fn a_catalog_sealed_by_this_format_keeps_opening() -> Result<()> {
        let bytes = hex::decode(FROZEN_CATALOG)?;
        let (private_key, _) = keypair(3);
        assert_eq!(
            open(&bytes, &private_key, &key(1), 5)?,
            b"a frozen catalog, sealed once"
        );
        assert_eq!(bytes.get(..8), Some(&b"backupc\0"[..]));
        assert_eq!(bytes.get(8), Some(&1));
        assert_eq!(bytes.get(9..17), Some(&5_u64.to_be_bytes()[..]));
        assert!(open(&bytes, &private_key, &key(1), 4).is_err());
        Ok(())
    }

    /// A sealed catalog opens to the file that was sealed, whether its spools
    /// were in memory or in files, and only with its own keys and generation.
    #[test]
    fn a_sealed_catalog_opens_to_its_file() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let (private_key, public_key) = keypair(3);
        let file = sqlite_file();
        for in_memory in [usize::MAX, 64] {
            let scratch = Scratch::new(dir.path()).keeping_in_memory(in_memory);
            let sealed = seal_catalog(
                &mut file.as_slice(),
                &public_key,
                &key(1),
                generation(5)?,
                &scratch,
            )?;
            assert_eq!(sealed.in_memory().is_some(), in_memory == usize::MAX);
            let opened = open_catalog(&sealed, &private_key, &key(1), generation(5)?, Vec::new())?;
            assert_eq!(opened, file);

            let bytes = sealed_bytes(&sealed)?;
            // The tag first: another catalog key fails before the key is
            // unwrapped; another private key fails after it.
            assert!(open(&bytes, &private_key, &key(2), 5).is_err());
            assert!(open(&bytes, &keypair(4).0, &key(1), 5).is_err());
            // The catalog of another generation.
            assert!(open(&bytes, &private_key, &key(1), 6).is_err());
        }
        Ok(())
    }

    /// Whoever holds only the public key can seal a catalog, but not tag it:
    /// one sealed to the backup and tagged with another key is refused.
    #[test]
    fn a_catalog_from_whoever_holds_the_public_key_is_refused() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let (private_key, public_key) = keypair(3);
        let forged = seal_catalog(
            &mut b"a forged catalog".as_slice(),
            &public_key,
            &key(2),
            generation(1)?,
            &Scratch::new(dir.path()),
        )?;
        let err = open(&sealed_bytes(&forged)?, &private_key, &key(1), 1)
            .err()
            .ok_or_else(|| anyhow!("a forged catalog was opened"))?;
        assert!(err.to_string().contains("not this backup's"), "{err:#}");
        Ok(())
    }

    /// Any change to a sealed catalog is refused: a byte of it, a part cut
    /// off, or a part more.
    #[test]
    fn a_changed_catalog_is_refused() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let (private_key, public_key) = keypair(3);
        let sealed = seal_catalog(
            &mut b"the catalog".as_slice(),
            &public_key,
            &key(1),
            generation(2)?,
            &Scratch::new(dir.path()),
        )?;
        let bytes = sealed_bytes(&sealed)?;
        for index in 0..bytes.len() {
            let mut changed = bytes.clone();
            if let Some(byte) = changed.get_mut(index) {
                *byte ^= 1;
            }
            assert!(
                open(&changed, &private_key, &key(1), 2).is_err(),
                "byte {index}"
            );
        }
        for len in [0, 1, CATALOG_PREFIX_LEN + TAG_LEN - 1, bytes.len() - 1] {
            let cut = bytes.get(..len).unwrap_or_default();
            assert!(open(cut, &private_key, &key(1), 2).is_err(), "{len}");
        }
        let mut longer = bytes.clone();
        longer.push(0);
        assert!(open(&longer, &private_key, &key(1), 2).is_err());
        Ok(())
    }

    /// A catalog whose blob was cut short, even with a good tag over what is
    /// left (as only the holder of the key could make), does not open: the
    /// blob has to end with the frame that was sealed as its last.
    #[test]
    fn a_catalog_cut_short_under_a_good_tag_does_not_open() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let (private_key, public_key) = keypair(3);
        let file = sqlite_file();
        let sealed = seal_catalog(
            &mut file.as_slice(),
            &public_key,
            &key(1),
            generation(2)?,
            &Scratch::new(dir.path()),
        )?;
        let bytes = sealed_bytes(&sealed)?;
        let before_tag = bytes.get(..bytes.len() - TAG_LEN).unwrap_or_default();
        // The last frame goes, and the rest is tagged again.
        for cut in [1, 17, 1000] {
            let kept = before_tag.get(..before_tag.len() - cut).unwrap_or_default();
            let mut retag = key(1).catalog_tagger(u64::try_from(kept.len())?);
            retag.write_all(kept)?;
            let mut retagged = kept.to_vec();
            retagged.extend_from_slice(retag.finish()?.as_bytes());
            let err = open(&retagged, &private_key, &key(1), 2)
                .err()
                .ok_or_else(|| anyhow!("a catalog cut by {cut} bytes opened"))?;
            assert!(!err.to_string().contains("not this backup's"), "{err:#}");
        }
        Ok(())
    }

    /// What is spooled while a catalog is sealed is the catalog's ciphertext:
    /// the plain file is nowhere in it.
    #[test]
    fn a_sealed_catalog_does_not_hold_its_file_in_the_clear() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let (_, public_key) = keypair(3);
        let file = b"a line of the catalog that is easy to find ".repeat(100);
        let sealed = seal_catalog(
            &mut file.as_slice(),
            &public_key,
            &key(1),
            generation(1)?,
            &Scratch::new(dir.path()),
        )?;
        let bytes = sealed_bytes(&sealed)?;
        assert!(
            !bytes
                .windows(20)
                .any(|window| window == b"a line of the catalo")
        );
        Ok(())
    }
}
