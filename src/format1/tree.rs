use std::num::{NonZeroU32, NonZeroU64};

use zeroize::Zeroizing;

use super::kem::RecipientKey;
use super::words::{Seed, Words};
use super::{Error, Result, bytes, hkdf, secret};

macro_rules! counter {
    ($name:ident) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
        pub struct $name(NonZeroU32);

        impl $name {
            /// # Errors
            /// Refuses zero.
            pub fn new(value: u32) -> Result<Self> {
                NonZeroU32::new(value).map(Self).ok_or(Error::Number)
            }

            #[must_use]
            pub const fn get(self) -> u32 {
                self.0.get()
            }

            /// # Errors
            /// Refuses an exhausted counter.
            pub fn next(self) -> Result<Self> {
                Self::new(self.get().checked_add(1).ok_or(Error::Number)?)
            }
        }
    };
}

counter!(Term);
counter!(Epoch);

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Generation(NonZeroU64);

impl Generation {
    /// # Errors
    /// Refuses zero and values above 2^62.
    pub fn new(value: u64) -> Result<Self> {
        if value > (1 << 62) {
            return Err(Error::Number);
        }
        NonZeroU64::new(value).map(Self).ok_or(Error::Number)
    }

    #[must_use]
    pub const fn get(self) -> u64 {
        self.0.get()
    }

    /// # Errors
    /// Refuses an exhausted generation.
    pub fn next(self) -> Result<Self> {
        Self::new(self.get() + 1)
    }
}

macro_rules! public_value {
    ($name:ident, $len:literal) => {
        #[derive(Clone, Copy, PartialEq, Eq)]
        pub struct $name([u8; $len]);

        impl $name {
            /// # Errors
            /// Refuses a value of the wrong length.
            pub fn parse(value: &[u8]) -> Result<Self> {
                Ok(Self(*bytes(value)?))
            }

            #[must_use]
            pub fn as_bytes(&self) -> &[u8] {
                &self.0
            }
        }
    };
}

public_value!(TermSalt, 32);
public_value!(ManifestSalt, 32);
public_value!(DestinationId, 16);
public_value!(SessionIdent, 16);
public_value!(ExportId, 16);
public_value!(KeyIdent, 16);
public_value!(PackSalt, 16);
public_value!(Canary, 16);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Codec {
    Raw = 0,
    Zstd = 1,
}

impl TryFrom<u8> for Codec {
    type Error = Error;

    fn try_from(byte: u8) -> Result<Self> {
        match byte {
            0 => Ok(Self::Raw),
            1 => Ok(Self::Zstd),
            _ => Err(Error::Suite),
        }
    }
}

/// A recovery phrase used as a recipient.
///
/// ```
/// # use backup::format1::{Error, sign::FounderIdentity, tree::FounderRoot};
/// # fn identity(root: &FounderRoot) -> Result<FounderIdentity, Error> { root.identity() }
/// # fn founder(root: &FounderRoot) {
/// let _ = identity(root);
/// # }
/// ```
///
/// ```compile_fail,E0308
/// # use backup::format1::{Error, sign::FounderIdentity, tree::{FounderRoot, Root}};
/// # fn identity(root: &FounderRoot) -> Result<FounderIdentity, Error> { root.identity() }
/// # fn recipient(root: &Root) {
/// let _ = identity(root);
/// # }
/// ```
pub struct Root(Zeroizing<[u8; 32]>);

/// The phrase used to found a backup.
pub struct FounderRoot(Root);

pub(super) struct Owner {
    key: Zeroizing<[u8; 32]>,
    term: Term,
    salt: TermSalt,
}
secret!(pub(super) KemSeed, 32);
secret!(pub(super) FounderEdSeed, 32);
secret!(pub(super) FounderPqSeed, 32);
secret!(pub(super) Shared, 32);

secret!(pub ContentIdKey, 32);
secret!(pub ChunkIdKey, 32);
secret!(pub(super) ChunkerKey, 32);
secret!(pub(super) WrapSecret, 32);
secret!(pub(super) HeadKey, 32);
secret!(pub(super) WriterEdSeed, 32);
secret!(pub(super) WriterPqSeed, 32);
secret!(pub(super) BrowseKey, 32);
secret!(pub(super) ContentKey, 32);
secret!(pub(super) CommitmentKey, 32);
secret!(pub NamesManifestKey, 32);
secret!(pub ContentManifestKey, 32);
secret!(pub(super) SessionKey, 32);
secret!(pub(super) ExportKey, 32);
secret!(pub PackKey, 32);
secret!(pub ChunkSealKey, 32);

fn derive(parent: &[u8], info: &[&[u8]]) -> Result<Zeroizing<[u8; 32]>> {
    let mut key = Zeroizing::new([0; 32]);
    hkdf::expand(parent, info, key.as_mut())?;
    Ok(key)
}

macro_rules! child {
    ($method:ident, $key:ident, $label:literal) => {
        /// # Errors
        /// Returns an error if key expansion fails.
        pub(super) fn $method(&self) -> Result<$key> {
            Ok($key::from_bytes(&*derive(self.bytes(), &[$label])?))
        }
    };
}

impl Root {
    /// # Errors
    /// Returns an error if key derivation fails.
    pub fn from_words(words: Words) -> Result<Self> {
        Self::from_seed(words.into_seed()?)
    }

    /// # Errors
    /// Returns an error if recipient key derivation or the cryptographic self-check fails.
    pub fn recipient_key(&self) -> Result<RecipientKey> {
        self.kem_seed()?.public_key()
    }

    /// # Errors
    /// Returns an error if root key extraction fails.
    pub(super) fn from_seed(seed: Seed) -> Result<Self> {
        let extracted = hkdf::extract(b"backup 1 root", &[seed.bytes()])?;
        drop(seed);
        Ok(Self(extracted))
    }

    pub(super) fn bytes(&self) -> &[u8; 32] {
        &self.0
    }

    child!(kem_seed, KemSeed, b"backup 1 kem x-wing");
}

impl FounderRoot {
    /// # Errors
    /// Returns an error if key derivation fails.
    pub fn from_words(words: Words) -> Result<Self> {
        Ok(Self(Root::from_words(words)?))
    }

    pub(super) fn recipient_root(&self) -> &Root {
        &self.0
    }

    /// # Errors
    /// Returns an error if root key extraction fails.
    #[cfg(test)]
    pub(super) fn from_seed(seed: Seed) -> Result<Self> {
        Ok(Self(Root::from_seed(seed)?))
    }

    fn bytes(&self) -> &[u8; 32] {
        self.0.bytes()
    }

    /// # Errors
    /// Returns an error if key expansion fails.
    #[cfg(test)]
    pub(super) fn kem_seed(&self) -> Result<KemSeed> {
        self.0.kem_seed()
    }

    child!(founder_ed_seed, FounderEdSeed, b"backup 1 founder ed25519");
    child!(
        founder_pq_seed,
        FounderPqSeed,
        b"backup 1 founder ml-dsa-65"
    );
    child!(shared, Shared, b"backup 1 shared");

    /// # Errors
    /// Returns an error if key expansion fails.
    pub(super) fn owner(&self, term: Term, salt: &TermSalt) -> Result<Owner> {
        Ok(Owner {
            key: derive(
                self.bytes(),
                &[
                    b"backup 1 owner",
                    &term.get().to_be_bytes(),
                    salt.as_bytes(),
                ],
            )?,
            term,
            salt: *salt,
        })
    }
}

impl Shared {
    child!(content_id_key, ContentIdKey, b"backup 1 content id");
    child!(chunk_id_key, ChunkIdKey, b"backup 1 chunk id");
    child!(chunker_key, ChunkerKey, b"backup 1 chunker");
    child!(wrap_secret, WrapSecret, b"backup 1 wrap psk");
}

impl Owner {
    pub(super) fn from_bytes(value: &[u8; 32], term: Term, salt: TermSalt) -> Self {
        Self {
            key: Zeroizing::new(*value),
            term,
            salt,
        }
    }

    pub(super) fn bytes(&self) -> &[u8; 32] {
        &self.key
    }

    pub(super) fn term(&self) -> Term {
        self.term
    }

    pub(super) fn matches_binding(&self, term: Term, salt: &TermSalt) -> bool {
        self.term == term && self.salt == *salt
    }

    child!(head_key, HeadKey, b"backup 1 head tag");
    child!(writer_ed_seed, WriterEdSeed, b"backup 1 writer ed25519");
    child!(writer_pq_seed, WriterPqSeed, b"backup 1 writer ml-dsa-65");

    /// # Errors
    /// Returns an error if key expansion fails.
    pub(super) fn browse_key(&self, epoch: Epoch) -> Result<BrowseKey> {
        Ok(BrowseKey::from_bytes(&*derive(
            self.bytes(),
            &[b"backup 1 browse", &epoch.get().to_be_bytes()],
        )?))
    }

    /// # Errors
    /// Returns an error if key expansion fails.
    pub(super) fn content_key(&self, epoch: Epoch) -> Result<ContentKey> {
        Ok(ContentKey::from_bytes(&*derive(
            self.bytes(),
            &[b"backup 1 content", &epoch.get().to_be_bytes()],
        )?))
    }
}

fn manifest(
    parent: &[u8],
    label: &[u8],
    destination: &DestinationId,
    generation: Generation,
    salt: &ManifestSalt,
) -> Result<Zeroizing<[u8; 32]>> {
    derive(
        parent,
        &[
            label,
            destination.as_bytes(),
            &generation.get().to_be_bytes(),
            salt.as_bytes(),
        ],
    )
}

impl BrowseKey {
    child!(commitment_key, CommitmentKey, b"backup 1 image commitment");

    /// # Errors
    /// Returns an error if key expansion fails.
    pub(super) fn manifest_key(
        &self,
        destination: &DestinationId,
        generation: Generation,
        salt: &ManifestSalt,
    ) -> Result<NamesManifestKey> {
        Ok(NamesManifestKey::from_bytes(&*manifest(
            self.bytes(),
            b"backup 1 manifest names",
            destination,
            generation,
            salt,
        )?))
    }
}

impl ContentKey {
    /// # Errors
    /// Returns an error if key expansion fails.
    pub(super) fn manifest_key(
        &self,
        destination: &DestinationId,
        generation: Generation,
        salt: &ManifestSalt,
    ) -> Result<ContentManifestKey> {
        Ok(ContentManifestKey::from_bytes(&*manifest(
            self.bytes(),
            b"backup 1 manifest content",
            destination,
            generation,
            salt,
        )?))
    }
}

impl SessionKey {
    /// # Errors
    /// Returns an error if key expansion fails.
    pub(super) fn pack_key(&self, ident: &KeyIdent) -> Result<PackKey> {
        Ok(PackKey::from_bytes(&*derive(
            self.bytes(),
            &[b"backup 1 pack", ident.as_bytes()],
        )?))
    }
}

impl ContentIdKey {
    /// Start hashing a file's logical bytes in order.
    #[must_use]
    pub fn hasher(&self) -> ContentHasher {
        ContentHasher(Zeroizing::new(blake3::Hasher::new_keyed(self.bytes())))
    }

    #[must_use]
    pub fn identify(&self, logical_contents: &[u8]) -> blake3::Hash {
        let mut hasher = self.hasher();
        hasher.update(logical_contents);
        hasher.finalize()
    }
}

/// Incremental keyed hash of a file's logical contents.
pub struct ContentHasher(Zeroizing<blake3::Hasher>);

impl ContentHasher {
    /// Feed the next piece of the logical byte stream.
    pub fn update(&mut self, logical_contents: &[u8]) {
        self.0.update(logical_contents);
    }

    /// Finish the hash and clear the keyed state.
    #[must_use]
    pub fn finalize(self) -> blake3::Hash {
        self.0.finalize()
    }
}

impl ChunkIdKey {
    /// Start hashing one chunk's bytes in order, as for a whole file of
    /// one chunk read a part at a time.
    #[must_use]
    pub fn hasher(&self) -> ContentHasher {
        ContentHasher(Zeroizing::new(blake3::Hasher::new_keyed(self.bytes())))
    }

    #[must_use]
    pub fn identify(&self, uncompressed_chunk: &[u8]) -> blake3::Hash {
        Zeroizing::new(blake3::Hasher::new_keyed(self.bytes()))
            .update(uncompressed_chunk)
            .finalize()
    }
}

pub struct GearTable(Zeroizing<[u64; 256]>);

#[cfg(test)]
pub(crate) fn test_gear(key: &[u8; 32]) -> [u64; 256] {
    *ChunkerKey::from_bytes(key).gear_words().0
}

impl GearTable {
    #[must_use]
    pub fn words(&self) -> &[u64] {
        self.0.as_ref()
    }
}

impl ChunkerKey {
    #[must_use]
    pub(super) fn gear_words(&self) -> GearTable {
        let seed = Zeroizing::new(blake3::derive_key("backup gear table v1", self.bytes()));
        let mut hasher = Zeroizing::new(blake3::Hasher::new());
        let mut reader = Zeroizing::new(hasher.update(seed.as_ref()).finalize_xof());
        GearTable(Zeroizing::new(std::array::from_fn(|_| {
            let mut word = Zeroizing::new([0; 8]);
            reader.fill(word.as_mut());
            u64::from_le_bytes(*word)
        })))
    }
}

impl PackKey {
    /// # Errors
    /// Refuses a sequence above 2^63−1.
    ///
    /// ```
    /// # use backup::format1::tree::{Codec, PackKey};
    /// # fn derive(pack: &PackKey, id: &blake3::Hash) {
    /// let _ = pack.chunk_seal_key(0, id, Codec::Raw);
    /// # }
    /// ```
    ///
    /// ```compile_fail,E0308
    /// # use backup::format1::tree::PackKey;
    /// # fn derive(pack: &PackKey, id: &blake3::Hash) {
    /// let _ = pack.chunk_seal_key(0, id, 2);
    /// # }
    /// ```
    pub fn chunk_seal_key(
        &self,
        sequence: u64,
        chunk: &blake3::Hash,
        codec: Codec,
    ) -> Result<ChunkSealKey> {
        if sequence > i64::MAX.unsigned_abs() {
            return Err(Error::Number);
        }
        let hash = Zeroizing::new(
            Zeroizing::new(blake3::Hasher::new_keyed(self.bytes()))
                .update(b"backup 1 chunk")
                .update(&sequence.to_le_bytes())
                .update(chunk.as_bytes())
                .update(&[codec as u8])
                .finalize(),
        );
        Ok(ChunkSealKey::from_bytes(hash.as_bytes()))
    }
}

impl HeadKey {
    #[must_use]
    pub(super) fn tag(&self, signed_head: &super::sign::HeadMessage<'_>) -> blake3::Hash {
        Zeroizing::new(blake3::Hasher::new_keyed(self.bytes()))
            .update(b"backup 1 head")
            .update(signed_head.as_bytes())
            .finalize()
    }
}

impl CommitmentKey {
    #[must_use]
    pub(super) fn commit(
        &self,
        generation: Generation,
        names: &blake3::Hash,
        content: &blake3::Hash,
    ) -> blake3::Hash {
        Zeroizing::new(blake3::Hasher::new_keyed(self.bytes()))
            .update(b"backup 1 image")
            .update(&generation.get().to_be_bytes())
            .update(names.as_bytes())
            .update(content.as_bytes())
            .finalize()
    }
}

macro_rules! sealing_material {
    ($key:ident) => {
        impl $key {
            /// Borrow the bytes of the key.
            #[must_use]
            pub fn expose_secret(&self) -> &[u8] {
                self.bytes()
            }
        }
    };
}

sealing_material!(NamesManifestKey);
sealing_material!(ContentManifestKey);
sealing_material!(ChunkSealKey);
