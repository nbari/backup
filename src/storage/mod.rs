//! Where a backup's objects are kept.
//!
//! The engine names an object by what it is ([`ObjectKey`]), never by a path or
//! an object name: each backend maps a key to its own layout. [`BlobStore`] is
//! what a backend does, [`Store`] is the closed set of backends, and
//! [`DestinationKind::of_target`] is the one place that tells what a destination
//! names.
//!
//! The objects of one backup are under a [`Namespace`] of their own at a
//! destination, which its public key gives: two backups can be given one
//! destination, and a machine that has only the mnemonic finds them there.

pub(crate) mod format1;
pub mod local;
pub mod retention;
pub mod s3;
pub(crate) mod space;
pub mod spool;

#[cfg(test)]
pub(crate) mod contract;

use crate::utils::{
    chunk::{MAX_CHUNK_LEN, framed_len},
    hash::{BlobDigest, BlobDigester},
};
use anyhow::{Result, anyhow};
use local::LocalStore;
use spool::{Scratch, Spooled};
use std::{
    any::Any,
    fmt,
    future::Future,
    io::{self, Write},
    ops::Range,
    sync::Arc,
};
use x25519_dalek::PublicKey;

/// The plain BLAKE3 of a pack's bytes, including its salt.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct PackHash([u8; 32]);

impl PackHash {
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Read a name spelled in exactly 64 lowercase hex digits.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        digest_from_name(name).map(Self)
    }

    #[must_use]
    pub fn to_hex(self) -> String {
        hex::encode(self.0)
    }
}

impl fmt::Display for PackHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

fn digest_from_name(name: &str) -> Option<[u8; 32]> {
    let mut bytes = [0; 32];
    if !name
        .bytes()
        .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return None;
    }
    hex::decode_to_slice(name, &mut bytes).ok()?;
    Some(bytes)
}

/// Where the objects of a backup are at a destination: `b` and 32 hex digits,
/// derived from the backup's public key. Derived, so that a machine with the
/// mnemonic alone finds them; hashed, so that the names at a destination do not
/// give the public key away.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct Namespace(String);

impl Namespace {
    /// What the public key is hashed with. A label never changes.
    const CONTEXT: &'static str = "backup 2026-12-08 destination namespace v1";

    /// The namespace of the backup whose public key is `public_key`.
    #[must_use]
    pub fn of(public_key: &PublicKey) -> Self {
        let key = blake3::derive_key(Self::CONTEXT, public_key.as_bytes());
        let half = key.get(..16).unwrap_or_default();
        Self(format!("b{}", hex::encode(half)))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Namespace {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// The number of a publication of the sealed catalog: from 1 up to the largest
/// number a catalog keeps (`i64::MAX`).
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct Generation(u64);

impl Generation {
    /// The largest generation: what a catalog can keep as an integer.
    pub const MAX: u64 = i64::MAX.unsigned_abs();

    /// Check `number` and make it a generation.
    ///
    /// # Errors
    /// Returns an error if `number` is 0 or above [`Generation::MAX`].
    pub fn new(number: u64) -> Result<Self> {
        if number == 0 || number > Self::MAX {
            return Err(anyhow!("invalid catalog generation: {number}"));
        }
        Ok(Self(number))
    }

    /// The generation that `name` spells: a positive decimal number, written
    /// the one way it is written (no sign, no leading zero).
    ///
    /// # Errors
    /// Returns an error if `name` is anything else.
    pub fn from_name(name: &str) -> Result<Self> {
        let canonical = !name.is_empty()
            && name.bytes().all(|byte| byte.is_ascii_digit())
            && !name.starts_with('0');
        let number = canonical
            .then(|| name.parse::<u64>().ok())
            .flatten()
            .ok_or_else(|| anyhow!("not the name of a catalog generation: {name:?}"))?;
        Self::new(number)
    }

    #[must_use]
    pub const fn get(self) -> u64 {
        self.0
    }
}

impl fmt::Display for Generation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// What an object of a backup is. A backend maps each key to a path or an
/// object name of its own, under the backup's namespace.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub enum ObjectKey {
    /// A pack, named by its hash, with its expected length in bytes.
    Pack(PackHash, u64),
    /// A journaled prune probe under the pack directory.
    PruneCanary(BlobDigest),
    /// Sealed SQLite pages, named by their sealed digest.
    CatalogPiece(BlobDigest),
    /// A sealed catalog page map, named by its sealed digest.
    CatalogManifest(BlobDigest),
    /// The head of a publication: which catalog it is, and its tag.
    Head(Generation),
    /// A checked locator under the format 1 heads directory.
    Format1Head(format1::HeadPath),
    /// The immutable format 1 marker.
    Format1Marker,
    /// What tells that the destination is the one on record.
    Marker,
}

impl ObjectKey {
    fn create_only(&self) -> bool {
        self.encoding_digest().is_some()
            || matches!(self, Self::Format1Head(_) | Self::Format1Marker)
    }

    fn encoding_digest(&self) -> Option<BlobDigest> {
        match self {
            Self::Pack(hash, len) => Some(BlobDigest {
                hash: *hash.as_bytes(),
                len: *len,
            }),
            Self::CatalogPiece(digest)
            | Self::CatalogManifest(digest)
            | Self::PruneCanary(digest) => Some(*digest),
            _ => None,
        }
    }
}

const PACK_DIR: &str = "packs";

/// The digest-named catalog objects to list.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CatalogObjects {
    /// The sealed pieces.
    Pieces,
    /// The sealed manifests.
    Manifests,
}

impl CatalogObjects {
    const fn directory(self) -> &'static str {
        match self {
            Self::Pieces => "catalog-pieces",
            Self::Manifests => "catalog-manifests",
        }
    }
}

impl fmt::Display for ObjectKey {
    /// Digest names use their hash, and numbered objects use their generation.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Pack(hash, _) => write!(f, "pack {hash}"),
            Self::PruneCanary(digest) => write!(f, "prune canary {}", hex::encode(digest.hash)),
            Self::CatalogPiece(digest) => write!(f, "catalog piece {}", hex::encode(digest.hash)),
            Self::CatalogManifest(digest) => {
                write!(f, "catalog manifest {}", hex::encode(digest.hash))
            }
            Self::Head(generation) => write!(f, "head {generation}"),
            Self::Format1Head(path) => write!(f, "{}", path.printable()),
            Self::Format1Marker | Self::Marker => f.write_str("the destination marker"),
        }
    }
}

/// The error of [`BlobStore::create_spooled`] for an object whose bytes are not
/// the encoding its key names: nothing is sent or written.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NotItsEncoding {
    /// The key that was asked for.
    pub key: ObjectKey,
}

impl fmt::Display for NotItsEncoding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "the bytes given for {} are not its encoding", self.key)
    }
}

impl std::error::Error for NotItsEncoding {}

/// Check the bytes against the digest named by an object key before
/// writing anything.
///
/// # Errors
/// Returns [`NotItsEncoding`] when the digest differs.
pub(crate) fn check_encoding(key: &ObjectKey, bytes: &Spooled) -> Result<()> {
    if key
        .encoding_digest()
        .is_some_and(|digest| bytes.digest() != digest)
    {
        return Err(NotItsEncoding { key: key.clone() }.into());
    }
    Ok(())
}

/// What a store says about an object without reading it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ObjectMeta {
    /// The size of the object as stored, in bytes.
    pub size: u64,
}

/// The directory a prune inventory visits.
#[derive(Clone, Copy, Debug)]
pub enum ObjectFamily {
    Heads,
    Packs,
    Catalog(CatalogObjects),
}

impl ObjectFamily {
    fn directory(self) -> &'static str {
        match self {
            Self::Heads => "heads",
            Self::Packs => PACK_DIR,
            Self::Catalog(kind) => kind.directory(),
        }
    }

    fn key(self, name: &str, size: u64) -> Option<ObjectKey> {
        if matches!(self, Self::Heads) {
            return Generation::from_name(name).ok().map(ObjectKey::Head);
        }
        let hash = digest_from_name(name)?;
        let digest = BlobDigest { hash, len: size };
        Some(match self {
            Self::Packs => ObjectKey::Pack(PackHash::from_bytes(hash), size),
            Self::Catalog(CatalogObjects::Pieces) => ObjectKey::CatalogPiece(digest),
            Self::Catalog(CatalogObjects::Manifests) => ObjectKey::CatalogManifest(digest),
            Self::Heads => return None,
        })
    }
}

/// An observed object in a destination inventory.
#[derive(Debug)]
pub struct InventoryEntry {
    pub key: ObjectKey,
    pub size: u64,
    pub modified: jiff::Timestamp,
}

fn pack_listing(digest: BlobDigest) -> (PackHash, ObjectMeta) {
    (
        PackHash::from_bytes(digest.hash),
        ObjectMeta { size: digest.len },
    )
}

/// What a storage backend does. Every backend passes the same tests
/// (`storage::contract`).
pub trait BlobStore: Send + Sync {
    /// Store `bytes` under `key`, in the place of an object that is there
    /// already. A reader gets the object as it was or as it is now, never a part
    /// of one. Digest-named objects are written only through
    /// [`BlobStore::create_spooled`].
    ///
    /// # Errors
    /// Returns an error if the object cannot be stored.
    fn put(&self, key: &ObjectKey, bytes: &[u8]) -> impl Future<Output = Result<()>> + Send;

    /// Read the object under `key`: all of it, or the bytes from `range.start`
    /// up to `range.end`, which is not past the end of the object. A range that
    /// ends where it starts reads nothing.
    ///
    /// # Errors
    /// Returns an error if there is no object under `key`, if the range starts
    /// after it ends or ends after the object does, or if the bytes asked for
    /// cannot all be read.
    fn get(
        &self,
        key: &ObjectKey,
        range: Option<Range<u64>>,
    ) -> impl Future<Output = Result<Vec<u8>>> + Send;

    /// Read a small whole object whose length is one of the given lengths.
    /// The read is bounded by those lengths without a separate metadata request.
    ///
    /// # Errors
    /// Returns an error if the object cannot be read in full at an allowed length.
    fn get_small(
        &self,
        key: &ObjectKey,
        lengths: &[u64],
    ) -> impl Future<Output = Result<Vec<u8>>> + Send;

    /// Stream a byte range into a sink and return it only after a complete read.
    ///
    /// # Errors
    /// Returns an error if the range cannot be read or the sink rejects bytes.
    fn get_range_into<W: Write + Send + 'static>(
        &self,
        key: &ObjectKey,
        range: Range<u64>,
        sink: W,
    ) -> impl Future<Output = Result<W>> + Send;

    /// Store the blob `blob` under `key`, as [`BlobStore::put`] stores bytes:
    /// a blob that is in a file is read from there a part at a time, so it
    /// takes no more memory than a part of it.
    ///
    /// # Errors
    /// Returns an error if the object cannot be stored.
    fn put_spooled(
        &self,
        key: &ObjectKey,
        blob: &Spooled,
    ) -> impl Future<Output = Result<()>> + Send;

    /// Read the whole object under `key`, which is `len` bytes long, into
    /// `sink`: its bytes in their order, a part at a time, and nothing after
    /// them. This is how an object is read to compare it with what is known
    /// of it, or to open it: one of another length is not read into the
    /// sink, nor much further than the blob would be (a store may take the
    /// part that passes it), to find out that it is not it; what is read is
    /// the object from its first byte to its end. Gives the sink back when
    /// all of the object is in it.
    ///
    /// The sink may have taken the beginning of the object when this fails:
    /// what is in it counts only when this succeeds.
    ///
    /// # Errors
    /// Returns an error if there is no object under `key` or if it cannot all
    /// be read, [`OtherLength`] if the object is not `len` bytes long (when
    /// it is opened, or by the time it was read), and [`SinkFailed`] if the
    /// sink did not take what was read: that says nothing about the object.
    /// S3 returns `OtherDigest` for a confirmed digest mismatch.
    fn get_whole_into<W: Write + Send + 'static>(
        &self,
        key: &ObjectKey,
        len: u64,
        sink: W,
    ) -> impl Future<Output = Result<W>> + Send;

    /// [`BlobStore::get_whole_into`], with what the store names the state of
    /// the object it read by (an S3 `ETag`), for
    /// [`BlobStore::confirms_other`]; a disk names none.
    ///
    /// # Errors
    /// Returns the errors of [`BlobStore::get_whole_into`].
    fn get_whole_tagged_into<W: Write + Send + 'static>(
        &self,
        key: &ObjectKey,
        len: u64,
        sink: W,
    ) -> impl Future<Output = Result<(W, Option<String>)>> + Send {
        let read = self.get_whole_into(key, len, sink);
        async move { Ok((read.await?, None)) }
    }

    /// Read a pack of the expected length for restore. A complete response
    /// can supply independently authenticated encodings if its pack digest
    /// differs. A resumed S3 read must match the pack digest.
    ///
    /// # Errors
    /// Returns an error if the pack cannot be read at the expected length
    /// or the sink fails.
    fn get_whole_for_encodings<W: Write + Send + 'static>(
        &self,
        key: &ObjectKey,
        len: u64,
        sink: W,
    ) -> impl Future<Output = Result<W>> + Send {
        self.get_whole_into(key, len, sink)
    }

    /// Read the entire object into the sink with its tag, regardless of its length.
    ///
    /// # Errors
    /// Returns an error if the object is absent, the read does not complete,
    /// or the sink fails. A partial read cannot be used for salvage.
    fn get_complete_into<W: Write + Send + 'static>(
        &self,
        key: &ObjectKey,
        sink: W,
    ) -> impl Future<Output = Result<(W, Option<String>)>> + Send;

    /// Whether the store, by another word than a read's, has the object
    /// `key` at `len` bytes, as the read tagged `tag` had it: asked before
    /// the bytes of a whole read that are not what is on record count as
    /// another object. A disk's read is its own word: yes.
    ///
    /// # Errors
    /// Returns an error if the store cannot tell.
    fn confirms_other(
        &self,
        key: &ObjectKey,
        len: u64,
        tag: Option<String>,
    ) -> impl Future<Output = Result<bool>> + Send {
        let _ = (key, len, tag);
        async { Ok(true) }
    }

    /// [`BlobStore::get_whole_into`] for an object that is short enough to be
    /// held: its bytes. Not having the room for them is a [`SinkFailed`].
    ///
    /// # Errors
    /// Returns the errors of [`BlobStore::get_whole_into`].
    fn get_whole(&self, key: &ObjectKey, len: u64) -> impl Future<Output = Result<Vec<u8>>> + Send {
        let read = self.get_whole_into(key, len, Gathered::default());
        async move { Ok(read.await?.0) }
    }

    /// What is known of the object under `key` without reading it, or `None`
    /// when there is none.
    ///
    /// # Errors
    /// Returns an error if the store cannot tell: that is not an answer that the
    /// object is absent.
    fn head(&self, key: &ObjectKey) -> impl Future<Output = Result<Option<ObjectMeta>>> + Send;

    /// Every pack of the store, in no order, with its observed size.
    ///
    /// # Errors
    /// Returns an error if any part of the store cannot be listed.
    fn list_packs(&self) -> impl Future<Output = Result<Vec<(PackHash, ObjectMeta)>>> + Send;

    /// Visit typed objects with their observed lengths and modification times.
    ///
    /// # Errors
    /// Returns an error if the inventory cannot be completed or the visitor fails.
    fn inventory(
        &self,
        family: ObjectFamily,
        visit: impl FnMut(InventoryEntry) -> Result<()> + Send + 'static,
    ) -> impl Future<Output = Result<()>> + Send;

    /// Visit every head name, with `None` for a foreign name or obstruction.
    fn head_names(
        &self,
        visit: impl FnMut(Option<Generation>) -> Result<()> + Send + 'static,
    ) -> impl Future<Output = Result<()>> + Send;

    /// Delete the named objects and confirm their absence. A failed batch may
    /// have removed some objects. The caller retains their intents for retry.
    ///
    /// # Errors
    /// Returns an error on a refusal, obstruction or uncertain absence.
    fn delete_batch(&self, keys: &[ObjectKey]) -> impl Future<Output = Result<()>> + Send;

    /// Return confirmed absence per key. An unacknowledged or refused key is false.
    fn delete_batch_confirmed(
        &self,
        keys: &[ObjectKey],
    ) -> impl Future<Output = Result<Vec<bool>>> + Send {
        async move {
            self.delete_batch(keys).await?;
            Ok(vec![true; keys.len()])
        }
    }

    /// Return a reason for each object whose absence was not confirmed.
    fn delete_batch_reasons(
        &self,
        keys: &[ObjectKey],
    ) -> impl Future<Output = Result<Vec<Option<String>>>> + Send {
        async move {
            Ok(self
                .delete_batch_confirmed(keys)
                .await?
                .into_iter()
                .map(|confirmed| (!confirmed).then(|| "delete denied or unacknowledged".into()))
                .collect())
        }
    }

    /// The named digests and observed sizes in one catalog object directory.
    ///
    /// # Errors
    /// Returns an error if the listing cannot be completed.
    fn list_catalog_objects(
        &self,
        kind: CatalogObjects,
    ) -> impl Future<Output = Result<Vec<BlobDigest>>> + Send;

    /// Store `blob` under `key` only if nothing is there: an object is never
    /// replaced. An object that is there already with exactly these bytes is
    /// taken as this one, once it is on disk with its name (it is synced again,
    /// so a write that stopped before that counts only now). A reader gets the
    /// whole object or none. A digest key names the encoding it accepts
    /// ([`check_encoding`]).
    ///
    /// # Errors
    /// Returns [`NotItsEncoding`] for bytes that are not the encoding the key
    /// names, [`AlreadyThere`] if an object with other bytes is under `key`,
    /// and an error if the object cannot be stored or the one that is there
    /// cannot be read.
    fn create_spooled(
        &self,
        key: &ObjectKey,
        blob: &Spooled,
    ) -> impl Future<Output = Result<()>> + Send;

    /// Whether a complete read of an object that gives back exactly the bytes
    /// expected confirms that the object is durable, as
    /// [`BlobStore::create_spooled`] would confirm it. A bucket answers a read
    /// only from an object it has committed: yes, and creating it again would
    /// only send its bytes once more. A disk can answer from its cache what a
    /// crash before a sync would lose: no, it has to be created again, which
    /// syncs the file and the names that lead to it. An object deleted from
    /// outside between the read and the record is counted all the same, and
    /// the next `verify` finds it missing, as it does any later deletion from
    /// outside.
    fn complete_read_confirms_durable(&self) -> bool;

    /// The highest generation of the heads, or `None` when there
    /// are none. Every name where they are must be that of a generation.
    ///
    /// # Errors
    /// Returns an error if they cannot all be listed, or if a name there is not
    /// that of a generation: the answer is about all of them or there is none.
    fn highest(&self) -> impl Future<Output = Result<Option<Generation>>> + Send;

    /// Remove what writes of this store that were stopped left of
    /// themselves, as only the holder of the backup's lock may, at
    /// admission: no other write of the backup is under way. On a disk, the
    /// temporary files of its staging place that nothing wrote to for longer
    /// than `idle`; at S3, every multipart upload of a name the store makes.
    /// Nothing else is touched. Gives how many were removed.
    ///
    /// # Errors
    /// Returns an error if the staging place cannot be looked at.
    fn sweep_exclusive(
        &self,
        idle: std::time::Duration,
    ) -> impl Future<Output = Result<usize>> + Send;

    /// Remove the object under `key`. Removing what is not there is not an
    /// error. When this succeeds, `head` finds nothing under `key`.
    ///
    /// # Errors
    /// Returns an error if an object that is there cannot be removed, or if
    /// something that is no object is in its place and is not removed either.
    fn delete(&self, key: &ObjectKey) -> impl Future<Output = Result<()>> + Send;
}

/// Takes what is written, asking for the room for it first: no room is an
/// error of the write, not the end of the process.
#[derive(Default)]
struct Gathered(Vec<u8>);

impl Write for Gathered {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0
            .try_reserve(bytes.len())
            .map_err(|err| io::Error::new(io::ErrorKind::OutOfMemory, err))?;
        self.0.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Create a pack, or confirm the same bytes already at its name. The name
/// comes from the digest already taken by the spool.
///
/// # Errors
/// Returns the errors of [`BlobStore::create_spooled`].
pub async fn store_pack<S: BlobStore>(store: &S, sealed: &Spooled) -> Result<()> {
    let digest = sealed.digest();
    let key = ObjectKey::Pack(PackHash::from_bytes(digest.hash), digest.len);
    store.create_spooled(&key, sealed).await
}

/// Read a range of a pack up to one maximum-sized chunk encoding. The caller
/// checks the encoding's hash before using the bytes.
///
/// # Errors
/// Returns an error if the range is invalid, exceeds the bound, or cannot be
/// read in full.
pub async fn read_range<S: BlobStore>(
    store: &S,
    hash: PackHash,
    len: u64,
    range: Range<u64>,
) -> Result<Vec<u8>> {
    let size = range
        .end
        .checked_sub(range.start)
        .filter(|_| range.end <= len)
        .ok_or_else(|| anyhow!("range outside pack {hash}"))?;
    if size > framed_len(MAX_CHUNK_LEN) as u64 {
        return Err(anyhow!("range of pack {hash} exceeds one chunk encoding"));
    }
    let bytes = store.get(&ObjectKey::Pack(hash, len), Some(range)).await?;
    if bytes.len() as u64 != size {
        return Err(anyhow!("short read of pack {hash}"));
    }
    Ok(bytes)
}

/// The error of [`BlobStore::get_whole_into`] when the sink did not take what
/// was read: the object was not the trouble.
#[derive(Debug)]
pub struct SinkFailed(pub io::Error);

impl fmt::Display for SinkFailed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "what was read could not be taken: {}", self.0)
    }
}

impl std::error::Error for SinkFailed {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.0)
    }
}

/// The error of [`BlobStore::get_whole_into`] for an object that is there and is
/// not as long as was asked: it was read, or looked at, and is not the object
/// that was asked for.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OtherLength {
    /// The length that was asked for.
    pub wanted: u64,
}

impl fmt::Display for OtherLength {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "the object is not {} bytes long", self.wanted)
    }
}

impl std::error::Error for OtherLength {}

/// A complete S3 read differed from the key's digest, and a listing confirmed
/// that the read was of the object at that name.
#[derive(Debug)]
pub(crate) struct OtherDigest;

impl fmt::Display for OtherDigest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the object's digest differs from its key")
    }
}

impl std::error::Error for OtherDigest {}

/// The error of a read of an object that the store found not there, and
/// confirmed so: it is gone, with no need of another look.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Absent {
    /// The key that was read.
    pub key: ObjectKey,
}

impl fmt::Display for Absent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} is not there", self.key)
    }
}

impl std::error::Error for Absent {}

/// The error of a disk destination that is away, in one of two ways only,
/// told from what the store opened: nothing can be told then of what it
/// holds. `run --allow-absent` takes this refusal, and only this one, for a
/// disk that is away. Anything else at the destination's path or at the
/// namespace (a file, a link, a link that leads nowhere, a volume mounted
/// there without the namespace) is another error.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum NotMounted {
    /// Nothing is at the destination's path (looked at without following a
    /// link at its end).
    Missing { destination: std::path::PathBuf },
    /// The destination's directory is there, nothing is mounted on it, and
    /// there is no entry of the backup's namespace in it: a mount point that
    /// is left empty. A plain directory on its parent's volume whose
    /// namespace was removed looks the same.
    EmptyMountPoint {
        destination: std::path::PathBuf,
        /// The name of the namespace (the hex of the backup's key).
        namespace: String,
    },
}

pub(crate) const CHECK_DISK_PATH: &str =
    ". Check its path; if it is on a disk, mount the original disk. Then rerun the command";

impl fmt::Display for NotMounted {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        use crate::utils::format::escaped_path;

        match self {
            Self::Missing { destination } => write!(
                f,
                "the destination {} is not there{CHECK_DISK_PATH}",
                escaped_path(destination)
            ),
            Self::EmptyMountPoint {
                destination,
                namespace,
            } => write!(
                f,
                "the destination {} holds no directory of this backup{CHECK_DISK_PATH} \
                 (backup directory: {namespace})",
                escaped_path(destination)
            ),
        }
    }
}

impl std::error::Error for NotMounted {}

/// The error of a disk destination whose directory is there, with a volume
/// mounted on it (or where whether one is cannot be told: `unsure`, why),
/// and without the directory of the backup's namespace: a blank disk, or one
/// of another backup. Unlike [`NotMounted`], it is no disk that is away.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NoNamespace {
    pub destination: std::path::PathBuf,
    /// The name of the namespace (the hex of the backup's key).
    pub namespace: String,
    pub unsure: Option<String>,
}

impl fmt::Display for NoNamespace {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let destination = crate::utils::format::escaped_path(&self.destination);
        let namespace = &self.namespace;
        match &self.unsure {
            None => write!(
                f,
                "a volume is mounted at {destination} but holds no directory of this backup \
                 ({namespace}): a blank or another disk?"
            ),
            Some(why) => write!(
                f,
                "the destination {destination} holds no directory of this backup ({namespace}), \
                 and whether a volume is mounted there cannot be told: {why}"
            ),
        }
    }
}

impl std::error::Error for NoNamespace {}

/// Whether `err` says that a disk destination is not mounted, and nothing
/// else ([`NotMounted`]).
#[must_use]
pub fn not_mounted(err: &anyhow::Error) -> bool {
    err.chain().any(<dyn std::error::Error>::is::<NotMounted>)
}

/// The error of a read that says nothing about the object: a look at it
/// would not tell more (a read that went on after it was cut and did not
/// end as the object, a refusal, an answer that cannot be told). What it
/// holds is the store's own error.
#[derive(Debug)]
pub struct Undecided(pub anyhow::Error);

impl fmt::Display for Undecided {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a read that says nothing of the object")
    }
}

impl std::error::Error for Undecided {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(self.0.as_ref())
    }
}

/// The error of [`BlobStore::create_spooled`] when an object with other bytes is
/// under the key: it is left as it is.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AlreadyThere {
    /// The key that was asked for.
    pub key: ObjectKey,
}

impl fmt::Display for AlreadyThere {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "another object is already where {} goes", self.key)
    }
}

impl std::error::Error for AlreadyThere {}

/// What reading the copy of an object at a destination gave.
pub enum BlobCopy<B> {
    /// The object with the digest on record.
    Blob(B),
    /// Something that is not that object: another length, or other bytes.
    Damaged,
    /// No copy: there is no object where it would be.
    Gone,
    /// Nothing that says any of these: the copy could not be read, and it is
    /// there, or the store cannot tell whether it is.
    Unread(anyhow::Error),
}

impl<B> BlobCopy<B> {
    pub(crate) fn map<T>(self, f: impl FnOnce(B) -> T) -> BlobCopy<T> {
        match self {
            Self::Blob(bytes) => BlobCopy::Blob(f(bytes)),
            Self::Damaged => BlobCopy::Damaged,
            Self::Gone => BlobCopy::Gone,
            Self::Unread(err) => BlobCopy::Unread(err),
        }
    }
}

/// Read and spool a whole pack, comparing both its length and hash.
///
/// # Errors
/// Returns an error if the read cannot be spooled or the comparison fails.
pub async fn read_pack<S: BlobStore>(
    store: &S,
    hash: PackHash,
    len: u64,
    scratch: &Scratch,
) -> Result<BlobCopy<Spooled>> {
    read_object(
        store,
        &ObjectKey::Pack(hash, len),
        BlobDigest {
            hash: *hash.as_bytes(),
            len,
        },
        scratch,
    )
    .await
}

pub(crate) enum PackEvidence {
    Intact(Spooled),
    Damaged(Spooled),
    Gone,
    Unread(anyhow::Error),
}

/// Keep the prefix that can contain mapped extents, but count all bytes.
struct EvidenceSink {
    spool: spool::Spool,
    limit: u64,
    received: u64,
}

impl Write for EvidenceSink {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let count = u64::try_from(bytes.len()).map_err(io::Error::other)?;
        let keep = usize::try_from(count.min(self.limit.saturating_sub(self.received)))
            .map_err(io::Error::other)?;
        self.spool
            .write_all(bytes.get(..keep).unwrap_or_default())?;
        self.received = self
            .received
            .checked_add(count)
            .ok_or_else(|| io::Error::other("object length overflow"))?;
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.spool.flush()
    }
}

/// Take one complete read for repair. Only bytes within the recorded length
/// can supply mapped extents. The full length still identifies the read.
pub(crate) async fn read_pack_evidence<S: BlobStore>(
    store: &S,
    hash: PackHash,
    len: u64,
    scratch: &Scratch,
) -> Result<PackEvidence> {
    let key = ObjectKey::Pack(hash, len);
    let sink = EvidenceSink {
        spool: scratch.spool(),
        limit: len,
        received: 0,
    };
    let (sink, tag) = match store.get_complete_into(&key, sink).await {
        Ok(read) => read,
        Err(err) if err.is::<SinkFailed>() => return Err(err),
        Err(err) => {
            return Ok(match failed_read(store, &key, err).await {
                None => PackEvidence::Gone,
                Some(err) => PackEvidence::Unread(err),
            });
        }
    };
    let received = sink.received;
    let blob = sink.spool.finish();
    if received == len && &blob.digest().hash == hash.as_bytes() {
        return Ok(PackEvidence::Intact(blob));
    }
    // Identify the S3 object by the tag of this GET and its received length.
    Ok(match store.confirms_other(&key, received, tag).await {
        Ok(true) => PackEvidence::Damaged(blob),
        Ok(false) => PackEvidence::Unread(
            Undecided(anyhow!(
                "{key}: the store does not confirm the read was of the object at its name"
            ))
            .into(),
        ),
        Err(err) => PackEvidence::Unread(Undecided(err).into()),
    })
}

/// Check a whole pack's length and hash without keeping its bytes.
///
/// # Errors
/// Returns an error if the comparison cannot be run.
pub async fn check_pack<S: BlobStore>(store: &S, hash: PackHash, len: u64) -> Result<BlobCopy<()>> {
    Ok(check_pack_with_read(store, hash, len).await?.0)
}

/// Also return the bytes in a complete read of the object at the pack name.
pub(crate) async fn check_pack_with_read<S: BlobStore>(
    store: &S,
    hash: PackHash,
    len: u64,
) -> Result<(BlobCopy<()>, Option<u64>)> {
    let digest = BlobDigest {
        hash: *hash.as_bytes(),
        len,
    };
    check_object_with_read(store, &ObjectKey::Pack(hash, len), digest).await
}

/// Read an entire object, such as a sealed manifest or piece used in
/// recovery, and check its length and digest.
///
/// # Errors
/// Returns an error if the read cannot be spooled or the comparison fails.
pub async fn read_object<S: BlobStore>(
    store: &S,
    key: &ObjectKey,
    digest: BlobDigest,
    scratch: &Scratch,
) -> Result<BlobCopy<Spooled>> {
    let (found, _) = Box::pin(fetch(store, key, digest.len, scratch.spool())).await?;
    Ok(match found {
        BlobCopy::Blob((spool, tag)) => {
            let blob = spool.finish();
            if blob.digest() == digest {
                BlobCopy::Blob(blob)
            } else {
                Box::pin(other_bytes(store, key, digest.len, tag)).await
            }
        }
        BlobCopy::Damaged => BlobCopy::Damaged,
        BlobCopy::Gone => BlobCopy::Gone,
        BlobCopy::Unread(err) => BlobCopy::Unread(err),
    })
}

/// Compare a whole object with its recorded length and digest.
///
/// # Errors
/// Returns an error only when the digest could not be taken (not about the
/// object).
pub async fn check_object<S: BlobStore>(
    store: &S,
    key: &ObjectKey,
    digest: BlobDigest,
) -> Result<BlobCopy<()>> {
    Ok(check_object_with_read(store, key, digest).await?.0)
}

async fn check_object_with_read<S: BlobStore>(
    store: &S,
    key: &ObjectKey,
    digest: BlobDigest,
) -> Result<(BlobCopy<()>, Option<u64>)> {
    let (found, compared) =
        Box::pin(fetch(store, key, digest.len, BlobDigester::default())).await?;
    Ok(match found {
        BlobCopy::Blob((digester, tag)) => {
            let read = digester.digest();
            let found = if read == digest {
                BlobCopy::Blob(())
            } else {
                Box::pin(other_bytes(store, key, digest.len, tag)).await
            };
            let bytes = (!matches!(found, BlobCopy::Unread(_))).then_some(read.len);
            (found, bytes)
        }
        BlobCopy::Damaged => (BlobCopy::Damaged, compared),
        BlobCopy::Gone => (BlobCopy::Gone, None),
        BlobCopy::Unread(err) => (BlobCopy::Unread(err), None),
    })
}

/// What a whole read of `key` (`len` bytes, tagged `tag`) that gave other
/// bytes than the ones on record says: damage, when the store confirms it
/// read the object at the name (see [`BlobStore::confirms_other`]), and
/// nothing otherwise.
async fn other_bytes<S: BlobStore, T>(
    store: &S,
    key: &ObjectKey,
    len: u64,
    tag: Option<String>,
) -> BlobCopy<T> {
    match store.confirms_other(key, len, tag).await {
        Ok(true) => BlobCopy::Damaged,
        Ok(false) => BlobCopy::Unread(anyhow!(
            "{key}: a read gave other bytes than the ones on record, and the store does not \
             confirm it read the object at its name"
        )),
        Err(err) => BlobCopy::Unread(err),
    }
}

/// Read the object `key` at `store`, which is `len` bytes long, into `sink`:
/// what it is when it cannot be read, and the sink with the read's tag when
/// it was. A store that checked the digest itself can report a complete
/// read with different bytes even though it returned no sink.
async fn fetch<S: BlobStore, W: Write + Send + 'static>(
    store: &S,
    key: &ObjectKey,
    len: u64,
    sink: W,
) -> Result<(BlobCopy<(W, Option<String>)>, Option<u64>)> {
    match store.get_whole_tagged_into(key, len, sink).await {
        Ok(read) => Ok((BlobCopy::Blob(read), None)),
        Err(err) if err.is::<OtherLength>() => Ok((BlobCopy::Damaged, None)),
        Err(err) if err.is::<OtherDigest>() => Ok((BlobCopy::Damaged, Some(len))),
        Err(err) if err.is::<SinkFailed>() => Err(err),
        Err(err) => Ok(match failed_read(store, key, err).await {
            Some(err) => (BlobCopy::Unread(err), None),
            None => (BlobCopy::Gone, None),
        }),
    }
}

/// The error of an uncertain read, or none when absence is confirmed.
async fn failed_read<S: BlobStore>(
    store: &S,
    key: &ObjectKey,
    err: anyhow::Error,
) -> Option<anyhow::Error> {
    if err.is::<Absent>() {
        return None;
    }
    if err.is::<Undecided>() {
        return Some(err);
    }
    match store.head(key).await {
        Ok(None) => None,
        Ok(Some(_)) | Err(_) => Some(err),
    }
}

/// What kind of place a destination is.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DestinationKind {
    /// A directory: a local disk, a mount, a removable drive.
    Filesystem,
    /// An S3-compatible bucket (`s3://bucket/prefix`).
    S3,
    /// A destination that is at no place: a recovery gave its place to the
    /// destination it recovered from, which another spelling of it led to
    /// (DESIGN §8). Its target is [`DestinationKind::detached_target_of`]
    /// its layout and identity, and it has no store until `edit` adds it
    /// where it is again.
    Detached,
}

/// How the target of a detached disk begins.
pub(crate) const DETACHED_PREFIX: &str = "detached:";

/// How the target of a detached S3 destination begins.
pub(crate) const DETACHED_S3_PREFIX: &str = "detached-s3:";

impl DestinationKind {
    /// The kind a target names: `s3://…` is a bucket, `detached:` (a disk)
    /// or `detached-s3:` (an S3 destination) and the 32 hex digits of an
    /// identity a detached destination, anything else a path.
    #[must_use]
    pub fn of_target(target: &str) -> Self {
        if target.starts_with("s3://") {
            Self::S3
        } else if Self::detached_layout(target).is_some() {
            Self::Detached
        } else {
            Self::Filesystem
        }
    }

    /// What a detached destination was, by its target: a disk or an S3
    /// destination. Its records name objects in that layout, so it is taken
    /// back only at a place of the same kind. `None` for a target that is
    /// not a detached one.
    #[must_use]
    pub fn detached_layout(target: &str) -> Option<Self> {
        let identity = |ident: &str| {
            ident.len() == 32
                && ident
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        };
        if target.strip_prefix(DETACHED_PREFIX).is_some_and(identity) {
            Some(Self::Filesystem)
        } else if target
            .strip_prefix(DETACHED_S3_PREFIX)
            .is_some_and(identity)
        {
            Some(Self::S3)
        } else {
            None
        }
    }

    /// Whether a value given on the command line may name an S3 target, spelled
    /// right or not: it has `://` in it, or `s3:` in any case. Such a value is
    /// never printed (it may carry keys, as `s3://key:secret@…` would); a
    /// value that is not one is not hidden by mistake for being one.
    #[must_use]
    pub fn may_name_s3(value: &[u8]) -> bool {
        value.windows(3).any(|three| three == b"://")
            || value
                .windows(3)
                .any(|three| three.eq_ignore_ascii_case(b"s3:"))
    }

    /// The target of the detached disk of identity `ident`.
    #[must_use]
    pub fn detached_target(ident: &[u8; 16]) -> String {
        Self::detached_target_of(Self::Filesystem, ident)
    }

    /// The target of the detached destination of identity `ident`, which was
    /// of the kind `layout` (an S3 destination, or a disk).
    #[must_use]
    pub fn detached_target_of(layout: Self, ident: &[u8; 16]) -> String {
        let prefix = if layout == Self::S3 {
            DETACHED_S3_PREFIX
        } else {
            DETACHED_PREFIX
        };
        format!("{prefix}{}", hex::encode(ident))
    }

    /// The name of the kind as a catalog keeps it.
    #[must_use]
    pub const fn tag(self) -> &'static str {
        match self {
            Self::Filesystem => "filesystem",
            Self::S3 => "s3",
            Self::Detached => "detached",
        }
    }

    /// The kind that a catalog keeps under `tag`, if it is one.
    #[must_use]
    pub fn from_tag(tag: &str) -> Option<Self> {
        match tag {
            "filesystem" => Some(Self::Filesystem),
            "s3" => Some(Self::S3),
            "detached" => Some(Self::Detached),
            _ => None,
        }
    }
}

/// What a destination is called in every message, report and log line:
/// an S3 destination by its canonical target when the stored one parses,
/// "S3 destination #id" otherwise (a legacy row: its text may carry keys,
/// with or without a scheme); a local one by its path, or "destination #id"
/// when its path may name S3 (such a path is never opened, see
/// [`Store::open`]); a detached one by its target. A stored target is never
/// printed otherwise.
#[must_use]
pub fn label(kind: DestinationKind, id: i64, target: &str) -> String {
    match kind {
        DestinationKind::S3 => s3::target::S3Target::parse(target).map_or_else(
            |_| format!("S3 destination #{id}"),
            |parsed| parsed.to_string(),
        ),
        DestinationKind::Detached if DestinationKind::detached_layout(target).is_some() => {
            target.to_string()
        }
        _ if DestinationKind::may_name_s3(target.as_bytes()) => format!("destination #{id}"),
        DestinationKind::Filesystem | DestinationKind::Detached => target.to_string(),
    }
}

/// Why the store of the destination of kind `kind` at `target` is never
/// opened, known from its record alone ([`Store::open`] refuses it, and
/// `status` tells it): a disk whose path may name S3 (a value an earlier
/// release took for a path), as whatever an error would say of it would show
/// it, and it may carry keys. `None` for every other destination.
#[must_use]
pub fn refused_by_record(kind: DestinationKind, target: &str) -> Option<&'static str> {
    (kind == DestinationKind::Filesystem && DestinationKind::may_name_s3(target.as_bytes()))
        .then_some(
            "its path looks like an S3 target, which is not shown: it is not used. Mount or \
             link the disk at a path without '://' or 's3:' and move it there with its \
             records (`backup edit <name> --rm-id <number> --to <path>`)",
        )
}

/// What a command that skips the detached destination `target` says: it
/// has no store until `edit` points it at a place.
#[must_use]
pub fn skipped(target: &str) -> String {
    let target = crate::utils::format::escaped_text(target);
    format!("{target} is detached, at no path: skipped (`backup edit` points it at one)")
}

/// The store of a destination: one of the backends there are.
#[derive(Clone)]
pub enum Store {
    /// A directory.
    Local(LocalStore),
    /// A prefix in a bucket.
    S3(s3::S3Store),
}

impl Store {
    pub(crate) fn admitted_for_writes(&self, warn: Option<s3::OutageWarning>) {
        if let Self::S3(store) = self {
            store.admitted_for_writes(warn);
        }
    }

    /// The store of the backup of `namespace` at the destination `target` of
    /// kind `kind`, or `None` when it is detached (at no place). An S3 target
    /// is reached through the host of s3m's config ([`s3::open::config_file`]).
    ///
    /// # Errors
    /// Returns an error if the target is not an S3 target that parses, or its
    /// host cannot give a client: the destination failed, it is not skipped.
    /// The error names the destination by its label, never by the stored
    /// text.
    pub fn open(
        kind: DestinationKind,
        target: &str,
        namespace: &Namespace,
    ) -> Result<Option<Self>> {
        if let Some(why) = refused_by_record(kind, target) {
            return Err(anyhow!("{why}"));
        }
        match kind {
            DestinationKind::Filesystem => Ok(Some(Self::Local(LocalStore::at(target, namespace)))),
            DestinationKind::S3 => {
                let parsed = s3::target::S3Target::parse(target)
                    .map_err(|err| anyhow!("its target is not a valid S3 target: {err}"))?;
                let store = s3::S3Store::open(&parsed, namespace, &s3::open::config_file())
                    .map_err(|err| anyhow!("{err}"))?;
                Ok(Some(Self::S3(store)))
            }
            DestinationKind::Detached => Ok(None),
        }
    }

    pub(crate) fn for_owner(self, uid: u32) -> Self {
        match self {
            Self::Local(store) => Self::Local(store.for_owner(uid)),
            Self::S3(_) => self,
        }
    }

    /// The name of the object of `key` as this store names it, for a
    /// message: its path on a disk (escaped), its name in the bucket at S3
    /// (never the stored target, which a message names by its label).
    #[must_use]
    pub fn object_name(&self, key: &ObjectKey) -> String {
        match self {
            Self::Local(store) => crate::utils::format::escaped_path(&store.object_path(key)),
            Self::S3(store) => store.name(key),
        }
    }

    /// The object path before escaping it for a report.
    pub(crate) fn report_path(&self, key: &ObjectKey) -> std::path::PathBuf {
        match self {
            Self::Local(store) => store.object_path(key),
            Self::S3(store) => store.name(key).into(),
        }
    }

    /// This store, held to the place it is now: what is admitted as the
    /// destination on record is what the command goes on working with (see
    /// [`LocalStore::pinned`]).
    ///
    /// # Errors
    /// Returns an error if the place is not there (a disk that is not mounted)
    /// or cannot be opened.
    pub async fn pinned(&self) -> Result<Self> {
        match self {
            Self::Local(store) => {
                let store = store.clone();
                if store.held_identity()?.is_some() {
                    return Ok(Self::Local(store));
                }
                Ok(Self::Local(
                    tokio::task::spawn_blocking(move || store.pinned()).await??,
                ))
            }
            // A client of the host the target resolved to when it was
            // opened: the endpoint and bucket of a host stay the same for a
            // command.
            Self::S3(store) => Ok(Self::S3(store.clone())),
        }
    }

    /// Which directory (device and number) the destination's directory that
    /// this store holds is, if it holds one (see [`LocalStore::held_identity`]).
    ///
    /// # Errors
    /// Returns an error if the directory it holds cannot be looked at.
    pub fn held_identity(&self) -> Result<Option<(u64, u64)>> {
        match self {
            Self::Local(store) => store.held_identity(),
            Self::S3(_) => Ok(None),
        }
    }

    /// Which directory (device and number) the namespace that this store
    /// holds is, if it holds one (see [`LocalStore::held_namespace`]).
    ///
    /// # Errors
    /// Returns an error if the directory it holds cannot be looked at.
    pub fn held_namespace(&self) -> Result<Option<(u64, u64)>> {
        match self {
            Self::Local(store) => store.held_namespace(),
            Self::S3(_) => Ok(None),
        }
    }

    /// Prove that the place refuses to create an object where one is: what
    /// every write that must not replace rests on. A directory does (see
    /// [`LocalStore`]); a bucket's provider is asked
    /// ([`s3::S3Store::prove_create_only`]).
    ///
    /// # Errors
    /// Returns an error if the provider does not refuse it, or the proof
    /// could not be made.
    pub async fn prove_create_only(&self) -> Result<()> {
        match self {
            Self::Local(_) => Ok(()),
            Self::S3(store) => Box::pin(store.prove_create_only()).await,
        }
    }

    /// This store with the write settings of its place: a bucket with Object
    /// Lock is written with checksums ([`s3::S3Store::with_write_settings`]);
    /// a directory has none.
    ///
    /// # Errors
    /// Returns an error if the bucket's Object Lock configuration cannot be
    /// read, or does not allow the explicit `retention`.
    pub async fn with_write_settings(
        self,
        retention: Option<retention::Retention>,
    ) -> Result<Self> {
        match self {
            Self::Local(_) => {
                anyhow::ensure!(retention.is_none(), "A disk destination has no retention");
                Ok(self)
            }
            Self::S3(store) => Ok(Self::S3(
                Box::pin(store.with_write_settings(retention)).await?,
            )),
        }
    }

    /// Tie `guard` to what this store writes: a share of it lives until each
    /// object the store has begun to put in place or to remove is dealt with
    /// (see [`LocalStore::holding`]).
    #[must_use]
    pub fn holding(self, guard: Arc<dyn Any + Send + Sync>) -> Self {
        match self {
            Self::Local(store) => Self::Local(store.holding(guard)),
            Self::S3(store) => Self::S3(store.holding(guard)),
        }
    }
}

impl BlobStore for Store {
    async fn put(&self, key: &ObjectKey, bytes: &[u8]) -> Result<()> {
        match self {
            Self::Local(store) => store.put(key, bytes).await,
            Self::S3(store) => Box::pin(store.put(key, bytes)).await,
        }
    }

    async fn get(&self, key: &ObjectKey, range: Option<Range<u64>>) -> Result<Vec<u8>> {
        match self {
            Self::Local(store) => store.get(key, range).await,
            Self::S3(store) => Box::pin(store.get(key, range)).await,
        }
    }

    async fn get_small(&self, key: &ObjectKey, lengths: &[u64]) -> Result<Vec<u8>> {
        match self {
            Self::Local(store) => store.get_small(key, lengths).await,
            Self::S3(store) => Box::pin(store.get_small(key, lengths)).await,
        }
    }

    async fn get_range_into<W: Write + Send + 'static>(
        &self,
        key: &ObjectKey,
        range: Range<u64>,
        sink: W,
    ) -> Result<W> {
        match self {
            Self::Local(store) => store.get_range_into(key, range, sink).await,
            Self::S3(store) => Box::pin(store.get_range_into(key, range, sink)).await,
        }
    }

    async fn put_spooled(&self, key: &ObjectKey, blob: &Spooled) -> Result<()> {
        match self {
            Self::Local(store) => store.put_spooled(key, blob).await,
            Self::S3(store) => Box::pin(store.put_spooled(key, blob)).await,
        }
    }

    async fn get_whole_into<W: Write + Send + 'static>(
        &self,
        key: &ObjectKey,
        len: u64,
        sink: W,
    ) -> Result<W> {
        match self {
            Self::Local(store) => store.get_whole_into(key, len, sink).await,
            Self::S3(store) => Box::pin(store.get_whole_into(key, len, sink)).await,
        }
    }

    async fn get_whole_tagged_into<W: Write + Send + 'static>(
        &self,
        key: &ObjectKey,
        len: u64,
        sink: W,
    ) -> Result<(W, Option<String>)> {
        match self {
            Self::Local(store) => store.get_whole_tagged_into(key, len, sink).await,
            Self::S3(store) => Box::pin(store.get_whole_tagged_into(key, len, sink)).await,
        }
    }

    async fn get_whole_for_encodings<W: Write + Send + 'static>(
        &self,
        key: &ObjectKey,
        len: u64,
        sink: W,
    ) -> Result<W> {
        match self {
            Self::Local(store) => store.get_whole_for_encodings(key, len, sink).await,
            Self::S3(store) => Box::pin(store.get_whole_for_encodings(key, len, sink)).await,
        }
    }

    async fn get_complete_into<W: Write + Send + 'static>(
        &self,
        key: &ObjectKey,
        sink: W,
    ) -> Result<(W, Option<String>)> {
        match self {
            Self::Local(store) => store.get_complete_into(key, sink).await,
            Self::S3(store) => Box::pin(store.get_complete_into(key, sink)).await,
        }
    }

    async fn confirms_other(&self, key: &ObjectKey, len: u64, tag: Option<String>) -> Result<bool> {
        match self {
            Self::Local(store) => store.confirms_other(key, len, tag).await,
            Self::S3(store) => Box::pin(store.confirms_other(key, len, tag)).await,
        }
    }

    async fn head(&self, key: &ObjectKey) -> Result<Option<ObjectMeta>> {
        match self {
            Self::Local(store) => store.head(key).await,
            Self::S3(store) => Box::pin(store.head(key)).await,
        }
    }

    async fn create_spooled(&self, key: &ObjectKey, blob: &Spooled) -> Result<()> {
        match self {
            Self::Local(store) => store.create_spooled(key, blob).await,
            Self::S3(store) => Box::pin(store.create_spooled(key, blob)).await,
        }
    }

    fn complete_read_confirms_durable(&self) -> bool {
        match self {
            Self::Local(store) => store.complete_read_confirms_durable(),
            Self::S3(store) => store.complete_read_confirms_durable(),
        }
    }

    async fn highest(&self) -> Result<Option<Generation>> {
        match self {
            Self::Local(store) => store.highest().await,
            Self::S3(store) => Box::pin(store.highest()).await,
        }
    }

    async fn sweep_exclusive(&self, idle: std::time::Duration) -> Result<usize> {
        match self {
            Self::Local(store) => store.sweep_exclusive(idle).await,
            Self::S3(store) => Box::pin(store.sweep_exclusive(idle)).await,
        }
    }

    async fn list_packs(&self) -> Result<Vec<(PackHash, ObjectMeta)>> {
        match self {
            Self::Local(store) => store.list_packs().await,
            Self::S3(store) => Box::pin(store.list_packs()).await,
        }
    }

    async fn list_catalog_objects(&self, kind: CatalogObjects) -> Result<Vec<BlobDigest>> {
        match self {
            Self::Local(store) => store.list_catalog_objects(kind).await,
            Self::S3(store) => Box::pin(store.list_catalog_objects(kind)).await,
        }
    }

    async fn inventory(
        &self,
        family: ObjectFamily,
        visit: impl FnMut(InventoryEntry) -> Result<()> + Send + 'static,
    ) -> Result<()> {
        match self {
            Self::Local(store) => store.inventory(family, visit).await,
            Self::S3(store) => Box::pin(store.inventory(family, visit)).await,
        }
    }

    async fn head_names(
        &self,
        visit: impl FnMut(Option<Generation>) -> Result<()> + Send + 'static,
    ) -> Result<()> {
        match self {
            Self::Local(store) => store.head_names(visit).await,
            Self::S3(store) => Box::pin(store.head_names(visit)).await,
        }
    }

    async fn delete_batch(&self, keys: &[ObjectKey]) -> Result<()> {
        match self {
            Self::Local(store) => store.delete_batch(keys).await,
            Self::S3(store) => Box::pin(store.delete_batch(keys)).await,
        }
    }

    async fn delete_batch_confirmed(&self, keys: &[ObjectKey]) -> Result<Vec<bool>> {
        match self {
            Self::Local(store) => store.delete_batch_confirmed(keys).await,
            Self::S3(store) => Box::pin(store.delete_batch_confirmed(keys)).await,
        }
    }

    async fn delete_batch_reasons(&self, keys: &[ObjectKey]) -> Result<Vec<Option<String>>> {
        match self {
            Self::Local(store) => store.delete_batch_reasons(keys).await,
            Self::S3(store) => Box::pin(store.delete_batch_reasons(keys)).await,
        }
    }

    async fn delete(&self, key: &ObjectKey) -> Result<()> {
        match self {
            Self::Local(store) => store.delete(key).await,
            Self::S3(store) => Box::pin(store.delete(key)).await,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::testing::{Stepper, stepping_runtime};
    use std::{path::PathBuf, sync::Mutex};
    use x25519_dalek::PublicKey;

    /// A stored target is shown by its label: an S3 row only as a target
    /// that parses (with or without a scheme, a row that does not is its
    /// number), a local row whose path may name S3 as its number, and such a
    /// path is never opened, so no error shows it either.
    #[test]
    fn a_stored_target_is_shown_only_by_its_label() -> anyhow::Result<()> {
        use DestinationKind::{Detached, Filesystem, S3};
        for (kind, target, shown) in [
            (S3, "s3://host/bucket/p", "s3://host/bucket/p"),
            (S3, "host/bucket?token=CANARY", "S3 destination #7"),
            (S3, "s3://key:CANARY@host/bucket", "S3 destination #7"),
            (Filesystem, "/mnt/a", "/mnt/a"),
            (Filesystem, "S3:/key:CANARY@host", "destination #7"),
            (Filesystem, "/mnt/s3://CANARY", "destination #7"),
            (Detached, "detached:00", "detached:00"),
        ] {
            assert_eq!(label(kind, 7, target), shown, "{target}");
        }
        let namespace = Namespace::of(&PublicKey::from([7; 32]));
        let Err(err) = Store::open(Filesystem, "S3:/key:CANARY@host", &namespace) else {
            return Err(anyhow!("a path that may name S3 was opened"));
        };
        assert!(!format!("{err:#} {err:?}").contains("CANARY"), "{err:?}");
        Ok(())
    }

    /// What may name an S3 target is told by its bytes, in any case, also
    /// misspelled; a path is not taken for one.
    #[test]
    fn a_value_that_may_name_s3_is_told() {
        for value in [
            &b"s3://host/bucket"[..],
            b"S3://host/bucket",
            b"s3:host/bucket",
            b"--to=s3://key:secret@host/b",
            b"https://host/bucket",
            b"-s3://host",
            b"/data/\xff\xfes3:x",
        ] {
            assert!(DestinationKind::may_name_s3(value), "{value:?}");
        }
        for value in [
            &b"/data/backup"[..],
            b"s3",
            b"./s3/bucket",
            b"detached:00",
            b"",
        ] {
            assert!(!DestinationKind::may_name_s3(value), "{value:?}");
        }
    }

    /// A copy is the blob only when the whole object has the digest on
    /// record. What has another length or other bytes is damaged, what is not
    /// there is gone, and what cannot be read is neither when it is as long
    /// as the blob (one of another length is damaged, read or not).
    #[tokio::test]
    async fn a_copy_is_read_as_what_it_is() -> Result<()> {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir()?;
        let store = LocalStore::new(dir.path());
        let blob = b"the sealed blob".to_vec();
        let digest = BlobDigest::of(&blob);
        let key = ObjectKey::Pack(PackHash::from_bytes(digest.hash), digest.len);
        let hash = hex::encode(digest.hash);
        let shard = hash.get(..2).ok_or_else(|| anyhow!("missing pack shard"))?;
        let path = dir.path().join("packs").join(shard).join(hash);
        let scratch = Scratch::new(dir.path().join("scratch"));
        let read = || read_object(&store, &key, digest, &scratch);

        assert!(matches!(read().await?, BlobCopy::Gone));
        assert!(matches!(
            check_object(&store, &key, digest).await?,
            BlobCopy::Gone
        ));

        store
            .create_spooled(&key, &Spooled::of(blob.clone()))
            .await?;
        let BlobCopy::Blob(read_back) = read().await? else {
            return Err(anyhow!("the blob was not read as the blob"));
        };
        assert_eq!(read_back.digest(), digest);
        assert_eq!(read_back.in_memory(), Some(blob.as_slice()));
        assert!(matches!(
            check_object(&store, &key, digest).await?,
            BlobCopy::Blob(())
        ));

        let mut other = blob.clone();
        if let Some(last) = other.last_mut() {
            *last ^= 1;
        }
        let mut longer = blob.clone();
        longer.push(0);
        let beginning = blob.get(..3).unwrap_or_default();
        for damaged in [other.as_slice(), longer.as_slice(), beginning, b""] {
            std::fs::write(&path, damaged)?;
            assert!(matches!(read().await?, BlobCopy::Damaged), "{damaged:?}");
            assert!(
                matches!(check_object(&store, &key, digest).await?, BlobCopy::Damaged),
                "{damaged:?}"
            );
        }

        // What is not a regular file is no object: there is none.
        std::fs::remove_file(&path)?;
        std::fs::create_dir(&path)?;
        assert!(matches!(read().await?, BlobCopy::Gone));
        std::fs::remove_dir(&path)?;

        // There, and not readable (unless everything is, to this user): it
        // is unread, whatever size a look gives it, as only a read is the
        // evidence of damage.
        for bytes in [blob.as_slice(), beginning] {
            std::fs::write(&path, bytes)?;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o000))?;
            if std::fs::read(&path).is_err() {
                assert!(matches!(read().await?, BlobCopy::Unread(_)), "{bytes:?}");
                assert!(
                    matches!(
                        check_object(&store, &key, digest).await?,
                        BlobCopy::Unread(_)
                    ),
                    "{bytes:?}"
                );
            }
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
        }

        Ok(())
    }

    /// A copy that could not be kept while it was read was not compared: that
    /// is an error of the comparison, and says nothing about the copy.
    #[tokio::test]
    async fn a_copy_that_cannot_be_kept_is_not_judged() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = LocalStore::new(dir.path().join("store"));
        let blob = vec![7; 10_000];
        let digest = BlobDigest::of(&blob);
        let key = ObjectKey::Pack(PackHash::from_bytes(digest.hash), digest.len);
        store.create_spooled(&key, &Spooled::of(blob)).await?;

        // No file can be made here, and the blob is too long for memory.
        let nowhere = Scratch::new(dir.path().join("missing")).keeping_in_memory(100);
        let Err(err) = read_object(&store, &key, digest, &nowhere).await else {
            return Err(anyhow!("a blob that was not kept was judged"));
        };
        assert!(
            format!("{err:#}").contains("temporary directory"),
            "{err:#}"
        );
        assert!(!format!("{err:#}").contains("cannot read"), "{err:#}");

        // The copy is what it was: with room to keep it, it is the blob.
        let scratch = Scratch::new(dir.path()).keeping_in_memory(100);
        assert!(matches!(
            read_object(&store, &key, digest, &scratch).await?,
            BlobCopy::Blob(read) if read.digest() == digest && read.in_memory().is_none()
        ));

        Ok(())
    }

    #[test]
    fn a_target_is_a_bucket_or_a_path() {
        assert_eq!(
            DestinationKind::of_target("s3://bucket/prefix"),
            DestinationKind::S3
        );
        let detached = DestinationKind::detached_target(&[0xab; 16]);
        assert_eq!(
            DestinationKind::of_target(&detached),
            DestinationKind::Detached
        );
        for path in [
            "/mnt/a",
            "relative",
            "s3:/not-a-url",
            "/s3://x",
            "S3://x",
            "detached:photos",
            "detached:ABABABABABABABABABABABABABABABAB",
            "detached:abababababababababababababababab0",
            "/detached:abababababababababababababababab",
        ] {
            assert_eq!(
                DestinationKind::of_target(path),
                DestinationKind::Filesystem,
                "{path}"
            );
        }
    }

    #[test]
    fn a_kind_is_kept_by_its_tag() {
        for kind in [
            DestinationKind::Filesystem,
            DestinationKind::S3,
            DestinationKind::Detached,
        ] {
            assert_eq!(DestinationKind::from_tag(kind.tag()), Some(kind));
        }
        assert_eq!(DestinationKind::from_tag("tape"), None);
    }

    /// A guard that tells, when the last share of it is let go, whether a file
    /// was at `path` at that moment.
    struct Watch {
        path: PathBuf,
        /// Whether the file was there when the guard went; `None` until then.
        seen: Arc<Mutex<Option<bool>>>,
    }

    impl Drop for Watch {
        fn drop(&mut self) {
            if let Ok(mut seen) = self.seen.lock() {
                *seen = Some(self.path.is_file());
            }
        }
    }

    /// What a [`Watch`] saw when it went, if it has gone.
    type Seen = Arc<Mutex<Option<bool>>>;

    fn what_it_saw(seen: &Seen) -> Result<Option<bool>> {
        seen.lock()
            .map(|seen| *seen)
            .map_err(|_| anyhow!("the watch is poisoned"))
    }

    /// A store in a new directory that holds a [`Watch`] on the blob `abcd0001`.
    fn watched_store() -> Result<(tempfile::TempDir, Store, Arc<dyn Any + Send + Sync>, Seen)> {
        let dir = tempfile::tempdir()?;
        let root = dir.path().to_str().ok_or_else(|| anyhow!("not text"))?;
        let seen = Seen::default();
        let namespace = namespace();
        // Made when the destination is added.
        std::fs::create_dir(dir.path().join(namespace.as_str()))?;
        let guard: Arc<dyn Any + Send + Sync> = Arc::new(Watch {
            path: dir.path().join(namespace.as_str()).join("heads").join("1"),
            seen: seen.clone(),
        });
        let store = Store::open(DestinationKind::Filesystem, root, &namespace)?
            .ok_or_else(|| anyhow!("no store"))?
            .holding(guard.clone());

        Ok((dir, store, guard, seen))
    }

    /// A store keeps its share of the guard it is given, and a removal that was
    /// begun has one of its own until the object is gone: also when nobody waits
    /// for it any more, and nobody else has a share.
    #[test]
    fn a_removal_holds_the_guard_until_it_is_done() -> Result<()> {
        stepping_runtime()?.block_on(async {
            let (dir, store, guard, seen) = watched_store()?;
            // The store's share and this one.
            assert_eq!(Arc::strong_count(&guard), 2);

            let key = ObjectKey::Head(Generation::new(1)?);
            let path = dir
                .path()
                .join(namespace().as_str())
                .join("heads")
                .join("1");
            store.put(&key, b"x").await?;
            assert!(path.is_file());
            assert_eq!(Arc::strong_count(&guard), 2);

            // The removal stands still where it needs the thread that is held.
            let mut stepper = Stepper::hold().await?;
            let removal = tokio::spawn({
                let (store, key) = (store.clone(), key.clone());
                async move { store.delete(&key).await }
            });
            stepper.let_tasks_run().await;
            // Whoever asked for it goes away, and so does every other share.
            removal.abort();
            let _ = removal.await;
            assert_eq!(Arc::strong_count(&guard), 3);
            drop(store);
            drop(guard);
            // The removal that is still to come has the last one.
            assert!(path.is_file());
            assert_eq!(what_it_saw(&seen)?, None);

            stepper.step().await?;
            assert!(!path.exists());
            // It was let go when the object was gone, not before.
            assert_eq!(what_it_saw(&seen)?, Some(false));

            Ok(())
        })
    }

    /// An object that gets into place after whoever asked for it is gone got
    /// there under the guard: the step that publishes it has a share of its own
    /// until the object is in place.
    #[test]
    fn an_object_is_published_under_the_guard() -> Result<()> {
        let mut published_alone = 0;
        // The write is left alone after each of the steps it is made of.
        for steps in 0..12 {
            stepping_runtime()?.block_on(async {
                let (dir, store, guard, seen) = watched_store()?;
                let key = ObjectKey::Head(Generation::new(1)?);
                let path = dir
                    .path()
                    .join(namespace().as_str())
                    .join("heads")
                    .join("1");

                let mut stepper = Stepper::hold().await?;
                let write = tokio::spawn({
                    let (store, key) = (store.clone(), key.clone());
                    async move { store.put(&key, b"x").await }
                });
                stepper.let_tasks_run().await;
                for _ in 0..steps {
                    stepper.step().await?;
                }
                // Whoever asked for it goes away, and so does every other share.
                write.abort();
                let _ = write.await;
                let was_in_place = path.is_file();
                drop(store);
                drop(guard);

                // What was begun goes through.
                stepper.step().await?;
                if path.is_file() && !was_in_place {
                    // The guard was let go when the object was in place.
                    assert_eq!(what_it_saw(&seen)?, Some(true), "after {steps} steps");
                    published_alone += 1;
                }
                assert!(
                    what_it_saw(&seen)?.is_some(),
                    "a share is left after {steps} steps"
                );

                anyhow::Ok(())
            })?;
        }
        // The case was met: an object that was published with nobody waiting.
        assert!(published_alone > 0);

        Ok(())
    }

    /// A blob that is copied from a file gets into place under the guard as
    /// well: the copy and the step that publishes it have a share of their
    /// own, also when nobody waits for them any more.
    #[test]
    fn a_blob_from_a_file_is_published_under_the_guard() -> Result<()> {
        stepping_runtime()?.block_on(async {
            let (dir, store, guard, seen) = watched_store()?;
            let key = ObjectKey::Head(Generation::new(1)?);
            let path = dir
                .path()
                .join(namespace().as_str())
                .join("heads")
                .join("1");
            let scratch = dir.path().join("scratch");
            std::fs::create_dir(&scratch)?;
            let mut spool = Scratch::new(&scratch).keeping_in_memory(0).spool();
            spool.write_all(&vec![7; 100_000])?;
            let blob = spool.finish();

            let mut stepper = Stepper::hold().await?;
            let write = tokio::spawn({
                let (store, key) = (store.clone(), key.clone());
                async move { store.put_spooled(&key, &blob).await }
            });
            stepper.let_tasks_run().await;
            // Whoever asked for it goes away, and so does every other share.
            write.abort();
            let _ = write.await;
            drop(store);
            drop(guard);
            assert!(!path.exists());
            assert_eq!(what_it_saw(&seen)?, None);

            // What was begun goes through, and the guard goes when it is done.
            stepper.step().await?;
            assert_eq!(std::fs::read(&path)?, vec![7; 100_000]);
            assert_eq!(what_it_saw(&seen)?, Some(true));

            Ok(())
        })
    }

    /// A directory has a store, a detached destination none, and an S3
    /// target that does not parse is an error that does not show it.
    #[test]
    fn a_destination_has_a_store_unless_it_is_detached() -> Result<()> {
        let namespace = namespace();
        assert!(matches!(
            Store::open(DestinationKind::Filesystem, "/mnt/a", &namespace)?,
            Some(Store::Local(_))
        ));
        assert!(Store::open(DestinationKind::Detached, "detached:1", &namespace)?.is_none());
        let Err(err) = Store::open(DestinationKind::S3, "s3://h/Bucket/secret?x", &namespace)
        else {
            return Err(anyhow!("an S3 target that does not parse opened"));
        };
        assert!(!format!("{err:#}").contains("secret"), "{err:#}");
        Ok(())
    }

    /// The namespace of the public key of 32 bytes of 7, by the C reference
    /// implementation of BLAKE3.
    const NAMESPACE_OF_SEVENS: &str = "b46ff27565d65f3c6ffd6229b600bbbc3";

    fn namespace() -> Namespace {
        Namespace::of(&PublicKey::from([7_u8; 32]))
    }

    /// The namespace of a backup is its public key, hashed under its own label:
    /// one for each key, and the same on every machine. The known answer is
    /// BLAKE3 in derive-key mode, computed apart from this code.
    #[test]
    fn a_namespace_is_the_public_key_hashed() {
        let one = Namespace::of(&PublicKey::from([7_u8; 32]));
        let other = Namespace::of(&PublicKey::from([8_u8; 32]));
        assert_ne!(one, other);
        assert_eq!(one.as_str().len(), 33);
        assert!(one.as_str().starts_with('b'));
        assert_eq!(one.as_str(), NAMESPACE_OF_SEVENS);
    }

    /// The names of generations: positive decimal numbers written one way, up
    /// to what a catalog keeps.
    #[test]
    fn a_generation_has_one_name() -> Result<()> {
        assert_eq!(Generation::from_name("1")?.get(), 1);
        assert_eq!(
            Generation::from_name("9223372036854775807")?.get(),
            Generation::MAX
        );
        for name in [
            "",
            "0",
            "01",
            "+1",
            "-1",
            " 1",
            "1 ",
            "1.0",
            "x",
            "9223372036854775808",
            "99999999999999999999",
        ] {
            assert!(Generation::from_name(name).is_err(), "{name:?}");
        }
        assert!(Generation::new(0).is_err());
        assert!(Generation::new(Generation::MAX + 1).is_err());
        assert_eq!(Generation::new(12)?.to_string(), "12");
        Ok(())
    }
}
