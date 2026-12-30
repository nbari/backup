//! Chunk encodings (blob version 3), independent of where a pack stores them.
//!
//! `3 ‖ codec ‖ STREAM frames`, with raw (0) or zstd (1) payloads.
//! Each frame authenticates the 32-byte chunk hash followed by the header.

use super::{
    crypto::{CODEC_RAW, CODEC_ZSTD, ZSTD_LEVEL, encrypt, generate_file_key, unwrap_key},
    hash::BlobDigest,
    sealing::{FRAME_LEN, TAG_LEN, Unframer, seal_chunk_frames},
};
use anyhow::{Result, anyhow, ensure};
use rand::Rng;
use std::io::{self, Write};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;
use zstd::stream::raw::CParameter;

/// The longest chunk, before compression.
pub const MAX_CHUNK_LEN: usize = 4 * 1024 * 1024;
pub(crate) const PACK_MAX_ENCODINGS: usize = 65_536;
const VERSION: u8 = 3;
const WINDOW_LOG: u32 = 22;
const PACK_KEY_LABEL: &[u8] = b"backup pack key v1";
const CHUNK_KEY_LABEL: &[u8] = b"backup chunk key v1";
const HEADER_LEN: usize = 2;
pub(crate) const MIN_ENCODING_LEN: usize = HEADER_LEN + TAG_LEN + 1;

/// Whether a stored header agrees with the codec in the pack map.
pub(crate) fn matches_header(header: [u8; HEADER_LEN], codec: u8) -> bool {
    matches!(codec, CODEC_RAW | CODEC_ZSTD) && header == [VERSION, codec]
}

/// The keyed digest of a chunk, distinct from a whole-file content id.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct ChunkHash([u8; 32]);

impl ChunkHash {
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    #[must_use]
    pub fn of(chunk: &[u8], naming_key: &[u8; 32]) -> Self {
        Self(*blake3::keyed_hash(naming_key, chunk).as_bytes())
    }

    fn aad(self, header: [u8; HEADER_LEN]) -> Vec<u8> {
        [self.0.as_slice(), &header].concat()
    }
}

/// The random identity bound to each recipient wrap of this pack key.
pub type KeyId = [u8; 16];

/// A pack key wrapped to one recipient. Only these bytes are stored.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PackKeyWrap {
    pub key_id: KeyId,
    pub wrapped: Vec<u8>,
    pub ephemeral_public_key: [u8; 32],
}

/// A secret pack key, kept in memory only. An unwrapped key can open chunks
/// but cannot be used to construct a sealer or start its sequence over.
pub struct PackKey {
    bytes: Zeroizing<[u8; 32]>,
    id: KeyId,
}

impl PackKey {
    fn fresh() -> Self {
        let mut id = [0; 16];
        rand::rng().fill_bytes(&mut id);
        Self {
            bytes: generate_file_key(),
            id,
        }
    }

    fn chunk_key(&self, seq: u64) -> Zeroizing<[u8; 32]> {
        let mut input = [0; CHUNK_KEY_LABEL.len() + 8];
        let (label, number) = input.split_at_mut(CHUNK_KEY_LABEL.len());
        label.copy_from_slice(CHUNK_KEY_LABEL);
        number.copy_from_slice(&seq.to_le_bytes());
        Zeroizing::new(*blake3::keyed_hash(&self.bytes, &input).as_bytes())
    }

    /// Wrap this key to `recipient`: a new pack's, or one unwrapped with
    /// another recipient's private key, for a recipient being added.
    ///
    /// # Errors
    /// Returns an error if the wrapping fails.
    pub fn wrap(&self, recipient: &PublicKey) -> Result<PackKeyWrap> {
        let aad = [PACK_KEY_LABEL, &self.id].concat();
        let (wrapped, ephemeral_public_key) = encrypt(&self.bytes, recipient, &aad)?;
        Ok(PackKeyWrap {
            key_id: self.id,
            wrapped,
            ephemeral_public_key,
        })
    }

    /// Open a stored pack key with the recipient's private key.
    ///
    /// # Errors
    /// Returns an error for an invalid wrap, recipient, or key identifier.
    pub fn unwrap(wrap: &PackKeyWrap, recipient: &StaticSecret) -> Result<Self> {
        let aad = [PACK_KEY_LABEL, &wrap.key_id].concat();
        let opened = unwrap_key(&wrap.wrapped, &wrap.ephemeral_public_key, recipient, &aad)?;
        let mut bytes = Zeroizing::new([0; 32]);
        *bytes = opened.as_slice().try_into()?;
        Ok(Self {
            bytes,
            id: wrap.key_id,
        })
    }

    /// Open and verify a chunk using its recorded hash and plain length.
    ///
    /// # Errors
    /// Returns an error for bad framing, authentication, compression, size,
    /// or chunk hash. Plaintext is returned only after all checks pass.
    pub fn open(
        &self,
        seq: u64,
        naming_key: &[u8; 32],
        hash: ChunkHash,
        size: usize,
        encoding: &[u8],
    ) -> Result<OpenedChunk> {
        check_size(size)?;
        let (header, body) = encoding
            .split_first_chunk::<HEADER_LEN>()
            .ok_or_else(|| anyhow!("chunk header is missing"))?;
        let &[version, codec] = header;
        ensure!(version == VERSION, "unsupported chunk blob version");
        // Refused before the output is reserved: an unknown codec, and an
        // encoding too short to hold one frame.
        ensure!(
            codec == CODEC_RAW || codec == CODEC_ZSTD,
            "unknown chunk codec"
        );
        ensure!(
            encoding.len() >= MIN_ENCODING_LEN,
            "chunk encoding is too short"
        );
        ensure!(
            encoding.len() <= framed_len(size),
            "chunk encoding is too long"
        );
        let out = ChunkOutput {
            bytes: Zeroizing::new(Vec::with_capacity(size)),
            limit: size,
        };
        let mut frames = Unframer::new(
            out,
            &self.chunk_key(seq),
            hash.aad(*header),
            codec,
            WINDOW_LOG,
            Some(size),
        )?;
        frames.push(body)?;
        let plaintext = frames.finish()?.bytes;
        ensure!(plaintext.len() == size, "chunk has the wrong length");
        ensure!(
            ChunkHash::of(&plaintext, naming_key) == hash,
            "chunk hash does not match"
        );
        Ok(OpenedChunk {
            plaintext,
            digest: BlobDigest::of(encoding),
        })
    }
}

/// An encoding and the metadata needed to store and open it.
pub struct SealedChunk {
    /// The pack key the chunk was sealed under, with `seq`: what opens it.
    pub key_id: KeyId,
    pub seq: u64,
    pub hash: ChunkHash,
    pub codec: u8,
    pub encoding: Vec<u8>,
    /// `enc_len` and `enc_hash`, measured over the whole encoding.
    pub digest: BlobDigest,
}

/// The verified chunk and the digest of its encoding.
pub struct OpenedChunk {
    pub plaintext: Zeroizing<Vec<u8>>,
    pub digest: BlobDigest,
}

/// Owns a fresh pack key and hands each sealing attempt a sequence only once.
pub struct Sealer {
    key: PackKey,
    next: u64,
    /// One compressor for every chunk the sealer seals, made at the first.
    compressor: Option<zstd::bulk::Compressor<'static>>,
}

impl Default for Sealer {
    fn default() -> Self {
        Self::new()
    }
}

impl Sealer {
    #[must_use]
    pub fn new() -> Self {
        Self {
            key: PackKey::fresh(),
            next: 0,
            compressor: None,
        }
    }

    #[must_use]
    pub const fn key_id(&self) -> KeyId {
        self.key.id
    }

    /// Wrap this pack's key without releasing the secret or its sequence.
    ///
    /// # Errors
    /// Returns an error if the wrapping fails.
    pub fn wrap_key(&self, recipient: &PublicKey) -> Result<PackKeyWrap> {
        self.key.wrap(recipient)
    }

    /// Seal one chunk. Retry a stored encoding by copying its bytes, not by
    /// resealing it with its old sequence.
    ///
    /// # Errors
    /// Returns an error for an exhausted sequence, invalid size, or failed
    /// compression or encryption. Errors never give back a reserved sequence.
    pub fn seal(&mut self, chunk: &[u8], naming_key: &[u8; 32]) -> Result<SealedChunk> {
        self.seal_with_hash(chunk, || ChunkHash::of(chunk, naming_key))
    }

    /// Seal a chunk with the hash the caller already took for deduplication.
    pub(crate) fn seal_with_hash(
        &mut self,
        chunk: &[u8],
        hash: impl FnOnce() -> ChunkHash,
    ) -> Result<SealedChunk> {
        let seq = self.next;
        self.next = seq
            .checked_add(1)
            .ok_or_else(|| anyhow!("pack sequence exhausted"))?;
        check_size(chunk.len())?;
        let hash = hash();
        let mut encoding =
            Vec::with_capacity(framed_len(zstd::zstd_safe::compress_bound(chunk.len())));
        let compressor = match &mut self.compressor {
            Some(compressor) => compressor,
            none => {
                let mut compressor = zstd::bulk::Compressor::new(ZSTD_LEVEL)?;
                compressor.set_parameter(CParameter::WindowLog(WINDOW_LOG))?;
                none.insert(compressor)
            }
        };
        compressor.compress_to_buffer(chunk, &mut encoding)?;
        let codec = if encoding.len() < chunk.len() {
            CODEC_ZSTD
        } else {
            encoding.clear();
            encoding.extend_from_slice(chunk);
            CODEC_RAW
        };
        let header = [VERSION, codec];
        let mut encoding = seal_chunk_frames(
            encoding,
            header,
            &self.key.chunk_key(seq),
            &hash.aad(header),
        )?;
        // A queued encoding of a highly compressible chunk should not keep
        // an allocation sized for the uncompressed chunk.
        if encoding.len() < encoding.capacity() / 2 {
            encoding.shrink_to_fit();
        }
        Ok(SealedChunk {
            key_id: self.key.id,
            seq,
            hash,
            codec,
            digest: BlobDigest::of(&encoding),
            encoding,
        })
    }
}

fn check_size(size: usize) -> Result<()> {
    ensure!((1..=MAX_CHUNK_LEN).contains(&size), "invalid chunk length");
    Ok(())
}

pub(crate) const fn framed_len(payload: usize) -> usize {
    HEADER_LEN + payload + payload.div_ceil(FRAME_LEN) * TAG_LEN
}

/// Bounds and frame layout that can be checked without the decoded chunk size.
pub(crate) fn valid_encoding_extent(codec: u8, len: usize) -> bool {
    let max = match codec {
        CODEC_RAW => framed_len(MAX_CHUNK_LEN),
        CODEC_ZSTD => framed_len(MAX_CHUNK_LEN) - 1,
        _ => return false,
    };
    if !(MIN_ENCODING_LEN..=max).contains(&len) {
        return false;
    }
    let sealed = len - HEADER_LEN;
    let frames = sealed.div_ceil(FRAME_LEN + TAG_LEN);
    sealed > (frames - 1) * (FRAME_LEN + TAG_LEN) + TAG_LEN
}

pub(crate) fn valid_encoding_length(codec: u8, size: usize, len: usize) -> bool {
    match codec {
        CODEC_RAW => len == framed_len(size),
        CODEC_ZSTD => len < framed_len(size) && valid_encoding_extent(codec, len),
        _ => false,
    }
}

struct ChunkOutput {
    bytes: Zeroizing<Vec<u8>>,
    limit: usize,
}

impl Write for ChunkOutput {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.len() > self.limit - self.bytes.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "chunk output exceeds recorded length",
            ));
        }
        self.bytes.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests;
