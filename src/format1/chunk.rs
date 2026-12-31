//! Headerless, independently authenticated chunk encodings.

use std::io;

use chacha20poly1305::aead::inout::InOutBuf;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use super::sealed_stream::{FRAME_LEN, SEALED_FRAME_LEN};

use super::{
    compression::{LEVEL, check_header},
    sealed_stream::{StreamLength, cipher, invalid, open_frame, seal_frame},
    tree::{ChunkIdKey, Codec, KeyIdent, PackKey},
};

pub use crate::utils::chunk::MAX_CHUNK_LEN;

pub const MAX_ENCODING_LEN: usize = MAX_CHUNK_LEN + 1024;
pub(crate) const MIN_ENCODING_LEN: usize = 1 + SEALED_FRAME_LEN - FRAME_LEN;

/// The fields needed to authenticate one encoding read at its catalog extent.
#[derive(Clone, Copy, Debug)]
pub struct Encoding {
    pub id: blake3::Hash,
    pub sequence: u64,
    pub codec: Codec,
    pub plain_len: usize,
    pub sealed_len: usize,
    pub hash: blake3::Hash,
}

pub struct SealedChunk {
    pub encoding: Encoding,
    pub bytes: Vec<u8>,
}

/// Seals under one fresh pack key. Its sequences start at `next` and each
/// one is spent once; a new key is the only way to start again.
pub struct ChunkSealer {
    ident: KeyIdent,
    key: PackKey,
    next: u64,
    compressor: Option<zstd::bulk::Compressor<'static>>,
}

impl ChunkSealer {
    pub(super) fn new(ident: KeyIdent, key: PackKey, next: u64) -> Self {
        Self {
            ident,
            key,
            next,
            compressor: None,
        }
    }

    #[must_use]
    pub const fn key_ident(&self) -> &KeyIdent {
        &self.ident
    }

    /// Reserve a sequence and seal one chunk. A failed attempt spends the
    /// sequence too, so a retry of an upload uses the original encoding.
    ///
    /// # Errors
    /// Refuses exhausted sequences, invalid chunk lengths or failed sealing.
    pub fn seal(&mut self, chunk: &[u8], naming_key: &ChunkIdKey) -> io::Result<SealedChunk> {
        let sequence = self.reserve()?;
        check_chunk_len(chunk.len())?;
        self.seal_at(sequence, chunk, naming_key.identify(chunk))
    }

    /// Seal a chunk whose keyed chunk ID the caller computed from these
    /// very bytes. The sequence is spent as by [`Self::seal`].
    ///
    /// # Errors
    /// Refuses exhausted sequences, invalid chunk lengths or failed sealing.
    pub fn seal_identified(&mut self, chunk: &[u8], id: blake3::Hash) -> io::Result<SealedChunk> {
        let sequence = self.reserve()?;
        check_chunk_len(chunk.len())?;
        self.seal_at(sequence, chunk, id)
    }

    fn reserve(&mut self) -> io::Result<u64> {
        let sequence = self.next;
        if sequence > i64::MAX.unsigned_abs() {
            return Err(invalid("chunk sequence exhausted"));
        }
        self.next += 1;
        Ok(sequence)
    }

    fn seal_at(
        &mut self,
        sequence: u64,
        chunk: &[u8],
        id: blake3::Hash,
    ) -> io::Result<SealedChunk> {
        let bound = zstd::zstd_safe::compress_bound(chunk.len());
        let mut bytes = Zeroizing::new(Vec::with_capacity(sealed_capacity(bound)));
        let compressor = match &mut self.compressor {
            Some(compressor) => compressor,
            none => {
                let mut compressor = zstd::bulk::Compressor::new(LEVEL)?;
                compressor.set_parameter(zstd::zstd_safe::CParameter::WindowLog(22))?;
                none.insert(compressor)
            }
        };
        compressor.compress_to_buffer(chunk, &mut *bytes)?;
        let codec = if bytes.len() < chunk.len() {
            Codec::Zstd
        } else {
            bytes.clear();
            bytes.extend_from_slice(chunk);
            Codec::Raw
        };
        seal_payload(&mut bytes, &self.key, sequence, &id, codec)?;
        let mut bytes = std::mem::take(&mut *bytes);
        if bytes.len() < bytes.capacity() / 2 {
            bytes.shrink_to_fit();
        }
        let encoding = Encoding {
            id,
            sequence,
            codec,
            plain_len: chunk.len(),
            sealed_len: bytes.len(),
            hash: blake3::hash(&bytes),
        };
        Ok(SealedChunk { encoding, bytes })
    }
}

fn check_chunk_len(length: usize) -> io::Result<()> {
    if (1..=MAX_CHUNK_LEN).contains(&length) {
        Ok(())
    } else {
        Err(invalid("invalid plaintext chunk length"))
    }
}

pub(crate) fn encoding_length(length: usize) -> io::Result<StreamLength> {
    if !(MIN_ENCODING_LEN..=MAX_ENCODING_LEN).contains(&length) {
        return Err(invalid("invalid chunk encoding length"));
    }
    StreamLength::from_sealed(length as u64)
}

pub(crate) fn valid_encoding_length(codec: u8, size: usize, length: usize) -> bool {
    encoding_length(length).is_ok_and(|extent| {
        let plain = extent.plain();
        match codec {
            0 => plain == size as u64,
            1 => plain < size as u64,
            _ => false,
        }
    })
}

const fn sealed_capacity(length: usize) -> usize {
    length + length.div_ceil(FRAME_LEN) * (SEALED_FRAME_LEN - FRAME_LEN)
}

fn associated_data(id: &blake3::Hash, codec: Codec) -> [u8; 34] {
    let mut data = [0; 34];
    let (id_bytes, suffix) = data.split_at_mut(32);
    id_bytes.copy_from_slice(id.as_bytes());
    suffix.copy_from_slice(&[4, codec as u8]);
    data
}

pub(super) fn seal_payload(
    buffer: &mut Vec<u8>,
    key: &PackKey,
    sequence: u64,
    id: &blake3::Hash,
    codec: Codec,
) -> io::Result<()> {
    let key = key
        .chunk_seal_key(sequence, id, codec)
        .map_err(io::Error::other)?;
    let cipher = cipher(key.bytes());
    let aad = associated_data(id, codec);
    let length = buffer.len();
    let frames = length.div_ceil(FRAME_LEN);
    buffer.resize(sealed_capacity(length), 0);
    // Make room for tags from the end to keep the compressor's allocation.
    for index in (0..frames).rev() {
        let start = index * FRAME_LEN;
        let count = (length - start).min(FRAME_LEN);
        let target = index * SEALED_FRAME_LEN;
        buffer.copy_within(start..start + count, target);
        let end = target + count + SEALED_FRAME_LEN - FRAME_LEN;
        let (data, tag) = buffer
            .get_mut(target..end)
            .ok_or_else(|| invalid("invalid chunk frame bounds"))?
            .split_at_mut(count);
        tag.copy_from_slice(&seal_frame(
            &cipher,
            &aad,
            index as u64,
            index + 1 == frames,
            data,
        )?);
    }
    Ok(())
}

impl Encoding {
    /// Verify the expected extent and hash, then the tags, decoded length
    /// and keyed chunk ID before returning any plaintext.
    ///
    /// # Errors
    /// Refuses invalid metadata, ciphertext, compression or chunk identity.
    pub fn open(
        &self,
        bytes: &[u8],
        pack_key: &PackKey,
        naming_key: &ChunkIdKey,
    ) -> io::Result<Zeroizing<Vec<u8>>> {
        check_chunk_len(self.plain_len)?;
        if bytes.len() != self.sealed_len {
            return Err(invalid("chunk encoding length does not match"));
        }
        let length = encoding_length(bytes.len())?;
        if !bool::from(blake3::hash(bytes).as_bytes().ct_eq(self.hash.as_bytes())) {
            return Err(invalid("chunk encoding hash does not match"));
        }

        let key = pack_key
            .chunk_seal_key(self.sequence, &self.id, self.codec)
            .map_err(io::Error::other)?;
        let cipher = cipher(key.bytes());
        let aad = associated_data(&self.id, self.codec);
        let coded_len = usize::try_from(length.plain()).map_err(io::Error::other)?;
        let mut coded = Zeroizing::new(vec![0; coded_len]);
        let frames = bytes.chunks(SEALED_FRAME_LEN);
        let count = frames.len();
        for (index, (frame, output)) in frames.zip(coded.chunks_mut(FRAME_LEN)).enumerate() {
            let (data, tag) = frame
                .split_last_chunk()
                .ok_or_else(|| invalid("missing chunk tag"))?;
            let buffer =
                InOutBuf::new(data, output).map_err(|_| invalid("invalid chunk frame length"))?;
            open_frame(&cipher, &aad, index as u64, index + 1 == count, buffer, tag)?;
        }

        let plain = match self.codec {
            Codec::Raw => coded,
            Codec::Zstd => self.decompress(&coded)?,
        };
        if plain.len() != self.plain_len {
            return Err(invalid("decoded chunk length does not match"));
        }
        if !bool::from(
            naming_key
                .identify(&plain)
                .as_bytes()
                .ct_eq(self.id.as_bytes()),
        ) {
            return Err(invalid("keyed chunk ID does not match"));
        }
        Ok(plain)
    }

    fn decompress(&self, coded: &[u8]) -> io::Result<Zeroizing<Vec<u8>>> {
        if coded.len() >= self.plain_len {
            return Err(invalid("zstd chunk encoding is not shorter than raw"));
        }
        check_header(coded, self.plain_len as u64)?;
        let frame_size = zstd::zstd_safe::find_frame_compressed_size(coded)
            .map_err(|_| invalid("invalid zstd chunk frame"))?;
        if frame_size != coded.len() {
            return Err(invalid("bytes follow the zstd chunk frame"));
        }
        let mut plain = Zeroizing::new(Vec::with_capacity(self.plain_len));
        zstd::bulk::Decompressor::new()?.decompress_to_buffer(coded, &mut *plain)?;
        Ok(plain)
    }
}
