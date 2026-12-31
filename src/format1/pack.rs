//! Immutable packs of consecutive chunk encodings.

use std::{
    io::{self, Read, Write},
    ops::Range,
};

use chacha20::{ChaCha20, KeyIvInit, cipher::StreamCipher};
use subtle::ConstantTimeEq;

use crate::{engine::pack::merge_range, format1::sealed_stream::FRAME_LEN};

use super::{
    chunk::{MIN_ENCODING_LEN, encoding_length},
    padding::padme,
    random::{self, PackPadding},
    sealed_stream::{invalid, require_end},
    tree::PackSalt,
};

const SALT_LEN: u64 = 16;
pub const PACK_TARGET: u64 = 32 * 1024 * 1024;
pub const MAX_PACK_BODY: u64 = 37_749_776;
pub const MAX_PACK_LEN: u64 = 38_797_312;
pub const MAX_ENCODINGS: usize = 65_536;
const RANGE_ALIGNMENT: u64 = 256 * 1024;

/// Catalog lengths for a pack. Offsets include the salt at byte zero.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PackExtent {
    body_len: u64,
    len: u64,
}

impl PackExtent {
    /// # Errors
    /// Refuses impossible pack lengths and noncanonical padding.
    pub fn new(body_len: u64, len: u64) -> io::Result<Self> {
        if !(SALT_LEN + MIN_ENCODING_LEN as u64..=MAX_PACK_BODY).contains(&body_len)
            || len > MAX_PACK_LEN
            || padme(body_len)? != len
        {
            return Err(invalid("invalid pack lengths"));
        }
        Ok(Self { body_len, len })
    }

    #[must_use]
    pub const fn body_len(self) -> u64 {
        self.body_len
    }

    #[must_use]
    pub const fn object_len(self) -> u64 {
        self.len
    }

    /// Check the catalog map in offset order, before reading encodings.
    ///
    /// # Errors
    /// Refuses holes, overlap, out-of-body extents or a wrong number of entries.
    pub fn check_encodings(self, entries: impl IntoIterator<Item = Range<u64>>) -> io::Result<()> {
        let mut offset = SALT_LEN;
        for (count, entry) in entries.into_iter().enumerate() {
            if count == MAX_ENCODINGS
                || entry.start != offset
                || entry.end <= offset
                || entry.end > self.body_len
            {
                return Err(invalid("invalid pack encoding extent"));
            }
            encoding_length(usize::try_from(entry.end - offset).map_err(io::Error::other)?)?;
            offset = entry.end;
        }
        if offset != self.body_len {
            return Err(invalid("pack encodings do not cover the body"));
        }
        Ok(())
    }

    /// Sort, round outward, merge and clip to the pack. Check each encoding
    /// against its own catalog extent and hash after fetching a merged range.
    ///
    /// # Errors
    /// Refuses empty, reversed or out-of-pack requests.
    pub fn read_ranges(
        self,
        requested: impl IntoIterator<Item = Range<u64>>,
    ) -> io::Result<Vec<Range<u64>>> {
        let mut rounded = Vec::new();
        for range in requested {
            if range.start >= range.end || range.end > self.len {
                return Err(invalid("invalid pack read range"));
            }
            rounded.push(round_range(&range, self.len));
        }
        rounded.sort_unstable_by_key(|range| range.start);
        let mut merged = Vec::new();
        for range in rounded {
            if !merged
                .last_mut()
                .is_some_and(|previous| merge_range(previous, &range))
            {
                merged.push(range);
            }
        }
        Ok(merged)
    }
}

/// The 256 KiB blocks of a pack of `len` bytes that hold `range`: what a
/// read asks for, so a provider does not see where an encoding starts or
/// ends.
pub(crate) fn round_range(range: &Range<u64>, len: u64) -> Range<u64> {
    range.start / RANGE_ALIGNMENT * RANGE_ALIGNMENT
        ..range.end.next_multiple_of(RANGE_ALIGNMENT).min(len)
}

/// The extent and full-object hash recorded for a finished pack.
#[derive(Clone, Copy, Debug)]
pub struct PackDigest {
    pub extent: PackExtent,
    pub hash: blake3::Hash,
}

impl PackDigest {
    /// Check one whole pack, including its salt and padding, in bounded memory.
    ///
    /// # Errors
    /// Returns an error for I/O failure or a different length or hash.
    pub fn verify(self, mut input: impl Read) -> io::Result<()> {
        let mut limited = (&mut input).take(self.extent.len);
        let mut hash = blake3::Hasher::new();
        hash.update_reader(&mut limited)?;
        if limited.limit() != 0 {
            return Err(invalid("pack is shorter than its recorded length"));
        }
        require_end(input)?;
        if !bool::from(hash.finalize().as_bytes().ct_eq(self.hash.as_bytes())) {
            return Err(invalid("pack hash does not match"));
        }
        Ok(())
    }
}

/// A streaming writer for a new pack or a repack of existing encodings.
pub struct PackWriter<W> {
    output: W,
    hash: blake3::Hasher,
    padding: PackPadding,
    body_len: u64,
    count: usize,
    failed: bool,
}

impl<W: Write> PackWriter<W> {
    /// # Errors
    /// Returns an error if randomness or writing the salt fails.
    pub fn new(output: W) -> io::Result<Self> {
        Self::start(
            output,
            &random::pack_salt().map_err(io::Error::other)?,
            random::pack_padding().map_err(io::Error::other)?,
        )
    }

    pub(super) fn start(mut output: W, salt: &PackSalt, padding: PackPadding) -> io::Result<Self> {
        output.write_all(salt.as_bytes())?;
        let mut hash = blake3::Hasher::new();
        hash.update(salt.as_bytes());
        Ok(Self {
            output,
            hash,
            padding,
            body_len: SALT_LEN,
            count: 0,
            failed: false,
        })
    }

    #[cfg(test)]
    pub(crate) const fn output(&self) -> &W {
        &self.output
    }

    /// Finish after reaching the target body length or the entry limit.
    #[must_use]
    pub fn is_full(&self) -> bool {
        self.body_len >= PACK_TARGET || self.count == MAX_ENCODINGS
    }

    /// Append an encoding and return its absolute extent in the pack.
    ///
    /// # Errors
    /// Refuses a full pack or an invalid extent. A partial I/O failure
    /// invalidates the writer.
    pub fn append(&mut self, encoding: &[u8]) -> io::Result<Range<u64>> {
        if self.failed || self.is_full() {
            return Err(invalid("pack is failed or full"));
        }
        let len = encoding_length(encoding.len())?.sealed();
        let end = self.body_len + len;
        if end > MAX_PACK_BODY {
            return Err(invalid("pack body exceeds its limit"));
        }
        self.failed = true;
        self.output.write_all(encoding)?;
        self.hash.update(encoding);
        let extent = self.body_len..end;
        self.body_len = end;
        self.count += 1;
        self.failed = false;
        Ok(extent)
    }

    /// Write the padding and return the writer and whole-object digest.
    ///
    /// # Errors
    /// Refuses an empty pack or a failed writer, and returns I/O errors.
    pub fn finish(mut self) -> io::Result<(W, PackDigest)> {
        if self.failed || self.count == 0 {
            return Err(invalid("pack has failed or has no encodings"));
        }
        let extent = PackExtent::new(self.body_len, padme(self.body_len)?)?;
        let mut remaining = extent.len - extent.body_len;
        let mut cipher = ChaCha20::new(&(*self.padding.bytes()).into(), &[0; 12].into());
        let mut buffer = vec![0; FRAME_LEN];
        while remaining != 0 {
            let count =
                usize::try_from(remaining.min(FRAME_LEN as u64)).map_err(io::Error::other)?;
            let bytes = buffer
                .get_mut(..count)
                .ok_or_else(|| invalid("invalid pack padding buffer"))?;
            bytes.fill(0);
            cipher.apply_keystream(bytes);
            self.output.write_all(bytes)?;
            self.hash.update(bytes);
            remaining -= count as u64;
        }
        self.output.flush()?;
        Ok((
            self.output,
            PackDigest {
                extent,
                hash: self.hash.finalize(),
            },
        ))
    }
}
