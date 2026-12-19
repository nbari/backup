//! Assemble immutable packs from freshly sealed chunks.

use crate::{
    db::sqlite::{PackEntry, PackProposal, RecipientWrap},
    storage::{
        PackHash,
        spool::{Scratch, Spool, Spooled},
    },
    utils::chunk::{
        ChunkHash, MAX_CHUNK_LEN, MIN_ENCODING_LEN, Sealer, framed_len, matches_header,
    },
};
use anyhow::{Context, Result, ensure};
use rand::Rng;
use std::{collections::HashSet, io::Write, ops::Range};
use x25519_dalek::PublicKey;

pub(crate) mod pool;
pub(crate) mod repack;

const SALT_LEN: usize = 16;
const PACK_TARGET: usize = 32 << 20;
const PACK_MAX_ENCODINGS: usize = 65_536;
const PACK_MAX: usize = PACK_TARGET + framed_len(MAX_CHUNK_LEN);
const CHECK_BUFFER: usize = 64 << 10;

/// Combine nearby encodings in one read, including the bytes between them.
pub(crate) fn merge_range(previous: &mut Range<u64>, next: &Range<u64>) -> bool {
    const RANGE_GAP: u64 = 256 * 1024;
    if next.start > previous.end.saturating_add(RANGE_GAP) {
        return false;
    }
    previous.end = previous.end.max(next.end);
    true
}

fn start_pack(mut spool: Spool) -> Result<Spool> {
    let mut salt = [0; SALT_LEN];
    rand::rng().fill_bytes(&mut salt);
    spool.write_all(&salt)?;
    Ok(spool)
}

/// One pack and the only sealer that can use its key.
pub(crate) struct PackBuilder {
    spool: Spool,
    sealer: Sealer,
    entries: Vec<PackEntry>,
    chunks: HashSet<ChunkHash>,
    len: u64,
}

impl PackBuilder {
    pub(crate) fn new(scratch: &Scratch) -> Result<Self> {
        Self::with_spool(scratch.pack_spool(PACK_MAX)?)
    }

    fn with_spool(spool: Spool) -> Result<Self> {
        Ok(Self {
            spool: start_pack(spool)?,
            sealer: Sealer::new(),
            entries: Vec::new(),
            chunks: HashSet::new(),
            len: SALT_LEN as u64,
        })
    }

    /// Add a chunk once. Returns true when the caller must finish the pack.
    #[cfg(test)]
    pub(crate) fn push(&mut self, chunk: &[u8], naming_key: &[u8; 32]) -> Result<bool> {
        self.push_hashed(chunk, ChunkHash::of(chunk, naming_key))
    }

    fn push_hashed(&mut self, chunk: &[u8], hash: ChunkHash) -> Result<bool> {
        ensure!(!self.full(), "The pack is full");
        if self.chunks.contains(&hash) {
            return Ok(false);
        }
        let sealed = self.sealer.seal_with_hash(chunk, || hash)?;
        self.spool.append_encoding(self.len, &sealed.encoding)?;
        self.entries.push(PackEntry {
            chunk: hash,
            size: chunk.len() as u64,
            key: sealed.key_id,
            seq: sealed.seq,
            codec: sealed.codec,
            offset: self.len,
            digest: sealed.digest,
        });
        self.chunks.insert(hash);
        self.len += sealed.digest.len;
        Ok(self.full())
    }

    fn full(&self) -> bool {
        self.len > PACK_TARGET as u64 || self.entries.len() >= PACK_MAX_ENCODINGS
    }

    /// Verify all extents against the bytes that will be sent. Only the
    /// wraps of the key, one for each of `recipients`, leave the builder
    /// with the ciphertext.
    pub(crate) fn finish(self, recipients: &[PublicKey]) -> Result<(Spooled, PackProposal)> {
        let pack = self.spool.finish();
        let digest = pack.digest();
        ensure!(digest.len == self.len, "Incorrect pack length");
        let wraps = recipients
            .iter()
            .map(|recipient| {
                Ok(RecipientWrap {
                    recipient: *recipient,
                    wrap: self.sealer.wrap_key(recipient)?,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        let key = wraps
            .first()
            .context("A pack key is wrapped to one recipient at least")?
            .wrap
            .key_id;
        check_map(&pack, &self.entries, key)?;
        let proposal = PackProposal {
            hash: PackHash::from_bytes(digest.hash),
            len: digest.len,
            entries: self.entries,
            wraps,
        };
        Ok((pack, proposal))
    }
}

fn check_map(pack: &Spooled, entries: &[PackEntry], key: [u8; 16]) -> Result<()> {
    ensure!(!entries.is_empty(), "A pack needs an encoding");
    let mut offset = SALT_LEN as u64;
    let mut buffer = Vec::new();
    for entry in entries {
        ensure!(entry.key == key, "Encoding at {offset} has no key wrap");
        let size = usize::try_from(entry.size)?;
        let len = usize::try_from(entry.digest.len)?;
        ensure!(
            entry.offset == offset
                && (1..=MAX_CHUNK_LEN).contains(&size)
                && (MIN_ENCODING_LEN..=framed_len(size)).contains(&len),
            "Invalid encoding extent at offset {offset}"
        );
        let end = offset + entry.digest.len;
        ensure!(
            end <= pack.digest().len,
            "Encoding at {offset} runs past the pack"
        );
        check_encoding(pack, entry, end, &mut buffer)?;
        offset = end;
    }
    ensure!(
        offset == pack.digest().len,
        "Pack extents do not cover the pack"
    );
    Ok(())
}

fn check_encoding(pack: &Spooled, entry: &PackEntry, end: u64, buffer: &mut Vec<u8>) -> Result<()> {
    let offset = entry.offset;
    let mut hash = blake3::Hasher::new();
    let mut header = [0; 2];
    if let Some(bytes) = pack.in_memory() {
        let encoding = bytes
            .get(usize::try_from(offset)?..usize::try_from(end)?)
            .context("Missing pack encoding")?;
        header = *encoding.first_chunk().context("Missing encoding header")?;
        hash.update(encoding);
    } else {
        if buffer.is_empty() {
            buffer.resize(CHECK_BUFFER, 0);
        }
        let mut pos = offset;
        while pos < end {
            let len = usize::try_from(end - pos)?.min(buffer.len());
            let out = buffer.get_mut(..len).context("Missing pack read buffer")?;
            let read = pack.read_at(out, pos)?;
            ensure!(read > 0, "Short pack encoding at offset {offset}");
            let bytes = out.get(..read).context("Invalid pack read length")?;
            // A file read can split even the two header bytes.
            if pos - offset < 2 {
                for (to, from) in header
                    .iter_mut()
                    .skip(usize::try_from(pos - offset)?)
                    .zip(bytes)
                {
                    *to = *from;
                }
            }
            hash.update(bytes);
            pos += read as u64;
        }
    }
    ensure!(
        matches_header(header, entry.codec),
        "Invalid encoding header at offset {offset}"
    );
    ensure!(
        hash.finalize().as_bytes() == &entry.digest.hash,
        "Invalid encoding digest at offset {offset}"
    );
    Ok(())
}

#[cfg(test)]
mod tests;
