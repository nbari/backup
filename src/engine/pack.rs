//! Assemble padded packs from freshly sealed chunks.

use crate::{
    db::sqlite::{
        PackEntry, PackProposal,
        format1::{NewKeys, PackKeySealer},
    },
    format1::{
        chunk::{Encoding, MAX_ENCODING_LEN},
        pack::{MAX_PACK_LEN, PackDigest, PackWriter},
        tree::KeyIdent,
    },
    storage::{
        BlobStore, ObjectKey, OtherLength, PackHash,
        s3::error::{Kind, S3Error},
        spool::{Scratch, Spool, Spooled},
    },
    utils::{chunk::ChunkHash, hash::BlobDigest},
};
use anyhow::{Context, Result, ensure};
use std::{collections::HashSet, ops::Range};

pub(crate) mod pool;
pub(crate) mod repack;

pub(crate) const SALT_LEN: u64 = 16;

/// Combine nearby encodings in one read, including the bytes between them.
pub(crate) fn merge_range(previous: &mut Range<u64>, next: &Range<u64>) -> bool {
    const RANGE_GAP: u64 = 256 * 1024;
    if next.start > previous.end.saturating_add(RANGE_GAP) {
        return false;
    }
    previous.end = previous.end.max(next.end);
    true
}

/// `range` as far as a pack cut short at its destination still has it, when
/// `err` can come from such a pack. Its intact encodings can be read so.
pub(crate) async fn cut_range(
    store: &impl BlobStore,
    key: &ObjectKey,
    range: &Range<u64>,
    err: &anyhow::Error,
) -> Option<Range<u64>> {
    let ObjectKey::Pack(_, len) = key else {
        return None;
    };
    if !wrong_extent(err) {
        return None;
    }
    let size = store.head(key).await.ok()??.size;
    (size < *len && range.start < size && size < range.end).then_some(range.start..size)
}

/// Whether a read failed for the bytes the object gave, not for a refusal.
pub(crate) fn wrong_extent(err: &anyhow::Error) -> bool {
    err.is::<OtherLength>()
        || matches!(
            err.chain()
                .find_map(|cause| cause.downcast_ref::<S3Error>().map(|err| err.kind)),
            Some(Kind::BodyInterrupted | Kind::Status(416, _) | Kind::Protocol(_))
        )
}

/// The largest spool a pack needs, padding included.
fn spool_len() -> Result<usize> {
    Ok(usize::try_from(MAX_PACK_LEN)?)
}

/// The map row of an encoding sealed under `key` at `offset` of a pack.
pub(crate) fn entry(encoding: &Encoding, key: &KeyIdent, offset: u64) -> Result<PackEntry> {
    Ok(PackEntry {
        chunk: ChunkHash::from_bytes(*encoding.id.as_bytes()),
        size: u64::try_from(encoding.plain_len)?,
        key: key.as_bytes().try_into()?,
        seq: encoding.sequence,
        codec: encoding.codec as u8,
        offset,
        digest: BlobDigest {
            len: u64::try_from(encoding.sealed_len)?,
            hash: *encoding.hash.as_bytes(),
        },
    })
}

/// One pack and the only sealer that can use its key.
pub(crate) struct PackBuilder {
    pack: PackWriter<Spool>,
    key: PackKeySealer,
    entries: Vec<PackEntry>,
    chunks: HashSet<ChunkHash>,
}

impl PackBuilder {
    pub(crate) fn new(scratch: &Scratch, key: PackKeySealer) -> Result<Self> {
        Self::with_spool(scratch.pack_spool(spool_len()?)?, key)
    }

    fn with_spool(spool: Spool, key: PackKeySealer) -> Result<Self> {
        Ok(Self {
            pack: PackWriter::new(spool)?,
            key,
            entries: Vec::new(),
            chunks: HashSet::new(),
        })
    }

    /// Seal a chunk once, given its keyed chunk ID. Returns true when the
    /// caller must finish the pack. A failed seal or write spends its
    /// sequence; a failed write leaves the pack unusable.
    pub(crate) fn push(&mut self, chunk: &[u8], hash: ChunkHash) -> Result<bool> {
        ensure!(!self.pack.is_full(), "The pack is full");
        if self.chunks.contains(&hash) {
            return Ok(false);
        }
        let sealed = self
            .key
            .sealer()
            .seal_identified(chunk, blake3::Hash::from_bytes(*hash.as_bytes()))?;
        let extent = self.pack.append(&sealed.bytes)?;
        self.entries
            .push(entry(&sealed.encoding, self.key.key_ident(), extent.start)?);
        self.chunks.insert(hash);
        Ok(self.pack.is_full())
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Pad the pack and check every extent against the bytes that will be
    /// sent. The proposal brings the pack's one key.
    pub(crate) fn finish(self) -> Result<(Spooled, PackProposal)> {
        let (spool, digest) = self.pack.finish()?;
        let keys = self.key.new_keys();
        finished(spool, digest, self.entries, Some(keys))
    }

    pub(crate) fn take_chunks(&mut self) -> HashSet<ChunkHash> {
        std::mem::take(&mut self.chunks)
    }

    pub(crate) fn chunks(&self) -> &HashSet<ChunkHash> {
        &self.chunks
    }
}

/// Check a written pack against its digest and map before it leaves.
fn finished(
    spool: Spool,
    digest: PackDigest,
    entries: Vec<PackEntry>,
    keys: Option<NewKeys>,
) -> Result<(Spooled, PackProposal)> {
    let pack = spool.finish();
    let extent = digest.extent;
    ensure!(
        pack.digest().len == extent.object_len() && &pack.digest().hash == digest.hash.as_bytes(),
        "The pack changed in scratch while it was written"
    );
    extent.check_encodings(
        entries
            .iter()
            .map(|entry| entry.offset..entry.offset + entry.digest.len),
    )?;
    // Read every extent back from what will be sent, a scratch file too.
    let mut buffer = Vec::new();
    for entry in &entries {
        let bytes = read_encoding(&pack, entry.offset, entry.digest.len, &mut buffer)?;
        ensure!(
            blake3::hash(bytes).as_bytes() == &entry.digest.hash,
            "Invalid encoding digest at offset {}",
            entry.offset
        );
    }
    Ok((
        pack,
        PackProposal {
            hash: PackHash::from_bytes(*digest.hash.as_bytes()),
            len: extent.object_len(),
            body_len: extent.body_len(),
            entries,
            keys,
        },
    ))
}

/// One whole encoding of `spool`, read into `buffer` unless the spool is in
/// memory. A short read is an error: the caller asked only for extents
/// inside what it holds.
pub(crate) fn read_encoding<'a>(
    spool: &'a Spooled,
    offset: u64,
    len: u64,
    buffer: &'a mut Vec<u8>,
) -> Result<&'a [u8]> {
    let size = usize::try_from(len)?;
    ensure!(
        size <= MAX_ENCODING_LEN,
        "Encoding at offset {offset} is too long"
    );
    if let Some(bytes) = spool.in_memory() {
        let start = usize::try_from(offset)?;
        return bytes
            .get(start..start.saturating_add(size))
            .with_context(|| format!("Short encoding at offset {offset}"));
    }
    buffer.resize(size, 0);
    let mut done = 0;
    while done < size {
        let out = buffer.get_mut(done..).context("Invalid encoding buffer")?;
        let read = spool.read_at(out, offset + done as u64)?;
        ensure!(read != 0, "Short encoding at offset {offset}");
        done += read;
    }
    Ok(buffer.as_slice())
}

#[cfg(test)]
pub(crate) mod testing {
    use super::*;
    use crate::{
        db::sqlite::{SqliteCatalog, format1::SessionSealer},
        engine::{lock::CatalogLock, seal::SealKeys},
        format1::{
            random,
            sign::BackupId,
            tree::{FounderRoot, Generation, Term},
            words::Words,
        },
    };
    use std::sync::Arc;

    /// A format 1 catalog with an open session, for tests that seal packs.
    pub(crate) struct Writing {
        pub dir: crate::engine::testing::TempRoot,
        pub catalog: SqliteCatalog,
        pub lock: Arc<CatalogLock>,
        pub sessions: Arc<SessionSealer>,
        pub keys: Arc<SealKeys>,
        pub backup: BackupId,
    }

    impl Writing {
        pub(crate) fn new() -> Result<Self> {
            let dir = crate::engine::testing::TempRoot::new()?;
            let lock = Arc::new(CatalogLock::try_acquire(dir.path(), "t")?);
            let catalog = SqliteCatalog::initialize(&dir.path().join("t.db"))?;
            let writer = FounderRoot::from_words(Words::generate()?)?.issue_writer(
                Term::new(1)?,
                random::term_salt()?,
                Generation::new(1)?,
            )?;
            let keys = SealKeys::new(writer.backup_keys())?;
            let backup = *writer.backup();
            catalog.initialize_format1(&lock, writer, 0)?;
            let sessions = catalog.format1_writer(&lock)?.session_sealer(&lock, 0)?;
            Ok(Self {
                dir,
                catalog,
                lock,
                sessions,
                keys,
                backup,
            })
        }

        pub(crate) fn builder(&self, scratch: &Scratch) -> Result<PackBuilder> {
            PackBuilder::new(scratch, self.sessions.pack_key()?)
        }

        /// Seal `chunk` under its own keyed ID.
        pub(crate) fn push(&self, builder: &mut PackBuilder, chunk: &[u8]) -> Result<bool> {
            builder.push(chunk, self.keys.chunk(chunk))
        }

        /// Open an encoding sealed in the current session, checking it.
        pub(crate) fn open(
            &self,
            entry: &PackEntry,
            encoding: &[u8],
        ) -> Result<zeroize::Zeroizing<Vec<u8>>> {
            let key = self.sessions.test_pack_key(&KeyIdent::parse(&entry.key)?)?;
            let record = Encoding {
                id: blake3::Hash::from_bytes(*entry.chunk.as_bytes()),
                sequence: entry.seq,
                codec: crate::format1::tree::Codec::try_from(entry.codec)?,
                plain_len: usize::try_from(entry.size)?,
                sealed_len: usize::try_from(entry.digest.len)?,
                hash: blake3::Hash::from_bytes(entry.digest.hash),
            };
            Ok(record.open(encoding, &key, self.keys.chunk_id_key())?)
        }
    }
}

#[cfg(test)]
mod tests;
