//! Stream a source file into chunks and spool its manifest.

pub(crate) mod chunks;

use std::sync::Arc;

use anyhow::Result;
use zeroize::Zeroizing;

use crate::{
    format1::{
        hpke::BackupKeys,
        tree::{ChunkIdKey, ContentHasher, ContentIdKey},
    },
    storage::spool::Scratch,
    utils::{chunk::ChunkHash, hash::ContentId},
};

#[derive(Clone)]
pub(crate) struct Sealing {
    pub keys: Arc<SealKeys>,
    pub scratch: Scratch,
}

/// The backup's keys for naming chunks and contents and for cutting files.
pub(crate) struct SealKeys {
    chunk: ChunkIdKey,
    content: ContentIdKey,
    gear: Zeroizing<[u64; 256]>,
}

impl SealKeys {
    pub(crate) fn new(keys: &BackupKeys) -> Result<Arc<Self>> {
        let table = keys.gear_table()?;
        Ok(Arc::new(Self {
            chunk: keys.chunk_id_key()?,
            content: keys.content_id_key()?,
            gear: Zeroizing::new(table.words().try_into()?),
        }))
    }

    /// The keyed chunk ID of one uncompressed chunk, which is also the
    /// identity of a content of exactly one chunk.
    pub(crate) fn chunk(&self, bytes: &[u8]) -> ChunkHash {
        ChunkHash::from_bytes(*self.chunk.identify(bytes).as_bytes())
    }

    /// The keyed hash of all logical bytes of a content of several chunks.
    pub(crate) fn content_hasher(&self) -> ContentHasher {
        self.content.hasher()
    }

    /// Check that the logical bytes of a whole file, fed in order, have
    /// `id`: the chunk ID for one chunk, the content hash for several. An
    /// empty content has nothing to hash.
    pub(crate) fn hasher(&self, id: ContentId) -> Option<IdHasher> {
        match id {
            ContentId::Empty => None,
            ContentId::One(_) => Some(IdHasher(self.chunk.hasher())),
            ContentId::Many(_) => Some(IdHasher(self.content.hasher())),
        }
    }

    pub(crate) fn gear(&self) -> &[u64; 256] {
        &self.gear
    }

    #[cfg(test)]
    pub(crate) const fn chunk_id_key(&self) -> &ChunkIdKey {
        &self.chunk
    }
}

/// The keyed hash of a whole file's bytes, for the form of its identity.
pub(crate) struct IdHasher(ContentHasher);

impl IdHasher {
    pub(crate) fn update(&mut self, bytes: &[u8]) {
        self.0.update(bytes);
    }

    pub(crate) fn matches(self, id: ContentId) -> bool {
        id.digest() == Some(self.0.finalize().as_bytes())
    }
}

#[cfg(test)]
#[test]
fn an_id_hasher_checks_the_form_of_a_whole_file() -> Result<()> {
    let keys = crate::utils::hash::test_keys()?;
    assert!(keys.hasher(ContentId::Empty).is_none());
    let one = ContentId::One(keys.chunk(b"one chunk"));
    let mut hasher = keys
        .hasher(one)
        .ok_or_else(|| anyhow::anyhow!("no hasher"))?;
    hasher.update(b"one ");
    hasher.update(b"chunk");
    assert!(hasher.matches(one));
    let mut content = keys.content_hasher();
    content.update(b"several chunks");
    let many = ContentId::from_bytes(*content.finalize().as_bytes());
    let mut hasher = keys
        .hasher(many)
        .ok_or_else(|| anyhow::anyhow!("no hasher"))?;
    hasher.update(b"several chunks");
    assert!(hasher.matches(many));
    let mut other = keys
        .hasher(many)
        .ok_or_else(|| anyhow::anyhow!("no hasher"))?;
    other.update(b"one chunk");
    assert!(!other.matches(many));
    let mut form = keys
        .hasher(one)
        .ok_or_else(|| anyhow::anyhow!("no hasher"))?;
    form.update(b"several chunks");
    assert!(!form.matches(one));
    Ok(())
}
