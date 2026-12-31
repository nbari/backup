/// The longest chunk, before compression.
pub const MAX_CHUNK_LEN: usize = 4 * 1024 * 1024;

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

    #[cfg(test)]
    pub(crate) fn of(bytes: &[u8], key: &impl super::hash::TestKeys) -> Self {
        key.chunk(bytes)
    }
}
