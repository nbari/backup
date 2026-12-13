//! Seal needed chunks while spooling the whole file's manifest.

use super::{super::walk::open_plainly, Sealing};
use crate::{
    db::sqlite::ManifestChunk,
    engine::pack::pool::PackWorker,
    storage::spool::Spooled,
    utils::{
        chunk::ChunkHash,
        cutter::{Cutter, FixedCutter},
        hash::{ContentId, open_plain_at},
    },
};
use anyhow::{Context, Result};
use std::{
    io::{self, Write},
    os::fd::AsFd,
    path::Path,
};
use zeroize::Zeroizing;

const ROW_LEN: usize = 32 + 8;
const MANIFEST_MEMORY: usize = 1024 * ROW_LEN;

pub(crate) enum Chunked {
    Manifest(Manifest),
    Changed,
    Unread(io::Error),
}

impl Sealing {
    /// A changed or unreadable file supplies no manifest. Chunks already
    /// offered to the worker remain valid encodings of the bytes it read.
    /// `needed(hash)` means some destination of the run has no recorded copy
    /// of the chunk. An in-flight claim skips that check until the pack's write
    /// is on record or has failed at every destination it goes to. A target
    /// whose pack write failed has left the run, and `needed` reads the
    /// catalog when it is called and counts only the targets still in it.
    /// Call from `spawn_blocking` or a dedicated thread only.
    pub(crate) fn seal_chunks(
        &self,
        path: &Path,
        id: &ContentId,
        needed: impl FnMut(ChunkHash) -> Result<bool>,
        worker: &mut PackWorker,
        opened: impl FnOnce() -> Result<()>,
    ) -> Result<Chunked> {
        let Some((parent, name)) = path.parent().zip(path.file_name()) else {
            return Ok(Chunked::Changed);
        };
        let file = match open_plainly(parent, false)
            .and_then(|directory| open_plain_at(directory.as_fd(), name))
        {
            Ok(Some(file)) => file,
            Ok(None) => return Ok(Chunked::Changed),
            Err(err) => return Ok(Chunked::Unread(err)),
        };
        opened()?;
        match self.chunk_opened(file, needed, worker)? {
            Ok((found, manifest)) if found == *id => Ok(Chunked::Manifest(manifest)),
            Ok(_) => Ok(Chunked::Changed),
            Err(err) => Ok(Chunked::Unread(err)),
        }
    }

    /// Cut the already-open file, hashing and sealing the same bytes that
    /// go into its manifest. Source read failures leave no manifest.
    pub(crate) fn chunk_opened(
        &self,
        mut file: impl io::Read,
        mut needed: impl FnMut(ChunkHash) -> Result<bool>,
        worker: &mut PackWorker,
    ) -> Result<io::Result<(ContentId, Manifest)>> {
        let mut spool = self.scratch.bounded_spool(MANIFEST_MEMORY);
        let mut hasher = blake3::Hasher::new_keyed(&self.naming_key);
        let mut buffer = Zeroizing::new(Vec::new());
        let mut cutter = FixedCutter;
        let mut size = 0_u64;
        loop {
            match cutter.next_chunk(&mut file, &mut buffer) {
                Ok(true) => {}
                Ok(false) => break,
                Err(err) => return Ok(Err(err)),
            }
            hasher.update(&buffer);
            let hash = ChunkHash::of(&buffer, &self.naming_key);
            let len = buffer.len() as u64;
            let mut row = [0; ROW_LEN];
            let (name, length) = row.split_at_mut(32);
            name.copy_from_slice(hash.as_bytes());
            length.copy_from_slice(&len.to_le_bytes());
            spool.write_all(&row)?;
            size = size
                .checked_add(len)
                .context("Source content is too large")?;
            worker.seal(hash, &buffer, &self.naming_key, &mut needed)?;
        }
        Ok(Ok((
            ContentId::from_bytes(*hasher.finalize().as_bytes()),
            Manifest {
                rows: spool.finish(),
                size,
                position: 0,
                offset: 0,
            },
        )))
    }
}

/// An owned stream for `record_content`. The scratch rows keep only a hash
/// and length each. Sequence and offset follow from their order.
pub(crate) struct Manifest {
    rows: Spooled,
    size: u64,
    position: u64,
    offset: u64,
}

impl Manifest {
    pub(crate) fn size(&self) -> u64 {
        self.size
    }

    fn read_row(&mut self) -> Result<ManifestChunk> {
        let mut row = [0; ROW_LEN];
        let mut remaining = row.as_mut_slice();
        let seq = self.position / ROW_LEN as u64;
        while !remaining.is_empty() {
            let read = self.rows.read_at(remaining, self.position)?;
            anyhow::ensure!(read != 0, "Short manifest row {seq}");
            self.position += read as u64;
            remaining = remaining
                .get_mut(read..)
                .context("Invalid manifest read length")?;
        }

        let (hash, size) = row.split_at(32);
        let size = u64::from_le_bytes(size.try_into()?);
        let offset = self.offset;
        self.offset = offset
            .checked_add(size)
            .context("Manifest offset overflow")?;
        Ok(ManifestChunk {
            seq,
            offset,
            hash: ChunkHash::from_bytes(hash.try_into()?),
            size,
        })
    }
}

impl Iterator for Manifest {
    type Item = Result<ManifestChunk>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.position >= self.rows.digest().len {
            return None;
        }
        let row = self.read_row();
        if row.is_err() {
            self.position = self.rows.digest().len;
        }
        Some(row)
    }
}

#[cfg(test)]
mod tests;
