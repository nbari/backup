//! Seal needed chunks while spooling the whole file's manifest.

use super::{super::walk::open_plainly, Sealing};
use crate::{
    db::sqlite::{MANIFEST_PAGE_ROWS, ManifestChunk, SqliteCatalog},
    engine::{pack::pool::PackWorker, wkey},
    storage::spool::Spooled,
    utils::{
        chunk::{ChunkHash, MAX_CHUNK_LEN},
        cutter::{Cutter, FastCdc},
        hash::{ContentHash, ContentId, open_plain_at},
    },
};
use anyhow::{Context, Result, ensure};
use std::{
    io::{self, Read, Write},
    os::fd::AsFd,
    path::Path,
    sync::atomic::{AtomicBool, Ordering},
};
use zeroize::Zeroizing;

const ROW_LEN: usize = 32 + 8;
const MANIFEST_MEMORY: usize = 1024 * ROW_LEN;

pub(crate) enum Resealed {
    Matched,
    Changed,
    Unread(io::Error),
}

impl Sealing {
    /// Reseal by the recorded cuts. Even a changed file can supply chunks
    /// whose bytes still match at their recorded offsets.
    /// `needed(hash)` means some destination of the run has no recorded copy
    /// of the chunk. An in-flight claim skips that check until the pack's write
    /// is on record or has failed at every destination it goes to. A target
    /// whose pack write failed has left the run, and `needed` reads the
    /// catalog when it is called and counts only the targets still in it.
    /// Call from `spawn_blocking` or a dedicated thread only.
    pub(crate) fn reseal(
        &self,
        path: &Path,
        id: &ContentId,
        catalog: &SqliteCatalog,
        needed: impl FnMut(ChunkHash) -> Result<bool>,
        worker: &mut PackWorker,
        opened: impl FnOnce() -> Result<()>,
    ) -> Result<Resealed> {
        let Some((parent, name)) = path.parent().zip(path.file_name()) else {
            return Ok(Resealed::Changed);
        };
        let file = match open_plainly(parent, false)
            .and_then(|directory| open_plain_at(directory.as_fd(), name))
        {
            Ok(Some(file)) => file,
            Ok(None) => return Ok(Resealed::Changed),
            Err(err) => return Ok(Resealed::Unread(err)),
        };
        opened()?;
        let mut prefix = Vec::new();
        match wkey::source_prefix(&file, &mut prefix) {
            Ok(true) => return Ok(Resealed::Changed),
            Ok(false) => {}
            Err(err) => return Ok(Resealed::Unread(err)),
        }
        let mut needed = needed;
        let input = prefix.as_slice().chain(&file);
        self.match_opened(input, id, catalog, |hash, bytes| {
            worker.seal(hash, bytes, &self.naming_key, &mut needed)
        })
    }

    pub(in crate::engine) fn reseal_attribute(
        &self,
        mut input: impl Read,
        id: &ContentId,
        catalog: &SqliteCatalog,
        mut needed: impl FnMut(ChunkHash) -> Result<bool>,
        worker: &mut PackWorker,
    ) -> Result<Resealed> {
        use std::io::{Seek, SeekFrom};
        let mut scratch = self.scratch.file()?;
        let matched = self.match_opened(&mut input, id, catalog, |_, bytes| {
            scratch.write_all(bytes)?;
            Ok(())
        })?;
        if !matches!(matched, Resealed::Matched) {
            return Ok(matched);
        }
        scratch.seek(SeekFrom::Start(0))?;
        self.match_opened(scratch, id, catalog, |hash, bytes| {
            worker.seal(hash, bytes, &self.naming_key, &mut needed)
        })
    }

    fn match_opened(
        &self,
        mut file: impl Read,
        id: &ContentId,
        catalog: &SqliteCatalog,
        mut matched_chunk: impl FnMut(ChunkHash, &[u8]) -> Result<()>,
    ) -> Result<Resealed> {
        let manifest = catalog.content_manifest(id)?;
        let mut hasher = if matches!(id, ContentId::Many(_)) {
            id.hasher(&self.naming_key)
        } else {
            None
        };
        let mut buffer = Zeroizing::new(Vec::new());
        let (mut seq, mut offset) = (0, 0_u64);
        let mut matched = true;
        while seq < manifest.chunks {
            let page = catalog.manifest_page(&manifest, seq)?;
            ensure!(!page.is_empty(), "Incomplete manifest for {id}");
            for chunk in page {
                let len = usize::try_from(chunk.size)?;
                let end = offset
                    .checked_add(chunk.size)
                    .context("Manifest offset overflow")?;
                ensure!(
                    chunk.seq == seq
                        && seq < manifest.chunks
                        && chunk.offset == offset
                        && (1..=MAX_CHUNK_LEN).contains(&len)
                        && end <= manifest.size,
                    "Invalid manifest for {id} at chunk {seq}"
                );
                if len > buffer.capacity() {
                    // The next read overwrites the buffer. Wipe the old allocation on drop.
                    buffer = Zeroizing::new(Vec::with_capacity(len.next_power_of_two()));
                }
                buffer.resize(len, 0);
                if let Err(err) = file.read_exact(&mut buffer) {
                    return Ok(if err.kind() == io::ErrorKind::UnexpectedEof {
                        Resealed::Changed
                    } else {
                        Resealed::Unread(err)
                    });
                }
                if let Some(hasher) = &mut hasher {
                    hasher.update(&buffer);
                }
                if ChunkHash::of(&buffer, &self.naming_key) == chunk.hash {
                    matched_chunk(chunk.hash, &buffer)?;
                } else {
                    matched = false;
                }
                seq += 1;
                offset = end;
            }
        }
        ensure!(offset == manifest.size, "Incomplete manifest for {id}");
        match file.read_exact(&mut [0]) {
            Err(err) if err.kind() == io::ErrorKind::UnexpectedEof => {
                if matched && (!matches!(id, ContentId::Many(_)) || id.matches(hasher.as_ref())) {
                    Ok(Resealed::Matched)
                } else {
                    Ok(Resealed::Changed)
                }
            }
            Err(err) => Ok(Resealed::Unread(err)),
            Ok(()) => Ok(Resealed::Changed),
        }
    }

    /// Cut the already-open file, hashing and sealing the same bytes that
    /// go into its manifest. Source read failures and a stopped run leave
    /// no manifest.
    pub(crate) fn chunk_opened(
        &self,
        mut file: impl io::Read,
        gear: &[u64; 256],
        mut supply: impl FnMut(ChunkHash, &[u8]) -> Result<()>,
        stop: &AtomicBool,
    ) -> Result<io::Result<(ContentId, Manifest)>> {
        let mut spool = self.scratch.bounded_spool(MANIFEST_MEMORY);
        let mut cutter = FastCdc::new(gear);
        let mut size = 0_u64;
        let mut identity = ContentId::Empty;
        let mut hasher = None;
        let mut first = true;
        while !stop.load(Ordering::Relaxed) {
            let next = if first {
                cutter.first_chunk(&mut file)
            } else {
                cutter
                    .next_chunk(&mut file)
                    .map(|chunk| chunk.map(|bytes| (bytes, true)))
            };
            let (chunk, many) = match next {
                Ok(Some(chunk)) => chunk,
                Ok(None) => break,
                Err(err) => return Ok(Err(err)),
            };
            if first && many {
                // The cutter already knows a second chunk follows by read-ahead.
                // Its first chunk is still in the same buffer, so start the whole
                // hash here before advancing the cutter and reusing that buffer.
                hasher = Some(ContentHash::hasher(&self.naming_key));
            }
            if let Some(hasher) = &mut hasher {
                hasher.update(chunk);
            }
            let hash = ChunkHash::of(chunk, &self.naming_key);
            let len = chunk.len() as u64;
            let mut row = [0; ROW_LEN];
            let (name, length) = row.split_at_mut(32);
            name.copy_from_slice(hash.as_bytes());
            length.copy_from_slice(&len.to_le_bytes());
            spool.write_all(&row)?;
            size = size
                .checked_add(len)
                .context("Source content is too large")?;
            supply(hash, chunk)?;
            if !many {
                identity = ContentId::One(hash);
                break;
            }
            first = false;
        }
        if stop.load(Ordering::Relaxed) {
            return Ok(Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "The run stopped while reading the source",
            )));
        }
        Ok(Ok((
            hasher.map_or(identity, |hash| {
                ContentId::from_bytes(*hash.finalize().as_bytes())
            }),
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

    pub(crate) fn matches_recorded(
        mut self,
        catalog: &SqliteCatalog,
        id: &ContentId,
    ) -> Result<bool> {
        let recorded = catalog.content_manifest(id)?;
        if self.size != recorded.size || self.rows.digest().len / ROW_LEN as u64 != recorded.chunks
        {
            return Ok(false);
        }
        let mut seq = 0;
        loop {
            let page = catalog.manifest_page(&recorded, seq)?;
            let last = page.len() < usize::from(MANIFEST_PAGE_ROWS);
            for chunk in page {
                if self.next().transpose()? != Some(chunk) {
                    return Ok(false);
                }
                seq += 1;
            }
            // Even with the expected count, check for rows beyond it.
            if last {
                return Ok(seq == recorded.chunks);
            }
        }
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
