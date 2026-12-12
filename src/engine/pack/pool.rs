//! Coordinate sealing and hand finished packs to the run's writer.

use super::PackBuilder;
use crate::{
    db::sqlite::PackProposal,
    storage::spool::{Scratch, Spooled},
    utils::chunk::ChunkHash,
};
use anyhow::{Result, anyhow};
use std::{
    collections::{HashMap, HashSet},
    sync::{
        Arc, Condvar, Mutex, PoisonError,
        mpsc::{self, Receiver, SyncSender},
    },
};
use x25519_dalek::PublicKey;

pub(crate) struct FinishedPack {
    pub spool: Spooled,
    pub proposal: PackProposal,
    pub claims: PackClaims,
}

/// Keeps the pack's chunks in flight until the proposal is recorded or the
/// writer gives up the pack. If the writer gives it up, the run must obtain
/// those encodings elsewhere before it can rely on them.
pub(crate) struct PackClaims {
    chunks: Arc<Chunks>,
    hashes: HashSet<ChunkHash>,
}

impl PackClaims {
    /// Release the claims after committing the pack proposal. The catalog
    /// now answers whether another encoding is needed.
    pub(crate) fn release(self) {
        drop(self);
    }
}

impl Drop for PackClaims {
    fn drop(&mut self) {
        self.chunks.forget(&self.hashes);
    }
}

/// The builders of one run share claims, scratch space and a bounded queue.
pub(crate) struct PackPool {
    scratch: Scratch,
    recipient: PublicKey,
    chunks: Arc<Chunks>,
    finished: SyncSender<FinishedPack>,
}

impl PackPool {
    /// Drain the receiver while workers seal and finish. A full queue blocks
    /// the workers. Dropping the receiver lets them stop if the writer fails.
    pub(crate) fn new(
        scratch: Scratch,
        recipient: PublicKey,
        queued: usize,
    ) -> (Self, Receiver<FinishedPack>) {
        let (finished, receiver) = mpsc::sync_channel(queued);
        (
            Self {
                scratch,
                recipient,
                chunks: Arc::default(),
                finished,
            },
            receiver,
        )
    }

    pub(crate) fn worker(&self) -> PackWorker<'_> {
        PackWorker {
            pool: self,
            builder: None,
        }
    }
}

/// The pack currently being built by one worker, reused across files.
pub(crate) struct PackWorker<'a> {
    pool: &'a PackPool,
    builder: Option<PackBuilder>,
}

impl PackWorker<'_> {
    /// Check whether a new encoding is needed once the hash is claimed.
    /// This also sees proposals committed while the caller was waiting.
    pub(crate) fn seal(
        &mut self,
        hash: ChunkHash,
        bytes: &[u8],
        needed: impl FnOnce(ChunkHash) -> bool,
    ) -> Result<()> {
        let Some(claim) = self.pool.chunks.claim(hash) else {
            return Ok(());
        };
        if needed(hash) {
            self.seal_claimed(claim, bytes)?;
        }
        Ok(())
    }

    fn seal_claimed(&mut self, claim: Claim<'_>, bytes: &[u8]) -> Result<()> {
        let builder = match &mut self.builder {
            Some(builder) => builder,
            slot => slot.insert(PackBuilder::new(&self.pool.scratch)?),
        };
        if builder.push_hashed(bytes, claim.hash)? {
            self.send_pack(Some(claim))
        } else {
            claim.complete();
            Ok(())
        }
    }

    /// Send the last partial pack. The run must check this result before
    /// relying on encodings accepted into the worker's builder.
    pub(crate) fn finish(mut self) -> Result<()> {
        self.send_pack(None)
    }

    fn send_pack(&mut self, claim: Option<Claim<'_>>) -> Result<()> {
        let Some(mut builder) = self.builder.take() else {
            return Ok(());
        };
        if builder.entries.is_empty() {
            return Ok(());
        }
        let claims = PackClaims {
            chunks: Arc::clone(&self.pool.chunks),
            hashes: std::mem::take(&mut builder.chunks),
        };
        let (spool, proposal) = builder.finish(&self.pool.recipient)?;
        // The writer can release the claims as soon as it receives the pack.
        if let Some(claim) = claim {
            claim.complete();
        }
        self.pool
            .finished
            .send(FinishedPack {
                spool,
                proposal,
                claims,
            })
            .map_err(|_| anyhow!("The pack writer stopped"))
    }
}

impl Drop for PackWorker<'_> {
    fn drop(&mut self) {
        if let Some(builder) = self.builder.take() {
            self.pool.chunks.forget(&builder.chunks);
        }
    }
}

#[derive(Default)]
struct Chunks {
    states: Mutex<HashMap<ChunkHash, ChunkState>>,
}

enum ChunkState {
    Sealing(Option<Arc<Condvar>>),
    Sealed,
}

impl Chunks {
    fn claim(&self, hash: ChunkHash) -> Option<Claim<'_>> {
        let mut states = self.states.lock().unwrap_or_else(PoisonError::into_inner);
        loop {
            match states.get_mut(&hash) {
                Some(ChunkState::Sealed) => return None,
                Some(ChunkState::Sealing(signal)) => {
                    // Wake only the workers that asked for this chunk.
                    let signal = Arc::clone(signal.get_or_insert_with(Arc::default));
                    states = signal.wait(states).unwrap_or_else(PoisonError::into_inner);
                }
                None => {
                    states.insert(hash, ChunkState::Sealing(None));
                    return Some(Claim {
                        chunks: self,
                        hash,
                        complete: false,
                    });
                }
            }
        }
    }

    fn forget(&self, hashes: &HashSet<ChunkHash>) {
        let mut states = self.states.lock().unwrap_or_else(PoisonError::into_inner);
        for hash in hashes {
            if matches!(states.get(hash), Some(ChunkState::Sealed)) {
                states.remove(hash);
            }
        }
    }
}

struct Claim<'a> {
    chunks: &'a Chunks,
    hash: ChunkHash,
    complete: bool,
}

impl Claim<'_> {
    fn complete(mut self) {
        self.complete = true;
    }
}

impl Drop for Claim<'_> {
    fn drop(&mut self) {
        let mut states = self
            .chunks
            .states
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let prior = if self.complete {
            states.insert(self.hash, ChunkState::Sealed)
        } else {
            states.remove(&self.hash)
        };
        drop(states);
        if let Some(ChunkState::Sealing(Some(signal))) = prior {
            signal.notify_all();
        }
    }
}

#[cfg(test)]
mod tests;
