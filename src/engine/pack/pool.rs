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
        atomic::{AtomicBool, Ordering},
        mpsc::{self, Receiver, RecvError, SyncSender},
    },
};
use x25519_dalek::PublicKey;

pub(crate) struct FinishedPack {
    pub spool: Spooled,
    pub proposal: PackProposal,
    pub claims: PackClaims,
}

pub(crate) struct PackReceiver {
    finished: Receiver<FinishedPack>,
    chunks: Arc<Chunks>,
}

impl PackReceiver {
    /// Receive the next pack. Call from `spawn_blocking` or a dedicated thread only.
    pub(crate) fn recv(&self) -> std::result::Result<FinishedPack, RecvError> {
        self.finished.recv()
    }

    /// Whether the pool lost any sealed chunks, including after it closed.
    pub(crate) fn lost(&self) -> bool {
        self.chunks.lost.load(Ordering::Relaxed)
    }

    #[cfg(test)]
    pub(crate) fn try_recv(&self) -> std::result::Result<FinishedPack, mpsc::TryRecvError> {
        self.finished.try_recv()
    }
}

/// Keeps a finished pack's chunks in flight until the writer releases them.
/// Dropping these claims without release reports a loss to the pool.
/// Commit 7 fails the store phase at every destination of the run on a pool
/// loss. The next run seals whatever is still missing.
pub(crate) struct PackClaims {
    chunks: Arc<Chunks>,
    hashes: HashSet<ChunkHash>,
}

impl PackClaims {
    /// Release once the pack's write is on record or has failed at every
    /// destination it goes to. The writer does this before receiving another
    /// pack, so the writer holds at most one pack outside the bounded queue.
    /// `needed(hash)` means some destination of the run has no recorded copy
    /// of the chunk. After a release, a destination that fails a pack write leaves the run's targets for the
    /// rest of the run, and `needed` reads the catalog when it is called and
    /// counts only the targets still in the run; otherwise every later file
    /// with a chunk of that pack would seal it again.
    pub(crate) fn release(mut self) {
        self.chunks.forget(&std::mem::take(&mut self.hashes));
    }
}

impl Drop for PackClaims {
    fn drop(&mut self) {
        self.chunks.lose(&self.hashes);
    }
}

/// The builders of one run share claims, scratch space and a bounded queue.
/// Commit 7 fails the store phase at every destination of the run if
/// `lost()` reports a loss. The next run seals whatever is still missing.
pub(crate) struct PackPool {
    scratch: Scratch,
    recipient: PublicKey,
    chunks: Arc<Chunks>,
    idle: Mutex<Vec<Option<PackBuilder>>>,
    finished: SyncSender<FinishedPack>,
}

impl PackPool {
    /// Set aside one worker per sealing task that can run concurrently.
    /// The writer drains the queue on its own thread or task until `recv`
    /// fails. Call `recv` from `spawn_blocking` or a dedicated thread only.
    /// Once all file tasks return their workers, check out and finish every
    /// worker, then drop the pool to close the queue. The writer checks for
    /// losses through the receiver after it has settled every pack.
    /// Dropping the receiver lets blocked workers stop if the writer fails.
    pub(crate) fn new(
        scratch: Scratch,
        recipient: PublicKey,
        workers: usize,
        queued: usize,
    ) -> (Arc<Self>, PackReceiver) {
        let (finished, receiver) = mpsc::sync_channel(queued);
        let chunks = Arc::new(Chunks::default());
        (
            Arc::new(Self {
                scratch,
                recipient,
                chunks: Arc::clone(&chunks),
                idle: Mutex::new((0..workers).map(|_| None).collect()),
                finished,
            }),
            PackReceiver {
                finished: receiver,
                chunks,
            },
        )
    }

    /// Check out a worker with its builder. The caller bounds the number
    /// of file tasks and returns each worker before releasing its task slot.
    pub(crate) fn checkout(self: &Arc<Self>) -> Option<PackWorker> {
        let builder = self
            .idle
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .pop()?;
        Some(PackWorker {
            pool: Arc::clone(self),
            builder,
            settled: false,
        })
    }

    /// Whether any sealed chunks have been lost so far. Check the receiver
    /// for the final result after closing and draining the queue.
    pub(crate) fn lost(&self) -> bool {
        self.chunks.lost.load(Ordering::Relaxed)
    }
}

impl Drop for PackPool {
    fn drop(&mut self) {
        let idle = self.idle.get_mut().unwrap_or_else(PoisonError::into_inner);
        for builder in idle.iter().flatten() {
            self.chunks.lose(&builder.chunks);
        }
    }
}

/// The pack currently being built by one worker, reused across files.
/// Dropping a worker with a nonempty builder reports a loss to the pool.
/// Commit 7 fails the store phase at every destination of the run on a pool
/// loss. The next run seals whatever is still missing.
pub(crate) struct PackWorker {
    pool: Arc<PackPool>,
    builder: Option<PackBuilder>,
    /// Returned or finished: its slot is accounted for.
    settled: bool,
}

impl PackWorker {
    /// Check whether a new encoding is needed once the hash is claimed.
    /// Call from `spawn_blocking` or a dedicated thread only.
    pub(crate) fn seal(
        &mut self,
        hash: ChunkHash,
        bytes: &[u8],
        naming_key: &[u8; 32],
        needed: impl FnOnce(ChunkHash) -> bool,
    ) -> Result<()> {
        debug_assert_eq!(hash, ChunkHash::of(bytes, naming_key));
        let Some(claim) = self.pool.chunks.claim(hash) else {
            return Ok(());
        };
        if needed(hash) {
            Self::seal_claimed(&self.pool, &mut self.builder, claim, bytes)?;
        }
        Ok(())
    }

    fn seal_claimed(
        pool: &PackPool,
        builder: &mut Option<PackBuilder>,
        claim: Claim<'_>,
        bytes: &[u8],
    ) -> Result<()> {
        let active = match &mut *builder {
            Some(builder) => builder,
            slot => slot.insert(PackBuilder::new(&pool.scratch)?),
        };
        if active.push_hashed(bytes, claim.hash)? {
            Self::send_pack(pool, builder, Some(claim))
        } else {
            claim.complete();
            Ok(())
        }
    }

    /// Return the worker after a file, keeping its partial pack.
    pub(crate) fn check_in(mut self) {
        self.settled = true;
        self.pool
            .idle
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(self.builder.take());
    }

    /// Send the last partial pack and retire the worker. Check the result.
    /// Call from `spawn_blocking` or a dedicated thread only.
    pub(crate) fn finish(mut self) -> Result<()> {
        self.settled = true;
        Self::send_pack(&self.pool, &mut self.builder, None)
    }

    fn send_pack(
        pool: &PackPool,
        builder: &mut Option<PackBuilder>,
        claim: Option<Claim<'_>>,
    ) -> Result<()> {
        let Some(mut builder) = builder.take() else {
            return Ok(());
        };
        if builder.entries.is_empty() {
            return Ok(());
        }
        let claims = PackClaims {
            chunks: Arc::clone(&pool.chunks),
            hashes: std::mem::take(&mut builder.chunks),
        };
        let (spool, proposal) = builder.finish(&pool.recipient)?;
        // The writer can release after settling the writes at all destinations.
        if let Some(claim) = claim {
            claim.complete();
        }
        pool.finished
            .send(FinishedPack {
                spool,
                proposal,
                claims,
            })
            .map_err(|_| anyhow!("The pack writer stopped"))
    }
}

impl Drop for PackWorker {
    fn drop(&mut self) {
        if let Some(builder) = self.builder.take() {
            self.pool.chunks.lose(&builder.chunks);
        }
        if self.settled {
            return;
        }
        // A worker dropped on an error path keeps its slot, so the run can
        // still check out and finish every worker.
        self.pool
            .idle
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(None);
    }
}

#[derive(Default)]
struct Chunks {
    states: Mutex<HashMap<ChunkHash, ChunkState>>,
    lost: AtomicBool,
    #[cfg(test)]
    waiters: std::sync::atomic::AtomicUsize,
    #[cfg(test)]
    waiter_parked: Condvar,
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
                    #[cfg(test)]
                    {
                        self.waiters.fetch_add(1, Ordering::Relaxed);
                        self.waiter_parked.notify_all();
                    }
                    states = signal.wait(states).unwrap_or_else(PoisonError::into_inner);
                    #[cfg(test)]
                    self.waiters.fetch_sub(1, Ordering::Relaxed);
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

    fn lose(&self, hashes: &HashSet<ChunkHash>) {
        if !hashes.is_empty() {
            self.lost.store(true, Ordering::Relaxed);
            self.forget(hashes);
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
