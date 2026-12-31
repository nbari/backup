//! Coordinate sealing and hand finished packs to the run's writer.

use super::PackBuilder;
use crate::{
    db::sqlite::{PackProposal, format1::SessionSealer},
    storage::spool::{Scratch, Spooled},
    utils::chunk::ChunkHash,
};
use anyhow::{Result, ensure};
use std::{
    collections::{HashMap, HashSet},
    sync::{
        Arc, Condvar, Mutex, PoisonError,
        atomic::{AtomicBool, Ordering},
    },
};
use tokio::sync::mpsc;

mod merge;

#[derive(Debug)]
pub(crate) struct PackWriterStopped;

impl std::fmt::Display for PackWriterStopped {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("The pack writer stopped")
    }
}

impl std::error::Error for PackWriterStopped {}

pub(crate) struct FinishedPack {
    pub spool: Spooled,
    pub proposal: PackProposal,
    pub claims: PackClaims,
}

pub(crate) struct PackReceiver {
    finished: mpsc::Receiver<FinishedPack>,
    chunks: Arc<Chunks>,
}

impl PackReceiver {
    /// Receive the next pack without occupying a blocking thread.
    pub(crate) async fn recv(&mut self) -> Option<FinishedPack> {
        self.finished.recv().await
    }

    #[cfg(test)]
    fn recv_blocking(&mut self) -> Option<FinishedPack> {
        self.finished.blocking_recv()
    }

    /// Whether the pool lost any sealed chunks, including after it closed.
    pub(crate) fn lost(&self) -> bool {
        self.chunks.lost.load(Ordering::Relaxed)
    }

    #[cfg(test)]
    pub(crate) fn try_recv(
        &mut self,
    ) -> std::result::Result<FinishedPack, mpsc::error::TryRecvError> {
        self.finished.try_recv()
    }
}

/// Keeps a finished pack's chunks in flight until the writer releases them.
/// Dropping these claims without release reports a loss to the pool.
/// A loss fails the store phase at every destination. The next run seals
/// whatever is still missing.
pub(crate) struct PackClaims {
    chunks: Arc<Chunks>,
    hashes: HashSet<ChunkHash>,
}

impl PackClaims {
    /// Release once the pack's write is on record or has failed at every
    /// destination it goes to. The writer does this before receiving another
    /// pack, so the writer holds at most one pack outside the bounded queue.
    /// `needed(hash)` means some destination of the run has no recorded copy
    /// of the chunk. A target whose pack write fails leaves the run before
    /// release. Later calls to `needed` only check recorded copies at the
    /// targets still in the run.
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
/// The receiver reports any loss after the writer drains the queue.
pub(crate) struct PackPool {
    scratch: Scratch,
    sessions: Arc<SessionSealer>,
    chunks: Arc<Chunks>,
    idle: Mutex<Vec<Option<PackBuilder>>>,
    finished: mpsc::Sender<FinishedPack>,
    #[cfg(test)]
    pub(crate) test_queue_full: Option<Arc<tokio::sync::Notify>>,
}

impl PackPool {
    /// Set aside one worker per sealing task that can run concurrently.
    /// Each new pack draws a fresh key from `sessions`.
    /// The writer drains the queue on its own task until `recv` returns
    /// `None`. A full queue blocks builders even when their packs spill.
    /// Once all file tasks return their workers, finish the pool and drop it
    /// to close the queue. The writer checks the receiver for losses after
    /// it has settled every pack.
    /// Dropping the receiver lets blocked workers stop if the writer fails.
    pub(crate) fn new(
        scratch: Scratch,
        sessions: Arc<SessionSealer>,
        workers: usize,
        queued: usize,
    ) -> (Arc<Self>, PackReceiver) {
        let (finished, receiver) = mpsc::channel(queued);
        let chunks = Arc::new(Chunks::default());
        (
            Arc::new(Self {
                scratch,
                sessions,
                chunks: Arc::clone(&chunks),
                idle: Mutex::new((0..workers).map(|_| None).collect()),
                finished,
                #[cfg(test)]
                test_queue_full: None,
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

    /// Merge the workers' unproposed partial packs after all tasks return.
    /// Call on a dedicated thread while the writer drains the queue.
    pub(crate) fn finish(
        &self,
        workers: usize,
        before_copy: impl Fn() -> Result<()>,
    ) -> Result<()> {
        let builders = {
            let mut idle = self.idle.lock().unwrap_or_else(PoisonError::into_inner);
            ensure!(idle.len() == workers, "Some pack workers have not returned");
            std::mem::take(&mut *idle)
        };
        let mut partials = Vec::new();
        let mut result = Ok(());
        for builder in builders.into_iter().flatten() {
            match self.finish_builder(builder) {
                Ok(pack) => partials.extend(pack),
                Err(err) => result = result.and(Err(err)),
            }
        }
        let sent = merge::send(self, partials, before_copy);
        result.and(sent)
    }

    fn finish_builder(&self, mut builder: PackBuilder) -> Result<Option<FinishedPack>> {
        if builder.is_empty() {
            return Ok(None);
        }
        let claims = PackClaims {
            chunks: Arc::clone(&self.chunks),
            hashes: builder.take_chunks(),
        };
        let (spool, proposal) = builder.finish()?;
        Ok(Some(FinishedPack {
            spool,
            proposal,
            claims,
        }))
    }

    fn send(&self, pack: FinishedPack) -> Result<()> {
        #[cfg(test)]
        if let Some(signal) = &self.test_queue_full
            && self.finished.capacity() == 0
        {
            signal.notify_one();
        }
        self.finished
            .blocking_send(pack)
            .map_err(|_| PackWriterStopped.into())
    }

    #[cfg(test)]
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
            self.chunks.lose(builder.chunks());
        }
    }
}

/// The pack currently being built by one worker, reused across files.
/// Dropping a worker with a nonempty builder reports a loss to the pool.
/// A loss fails the store phase at every destination. The next run seals
/// whatever is still missing.
pub(crate) struct PackWorker {
    pool: Arc<PackPool>,
    builder: Option<PackBuilder>,
    /// Returned or finished: its slot is accounted for.
    settled: bool,
}

impl PackWorker {
    /// Check whether a new encoding is needed once the hash is claimed.
    /// Call from `spawn_blocking` or a dedicated thread only.
    /// `hash` is the keyed chunk ID of `bytes`, computed by the caller.
    pub(crate) fn seal(
        &mut self,
        hash: ChunkHash,
        bytes: &[u8],
        needed: impl FnOnce(ChunkHash) -> Result<bool>,
    ) -> Result<()> {
        self.seal_or_backfill::<std::convert::Infallible>(hash, bytes, || {
            needed(hash).map(std::ops::ControlFlow::Continue)
        })?;
        Ok(())
    }

    /// Claim the chunk while deciding whether to seal it. Give up the claim
    /// before the caller reads any pack that can supply it.
    pub(crate) fn seal_or_backfill<T>(
        &mut self,
        hash: ChunkHash,
        bytes: &[u8],
        decide: impl FnOnce() -> Result<std::ops::ControlFlow<T, bool>>,
    ) -> Result<Option<T>> {
        let Some(claim) = self.pool.chunks.claim(hash) else {
            return Ok(None);
        };
        match decide()? {
            std::ops::ControlFlow::Break(source) => Ok(Some(source)),
            std::ops::ControlFlow::Continue(needed) => {
                if needed {
                    Self::seal_claimed(&self.pool, &mut self.builder, claim, bytes)?;
                }
                Ok(None)
            }
        }
    }

    fn seal_claimed(
        pool: &PackPool,
        builder: &mut Option<PackBuilder>,
        claim: Claim<'_>,
        bytes: &[u8],
    ) -> Result<()> {
        let active = match &mut *builder {
            Some(builder) => builder,
            slot => slot.insert(PackBuilder::new(&pool.scratch, pool.sessions.pack_key()?)?),
        };
        let full = active.push(bytes, claim.hash)?;
        #[cfg(test)]
        let full = full || pool.test_queue_full.is_some();
        if full {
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

    /// Send this worker's partial pack and retire its slot.
    pub(crate) fn finish(mut self) -> Result<()> {
        self.settled = true;
        Self::send_pack(&self.pool, &mut self.builder, None)
    }

    fn send_pack(
        pool: &PackPool,
        builder: &mut Option<PackBuilder>,
        claim: Option<Claim<'_>>,
    ) -> Result<()> {
        let Some(builder) = builder.take() else {
            return Ok(());
        };
        let Some(pack) = pool.finish_builder(builder)? else {
            return Ok(());
        };
        // The writer can release after settling the writes at all destinations.
        if let Some(claim) = claim {
            claim.complete();
        }
        pool.send(pack)
    }
}

impl Drop for PackWorker {
    fn drop(&mut self) {
        if let Some(builder) = self.builder.take() {
            self.pool.chunks.lose(builder.chunks());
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
