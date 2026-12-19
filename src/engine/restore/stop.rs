//! Where a test stops a restore, as a kill would: the restore tells the test
//! it is there and waits for good, and the test drops it. Dropped so, the
//! restore removes nothing it would remove when it is dropped otherwise (its
//! temporary files, the directories they are made in, the files it put
//! aside): it leaves what a kill leaves, and its descriptors and locks are
//! closed, as the system closes them after a kill. Its scratch directory is
//! removed only by the step that ends a restore, which a stopped restore does
//! not reach.

use std::sync::{
    Arc,
    atomic::{AtomicBool, AtomicUsize, Ordering},
};
use tokio::sync::Notify;

/// A point of a restore to stop at.
#[derive(Clone, Copy, Debug)]
pub(in crate::engine::restore) enum Point {
    /// Before the read of the pack with this number (from 0): what the
    /// packs before it gave is in place.
    Pack(usize),
    /// Once the file with this number (from 0, in the order they are put in
    /// place) is in place: its other names are not given yet.
    Placed(usize),
    /// After every file, before the links and pipes are made and the
    /// directories settled.
    Settle,
    /// Once the directory with this number (from 0, the deepest first) is
    /// settled: those after it are not.
    Settled(usize),
}

pub(in crate::engine::restore) struct Stop {
    at: Point,
    /// Told when the restore is at the point.
    pub(in crate::engine::restore) reached: Notify,
    packs: AtomicUsize,
    placed: AtomicUsize,
    settled: AtomicUsize,
    /// Whether the restore stopped there.
    halted: AtomicBool,
}

impl Stop {
    pub(in crate::engine::restore) fn at(point: Point) -> Arc<Self> {
        Arc::new(Self {
            at: point,
            reached: Notify::new(),
            packs: AtomicUsize::new(0),
            placed: AtomicUsize::new(0),
            settled: AtomicUsize::new(0),
            halted: AtomicBool::new(false),
        })
    }

    /// Whether the restore stopped at its point: whatever it drops from
    /// now on leaves what it would remove.
    pub(in crate::engine::restore) fn halted(&self) -> bool {
        self.halted.load(Ordering::SeqCst)
    }

    async fn halt(&self) {
        self.halted.store(true, Ordering::SeqCst);
        self.reached.notify_one();
        std::future::pending::<()>().await;
    }
}

tokio::task_local! {
    pub(in crate::engine::restore) static STOP: Arc<Stop>;
}

/// Where the restore that runs now is to stop, if a test said so.
pub(in crate::engine::restore) fn current() -> Option<Arc<Stop>> {
    STOP.try_with(Arc::clone).ok()
}

/// Before a pack is read.
pub(in crate::engine::restore) async fn before_pack() {
    if let Some(stop) = current() {
        let pack = stop.packs.fetch_add(1, Ordering::Relaxed);
        if matches!(stop.at, Point::Pack(at) if at == pack) {
            stop.halt().await;
        }
    }
}

/// Once a file is in place.
pub(in crate::engine::restore) async fn after_placed() {
    if let Some(stop) = current() {
        let file = stop.placed.fetch_add(1, Ordering::Relaxed);
        if matches!(stop.at, Point::Placed(at) if at == file) {
            stop.halt().await;
        }
    }
}

/// Before the links and pipes are made and the directories settled.
pub(in crate::engine::restore) async fn before_settle() {
    if let Some(stop) = current()
        && matches!(stop.at, Point::Settle)
    {
        stop.halt().await;
    }
}

/// Once a directory is settled.
pub(in crate::engine::restore) async fn after_settled() {
    if let Some(stop) = current() {
        let directory = stop.settled.fetch_add(1, Ordering::Relaxed);
        if matches!(stop.at, Point::Settled(at) if at == directory) {
            stop.halt().await;
        }
    }
}
