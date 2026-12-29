//! Best-effort work counts, independent of catalog credit.

use std::{
    path::{Path, PathBuf},
    sync::{
        Mutex,
        atomic::{
            AtomicBool, AtomicI64, AtomicU64,
            Ordering::{Relaxed, SeqCst},
        },
    },
    time::{Duration, Instant},
};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Count {
    pub bytes: u64,
    pub items: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Phase {
    Idle,
    Scan,
    Contents,
    Metadata,
    Publish,
    Repair,
    Witnesses,
    Verify(i64),
    Restore,
    Recover,
}

impl Phase {
    fn encode(self) -> i64 {
        match self {
            Self::Idle => 0,
            Self::Scan => -1,
            Self::Contents => -2,
            Self::Metadata => -3,
            Self::Publish => -4,
            Self::Repair => -5,
            Self::Witnesses => -6,
            Self::Restore => -7,
            Self::Recover => -8,
            Self::Verify(id) => id,
        }
    }

    fn decode(code: i64) -> Self {
        match code {
            -1 => Self::Scan,
            -2 => Self::Contents,
            -3 => Self::Metadata,
            -4 => Self::Publish,
            -5 => Self::Repair,
            -6 => Self::Witnesses,
            -7 => Self::Restore,
            -8 => Self::Recover,
            1.. => Self::Verify(code),
            _ => Self::Idle,
        }
    }
}

#[derive(Clone, Copy)]
pub(crate) struct Snapshot {
    pub phase: Phase,
    pub started: Instant,
    pub paused: Duration,
    pub done: Count,
    pub items: Option<u64>,
    pub bytes: Option<u64>,
    pub active_bytes: u64,
    pub reading_again: u64,
}

#[derive(Default)]
struct Reader {
    claimed: AtomicBool,
    visible: AtomicBool,
    remaining: AtomicU64,
    path: Mutex<Option<(Instant, PathBuf)>>,
}

pub(crate) struct Progress {
    epoch: Instant,
    revision: AtomicU64,
    phase: AtomicI64,
    overlay: AtomicI64,
    started: AtomicU64,
    paused: AtomicU64,
    bytes: AtomicU64,
    items: AtomicU64,
    total_bytes: AtomicU64,
    total_items: AtomicU64,
    has_total_bytes: AtomicBool,
    has_total_items: AtomicBool,
    readers: Box<[Reader]>,
    reading_again: AtomicU64,
    /// Every phase started, with its items.
    #[cfg(test)]
    pub(crate) starts: Mutex<Vec<(Phase, Option<u64>)>>,
}

impl Default for Progress {
    fn default() -> Self {
        Self {
            epoch: Instant::now(),
            revision: AtomicU64::new(0),
            phase: AtomicI64::new(0),
            overlay: AtomicI64::new(i64::MIN),
            started: AtomicU64::new(0),
            paused: AtomicU64::new(0),
            bytes: AtomicU64::new(0),
            items: AtomicU64::new(0),
            total_bytes: AtomicU64::new(0),
            total_items: AtomicU64::new(0),
            has_total_bytes: AtomicBool::new(false),
            has_total_items: AtomicBool::new(false),
            readers: Box::new([]),
            reading_again: AtomicU64::new(0),
            #[cfg(test)]
            starts: Mutex::default(),
        }
    }
}

fn add(counter: &AtomicU64, delta: u64) {
    if delta != 0 {
        let _ = counter.try_update(SeqCst, SeqCst, |n| Some(n.saturating_add(delta)));
    }
}

impl Progress {
    pub(crate) fn with_scan_workers(workers: usize) -> Self {
        Self {
            readers: (0..workers).map(|_| Reader::default()).collect(),
            ..Self::default()
        }
    }

    // The coordinator alone changes phases, after the old workers finish.
    // The drawing side discards snapshots across a reset instead of making a writer wait.
    pub(crate) fn start(&self, phase: Phase, items: Option<u64>, bytes: Option<u64>) {
        #[cfg(test)]
        if let Ok(mut starts) = self.starts.lock() {
            starts.push((phase, items));
        }
        self.revision.fetch_add(1, SeqCst);
        self.items.store(0, SeqCst);
        self.reading_again(0);
        self.bytes.store(0, SeqCst);
        self.totals(items, bytes);
        self.started.store(
            self.epoch
                .elapsed()
                .as_nanos()
                .try_into()
                .unwrap_or(u64::MAX),
            SeqCst,
        );
        self.phase.store(phase.encode(), SeqCst);
        self.paused.store(0, SeqCst);
        self.overlay.store(i64::MIN, SeqCst);
        self.revision.fetch_add(1, SeqCst);
    }

    pub(crate) fn show(&self, phase: Phase) {
        self.overlay.store(phase.encode(), SeqCst);
    }

    pub(crate) fn resume_after(&self, paused: Duration) {
        self.revision.fetch_add(1, SeqCst);
        add(
            &self.paused,
            paused.as_nanos().try_into().unwrap_or(u64::MAX),
        );
        self.overlay.store(i64::MIN, SeqCst);
        self.revision.fetch_add(1, SeqCst);
    }

    pub(crate) fn totals(&self, items: Option<u64>, bytes: Option<u64>) {
        self.total_items.store(items.unwrap_or(0), SeqCst);
        self.total_bytes.store(bytes.unwrap_or(0), SeqCst);
        self.has_total_items.store(items.is_some(), SeqCst);
        self.has_total_bytes.store(bytes.is_some(), SeqCst);
    }

    pub(crate) fn advance(&self, items: u64, bytes: u64) {
        add(&self.bytes, bytes);
        add(&self.items, items);
    }

    pub(crate) fn set_items(&self, items: u64) {
        self.items.store(items, SeqCst);
    }

    pub(crate) fn reading_again(&self, files: u64) {
        self.reading_again.store(files, SeqCst);
    }

    pub(crate) fn replace_scan_bytes(&self, before: u64, after: u64) {
        add(&self.bytes, after.saturating_sub(before));
        let excess = before.saturating_sub(after);
        if excess != 0 {
            let _ = self.bytes.try_update(SeqCst, SeqCst, |n| {
                (n != u64::MAX).then(|| n.saturating_sub(excess))
            });
        }
    }

    pub(crate) fn scan_read(&self, path: &Path, size: u64, now: Instant) -> ScanRead<'_> {
        let slot = self.readers.iter().find(|slot| {
            !slot.claimed.load(Relaxed)
                && slot
                    .claimed
                    .compare_exchange(false, true, SeqCst, Relaxed)
                    .is_ok()
        });
        if let Some(slot) = slot {
            slot.remaining.store(size, SeqCst);
            if let Ok(mut sample) = slot.path.try_lock() {
                let (started, saved) = sample.get_or_insert_with(|| (now, PathBuf::new()));
                *started = now;
                saved.clear();
                saved.push(path);
                slot.visible.store(true, SeqCst);
            }
        }
        ScanRead {
            progress: self,
            slot,
            credited: 0,
        }
    }

    pub(crate) fn longest_read(&self, now: Instant) -> Option<PathBuf> {
        self.readers
            .iter()
            .filter_map(|slot| {
                let sample = slot.path.try_lock().ok()?;
                let (started, _) = sample.as_ref()?;
                (slot.visible.load(SeqCst)
                    && now.saturating_duration_since(*started) >= Duration::from_secs(2))
                .then_some((*started, sample))
            })
            .min_by_key(|(started, _)| *started)
            .and_then(|(_, sample)| sample.as_ref().map(|(_, path)| path.clone()))
    }

    pub(crate) fn snapshot(&self) -> Option<Snapshot> {
        self.read(true)
    }

    #[cfg(test)]
    pub(crate) fn counting_snapshot(&self) -> Option<Snapshot> {
        self.read(false)
    }

    fn read(&self, overlay: bool) -> Option<Snapshot> {
        let revision = self.revision.load(SeqCst);
        let shown = self.overlay.load(SeqCst);
        let phase = Phase::decode(if overlay && shown != i64::MIN {
            shown
        } else {
            self.phase.load(SeqCst)
        });
        if revision % 2 != 0 || phase == Phase::Idle {
            return None;
        }
        let snapshot = Snapshot {
            phase,
            started: self.epoch + Duration::from_nanos(self.started.load(SeqCst)),
            paused: Duration::from_nanos(self.paused.load(SeqCst)),
            done: Count {
                bytes: self.bytes.load(SeqCst),
                items: self.items.load(SeqCst),
            },
            items: self
                .has_total_items
                .load(SeqCst)
                .then(|| self.total_items.load(SeqCst)),
            bytes: self
                .has_total_bytes
                .load(SeqCst)
                .then(|| self.total_bytes.load(SeqCst)),
            reading_again: self.reading_again.load(SeqCst),
            active_bytes: self.readers.iter().fold(0_u64, |sum, slot| {
                sum.saturating_add(slot.remaining.load(SeqCst))
            }),
        };
        (revision == self.revision.load(SeqCst)).then_some(snapshot)
    }
}

pub(crate) struct ScanRead<'a> {
    progress: &'a Progress,
    slot: Option<&'a Reader>,
    credited: u64,
}

impl ScanRead<'_> {
    pub(crate) fn read(&mut self, bytes: u64) {
        self.credited = self.credited.saturating_add(bytes);
        add(&self.progress.bytes, bytes);
        if let Some(slot) = self.slot {
            let remaining = slot.remaining.load(SeqCst);
            slot.remaining
                .store(remaining.saturating_sub(bytes), SeqCst);
        }
    }

    // The selected reading can have a different extent from the first.
    pub(crate) fn finish(self, size: u64) {
        self.progress.replace_scan_bytes(self.credited, size);
    }
}

impl Drop for ScanRead<'_> {
    fn drop(&mut self) {
        if let Some(slot) = self.slot {
            slot.visible.store(false, SeqCst);
            slot.remaining.store(0, SeqCst);
            slot.claimed.store(false, SeqCst);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn issue_70b_path_is_oldest_active_read_after_two_seconds() {
        let progress = Progress::with_scan_workers(2);
        let start = Instant::now();
        let old = Path::new("old");
        let new = Path::new("new");
        let first = progress.scan_read(old, 10, start);
        let _second = progress.scan_read(new, 10, start + Duration::from_secs(1));
        assert_eq!(
            progress.longest_read(start + Duration::from_millis(1999)),
            None
        );
        assert_eq!(
            progress
                .longest_read(start + Duration::from_secs(3))
                .as_deref(),
            Some(old)
        );
        drop(first);
        assert_eq!(
            progress
                .longest_read(start + Duration::from_secs(3))
                .as_deref(),
            Some(new)
        );
    }
}
