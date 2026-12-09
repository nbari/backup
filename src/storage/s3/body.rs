//! The body of an upload: a range of a spooled blob, read as it is sent. A
//! blob in memory is read where it is; one in a file is read by position on a
//! blocking thread, a chunk at a time through a short queue, so a part takes
//! no more memory than that whatever its length, and parts of one blob can be
//! read at once.

use crate::storage::spool::Spooled;
use sha2::{Digest, Sha256};
use std::{
    io,
    ops::Range,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context, Poll},
};
use tokio::{
    io::{AsyncRead, ReadBuf},
    sync::mpsc,
};

/// How much of a file is read at a time.
const CHUNK: usize = 256 * 1024;
/// How many chunks wait to be sent at most.
const AHEAD: usize = 4;

/// A range of a spooled blob, to be sent.
pub(super) struct PartReader {
    source: Source,
}

enum Source {
    Memory {
        blob: Spooled,
        at: u64,
        end: u64,
    },
    File {
        chunks: mpsc::Receiver<io::Result<Vec<u8>>>,
        chunk: Vec<u8>,
        taken: usize,
    },
}

impl PartReader {
    /// The bytes of `range` of `blob`, which is that long at least.
    pub(super) fn new(blob: &Spooled, range: Range<u64>) -> Self {
        if blob.in_memory().is_some() {
            return Self {
                source: Source::Memory {
                    blob: blob.clone(),
                    at: range.start,
                    end: range.end,
                },
            };
        }
        let (queue, chunks) = mpsc::channel(AHEAD);
        let blob = blob.clone();
        tokio::task::spawn_blocking(move || produce(&blob, range, &queue));
        Self {
            source: Source::File {
                chunks,
                chunk: Vec::new(),
                taken: 0,
            },
        }
    }
}

/// Read `range` of `blob` and queue it, until it is all queued, a read
/// fails (the error is queued) or nobody reads the queue any more.
fn produce(blob: &Spooled, range: Range<u64>, queue: &mpsc::Sender<io::Result<Vec<u8>>>) {
    let mut at = range.start;
    while at < range.end {
        let len = usize::try_from(range.end - at)
            .unwrap_or(usize::MAX)
            .min(CHUNK);
        let mut chunk = vec![0; len];
        let read = match blob.read_at(&mut chunk, at) {
            Ok(0) => Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "a spooled blob ends before its length",
            )),
            read => read,
        };
        let failed = read.is_err();
        let sent = queue.blocking_send(read.map(|n| {
            chunk.truncate(n);
            at += u64::try_from(n).unwrap_or(u64::MAX);
            chunk
        }));
        if failed || sent.is_err() {
            return;
        }
    }
}

impl AsyncRead for PartReader {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match &mut self.get_mut().source {
            Source::Memory { blob, at, end } => {
                let want = usize::try_from(*end - *at)
                    .unwrap_or(usize::MAX)
                    .min(buf.remaining());
                let read = blob.read_at(buf.initialize_unfilled_to(want), *at)?;
                buf.advance(read);
                *at += u64::try_from(read).unwrap_or(u64::MAX);
                Poll::Ready(Ok(()))
            }
            Source::File {
                chunks,
                chunk,
                taken,
            } => {
                if *taken == chunk.len() {
                    match chunks.poll_recv(cx) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(None) => return Poll::Ready(Ok(())),
                        Poll::Ready(Some(Err(err))) => return Poll::Ready(Err(err)),
                        Poll::Ready(Some(Ok(next))) => {
                            *chunk = next;
                            *taken = 0;
                        }
                    }
                }
                let rest = chunk.get(*taken..).unwrap_or_default();
                let len = rest.len().min(buf.remaining());
                buf.put_slice(rest.get(..len).unwrap_or_default());
                *taken += len;
                Poll::Ready(Ok(()))
            }
        }
    }
}

/// The SHA-256 of `range` of `blob`, read for it: for a blob whose parts were
/// not digested as it was written.
///
/// # Errors
/// Returns an error if the blob cannot be read.
pub(super) async fn sha256(blob: &Spooled, range: Range<u64>) -> io::Result<[u8; 32]> {
    let blob = blob.clone();
    // Dropped with the future that waits for the digest: the worker stops
    // reading then, and does not hash a whole part for nothing.
    let waiting = Waiting::default();
    let wanted = Arc::clone(&waiting.0);
    tokio::task::spawn_blocking(move || {
        let mut hasher = Sha256::new();
        let mut chunk =
            vec![0; CHUNK.min(usize::try_from(range.end - range.start).unwrap_or(CHUNK))];
        let mut at = range.start;
        while at < range.end {
            if !wanted.load(Ordering::Relaxed) {
                return Err(io::Error::other("a digest that nothing waits for"));
            }
            let len = usize::try_from(range.end - at)
                .unwrap_or(usize::MAX)
                .min(chunk.len());
            let part = chunk.get_mut(..len).unwrap_or_default();
            let read = blob.read_at(part, at)?;
            if read == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "a spooled blob ends before its length",
                ));
            }
            hasher.update(part.get(..read).unwrap_or_default());
            at += u64::try_from(read).unwrap_or(u64::MAX);
        }
        Ok(hasher.finalize().into())
    })
    .await
    .map_err(io::Error::other)?
}

/// Whether a digest is still waited for: until this is dropped.
struct Waiting(Arc<AtomicBool>);

impl Default for Waiting {
    fn default() -> Self {
        Self(Arc::new(AtomicBool::new(true)))
    }
}

impl Drop for Waiting {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::spool::Scratch;
    use anyhow::Result;
    use std::io::Write;
    use tokio::io::AsyncReadExt;

    #[tokio::test]
    async fn a_range_is_read_as_it_is_in_the_blob() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let bytes: Vec<u8> = (0..=250_u8).cycle().take(700_000).collect();
        for in_memory in [1 << 20, 1000] {
            let mut spool = Scratch::new(dir.path())
                .keeping_in_memory(in_memory)
                .spool();
            spool.write_all(&bytes)?;
            let blob = spool.finish();
            for range in [0..0, 0..1, 5..300_000, 299_999..700_000, 0..700_000] {
                let mut read = Vec::new();
                PartReader::new(&blob, range.clone())
                    .read_to_end(&mut read)
                    .await?;
                let wanted = bytes.get(usize::try_from(range.start)?..usize::try_from(range.end)?);
                assert_eq!(Some(read.as_slice()), wanted, "{range:?}");
                let digest: [u8; 32] = Sha256::digest(wanted.unwrap_or_default()).into();
                assert_eq!(sha256(&blob, range.clone()).await?, digest, "{range:?}");
            }
        }
        Ok(())
    }
}
