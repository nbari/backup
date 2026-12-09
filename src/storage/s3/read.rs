//! Reading at an S3 destination: a look at an object (`look`), a part of it
//! (`read`), and the whole of it into a sink (`read_whole_into`).
//!
//! An absence is an answer only when a listing confirms it: a 404 to a HEAD
//! does not tell a missing object from a missing bucket. A whole read hands
//! the sink its bytes from a blocking worker through a short queue, so
//! memory does not grow with the object, and a read of a blob that is cut
//! after bytes reached the sink goes on from where the sink is (a ranged GET);
//! what it gave is then checked against the blob's digest, and a read that
//! does not end as the blob is an error of the read, never damage.

use super::{
    S3Store,
    error::{Kind, Op, S3Error},
};
use crate::{
    storage::{ObjectKey, ObjectMeta, OtherLength, SinkFailed},
    utils::hash::{BlobDigest, BlobDigester},
};
use anyhow::{Result, anyhow, bail};
use reqwest::{Response, header};
use s3m_core::s3::{
    RequestOptions,
    actions::{GetObject, HeadObject},
};
use std::{collections::BTreeMap, io, io::Write, ops::Range};
use tokio::sync::{mpsc, oneshot};

/// How much is handed to the sink at a time.
const BATCH: usize = 1 << 20;
/// How many batches wait for the sink at most.
const QUEUED: usize = 2;

impl S3Store {
    /// What is known of the object under `key`, or `None` when a listing
    /// confirms that there is none.
    pub(super) async fn look(&self, key: &ObjectKey) -> Result<Option<ObjectMeta>, S3Error> {
        let name = self.name(key);
        match self.head(key, &name).await {
            Err(err) if err.kind == Kind::NotFound => self.confirm_absent(key, &name).await,
            other => other.map(Some),
        }
    }

    async fn head(&self, key: &ObjectKey, name: &str) -> Result<ObjectMeta, S3Error> {
        let head = HeadObject::new(name, None);
        let headers = self
            .retrying(Op::Head, key, || async {
                Ok(head.request(self.s3()).await?)
            })
            .await?;
        meta(&headers).map_err(|what| self.error(Op::Head, key, Kind::Protocol(what)))
    }

    /// After a 404: `None` when a listing of the exact name does not have it,
    /// what a second look finds when it has. A listing that fails (no bucket
    /// included) is an error.
    async fn confirm_absent(
        &self,
        key: &ObjectKey,
        name: &str,
    ) -> Result<Option<ObjectMeta>, S3Error> {
        let mut listed = false;
        self.list(name, 2, key, |entry| {
            listed |= entry.key == name;
            Ok(())
        })
        .await?;
        if !listed {
            return Ok(None);
        }
        match self.head(key, name).await {
            Err(err) if err.kind == Kind::NotFound => Err(self.error(
                Op::Head,
                key,
                Kind::Protocol("an object that a listing shows and a look does not find"),
            )),
            other => other.map(Some),
        }
    }

    /// The bytes of `range` of the object under `key`, or all of it.
    pub(super) async fn read(&self, key: &ObjectKey, range: Option<Range<u64>>) -> Result<Vec<u8>> {
        let Some(range) = range else {
            return self.read_all(key).await;
        };
        if range.start > range.end {
            bail!("a range of {key} that ends before it starts");
        }
        if range.start == range.end {
            let meta = self
                .look(key)
                .await?
                .ok_or_else(|| self.error(Op::Get, key, Kind::NotFound))?;
            if range.start > meta.size {
                bail!("a range that starts after the end of {key}");
            }
            return Ok(Vec::new());
        }
        let name = self.name(key);
        let want = range.end - range.start;
        Ok(self
            .retrying(Op::Get, key, || async {
                let request = GetObject::new(&name, None).range(range.clone())?;
                let mut response = request.request(self.s3(), &RequestOptions::new()).await?;
                identity(&response)?;
                let answered = content_range(&response)
                    .and_then(|value| {
                        value.strip_prefix(&format!("bytes {}-{}/", range.start, range.end - 1))
                    })
                    .and_then(|total| total.parse::<u64>().ok())
                    .is_some_and(|total| total >= range.end);
                if !answered || response.content_length() != Some(want) {
                    return Err(Kind::Protocol(
                        "a read of a range answered with another range",
                    ));
                }
                collect(&mut response, want).await
            })
            .await?)
    }

    async fn read_all(&self, key: &ObjectKey) -> Result<Vec<u8>> {
        let name = self.name(key);
        Ok(self
            .retrying(Op::Get, key, || async {
                let mut response = GetObject::new(&name, None)
                    .request(self.s3(), &RequestOptions::new())
                    .await?;
                identity(&response)?;
                let len = response
                    .content_length()
                    .ok_or(Kind::Protocol("an answer without its length"))?;
                collect(&mut response, len).await
            })
            .await?)
    }

    /// Read the whole object under `key`, `len` bytes long, into `sink`:
    /// see [`crate::storage::BlobStore::get_whole_into`].
    pub(super) async fn read_whole_into<W: Write + Send + 'static>(
        &self,
        key: &ObjectKey,
        len: u64,
        sink: W,
    ) -> Result<W> {
        let blob = match key {
            ObjectKey::Blob(_, digest) => Some(*digest),
            _ => None,
        };
        let (queue, batches) = mpsc::channel(QUEUED);
        let worker = tokio::task::spawn_blocking(move || drain(batches, sink, blob.is_some()));
        let streamed = self.stream(key, len, blob.is_some(), &queue).await;
        drop(queue);
        let drained = worker
            .await
            .map_err(|err| anyhow!("a read stopped: {err}"))?;
        let (sink, digest) = match (streamed, drained) {
            (_, Err(err)) => return Err(SinkFailed(err).into()),
            (Err(err), Ok(_)) => return Err(err),
            (Ok(resumed), Ok((sink, digest))) => (sink, resumed.then_some(digest).flatten()),
        };
        if let (Some(given), Some(wanted)) = (digest, blob)
            && given != wanted
        {
            return Err(self
                .error(
                    Op::Get,
                    key,
                    Kind::Protocol("a read that was resumed and did not give the blob"),
                )
                .into());
        }
        Ok(sink)
    }

    /// Hand the object to the worker through `queue`, going on from where
    /// it is after a transient failure while nothing was handed over, or
    /// (`resumable`) after bytes were. Gives whether it went on after bytes
    /// were handed over.
    async fn stream(
        &self,
        key: &ObjectKey,
        len: u64,
        resumable: bool,
        queue: &mpsc::Sender<Batch>,
    ) -> Result<bool> {
        let name = self.name(key);
        let mut sent = 0_u64;
        let mut resumed = false;
        let mut tried = 0;
        loop {
            tried += 1;
            if sent > 0 {
                let (ack, accepted) = oneshot::channel();
                if queue.send(Batch::Flush(ack)).await.is_err() || accepted.await.is_err() {
                    return Err(sink_gone());
                }
            }
            match self.get_from(key, &name, len, &mut sent, queue).await {
                Ok(()) => return Ok(resumed),
                Err(Failure::Final(err)) => return Err(err),
                Err(Failure::Transient(kind)) => {
                    if tried >= self.inner.policy.tries || (sent > 0 && !resumable) {
                        return Err(self.error(Op::Get, key, kind).into());
                    }
                    resumed |= sent > 0;
                    tracing::debug!(destination = %self.label(), %kind, sent, "reading on");
                    tokio::time::sleep(self.pause(tried)).await;
                }
            }
        }
    }

    /// One GET of the object from byte `sent` on, handing what it reads to
    /// `queue` and counting it in `sent`.
    async fn get_from(
        &self,
        key: &ObjectKey,
        name: &str,
        len: u64,
        sent: &mut u64,
        queue: &mpsc::Sender<Batch>,
    ) -> Result<(), Failure> {
        let from = *sent;
        let final_error = |kind| Failure::Final(self.error(Op::Get, key, kind).into());
        let request = if from == 0 {
            GetObject::new(name, None)
        } else {
            GetObject::new(name, None)
                .range(from..)
                .map_err(|err| final_error(Kind::of(&err)))?
        };
        let mut response = match request.request(self.s3(), &RequestOptions::new()).await {
            Ok(response) => response,
            Err(err) => return Err(Failure::of(self, key, Kind::of(&err))),
        };
        identity(&response).map_err(final_error)?;
        let rest = len - from;
        if from == 0 {
            if response.content_length() != Some(len) {
                return Err(Failure::Final(OtherLength { wanted: len }.into()));
            }
        } else {
            let wanted = format!("bytes {from}-{}/{len}", len - 1);
            if content_range(&response) != Some(wanted.as_str())
                || response.content_length() != Some(rest)
            {
                return Err(final_error(Kind::Protocol(
                    "a read that went on answered with another range",
                )));
            }
        }
        let mut batch = Vec::new();
        loop {
            match response.chunk().await {
                Ok(Some(chunk)) => {
                    let room = rest - (*sent - from) - batch.len() as u64;
                    if chunk.len() as u64 > room {
                        return Err(Failure::Final(OtherLength { wanted: len }.into()));
                    }
                    batch.extend_from_slice(&chunk);
                    if batch.len() >= BATCH {
                        hand(queue, &mut batch, sent).await?;
                    }
                }
                Ok(None) => break,
                Err(err) => return Err(Failure::of(self, key, Kind::from(err))),
            }
        }
        hand(queue, &mut batch, sent).await?;
        if *sent != len {
            return Err(Failure::Final(OtherLength { wanted: len }.into()));
        }
        Ok(())
    }
}

/// What a sink is given: bytes, or a request to say when it has taken
/// everything before it.
enum Batch {
    Bytes(Vec<u8>),
    Flush(oneshot::Sender<()>),
}

enum Failure {
    /// The read may go on.
    Transient(Kind),
    /// The read is over: this error.
    Final(anyhow::Error),
}

impl Failure {
    fn of(store: &S3Store, key: &ObjectKey, kind: Kind) -> Self {
        if kind.is_transient() {
            Self::Transient(kind)
        } else {
            Self::Final(store.error(Op::Get, key, kind).into())
        }
    }
}

impl From<SinkGone> for Failure {
    fn from(_: SinkGone) -> Self {
        Self::Final(sink_gone())
    }
}

struct SinkGone;

/// The error of a read whose sink stopped taking bytes: the worker's error
/// says why, and replaces this one.
fn sink_gone() -> anyhow::Error {
    anyhow!("the sink stopped taking what was read")
}

/// Hand `batch` to the worker, and count it.
async fn hand(
    queue: &mpsc::Sender<Batch>,
    batch: &mut Vec<u8>,
    sent: &mut u64,
) -> Result<(), SinkGone> {
    if batch.is_empty() {
        return Ok(());
    }
    let bytes = std::mem::take(batch);
    let len = bytes.len() as u64;
    queue
        .send(Batch::Bytes(bytes))
        .await
        .map_err(|_| SinkGone)?;
    *sent += len;
    Ok(())
}

/// The worker: write what comes to `sink`, and take its digest when
/// `digesting`. Stops at the first write that fails.
fn drain<W: Write>(
    mut batches: mpsc::Receiver<Batch>,
    mut sink: W,
    digesting: bool,
) -> io::Result<(W, Option<BlobDigest>)> {
    let mut digester = digesting.then(BlobDigester::default);
    while let Some(batch) = batches.blocking_recv() {
        match batch {
            Batch::Bytes(bytes) => {
                sink.write_all(&bytes)?;
                if let Some(digester) = &mut digester {
                    digester.write_all(&bytes)?;
                }
            }
            Batch::Flush(ack) => {
                let _ = ack.send(());
            }
        }
    }
    Ok((sink, digester.map(|digester| digester.digest())))
}

/// What a HEAD has to say for its answer to count: the length, the `ETag`
/// and the date of the object.
fn meta(headers: &BTreeMap<String, String>) -> Result<ObjectMeta, &'static str> {
    let size = headers
        .get("content-length")
        .and_then(|len| len.parse::<u64>().ok());
    let tagged = headers
        .get("etag")
        .is_some_and(|tag| !tag.trim().is_empty());
    let dated = headers
        .get("last-modified")
        .is_some_and(|date| !date.trim().is_empty());
    match size {
        Some(size) if tagged && dated => Ok(ObjectMeta { size }),
        _ => Err("an answer to a look without the length, the ETag and the date of the object"),
    }
}

/// An answer whose body is the object as it is stored, not encoded.
fn identity(response: &Response) -> Result<(), Kind> {
    match response.headers().get(header::CONTENT_ENCODING) {
        None => Ok(()),
        Some(value) if value.as_bytes().eq_ignore_ascii_case(b"identity") => Ok(()),
        Some(_) => Err(Kind::Protocol("an answer with an encoded body")),
    }
}

fn content_range(response: &Response) -> Option<&str> {
    response
        .headers()
        .get(header::CONTENT_RANGE)
        .and_then(|value| value.to_str().ok())
}

/// The body of `response`, which is `len` bytes long.
async fn collect(response: &mut Response, len: u64) -> Result<Vec<u8>, Kind> {
    let len = usize::try_from(len).map_err(|_| Kind::Protocol("an answer too long to hold"))?;
    let mut bytes = Vec::new();
    bytes
        .try_reserve_exact(len)
        .map_err(|_| Kind::Protocol("an answer too long to hold"))?;
    while let Some(chunk) = response.chunk().await? {
        if chunk.len() > len - bytes.len() {
            return Err(Kind::Protocol("an answer longer than it says"));
        }
        bytes.extend_from_slice(&chunk);
    }
    if bytes.len() != len {
        return Err(Kind::Protocol("an answer shorter than it says"));
    }
    Ok(bytes)
}
