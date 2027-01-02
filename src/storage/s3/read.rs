//! Reading at an S3 destination: a look at an object (`look`), a part of it
//! (`read`), and the whole of it into a sink (`read_whole_into`).
//!
//! An absence is an answer only when a listing confirms it: a 404 to a HEAD
//! does not tell a missing object from a missing bucket. A whole read hands
//! the sink its bytes from a blocking worker through a short queue, so
//! memory does not grow with the object, and a read of a blob that is cut
//! after bytes reached the sink goes on from where the sink is (a ranged GET);
//! whole reads with a known length check the key's digest. A mismatch after
//! a resume gives no evidence of damage.

use super::{
    S3Store, Tries,
    error::{Kind, Op, S3Error},
};
use crate::{
    storage::{Absent, ObjectKey, ObjectMeta, OtherDigest, OtherLength, SinkFailed, Undecided},
    utils::hash::{BlobDigest, BlobDigester},
};
use anyhow::{Result, anyhow, bail};
use reqwest::{Response, header};
use s3m_core::s3::{
    RequestOptions,
    actions::{GetObject, HeadAnswer, HeadObject},
};
use std::{collections::BTreeMap, io, io::Write, ops::Range, time::Duration};
use tokio::sync::{mpsc, oneshot};

#[cfg(test)]
tokio::task_local! {
    pub(crate) static RANGE_UNREACHABLE: Box<dyn Fn(&ObjectKey) -> bool + Send + Sync>;
}

/// How much is handed to the sink at a time.
const BATCH: usize = 1 << 20;
/// How many batches wait for the sink at most.
const QUEUED: usize = 2;

struct WholeRead<W> {
    sink: W,
    digest: Option<BlobDigest>,
    tag: Option<String>,
    mismatch: bool,
}

impl S3Store {
    /// What is known of the object under `key`, or `None` when a listing
    /// confirms that there is none.
    pub(super) async fn look(&self, key: &ObjectKey) -> Result<Option<ObjectMeta>, S3Error> {
        Ok(self.look_with_version(key).await?.map(|(meta, _)| meta))
    }

    pub(crate) async fn look_with_version(
        &self,
        key: &ObjectKey,
    ) -> Result<Option<(ObjectMeta, Option<String>)>, S3Error> {
        let name = self.name(key);
        match self.head(key, &name).await {
            Err(err) if err.kind == Kind::NotFound => self.confirm_absent(key, &name).await,
            other => other.map(Some),
        }
    }

    async fn head(
        &self,
        key: &ObjectKey,
        name: &str,
    ) -> Result<(ObjectMeta, Option<String>), S3Error> {
        let head = HeadObject::new(name, None);
        if !self.prunes_r2() {
            let headers = match self
                .retrying(Op::Head, key, || async {
                    Ok(head.request(self.s3()).await?)
                })
                .await
            {
                Ok(headers) => headers,
                Err(mut err) => {
                    if err.kind.refuses_keys() {
                        let at = (self.clock)();
                        if let Ok(Ok(answer)) =
                            tokio::time::timeout(Duration::from_secs(10), head.answer(self.s3()))
                                .await
                        {
                            err.clock_skew = head_clock_skew(at, &answer);
                        }
                    }
                    return Err(err);
                }
            };
            let metadata =
                meta(&headers).map_err(|what| self.error(Op::Head, key, Kind::Protocol(what)))?;
            return Ok((metadata, headers.get("x-amz-version-id").cloned()));
        }
        let headers = self
            .retrying(Op::Head, key, || async {
                let at = (self.clock)();
                // Even a HEAD miss can name a delete marker.
                let answer = head.answer(self.s3()).await?;
                if answer.headers.contains_key("x-amz-delete-marker") {
                    return Err(Kind::VersionedObject);
                }
                if answer.status != 200 {
                    let kind = Kind::of_status(answer.status, None);
                    if let Some(skew) = head_clock_skew(at, &answer) {
                        return Ok(Err((kind, skew)));
                    }
                    return Err(kind);
                }
                Ok(Ok(answer.headers))
            })
            .await?
            .map_err(|(kind, skew)| {
                let mut err = self.error(Op::Head, key, kind);
                err.clock_skew = Some(skew);
                err
            })?;
        meta(&headers)
            .map(|metadata| (metadata, None))
            .map_err(|what| self.error(Op::Head, key, Kind::Protocol(what)))
    }

    /// What a listing gives of the object `name`, `None` when it does not
    /// have it.
    async fn listed_entry(
        &self,
        key: &ObjectKey,
        name: &str,
    ) -> Result<Option<super::list::Listed>, S3Error> {
        let mut found = None;
        self.list(name, 2, key, |entry| {
            if entry.key == name {
                found = Some(entry);
            }
            Ok(())
        })
        .await?;
        Ok(found)
    }

    /// After a 404: `None` when a listing of the exact name does not have it,
    /// what a second look finds when it has. A listing that fails (no bucket
    /// included) is an error.
    async fn confirm_absent(
        &self,
        key: &ObjectKey,
        name: &str,
    ) -> Result<Option<(ObjectMeta, Option<String>)>, S3Error> {
        if !self.listed_exactly(key, name).await? {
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
            return self.read_all(key, None).await;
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
        let read = self
            .retrying(Op::Get, key, || async {
                #[cfg(test)]
                if RANGE_UNREACHABLE.try_with(|unreachable| unreachable(key)) == Ok(true) {
                    return Err(Kind::Unreachable);
                }
                let request = GetObject::new(&name, None).range(range.clone())?;
                let mut response = match request.request(self.s3(), &RequestOptions::new()).await {
                    Ok(response) => response,
                    Err(err) => return self.clock_refusal(key, &err).map(Err),
                };
                self.check_marker(response.headers())?;
                check_range(&response, &range)?;
                collect(&mut response, want).await.map(Ok)
            })
            .await?;
        Ok(read?)
    }

    /// The error of a read refused for this machine's clock, which is not
    /// tried again. Any other failure is its kind.
    fn clock_refusal(&self, key: &ObjectKey, err: &s3m_core::s3::Error) -> Result<S3Error, Kind> {
        let refused = self.error_of(Op::Get, key, err);
        if refused.clock_refused {
            return Ok(refused);
        }
        Err(Kind::of(err))
    }

    pub(super) async fn read_range_into<W: Write + Send + 'static>(
        &self,
        key: &ObjectKey,
        range: Range<u64>,
        sink: W,
    ) -> Result<W> {
        if range.start == range.end {
            self.read(key, Some(range)).await?;
            return Ok(sink);
        }
        let name = self.name(key);
        let request = GetObject::new(&name, None).range(range.clone())?;
        let (queue, batches) = mpsc::channel(QUEUED);
        let guard = self.guard.clone();
        let worker = tokio::task::spawn_blocking(move || {
            let _guard = guard;
            drain(batches, sink, false)
        });
        let mut tries = Tries::default();
        let mut sent = 0;
        let result = loop {
            let attempt = async {
                let mut response = request
                    .request(self.s3(), &RequestOptions::new())
                    .await
                    .map_err(|err| {
                        let kind = Kind::of(&err);
                        if kind.is_transient() {
                            RangeFailure::Request(kind)
                        } else {
                            RangeFailure::Refused(self.error_of(Op::Get, key, &err))
                        }
                    })?;
                self.check_marker(response.headers())?;
                check_range(&response, &range)?;
                self.stream_range(&range, &mut response, &queue, &mut sent)
                    .await
                    .map_err(|err| match err {
                        RangeFailure::Request(kind) if !self.is_admitted() => {
                            RangeFailure::Body(kind)
                        }
                        other => other,
                    })
            }
            .await;
            match attempt {
                Ok(()) => {
                    self.observe(None);
                    break Ok(());
                }
                Err(RangeFailure::Request(kind)) => {
                    if !self
                        .retry_after(Op::Get, kind, &mut tries, sent == 0 && kind.is_transient())
                        .await
                    {
                        break Err(self.error(Op::Get, key, kind).into());
                    }
                }
                Err(RangeFailure::Refused(err)) => {
                    self.observe(Some(err.kind));
                    break Err(err.into());
                }
                Err(RangeFailure::Body(kind)) => break Err(self.error(Op::Get, key, kind).into()),
                Err(RangeFailure::Sink) => break Err(sink_gone()),
            }
        };
        drop(queue);
        let (sink, _) = worker.await?.map_err(SinkFailed)?;
        result?;
        Ok(sink)
    }

    async fn stream_range(
        &self,
        range: &Range<u64>,
        response: &mut Response,
        queue: &mpsc::Sender<Batch>,
        sent: &mut u64,
    ) -> Result<(), RangeFailure> {
        let len = range.end - range.start;
        let mut batch = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(Kind::from)? {
            if chunk.len() as u64 > len - *sent - batch.len() as u64 {
                return Err(Kind::Protocol("an answer longer than the requested range").into());
            }
            batch.extend_from_slice(&chunk);
            if batch.len() >= BATCH {
                hand(queue, &mut batch, sent)
                    .await
                    .map_err(|_| RangeFailure::Sink)?;
            }
        }
        hand(queue, &mut batch, sent)
            .await
            .map_err(|_| RangeFailure::Sink)?;
        if *sent != len {
            return Err(Kind::BodyInterrupted.into());
        }
        Ok(())
    }

    pub(super) async fn read_all(
        &self,
        key: &ObjectKey,
        lengths: Option<&[u64]>,
    ) -> Result<Vec<u8>> {
        let name = self.name(key);
        let read = self
            .retrying(Op::Get, key, || async {
                let mut response = match GetObject::new(&name, None)
                    .request(self.s3(), &RequestOptions::new())
                    .await
                {
                    Ok(response) => response,
                    Err(err) => return self.clock_refusal(key, &err).map(Err),
                };
                self.check_marker(response.headers())?;
                identity(&response)?;
                // A whole read asked for no range: an answer that names one
                // holds a part of the object at most.
                if response.headers().contains_key(header::CONTENT_RANGE) {
                    return Err(Kind::Protocol(
                        "a read of the whole object answered with a range",
                    ));
                }
                if !described(&response) {
                    return Err(Kind::Protocol(
                        "a read of the whole object without the ETag and the date of the object",
                    ));
                }
                let len = response
                    .content_length()
                    .ok_or(Kind::Protocol("an answer without its length"))?;
                if lengths.is_some_and(|allowed| !allowed.contains(&len)) {
                    return Err(Kind::Protocol("an answer with an unexpected length"));
                }
                collect(&mut response, len).await.map(Ok)
            })
            .await?;
        Ok(read?)
    }

    /// Read the whole object under `key`, `len` bytes long, into `sink`:
    /// see [`crate::storage::BlobStore::get_whole_into`]. Besides its
    /// errors, an object that a 404 and a listing say is not there is
    /// [`Absent`], and an uncertain read is [`Undecided`].
    pub(super) async fn read_whole_into<W: Write + Send + 'static>(
        &self,
        key: &ObjectKey,
        len: u64,
        sink: W,
    ) -> Result<W> {
        Ok(self.read_whole_tagged_into(key, len, sink).await?.0)
    }

    /// [`S3Store::read_whole_into`], with the `ETag` of the answer that the
    /// read began with.
    pub(super) async fn read_whole_tagged_into<W: Write + Send + 'static>(
        &self,
        key: &ObjectKey,
        len: u64,
        sink: W,
    ) -> Result<(W, Option<String>)> {
        let read = self.read_checked(key, len, sink, false).await?;
        Ok((read.sink, read.tag))
    }

    /// Read a pack for restore, which checks each encoding against its own
    /// digest. A complete response can supply intact encodings even when its
    /// pack digest differs. A resumed response must match the pack digest.
    pub(super) async fn read_for_encodings<W: Write + Send + 'static>(
        &self,
        key: &ObjectKey,
        len: u64,
        sink: W,
    ) -> Result<W> {
        Ok(self.read_into(key, Some(len), sink, false).await?.sink)
    }

    pub(super) async fn read_complete_into<W: Write + Send + 'static>(
        &self,
        key: &ObjectKey,
        sink: W,
    ) -> Result<(W, Option<String>)> {
        let read = self.read_into(key, None, sink, false).await?;
        Ok((read.sink, read.tag))
    }

    /// Whether the listing has the object `key` at `len` bytes with the
    /// `ETag` `tag` of the answer a read had: another word than the read's
    /// for what is at the name, which a page that stands in for the object
    /// does not give. Only strong tags can establish byte identity.
    pub(super) async fn listed_as(
        &self,
        key: &ObjectKey,
        len: u64,
        tag: Option<&str>,
    ) -> Result<bool, S3Error> {
        let Some(tag) = tag.and_then(strong_tag) else {
            return Ok(false);
        };
        Ok(self
            .listed_entry(key, &self.name(key))
            .await?
            .is_some_and(|entry| entry.size == len && strong_tag(&entry.etag) == Some(tag)))
    }

    /// The digest of the whole object under `key`, `len` bytes long, read
    /// for it: as [`S3Store::read_whole_into`] reads.
    pub(super) async fn read_digest(
        &self,
        key: &ObjectKey,
        len: u64,
    ) -> Result<(BlobDigest, Option<String>)> {
        let read = self.read_checked(key, len, io::sink(), true).await?;
        Ok((
            read.digest
                .ok_or_else(|| anyhow!("a read of {key} without its digest"))?,
            read.tag,
        ))
    }

    async fn read_checked<W: Write + Send + 'static>(
        &self,
        key: &ObjectKey,
        len: u64,
        sink: W,
        digesting: bool,
    ) -> Result<WholeRead<W>> {
        let read = self.read_into(key, Some(len), sink, digesting).await?;
        if read.mismatch {
            if self
                .listed_as(key, len, read.tag.as_deref())
                .await
                .map_err(undecided)?
            {
                return Err(OtherDigest.into());
            }
            return Err(undecided(self.error(
                Op::Get,
                key,
                Kind::Protocol("other bytes that a listing does not bear out"),
            )));
        }
        Ok(read)
    }

    /// Read into `sink`, and take the digest of what was read when
    /// `digesting` or when the key names a digest and the length is known.
    async fn read_into<W: Write + Send + 'static>(
        &self,
        key: &ObjectKey,
        len: Option<u64>,
        sink: W,
        digesting: bool,
    ) -> Result<WholeRead<W>> {
        let encoding = len.and_then(|_| key.encoding_digest());
        let (queue, batches) = mpsc::channel(QUEUED);
        // The worker keeps what the store keeps alive (a share of the lock)
        // for as long as it writes, also when the read is dropped meanwhile.
        let guard = self.guard.clone();
        let worker = tokio::task::spawn_blocking(move || {
            let _guard = guard;
            drain(batches, sink, digesting || encoding.is_some())
        });
        let mut tag = None;
        let streamed = self
            .stream(key, len, encoding.is_some(), &queue, &mut tag)
            .await;
        drop(queue);
        let drained = worker.await.map_err(|err| {
            SinkFailed(io::Error::other(format!(
                "the sink of a read stopped: {err}"
            )))
        })?;
        let (sink, digest, resumed) = match (streamed, drained) {
            (_, Err(err)) => return Err(SinkFailed(err).into()),
            (Err(err), Ok(_)) => return Err(err),
            (Ok(resumed), Ok((sink, digest))) => (sink, digest, resumed),
        };
        let mismatch = encoding.is_some_and(|wanted| digest != Some(wanted));
        if mismatch && resumed {
            return Err(undecided(self.error(
                Op::Get,
                key,
                Kind::Protocol("a resumed read gave other bytes"),
            )));
        }
        Ok(WholeRead {
            sink,
            digest,
            tag,
            mismatch,
        })
    }

    /// Hand the object to the worker through `queue`, going on from where
    /// it is after a transient failure while nothing was handed over, or
    /// (`resumable`) after bytes were. Gives whether it went on after bytes
    /// were handed over.
    async fn stream(
        &self,
        key: &ObjectKey,
        len: Option<u64>,
        resumable: bool,
        queue: &mpsc::Sender<Batch>,
        tag: &mut Option<String>,
    ) -> Result<bool> {
        let name = self.name(key);
        let mut sent = 0_u64;
        let mut resumed = false;
        let mut interrupted = false;
        let mut tries = Tries::default();
        loop {
            if sent > 0 {
                let (ack, accepted) = oneshot::channel();
                if queue.send(Batch::Flush(ack)).await.is_err() || accepted.await.is_err() {
                    return Err(sink_gone());
                }
            }
            match self.get_from(key, &name, len, &mut sent, queue, tag).await {
                Ok(()) => {
                    self.observe(None);
                    return Ok(resumed);
                }
                Err(Failure::Final(err)) => return Err(err),
                Err(Failure::NotFound) => return Err(self.absent(key).await),
                Err(Failure::Transient(kind)) => {
                    interrupted |= kind == Kind::BodyInterrupted;
                    if !self
                        .retry_after(Op::Get, kind, &mut tries, sent == 0 || resumable)
                        .await
                    {
                        let kind = if interrupted && !(self.restoring && kind == Kind::Unreachable)
                        {
                            Kind::BodyInterrupted
                        } else {
                            kind
                        };
                        return Err(undecided(self.error(Op::Get, key, kind)));
                    }
                    resumed |= sent > 0;
                    tracing::debug!(destination = %self.label(), %kind, sent, "reading on");
                }
            }
        }
    }

    /// The error of a read that found nothing: [`Absent`] when a listing
    /// confirms it, [`Undecided`] otherwise.
    async fn absent(&self, key: &ObjectKey) -> anyhow::Error {
        match self.look(key).await {
            Ok(None) => Absent { key: key.clone() }.into(),
            Ok(Some(_)) => undecided(self.error(
                Op::Get,
                key,
                Kind::Protocol("an object that a read does not find and a look does"),
            )),
            Err(err) => undecided(err),
        }
    }

    /// One GET of the object from byte `sent` on, handing what it reads to
    /// `queue` and counting it in `sent`. An object of another length is
    /// [`OtherLength`] only once its body bears it out (see [`bears_out`]):
    /// an answer that is cut says nothing.
    async fn get_from(
        &self,
        key: &ObjectKey,
        name: &str,
        len: Option<u64>,
        sent: &mut u64,
        queue: &mpsc::Sender<Batch>,
        tag: &mut Option<String>,
    ) -> Result<(), Failure> {
        let from = *sent;
        let final_error = |kind| {
            self.observe(Some(kind));
            Failure::Final(undecided(self.error(Op::Get, key, kind)))
        };
        let request = if from == 0 {
            GetObject::new(name, None)
        } else {
            GetObject::new(name, None)
                .range(from..)
                .map_err(|err| final_error(Kind::of(&err)))?
        };
        let mut response = match request.request(self.s3(), &RequestOptions::new()).await {
            Ok(response) => response,
            Err(err) => {
                let kind = Kind::of(&err);
                if kind.is_transient() || kind == Kind::NotFound {
                    if kind == Kind::NotFound {
                        self.observe(Some(kind));
                    }
                    return Err(Failure::of(self, key, kind));
                }
                self.observe(Some(kind));
                return Err(Failure::Final(undecided(self.error_of(Op::Get, key, &err))));
            }
        };
        self.check_marker(response.headers()).map_err(final_error)?;
        identity(&response).map_err(final_error)?;
        // A whole read asked for no range: an answer that names one is not
        // an answer to it, whatever length it gives.
        if from == 0 && response.headers().contains_key(header::CONTENT_RANGE) {
            return Err(final_error(Kind::Protocol(
                "a read of the whole object answered with a range",
            )));
        }
        // A digest key can prove the object's bytes with any tag or none.
        if from == 0 && len.is_some() && key.encoding_digest().is_none() && !described(&response) {
            return Err(final_error(Kind::Protocol(
                "a read of the whole object without the ETag and the date of the object",
            )));
        }
        if from == 0 {
            *tag = answer_tag(&response).map(str::to_string);
        }
        // Another length counts only when the body bears it out (see
        // `bears_out`: a shorter one read to its end, a longer one until a
        // chunk passes the blob's length) and the listing confirms the
        // object's length and strong tag.
        let given = response.content_length();
        let Some(len) = len else {
            return self
                .body(key, &mut response, given, sent, queue, false)
                .await;
        };
        let given =
            given.ok_or_else(|| final_error(Kind::Protocol("an answer without its length")))?;
        if from == 0 && given != len {
            // A body cut on its way is a read error like any other: tried
            // again within the budget, as nothing reached the sink.
            return Err(match bears_out(&mut response, given, len).await {
                Ok(true) => match self.listed_as(key, given, tag.as_deref()).await {
                    Ok(true) => Failure::Final(OtherLength { wanted: len }.into()),
                    Ok(false) => final_error(Kind::Protocol(
                        "an answer of another length that a listing does not bear out",
                    )),
                    Err(err) => Failure::Final(undecided(err)),
                },
                Ok(false) => final_error(Kind::Protocol(
                    "an answer of another length that its body does not bear out",
                )),
                Err(err) => Failure::of(self, key, Kind::from(err)),
            });
        }
        if from > 0 {
            let wanted = format!("bytes {from}-{}/{len}", len - 1);
            if content_range(&response) != Some(wanted.as_str()) || given != len - from {
                return Err(final_error(Kind::Protocol(
                    "a read that went on answered with another range",
                )));
            }
        }
        self.body(key, &mut response, Some(len), sent, queue, true)
            .await
    }

    async fn body(
        &self,
        key: &ObjectKey,
        response: &mut Response,
        len: Option<u64>,
        sent: &mut u64,
        queue: &mpsc::Sender<Batch>,
        retry: bool,
    ) -> Result<(), Failure> {
        let final_error = |kind| {
            self.observe(Some(kind));
            Failure::Final(undecided(self.error(Op::Get, key, kind)))
        };
        let mut batch = Vec::new();
        loop {
            match response.chunk().await {
                Ok(Some(chunk)) => {
                    if len.is_some_and(|len| chunk.len() as u64 > len - *sent - batch.len() as u64)
                    {
                        return Err(final_error(Kind::Protocol("an answer longer than it says")));
                    }
                    batch.extend_from_slice(&chunk);
                    if batch.len() >= BATCH {
                        hand(queue, &mut batch, sent).await?;
                    }
                }
                Ok(None) => break,
                Err(err) if retry || (*sent == 0 && self.is_admitted()) => {
                    return Err(Failure::of(self, key, Kind::from(err)));
                }
                Err(err) => return Err(final_error(Kind::from(err))),
            }
        }
        hand(queue, &mut batch, sent).await?;
        if len.is_some_and(|len| *sent != len) {
            if !retry && *sent == 0 && self.is_admitted() {
                return Err(Failure::Transient(Kind::BodyInterrupted));
            }
            return Err(final_error(Kind::BodyInterrupted));
        }
        Ok(())
    }
}

pub(super) fn head_clock_skew(at: std::time::SystemTime, answer: &HeadAnswer) -> Option<i64> {
    if answer.status != 403 {
        return None;
    }
    clock_offset(at, answer.headers.get("date")?)
}

fn clock_offset(at: std::time::SystemTime, date: &str) -> Option<i64> {
    let server = jiff::fmt::rfc2822::DateTimeParser::new()
        .parse_timestamp(date)
        .ok()?;
    // Compare at the whole-second precision of the signed request and Date.
    let seconds = jiff::Timestamp::try_from(at).ok()?.as_second() - server.as_second();
    let magnitude = seconds.abs();
    (magnitude > 15 * 60).then(|| ((magnitude + 30) / 60) * seconds.signum())
}

fn check_range(response: &Response, range: &Range<u64>) -> Result<(), Kind> {
    identity(response)?;
    let answered = content_range(response)
        .and_then(|value| value.strip_prefix(&format!("bytes {}-{}/", range.start, range.end - 1)))
        .and_then(number)
        .is_some_and(|total| total >= range.end);
    if !answered || response.content_length() != Some(range.end - range.start) {
        return Err(Kind::Protocol(
            "a read of a range answered with another range",
        ));
    }
    Ok(())
}

/// Whether the body of `response`, which says it is `given` bytes long,
/// shows an object of another length than `len`: a shorter one read to its
/// clean end with exactly `given` bytes, a longer one with more than `len`
/// bytes delivered. What is read is let go: the read stops at the chunk that
/// passes `len`, so a little more than `len + 1` bytes may be taken, never
/// more than the blob and one chunk. A transport error is returned as it is.
async fn bears_out(response: &mut Response, given: u64, len: u64) -> reqwest::Result<bool> {
    let mut read = 0_u64;
    while let Some(chunk) = response.chunk().await? {
        read += chunk.len() as u64;
        if read > given {
            return Ok(false);
        }
        if given > len && read > len {
            return Ok(true);
        }
    }
    Ok(given < len && read == given)
}

/// Whether `response` describes a stored object as a look does: one
/// `ETag` that says something, and one `Last-Modified` that is not blank.
fn described(response: &Response) -> bool {
    answer_tag(response).is_some()
        && one_value(response, header::LAST_MODIFIED).is_some_and(|date| !date.trim().is_empty())
}

/// The one value of the field `name` of `response`: a field repeated with
/// the same value is one, with another value none.
fn one_value(response: &Response, name: header::HeaderName) -> Option<&str> {
    let mut all = response.headers().get_all(name).iter();
    let first = all.next()?.to_str().ok()?;
    all.all(|other| other.to_str().ok() == Some(first))
        .then_some(first)
}

/// Amazon S3 gives quoted `ETags`. `RustFS` can give bare `ETags`.
/// Compare those forms alike and reject weak tags, which need not identify bytes.
pub(in crate::storage) fn strong_tag(tag: &str) -> Option<&str> {
    let tag = tag.trim();
    if tag.starts_with("W/") || !super::is_etag(tag) {
        return None;
    }
    Some(
        tag.strip_prefix('"')
            .and_then(|rest| rest.strip_suffix('"'))
            .unwrap_or(tag),
    )
}

/// The `ETag` of `response`, when it has one that says something.
pub(super) fn answer_tag(response: &Response) -> Option<&str> {
    one_value(response, header::ETAG).filter(|tag| super::is_etag(tag))
}

/// `err`, as the error of a read that says nothing about the object.
pub(super) fn undecided(err: impl Into<anyhow::Error>) -> anyhow::Error {
    Undecided(err.into()).into()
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
    /// Nothing at the name: to be confirmed.
    NotFound,
    /// The read is over: this error.
    Final(anyhow::Error),
}

enum RangeFailure {
    Request(Kind),
    /// Answered, and not to be asked again.
    Refused(S3Error),
    Body(Kind),
    Sink,
}

impl From<Kind> for RangeFailure {
    fn from(kind: Kind) -> Self {
        Self::Request(kind)
    }
}

impl Failure {
    fn of(store: &S3Store, key: &ObjectKey, kind: Kind) -> Self {
        match kind {
            Kind::NotFound => Self::NotFound,
            kind if kind.is_transient() => Self::Transient(kind),
            kind => Self::Final(undecided(store.error(Op::Get, key, kind))),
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
pub(super) fn meta(headers: &BTreeMap<String, String>) -> Result<ObjectMeta, &'static str> {
    // A look asks for the whole object: a range, or an encoded body, gives
    // the length of something else than the object as it is stored.
    if headers.contains_key("content-range") {
        return Err("a look at the whole object answered with a range");
    }
    let plain = headers.get("content-encoding").is_none_or(|codings| {
        codings
            .split(',')
            .all(|coding| coding.trim().eq_ignore_ascii_case("identity"))
    });
    if !plain {
        return Err("a look answered with an encoded body");
    }
    let size = headers.get("content-length").and_then(|len| number(len));
    let tagged = headers.get("etag").is_some_and(|tag| super::is_etag(tag));
    let dated = headers
        .get("last-modified")
        .is_some_and(|date| !date.trim().is_empty());
    match size {
        Some(size) if tagged && dated => Ok(ObjectMeta { size }),
        _ => Err("an answer to a look without the length, the ETag and the date of the object"),
    }
}

/// An answer whose body is the object as it is stored, not encoded: every
/// coding it names, in every `Content-Encoding`, is `identity`.
pub(super) fn identity(response: &Response) -> Result<(), Kind> {
    let plain = response
        .headers()
        .get_all(header::CONTENT_ENCODING)
        .iter()
        .all(|value| {
            value.to_str().is_ok_and(|codings| {
                codings
                    .split(',')
                    .all(|coding| coding.trim().eq_ignore_ascii_case("identity"))
            })
        });
    if plain {
        Ok(())
    } else {
        Err(Kind::Protocol("an answer with an encoded body"))
    }
}

/// The one `Content-Range` of an answer: none when there is none, or more
/// than one.
fn content_range(response: &Response) -> Option<&str> {
    let mut all = response.headers().get_all(header::CONTENT_RANGE).iter();
    match (all.next(), all.next()) {
        (Some(one), None) => one.to_str().ok(),
        _ => None,
    }
}

/// A decimal number, digits alone (no sign).
fn number(text: &str) -> Option<u64> {
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    text.parse().ok()
}

/// The body of `response`, which is `len` bytes long.
pub(super) async fn collect(response: &mut Response, len: u64) -> Result<Vec<u8>, Kind> {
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
