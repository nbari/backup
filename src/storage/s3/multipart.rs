//! A digest-named blob can go up in parts after the conditional completion
//! has been proved. The completion is still conditional (`If-None-Match: *`).
//!
//! Parts are sent a few at a time, each from its range of the spool, and a
//! part that fails is sent again with the same number and bytes. The
//! completion is a state machine: a lost answer completes again; an upload
//! that is gone (`NoSuchUpload`) or refused (412 or an R2 lock) calls for
//! comparing the object at the name. If it is gone, start a fresh upload
//! (twice at most, within the completion's one budget). A conditional
//! conflict starts a fresh one too. An upload that is given up is aborted,
//! best effort; what is left is swept at the next admission.

use super::{
    PARTS_PER_UPLOAD, S3Store, Tries, body,
    error::{Kind, Op},
    write::Compared,
};
use crate::storage::{AlreadyThere, ObjectKey, spool::Spooled};
use anyhow::{Result, bail};
use futures::{StreamExt, stream::FuturesUnordered};
use s3m_core::s3::{
    RequestOptions,
    actions::{AbortMultipartUpload, CompleteMultipartUpload, Part, UploadPartReader},
};
use std::collections::BTreeMap;

/// The longest object backup sends to any provider: R2's limit.
const MAX_OBJECT: u64 = (5 << 40) - (5 << 30);
/// The longest part backup sends: R2's limit for a request.
pub(super) const MAX_PART: u64 = (5 << 30) - (5 << 20);
/// How many fresh uploads a create may start after its first.
const FRESH: u32 = 2;

/// What a completion came to.
enum Completed {
    /// The object is the blob.
    Done,
    /// The upload is spent: a fresh one is needed.
    Again,
    /// The condition is no longer proved: send a single conditional PUT.
    SinglePut,
}

impl S3Store {
    pub(super) async fn create_in_parts(&self, key: &ObjectKey, blob: &Spooled) -> Result<()> {
        if key.encoding_digest() != Some(blob.digest()) {
            bail!("{key} is not named by the digest of the bytes to upload in parts");
        }
        let name = self.name(key);
        let len = blob.digest().len;
        let size = part_size(len, self.inner.policy.part, self.inner.policy.max_parts)?;
        let mut fresh = 0;
        let mut completing = Tries::default();
        loop {
            if !self.multipart_proved() {
                return self.create_in_one_put(key, blob).await;
            }
            let upload = self.start(key, &name, true).await?;
            let parts = match self.send_parts(key, &name, &upload, blob, size).await {
                Ok(parts) => parts,
                Err(err) => {
                    self.abort(&name, &upload).await;
                    return Err(err);
                }
            };
            match self
                .complete(key, &name, &upload, parts, blob, &mut completing)
                .await?
            {
                Completed::Done => return Ok(()),
                Completed::SinglePut => return self.create_in_one_put(key, blob).await,
                Completed::Again if fresh < FRESH && self.retry_ordinary(&mut completing).await => {
                    fresh += 1;
                }
                Completed::Again => {
                    return Err(self
                        .error(
                            Op::Complete,
                            key,
                            Kind::Protocol("an upload that had to be started again too many times"),
                        )
                        .into());
                }
            }
        }
    }

    pub(super) async fn start(
        &self,
        key: &(dyn std::fmt::Display + Sync),
        name: &str,
        locked: bool,
    ) -> Result<String> {
        let request = if locked {
            self.archival_initiation(name)
                .map_err(|kind| self.error(Op::Upload, key, kind))?
        } else {
            self.initiation(name)
        };
        let started = self
            .start_retrying(key, || request.request(self.s3()))
            .await?;
        if started.upload_id.trim().is_empty() {
            bail!(self.error(
                Op::Upload,
                key,
                Kind::Protocol("an upload started without an id")
            ));
        }
        if started.bucket != self.inner.bucket || started.key != name {
            // An upload of something else is not this one's to abort.
            bail!(self.error(
                Op::Upload,
                key,
                Kind::Protocol("an upload started for another object")
            ));
        }
        Ok(started.upload_id)
    }

    pub(super) async fn start_retrying<T, F, Fut>(
        &self,
        key: &(dyn std::fmt::Display + Sync),
        mut send: F,
    ) -> Result<T>
    where
        F: FnMut() -> Fut,
        Fut: Future<Output = Result<T, s3m_core::s3::Error>>,
    {
        let mut tries = Tries::default();
        let mut attempted = 0_u32;
        let mut unsent_only = true;
        loop {
            attempted = attempted.saturating_add(1);
            let err = match send().await {
                Ok(answer) => {
                    self.observe(None);
                    return Ok(answer);
                }
                Err(err) => err,
            };
            let kind = Kind::of(&err);
            // A lost answer may have created an upload. Only a streak of
            // provably unsent requests can go past the original send budget.
            unsent_only &= kind == Kind::Unreachable;
            let retry = if unsent_only {
                self.retry_after(Op::Upload, kind, &mut tries, true).await
            } else {
                self.observe(Some(kind));
                kind.is_transient()
                    && attempted < self.inner.policy.tries
                    && self.retry_ordinary(&mut tries).await
            };
            if !retry {
                return Err(self.error_of(Op::Upload, key, &err).into());
            }
        }
    }

    /// Send the parts of `blob`, a few at a time. When one fails no other
    /// is started, and the ones under way are let finish, so that nothing
    /// of the upload is on its way when it is aborted.
    pub(super) async fn send_parts(
        &self,
        key: &(dyn std::fmt::Display + Sync),
        name: &str,
        upload: &str,
        blob: &Spooled,
        size: u64,
    ) -> Result<BTreeMap<u16, Part>> {
        let len = blob.digest().len;
        let count = len.div_ceil(size).max(1);
        let digests = blob
            .part_digests()
            .filter(|parts| parts.part == size && parts.sha256.len() as u64 == count)
            .map(|parts| parts.sha256.as_slice());
        let one = |index: u64| {
            let sha256 = digests.and_then(|all| all.get(usize::try_from(index).ok()?).copied());
            let range = index * size..((index + 1) * size).min(len);
            async move {
                let number = u16::try_from(index + 1)?;
                let part = self
                    .send_part(key, name, upload, blob, number, range, sha256)
                    .await?;
                Ok::<_, anyhow::Error>((number, part))
            }
        };
        let mut under_way = FuturesUnordered::new();
        let mut next = 0;
        let mut parts = BTreeMap::new();
        let mut failed = None;
        loop {
            while failed.is_none() && next < count && under_way.len() < PARTS_PER_UPLOAD {
                under_way.push(one(next));
                next += 1;
            }
            match under_way.next().await {
                None => break,
                Some(Ok((number, part))) => {
                    parts.insert(number, part);
                }
                Some(Err(err)) => {
                    failed.get_or_insert(err);
                }
            }
        }
        match failed {
            Some(err) => Err(err),
            None => Ok(parts),
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn send_part(
        &self,
        key: &(dyn std::fmt::Display + Sync),
        name: &str,
        upload: &str,
        blob: &Spooled,
        number: u16,
        range: std::ops::Range<u64>,
        sha256: Option<[u8; 32]>,
    ) -> Result<Part> {
        let _permit = self.inner.parts.acquire().await?;
        let sha256 = match sha256 {
            Some(sha256) => sha256,
            None => body::sha256(blob, range.clone()).await?,
        };
        let len = range.end - range.start;
        let etag = self
            .retrying(Op::Upload, key, || async {
                let reader = body::PartReader::new(blob, range.clone());
                Ok(self
                    .checksummed_part(UploadPartReader::new(
                        name, upload, number, reader, len, sha256,
                    ))
                    .request(self.s3(), &RequestOptions::new())
                    .await?)
            })
            .await?;
        Ok(Part {
            etag,
            number,
            checksum: self.part_checksum(&sha256),
        })
    }

    /// Complete `upload`, using `completing`, the budget that
    /// every completion of the create shares.
    async fn complete(
        &self,
        key: &ObjectKey,
        name: &str,
        upload: &str,
        parts: BTreeMap<u16, Part>,
        blob: &Spooled,
        completing: &mut Tries,
    ) -> Result<Completed> {
        loop {
            if !self.multipart_proved() {
                self.abort(name, upload).await;
                return Ok(Completed::SinglePut);
            }
            let request =
                CompleteMultipartUpload::new(name, upload, parts.clone(), None).if_none_match();
            let kind = match request.request(self.s3()).await {
                Ok(result)
                    if result.bucket == self.inner.bucket
                        && result.key == name
                        && super::is_etag(&result.e_tag) =>
                {
                    self.observe(None);
                    return Ok(Completed::Done);
                }
                // Not the answer of this upload: the intent stays on record.
                Ok(_) => {
                    self.observe(None);
                    return Err(self
                        .error(
                            Op::Complete,
                            key,
                            Kind::Protocol("a completion that answers another upload"),
                        )
                        .into());
                }
                Err(err) => self.create_error(&err),
            };
            match kind {
                Kind::NoSuchUpload => {
                    self.observe(Some(kind));
                    return self.compared(key, blob).await;
                }
                Kind::Precondition | Kind::BucketLock => {
                    self.observe(Some(kind));
                    let compared = self.compared(key, blob).await;
                    self.abort(name, upload).await;
                    return compared;
                }
                Kind::Conflict => {
                    self.observe(Some(kind));
                    self.abort(name, upload).await;
                    return Ok(Completed::Again);
                }
                // An answer that cannot be told may be a completion that was
                // done: complete again, within the budget, and never abort.
                _ => {
                    let uncertain = kind.is_transient() || ambiguous(kind);
                    if self
                        .retry_after(Op::Complete, kind, completing, uncertain)
                        .await
                    {
                        continue;
                    }
                    if !uncertain {
                        self.abort(name, upload).await;
                    }
                }
            }
            return Err(self.error(Op::Complete, key, kind).into());
        }
    }

    /// What the object at the name is, after a completion that found one.
    async fn compared(&self, key: &ObjectKey, blob: &Spooled) -> Result<Completed> {
        match self.compare(key, blob).await? {
            Compared::Same => Ok(Completed::Done),
            Compared::Other => Err(AlreadyThere { key: key.clone() }.into()),
            Compared::Gone => Ok(Completed::Again),
        }
    }

    /// Abort `upload`, best effort: what is left is swept at the next
    /// admission.
    pub(super) async fn abort(&self, name: &str, upload: &str) {
        let request = AbortMultipartUpload::new(name, upload);
        match request.request_if_open(self.s3()).await {
            Ok(()) => {
                self.observe(None);
            }
            Err(err) => {
                let kind = Kind::of(&err);
                self.observe(Some(kind));
                tracing::debug!(destination = %self.label(), %kind, "an upload was not aborted");
            }
        }
    }
}

/// Whether a failed completion may have been done: an answer that cannot be
/// read, or an error in a 200 whose code is not one that is told.
const fn ambiguous(kind: Kind) -> bool {
    matches!(kind, Kind::Protocol(_) | Kind::Status(200, _))
}

/// The length of the parts of a blob of `len` bytes: `part`, unless that
/// makes more than `max_parts`, and then the length that makes that many,
/// rounded up to a MiB. A blob or a part longer than backup sends is refused
/// before anything is sent.
fn part_size(len: u64, part: u64, max_parts: u64) -> Result<u64> {
    if len > MAX_OBJECT {
        bail!(
            "a blob of {len} bytes is longer than backup sends to an S3 destination \
             ({MAX_OBJECT} bytes, the lowest limit of the providers)"
        );
    }
    let size = if len.div_ceil(part) <= max_parts {
        part
    } else {
        len.div_ceil(max_parts).next_multiple_of(1 << 20)
    };
    if size > MAX_PART {
        bail!("a blob of {len} bytes needs parts longer than backup sends ({MAX_PART} bytes)");
    }
    Ok(size)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parts_are_of_a_part_or_longer_when_there_would_be_too_many() -> Result<()> {
        let part = 128 << 20;
        assert_eq!(part_size(1, part, 10_000)?, part);
        assert_eq!(part_size(part * 10_000, part, 10_000)?, part);
        let longer = part_size(part * 10_000 + 1, part, 10_000)?;
        assert!(longer > part && longer % (1 << 20) == 0);
        assert!((part * 10_000 + 1).div_ceil(longer) <= 10_000);
        assert!(part_size(MAX_OBJECT + 1, part, 10_000).is_err());
        assert!(part_size(MAX_OBJECT, part, 10_000).is_ok());
        assert_eq!(part_size(10 << 20, 1 << 20, 4)?, 3 << 20);
        Ok(())
    }
}
