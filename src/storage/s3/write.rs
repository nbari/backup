//! Writing at an S3 destination. An object is created only where nothing is
//! (`If-None-Match: *`), so a request that lands late can only ever put the
//! bytes its name stands for there. When the create finds an object at the
//! name, the object is read and compared: the same bytes are this object,
//! other bytes are [`AlreadyThere`], and an object that is gone by then is
//! created again. Parts require proof of the completion condition.

use super::{
    Multipart, S3Store, Tries, body,
    error::{Kind, Op},
};
use crate::storage::{
    Absent, AlreadyThere, ObjectKey, OtherDigest, OtherLength, check_encoding, spool::Spooled,
};
use anyhow::{Result, bail};
use s3m_core::s3::{RequestOptions, actions::PutObjectReader};
use sha2::{Digest, Sha256};

/// What is at a name, compared with what was to be put there.
pub(super) enum Compared {
    /// These very bytes.
    Same,
    /// Another object.
    Other,
    /// Nothing, as a listing confirms.
    Gone,
}

impl S3Store {
    /// Put bytes under a replaceable key. Digest keys are create-only.
    pub(super) async fn replace(&self, key: &ObjectKey, blob: &Spooled) -> Result<()> {
        replaceable(key)?;
        if blob.digest().len > self.inner.policy.part {
            bail!("{key} is longer than a part, and is only ever created at an S3 destination");
        }
        let name = self.name(key);
        let len = blob.digest().len;
        let sha256 = self.sha256(blob).await?;
        let lock = self
            .object_lock()
            .map_err(|kind| self.error(Op::Put, key, kind))?;
        self.retrying(Op::Put, key, || async {
            let reader = body::PartReader::new(blob, 0..len);
            let answer = self
                .archival_put(
                    PutObjectReader::new(&name, reader, len, sha256),
                    lock.clone(),
                )
                .request(self.s3(), &RequestOptions::new())
                .await?;
            etagged(answer.get("ETag").map(String::as_str))
        })
        .await?;
        Ok(())
    }

    /// The SHA-256 of the entire `blob`: the one its spool took, or taken now.
    async fn sha256(&self, blob: &Spooled) -> Result<[u8; 32]> {
        let len = blob.digest().len;
        if let Some(parts) = blob.part_digests()
            && parts.part >= len
            && let [sha256] = parts.sha256.as_slice()
        {
            return Ok(*sha256);
        }
        match blob.in_memory() {
            Some(bytes) => Ok(Sha256::digest(bytes).into()),
            None => Ok(body::sha256(blob, 0..len).await?),
        }
    }

    /// Create `blob` under `key` where nothing is, or take what is there when
    /// it is these bytes.
    pub(super) async fn create(&self, key: &ObjectKey, blob: &Spooled) -> Result<()> {
        check_encoding(key, blob)?;
        if blob.digest().len > self.inner.policy.part && self.multipart_proved() {
            return self.create_in_parts(key, blob).await;
        }
        self.create_in_one_put(key, blob).await
    }

    pub(super) fn multipart_proved(&self) -> bool {
        matches!(
            *self
                .inner
                .multipart
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
            Multipart::Proved
        )
    }

    pub(super) async fn create_in_one_put(&self, key: &ObjectKey, blob: &Spooled) -> Result<()> {
        let len = blob.digest().len;
        let limit = self.inner.policy.single_put;
        if len > limit {
            bail!("an object of {len} bytes exceeds the single S3 PUT limit of {limit} bytes");
        }
        let name = self.name(key);
        let sha256 = self.sha256(blob).await?;
        let lock = self
            .object_lock()
            .map_err(|kind| self.error(Op::Create, key, kind))?;
        let mut tries = Tries::default();
        let mut gone = false;
        loop {
            let reader = body::PartReader::new(blob, 0..len);
            let sent = self
                .archival_put(
                    PutObjectReader::new(&name, reader, len, sha256),
                    lock.clone(),
                )
                .if_none_match()
                .request(self.s3(), &RequestOptions::new())
                .await;
            let kind = match sent {
                Ok(answer) => {
                    self.observe(None);
                    etagged(answer.get("ETag").map(String::as_str))
                        .map_err(|kind| self.error(Op::Create, key, kind))?;
                    return Ok(());
                }
                Err(err) => self.create_error(&err),
            };
            match kind {
                // What a create found at the name and is gone since is
                // created once more, and no more: an object that comes and
                // goes is not this one.
                Kind::Precondition | Kind::BucketLock => {
                    self.observe(Some(kind));
                    match self.compare(key, blob).await? {
                        Compared::Same => return Ok(()),
                        Compared::Other => return Err(AlreadyThere { key: key.clone() }.into()),
                        Compared::Gone if !gone && self.retry_ordinary(&mut tries).await => {
                            gone = true;
                            continue;
                        }
                        Compared::Gone => {}
                    }
                }
                _ if self
                    .retry_after(
                        Op::Create,
                        kind,
                        &mut tries,
                        kind.is_transient() || kind == Kind::Conflict,
                    )
                    .await =>
                {
                    continue;
                }
                _ => {}
            }
            return Err(self.error(Op::Create, key, kind).into());
        }
    }

    // R2 checks its lock before If-None-Match on both PUT and completion.
    // Neither refusal proves that the bytes at this name are ours.
    pub(super) fn create_error(&self, err: &s3m_core::s3::Error) -> Kind {
        if self.policy_error(err) {
            Kind::BucketLock
        } else {
            Kind::of(err)
        }
    }

    /// What is under `key` compared with `blob`. Matching bytes prove the
    /// object. A mismatch requires a listing with the length and strong
    /// tag of the read, and a 404 requires a listing to confirm absence.
    pub(super) async fn compare(&self, key: &ObjectKey, blob: &Spooled) -> Result<Compared> {
        let wanted = blob.digest();
        match self.read_digest(key, wanted.len).await {
            Ok((digest, _)) if digest == wanted => Ok(Compared::Same),
            Ok((_, tag)) => match self.listed_as(key, wanted.len, tag.as_deref()).await {
                Ok(true) => Ok(Compared::Other),
                Ok(false) => Err(super::read::undecided(self.error(
                    Op::Get,
                    key,
                    Kind::Protocol("other bytes that a listing does not bear out"),
                ))),
                Err(err) => Err(super::read::undecided(err)),
            },
            Err(err) if err.is::<OtherLength>() || err.is::<OtherDigest>() => Ok(Compared::Other),
            Err(err) if err.downcast_ref::<Absent>().is_some() => Ok(Compared::Gone),
            Err(err) => Err(err),
        }
    }
}

/// Whether `key` may be written over.
pub(super) fn replaceable(key: &ObjectKey) -> Result<()> {
    if key.encoding_digest().is_some() {
        bail!("{key} is only ever created at an S3 destination, never written over");
    }
    Ok(())
}

/// An answer to a write counts when it has an `ETag`.
pub(super) fn etagged(etag: Option<&str>) -> Result<(), Kind> {
    if etag.is_some_and(super::is_etag) {
        Ok(())
    } else {
        Err(Kind::Protocol("an answer to a write without an ETag"))
    }
}
