//! Writing at an S3 destination. An object is created only where nothing is
//! (`If-None-Match: *`), so a request that lands late can only ever put the
//! bytes its name stands for there. When the create finds an object at the
//! name, the object is read and compared: the same bytes are this object,
//! other bytes are [`AlreadyThere`], and an object that is gone by then is
//! created again. A blob longer than a part goes up in parts (`multipart`).

use super::{
    S3Store, body,
    error::{Kind, Op, S3Error},
};
use crate::{
    storage::{AlreadyThere, ObjectKey, OtherLength, check_encoding, spool::Spooled},
    utils::hash::BlobDigester,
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
    /// Put `blob` under `key`, in the place of what is there: never a
    /// blob's key, which is only ever created.
    pub(super) async fn replace(&self, key: &ObjectKey, blob: &Spooled) -> Result<()> {
        if matches!(key, ObjectKey::Blob(..)) {
            bail!("{key} is only ever created at an S3 destination, never written over");
        }
        if blob.digest().len > self.inner.policy.part {
            bail!("{key} is longer than a part, and is only ever created at an S3 destination");
        }
        let name = self.name(key);
        let len = blob.digest().len;
        let sha256 = self.sha256(blob).await?;
        self.retrying(Op::Put, key, || async {
            let reader = body::PartReader::new(blob, 0..len);
            let answer = PutObjectReader::new(&name, reader, len, sha256)
                .request(self.s3(), &RequestOptions::new())
                .await?;
            etagged(answer.get("ETag").map(String::as_str))
        })
        .await?;
        Ok(())
    }

    /// The SHA-256 of `blob`, which is one part long at most: the one its
    /// spool took, or read for it.
    async fn sha256(&self, blob: &Spooled) -> Result<[u8; 32]> {
        let len = blob.digest().len;
        if let Some(bytes) = blob.in_memory() {
            return Ok(Sha256::digest(bytes).into());
        }
        match blob.part_digests() {
            Some(parts) if parts.part >= len && parts.sha256.len() == 1 => {
                Ok(parts.sha256.first().copied().unwrap_or_default())
            }
            _ => Ok(body::sha256(blob, 0..len).await?),
        }
    }

    /// Create `blob` under `key` where nothing is, or take what is there when
    /// it is these bytes.
    pub(super) async fn create(&self, key: &ObjectKey, blob: &Spooled) -> Result<()> {
        check_encoding(key, blob)?;
        if blob.digest().len > self.inner.policy.part {
            return self.create_in_parts(key, blob).await;
        }
        let name = self.name(key);
        let len = blob.digest().len;
        let sha256 = self.sha256(blob).await?;
        let mut tried = 0;
        loop {
            tried += 1;
            let reader = body::PartReader::new(blob, 0..len);
            let sent = PutObjectReader::new(&name, reader, len, sha256)
                .if_none_match()
                .request(self.s3(), &RequestOptions::new())
                .await;
            let kind = match sent {
                Ok(answer) => {
                    etagged(answer.get("ETag").map(String::as_str))
                        .map_err(|kind| self.error(Op::Create, key, kind))?;
                    return Ok(());
                }
                Err(err) => Kind::of(&err),
            };
            match kind {
                Kind::Precondition => match self.compare(key, blob).await? {
                    Compared::Same => return Ok(()),
                    Compared::Other => return Err(AlreadyThere { key: key.clone() }.into()),
                    Compared::Gone if tried < self.inner.policy.tries => continue,
                    Compared::Gone => {}
                },
                Kind::Conflict if tried < self.inner.policy.tries => {}
                kind if kind.is_transient() && tried < self.inner.policy.tries => {}
                kind => return Err(self.error(Op::Create, key, kind).into()),
            }
            if tried >= self.inner.policy.tries {
                return Err(self.error(Op::Create, key, kind).into());
            }
            tokio::time::sleep(self.pause(tried)).await;
        }
    }

    /// What is under `key` compared with `blob`, read whole. Only a read that
    /// completed (and, resumed, was checked) tells another object; a read
    /// that fails is that error.
    pub(super) async fn compare(&self, key: &ObjectKey, blob: &Spooled) -> Result<Compared> {
        let wanted = blob.digest();
        match self
            .read_whole_into(key, wanted.len, BlobDigester::default())
            .await
        {
            Ok(digester) if digester.digest() == wanted => Ok(Compared::Same),
            Ok(_) => Ok(Compared::Other),
            Err(err) if err.downcast_ref::<OtherLength>().is_some() => Ok(Compared::Other),
            Err(err)
                if err
                    .downcast_ref::<S3Error>()
                    .is_some_and(|err| err.kind == Kind::NotFound) =>
            {
                match self.look(key).await? {
                    None => Ok(Compared::Gone),
                    Some(_) => Err(self
                        .error(
                            Op::Get,
                            key,
                            Kind::Protocol("an object that a read does not find and a look does"),
                        )
                        .into()),
                }
            }
            Err(err) => Err(err),
        }
    }
}

/// An answer to a write counts when it has an `ETag`.
pub(super) fn etagged(etag: Option<&str>) -> Result<(), Kind> {
    if etag.is_some_and(|etag| !etag.trim().is_empty()) {
        Ok(())
    } else {
        Err(Kind::Protocol("an answer to a write without an ETag"))
    }
}
