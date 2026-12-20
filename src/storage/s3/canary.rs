//! Versioned preflight only. The only key this proof can construct is the
//! canary of the journaled bytes. No retry below the journal for a create.

use super::{
    S3Store, body,
    error::{Kind, Op},
    lock::{Found, agreed},
    probe::create_may_arrive,
    protection::{Lock, RetentionMode},
    versioning::{DeleteMode, delete_mode},
    write::etagged,
};
use crate::storage::{ObjectKey, retention::Retention, spool::Spooled};
use anyhow::{Context, Result, ensure};
use s3m_core::s3::{
    Error, RequestOptions,
    actions::{
        AbortMultipartUpload, CompleteMultipartUpload, CreateMultipartUpload, DeleteObject, Part,
        PutObjectReader,
    },
    checksum::{Checksum, ChecksumAlgorithm},
    object_lock::{ObjectLock, ObjectLockMode},
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

mod evidence;

// The journal format denotes enabled versioning only. MFA enabled, R2
// and key-only stores cannot produce this binding.
#[derive(Clone, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Binding {
    pub place: String,
    root: String,
    signer: [u8; 32],
    mfa_disabled: bool,
    lock: Lock,
    setting: Option<(RetentionMode, u32)>,
}

pub(crate) struct Sample {
    pub store: S3Store,
    pub binding: Binding,
    key: ObjectKey,
    blob: Spooled,
}

pub(crate) struct Parts(std::collections::BTreeMap<u16, Part>);

pub(crate) enum Answer<T> {
    Accepted(T),
    Refused,
    Failed(anyhow::Error),
    Uncertain,
}

impl S3Store {
    pub(crate) async fn versioned_sample(
        &self,
        setting: Option<Retention>,
        bytes: &[u8; 16],
    ) -> Result<Option<Sample>> {
        let Some(binding) = self.versioned_binding(setting).await? else {
            return Ok(None);
        };
        let mut store = self.clone();
        store.checksummed = binding.lock != Lock::Off;
        let blob = Spooled::of(bytes.to_vec());
        Ok(Some(Sample {
            store,
            binding,
            key: ObjectKey::PruneCanary(blob.digest()),
            blob,
        }))
    }

    pub(crate) async fn versioned_binding(
        &self,
        setting: Option<Retention>,
    ) -> Result<Option<Binding>> {
        if self.prunes_r2() {
            return Ok(None);
        }
        let lock = self.prune_lock().await?;
        agreed(Found::Lock(lock), setting)?;
        let config = self.versioning().await?;
        let mfa_disabled = config.mfa_delete.is_some();
        if delete_mode(config, lock != Lock::Off)
            .map_err(|kind| self.error(Op::Get, "versioning", kind))?
            == DeleteMode::KeyOnly
        {
            return Ok(None);
        }
        Ok(Some(Binding {
            place: self
                .s3()
                .endpoint()
                .map_err(|_| anyhow::anyhow!("invalid endpoint"))?
                .to_string(),
            root: self.root().as_str().to_owned(),
            signer: self.prune_signer.context("not a prune client")?,
            mfa_disabled,
            lock,
            setting: setting.map(|s| (s.mode(), s.days())),
        }))
    }
}

impl Sample {
    pub fn for_bytes(mut self, bytes: &[u8; 16]) -> Self {
        self.blob = Spooled::of(bytes.to_vec());
        self.key = ObjectKey::PruneCanary(self.blob.digest());
        self
    }

    pub fn name(&self) -> String {
        self.store.name(&self.key)
    }

    pub const fn short_lock(&self) -> bool {
        matches!(self.binding.lock, Lock::On(Some(_)))
    }

    fn lock(&self, date: Option<i64>) -> Result<Option<ObjectLock>> {
        ensure!(
            date.is_some() == self.short_lock(),
            "missing or unexpected canary lock"
        );
        date.map(|seconds| {
            let until = jiff::Timestamp::from_second(seconds)?
                .strftime("%Y-%m-%dT%H:%M:%SZ")
                .to_string();
            Ok(ObjectLock {
                retention: Some((ObjectLockMode::Compliance, until)),
                legal_hold: None,
            })
        })
        .transpose()
    }

    fn failed<T>(&self, op: Op, err: &Error) -> Answer<T> {
        let kind = Kind::of_denial(err);
        if err.status() == Some(412) && err.code() == Some("PreconditionFailed") {
            return Answer::Refused;
        }
        if err.status() != Some(409) && create_may_arrive(err) {
            return Answer::Uncertain;
        }
        let failure = anyhow::Error::new(self.store.error(op, &self.key, kind));
        let denied_lock = kind == Kind::AccessDenied
            && self.short_lock()
            && matches!(op, Op::Create | Op::Upload);
        Answer::Failed(if denied_lock {
            failure.context("Allow 60-second COMPLIANCE retention for the prune .canary name only")
        } else {
            failure
        })
    }

    pub async fn put(&self, date: Option<i64>) -> Result<Answer<String>> {
        let name = self.name();
        let len = self.blob.digest().len;
        let sha = Sha256::digest(self.blob.in_memory().context("missing canary bytes")?).into();
        let reader = body::PartReader::new(&self.blob, 0..len);
        let put = self
            .store
            .archival_put(
                PutObjectReader::new(&name, reader, len, sha),
                self.lock(date)?,
            )
            .if_none_match();
        Ok(
            match put.request(self.store.s3(), &RequestOptions::new()).await {
                Ok(mut reply) => {
                    let id = reply
                        .remove("Version ID")
                        .context("missing canary version ID")?;
                    ensure!(valid_id(&id), "invalid canary version ID");
                    etagged(reply.get("ETag").map(String::as_str))
                        .map_err(|kind| self.store.error(Op::Create, &self.key, kind))?;
                    Answer::Accepted(id)
                }
                Err(err) => self.failed(Op::Create, &err),
            },
        )
    }

    pub async fn initiate(&self, date: Option<i64>) -> Result<Answer<String>> {
        let name = self.name();
        let algo = self
            .store
            .checksummed
            .then(|| Checksum::new(ChecksumAlgorithm::Sha256));
        let start = CreateMultipartUpload::new(&name, None, None, algo, self.lock(date)?);
        Ok(match start.request(self.store.s3()).await {
            Ok(reply) => {
                ensure!(
                    reply.bucket == self.store.inner.bucket
                        && reply.key == name
                        && !reply.upload_id.trim().is_empty(),
                    "invalid canary initiation"
                );
                Answer::Accepted(reply.upload_id)
            }
            Err(err) => self.failed(Op::Upload, &err),
        })
    }

    pub async fn parts(&self, upload: &str) -> Result<Parts> {
        self.store
            .send_parts(
                &self.key,
                &self.name(),
                upload,
                &self.blob,
                self.blob.digest().len,
            )
            .await
            .map(Parts)
    }

    pub async fn complete(&self, upload: &str, parts: Parts) -> Answer<()> {
        let name = self.name();
        let completion = CompleteMultipartUpload::new(&name, upload, parts.0, None).if_none_match();
        match completion.request(self.store.s3()).await {
            Ok(_) => Answer::Accepted(()),
            Err(err) => self.failed(Op::Complete, &err),
        }
    }

    pub async fn cleanup(&self, upload: Option<&str>) -> Result<()> {
        if let Some(id) = upload {
            AbortMultipartUpload::new(&self.name(), id)
                .request_if_open(self.store.s3())
                .await
                .map_err(|e| self.store.error(Op::Abort, &self.key, Kind::of(&e)))?;
        }
        self.store.settle_canary_uploads(&self.key).await
    }

    pub async fn delete(&self, id: &str) -> Result<()> {
        ensure!(valid_id(id), "invalid bound version ID");
        let answer = DeleteObject::new(&self.name())
            .version_id(Some(id.to_owned()))
            .request(self.store.s3())
            .await
            .map_err(|e| self.store.error(Op::Delete, &self.key, Kind::of(&e)))?;
        ensure!(
            answer.version_id.as_deref() == Some(id) && !answer.delete_marker,
            "unconfirmed versioned canary delete"
        );
        Ok(())
    }
}

pub(super) fn valid_id(id: &str) -> bool {
    !id.is_empty() && id != "null" && id.bytes().all(|c| c.is_ascii_graphic())
}
