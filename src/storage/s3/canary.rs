//! Versioned preflight only. The only key this proof can construct is the
//! canary of the journaled bytes. No retry below the journal for a create.

use super::{
    S3Store, body,
    error::{Kind, Op},
    lock::{Found, agreed},
    probe::{Completion, create_may_arrive},
    protection::{Lock, RetentionMode},
    versioning::{DeleteMode, delete_mode},
    write::etagged,
};
use crate::storage::{ObjectKey, retention::Retention, spool::Spooled};
use anyhow::{Context, Result, ensure};
use s3m_core::s3::{
    Error, RequestOptions,
    actions::{
        AbortMultipartUpload, CompleteMultipartUpload, CreateMultipartUpload, Part, PutObjectReader,
    },
    checksum::{Checksum, ChecksumAlgorithm},
    object_lock::{ObjectLock, ObjectLockMode},
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

mod evidence;

impl Binding {
    pub(crate) const fn locked(&self) -> bool {
        matches!(self.lock, Lock::On(_))
    }
}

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
    pub(crate) fn apply_prune_settings(
        &mut self,
        binding: &Binding,
        setting: Option<Retention>,
        clock: &crate::storage::retention::Clock,
    ) {
        self.checksummed = binding.locked();
        self.retention = setting;
        self.clock = clock.clone();
    }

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
    pub async fn probe_completion(&self) -> Result<()> {
        self.store.probe_create_only(true).await
    }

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
            Ok(result) => {
                if result.bucket == self.store.inner.bucket
                    && result.key == name
                    && super::is_etag(&result.e_tag)
                {
                    self.store.record_completion(&Completion::Ignored);
                }
                Answer::Accepted(())
            }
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
        self.store.delete_data_version(&self.key, id).await
    }
}

pub(super) fn valid_id(id: &str) -> bool {
    !id.is_empty() && id != "null" && id.bytes().all(|c| c.is_ascii_graphic())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::{
        BlobStore,
        s3::{
            Policy,
            mock::Reply,
            tests::{quick, store_with},
        },
    };

    #[tokio::test]
    async fn an_ignored_versioned_canary_takes_away_permission_for_parts() -> Result<()> {
        let (mock, mut store) = store_with(Policy { part: 4, ..quick() }).await?;
        store.prune_signer = Some([0; 32]);
        mock.hook(|request, state| {
            if request.query.contains_key("versioning") {
                return Some(Reply::new(200).body(
                    "<VersioningConfiguration><Status>Enabled</Status></VersioningConfiguration>",
                ).into());
            }
            if !request.key.ends_with(".canary") {
                return None;
            }
            if request.method == "POST" && request.query.contains_key("uploadId") {
                let mut forwarded = request.clone();
                forwarded.headers.remove("if-none-match");
                return Some(state.answer(&forwarded).into());
            }
            (request.method == "PUT" && request.query.is_empty()).then(|| {
                state
                    .answer(request)
                    .header("x-amz-version-id", "canary-version")
                    .into()
            })
        });
        let canary = store
            .versioned_sample(None, &[8; 16])
            .await?
            .context("missing sample")?;
        canary.probe_completion().await?;
        ensure!(
            matches!(canary.put(None).await?, Answer::Accepted(_)),
            "canary PUT refused"
        );
        let Answer::Accepted(upload) = canary.initiate(None).await? else {
            anyhow::bail!("canary initiation refused");
        };
        let parts = canary.parts(&upload).await?;
        assert!(matches!(
            canary.complete(&upload, parts).await,
            Answer::Accepted(())
        ));

        mock.state().log.clear();
        let blob = Spooled::of(b"long body".to_vec());
        let key = ObjectKey::CatalogManifest(blob.digest());
        store.create_spooled(&key, &blob).await?;
        assert_eq!(
            mock.state().log.as_slice(),
            [format!("PUT {}?", store.name(&key))]
        );
        Ok(())
    }
}
