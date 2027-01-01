//! The proof, when a destination is enrolled, that its provider refuses a
//! second conditional PUT at a name. A proved refusal of a completion also
//! permits archival multipart uploads. The probe is in temporary storage,
//! deleted when the proof is done; one that could not be
//! deleted is swept when the destination is admitted.

use super::{
    CreateProofs, Multipart, S3Store, body,
    error::{Kind, Op},
    r2,
    write::etagged,
};
use crate::storage::{ObjectKey, check_encoding, spool::Spooled};
use anyhow::{Result, bail};
use rand::Rng;
use s3m_core::s3::{
    Error, RequestOptions,
    actions::{AbortMultipartUpload, CompleteMultipartUpload, DeleteObject, PutObjectReader},
};
use sha2::{Digest, Sha256};

/// What a message calls the probe.
const WHAT: &str = "the probe of the create condition";

/// An acknowledged PUT. At R2 the upload ID is not a version.
enum Put {
    Unversioned,
    Versioned,
}

pub(super) enum Completion {
    Refused,
    Ignored,
    Locked,
}

impl S3Store {
    /// Prove the PUT condition and test the completion condition at a
    /// temporary name. The probe is deleted after, best effort.
    ///
    /// # Errors
    /// Returns an error if the provider ignored the PUT condition, or a
    /// required proof could not be made.
    pub async fn prove_create_only(&self) -> Result<()> {
        self.probe_create_only(false).await
    }

    /// [`Self::prove_create_only`], unless this place is in `proofs`. Gives
    /// whether what was left there in temporary storage can be swept: not
    /// after an earlier proof, and never where a prune found versioning.
    ///
    /// # Errors
    /// Returns the errors of the proof.
    pub(crate) async fn prove_create_only_once(&self, proofs: &CreateProofs) -> Result<bool> {
        let known = proofs
            .found
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&self.proof_place())
            .copied();
        if let Some(found) = known {
            match found {
                Multipart::Proved => self.record_completion(&Completion::Refused),
                Multipart::Ignored => self.record_completion(&Completion::Ignored),
                Multipart::Unproved => {}
            }
            return Ok(false);
        }
        if proofs.keep_staging.get().is_some() {
            self.prove_recovery_put().await?;
            self.note_create_proof(proofs);
            return Ok(false);
        }
        let versioned = proofs
            .versioned
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .contains(&self.proof_place());
        self.probe_create_only(versioned).await?;
        self.note_create_proof(proofs);
        Ok(!versioned)
    }

    /// Keep in `proofs` that this place is versioned: until this command ends
    /// its probe stays there and nothing is swept.
    pub(crate) fn note_versioned(&self, proofs: &CreateProofs) {
        proofs
            .versioned
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(self.proof_place());
    }

    /// Keep in `proofs` that this place passed the proof of the create
    /// condition, in whatever way it was made.
    pub(crate) fn note_create_proof(&self, proofs: &CreateProofs) {
        let found = *self
            .inner
            .multipart
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        proofs
            .found
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(self.proof_place(), found);
    }

    /// The label names the host and the bucket, the root the backup in it.
    fn proof_place(&self) -> String {
        format!("{} {}", self.label(), self.root().as_str())
    }

    pub(super) async fn probe_create_only(&self, versioned_prune: bool) -> Result<()> {
        let mut nonce = [0_u8; 16];
        rand::rng().fill_bytes(&mut nonce);
        let name = self.root().probe(u128::from_be_bytes(nonce));
        let proved = self.prove_at(&name).await;
        if versioned_prune {
            // Do not ask a version-qualified prune key for a key-only
            // delete. The temporary prefix is eligible for lifecycle cleanup.
            return match proved? {
                Completion::Refused => Ok(()),
                Completion::Ignored => bail!(
                    "the provider wrote over an object on completion despite If-None-Match: *; \
                     this versioned S3 bucket cannot be pruned. \
                     The probe remains under the temporary prefix (.tmp/)"
                ),
                Completion::Locked => bail!("the completion condition is unproved"),
            };
        }
        let delete = DeleteObject::new(&name);
        let deleted = self
            .retrying(Op::Delete, &WHAT, || async {
                match delete.request(self.s3()).await {
                    Ok(_) => Ok(()),
                    Err(err) if err.status() == Some(404) => Ok(()),
                    Err(err) if self.policy_error(&err) => Err(Kind::BucketLock),
                    Err(err) => Err(Kind::of(&err)),
                }
            })
            .await;
        if let Err(err) = deleted {
            tracing::debug!(destination = %self.label(), "the probe was not deleted: {err:#}");
            if err.kind == Kind::BucketLock
                && let r2::Mode::R2(locks) = &self.prune
            {
                locks.probe.get_or_init(|| name);
            }
        }
        match proved? {
            Completion::Ignored if self.prunes_r2() => {
                bail!(refused_nothing("the completion of an upload in parts"))
            }
            Completion::Refused | Completion::Ignored | Completion::Locked => Ok(()),
        }
    }

    /// Recovery uses a fresh client without multipart permission. Leave the
    /// probe in staging rather than issue a delete or sweep an earlier run.
    pub(crate) async fn prove_recovery_put(&self) -> Result<()> {
        let name = self.root().probe(rand::random());
        self.prove_single_put(&name).await
    }

    async fn prove_single_put(&self, name: &str) -> Result<()> {
        // The first create: one that was done and whose answer was lost is
        // refused when it is sent again, which is the probe there all the
        // same (its name is new).
        let first = Spooled::of(b"first".to_vec());
        self.retrying(Op::Create, &WHAT, || async {
            match self.put_if_none(name, &first, &mut false).await {
                Ok(_) | Err(Kind::Precondition) => Ok(()),
                Err(kind) => Err(kind),
            }
        })
        .await?;

        let other = Spooled::of(b"other".to_vec());
        self.prove_put(name, &other, &mut false).await
    }

    async fn prove_at(&self, name: &str) -> Result<Completion> {
        self.prove_single_put(name).await?;
        let other = Spooled::of(b"other".to_vec());
        let upload = self.start(&WHAT, name, false).await?;
        let (completed, _) = self.prove_completion(name, &upload, &other).await;
        if let Ok(result) = &completed {
            self.record_completion(result);
        }
        self.abort(name, &upload).await;
        completed
    }

    /// Use the journaled bytes in every create so an ignored condition or
    /// a late request leaves an object that can be identified on retry.
    pub(crate) async fn prove_canary_create(
        &self,
        key: &ObjectKey,
        blob: &Spooled,
        uncertain: &mut bool,
    ) -> Result<()> {
        check_encoding(key, blob)?;
        let name = self.name(key);
        self.create_canary(key, &name, blob, uncertain).await?;
        self.prove_put(&name, blob, uncertain).await?;
        let started = self
            .initiation(&name)
            .request(self.s3())
            .await
            .map_err(|err| {
                *uncertain |= create_may_arrive(&err);
                self.error(Op::Upload, key, self.challenge_error(&name, &err))
            })?;
        if started.upload_id.trim().is_empty() {
            *uncertain = true;
            bail!("the canary upload has no id");
        }
        let (completed, completion_uncertain) =
            self.prove_completion(&name, &started.upload_id, blob).await;
        *uncertain |= completion_uncertain;
        if let Ok(result) = &completed {
            self.record_completion(result);
        }
        let abort = AbortMultipartUpload::new(&name, &started.upload_id);
        abort.request_if_open(self.s3()).await.map_err(|err| {
            *uncertain |= !self.policy_error(&err);
            self.error(Op::Abort, key, self.challenge_error(&name, &err))
        })?;
        let completed = completed?;
        match completed {
            Completion::Ignored if self.prunes_r2() => {
                bail!(refused_nothing("the completion of an upload in parts"))
            }
            Completion::Refused | Completion::Ignored | Completion::Locked => Ok(()),
        }
    }

    pub(super) fn record_completion(&self, result: &Completion) {
        let mut permission = self
            .inner
            .multipart
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match result {
            Completion::Ignored => *permission = Multipart::Ignored,
            Completion::Refused if !matches!(*permission, Multipart::Ignored) => {
                *permission = Multipart::Proved;
            }
            Completion::Refused | Completion::Locked => {}
        }
    }

    async fn create_canary(
        &self,
        key: &ObjectKey,
        name: &str,
        blob: &Spooled,
        uncertain: &mut bool,
    ) -> Result<()> {
        let mut tries = super::Tries::default();
        loop {
            let previous_uncertain = *uncertain;
            let kind = match self.put_if_none(name, blob, uncertain).await {
                Ok(Put::Unversioned) => return Ok(()),
                Ok(Put::Versioned) => Kind::Protocol("the S3 canary PUT returned a version ID"),
                Err(kind) => kind,
            };
            if kind == Kind::BucketLock {
                self.remember_lock(format!(
                    "R2 bucket lock: create refused for {name}; retention not applied"
                ));
            }
            if kind == Kind::Precondition && previous_uncertain {
                // A previous attempt may have landed. The caller compares
                // the bytes before deleting the canary.
                return Ok(());
            }
            let retry = self
                .retry_after(
                    Op::Create,
                    kind,
                    &mut tries,
                    kind.is_transient() || kind == Kind::Conflict,
                )
                .await;
            if !retry {
                return Err(self.error(Op::Create, key, kind).into());
            }
        }
    }

    async fn prove_put(&self, name: &str, blob: &Spooled, uncertain: &mut bool) -> Result<()> {
        match self.put_if_none(name, blob, uncertain).await {
            Err(Kind::Precondition) => Ok(()),
            Err(Kind::BucketLock) if self.root().is_probe(name) => Ok(()),
            Ok(_) => bail!(refused_nothing("a PUT")),
            Err(Kind::BucketLock) => bail!(self.locked_canary(name)),
            Err(kind) => bail!(self.error(Op::Create, WHAT, kind)),
        }
    }

    async fn prove_completion(
        &self,
        name: &str,
        upload: &str,
        blob: &Spooled,
    ) -> (Result<Completion>, bool) {
        let parts = match self
            .send_parts(&WHAT, name, upload, blob, blob.digest().len)
            .await
        {
            Ok(parts) => parts,
            Err(err) => return (Err(err), false),
        };
        let completion = CompleteMultipartUpload::new(name, upload, parts, None).if_none_match();
        let completed = if self.prunes_r2() {
            let xml = match quick_xml::se::to_string(&completion) {
                Ok(xml) => xml,
                Err(err) => return (Err(err.into()), false),
            };
            match self.r2_probe_upload(&completion, xml.as_bytes()).await {
                Ok(response) => match r2::completion(response).await {
                    Ok(result) => Ok(result),
                    Err(Kind::Precondition) => return (Ok(Completion::Refused), false),
                    Err(kind) => return (Err(self.error(Op::Complete, WHAT, kind).into()), true),
                },
                Err(err) => Err(err),
            }
        } else {
            completion.request(self.s3()).await
        };
        match completed {
            Err(err) if self.policy_error(&err) && self.root().is_probe(name) => {
                (Ok(Completion::Locked), false)
            }
            Err(err) if Kind::of(&err) == Kind::Precondition && !create_may_arrive(&err) => {
                (Ok(Completion::Refused), false)
            }
            Ok(result)
                if result.bucket == self.inner.bucket
                    && result.key == name
                    && super::is_etag(&result.e_tag) =>
            {
                (Ok(Completion::Ignored), false)
            }
            Ok(_) => (
                Err(self
                    .error(
                        Op::Complete,
                        WHAT,
                        Kind::Protocol("the completion did not confirm the create condition"),
                    )
                    .into()),
                true,
            ),
            Err(err) => (
                Err(self
                    .error(Op::Complete, WHAT, self.challenge_error(name, &err))
                    .into()),
                create_may_arrive(&err),
            ),
        }
    }

    /// One PUT of `blob` at `name` where nothing is: its kind when it is not
    /// taken.
    async fn put_if_none(
        &self,
        name: &str,
        blob: &Spooled,
        uncertain: &mut bool,
    ) -> Result<Put, Kind> {
        let len = blob.digest().len;
        let bytes = blob.in_memory().ok_or(Kind::Local)?;
        let sha256: [u8; 32] = Sha256::digest(bytes).into();
        let reader = body::PartReader::new(blob, 0..len);
        let put = self
            .checksummed_put(PutObjectReader::new(name, reader, len, sha256))
            .if_none_match();
        let sent = if self.prunes_r2() {
            self.r2_probe_upload(&put, bytes).await.map(|response| {
                etagged(super::read::answer_tag(&response)).map(|()| Put::Unversioned)
            })
        } else {
            put.request(self.s3(), &RequestOptions::new())
                .await
                .map(|answer| {
                    etagged(answer.get("ETag").map(String::as_str))?;
                    if answer.contains_key("Version ID") {
                        Ok(Put::Versioned)
                    } else {
                        Ok(Put::Unversioned)
                    }
                })
        };
        match sent {
            Ok(checked) => {
                *uncertain |= checked.is_err();
                checked
            }
            Err(err) if self.policy_error(&err) => Err(Kind::BucketLock),
            Err(err) => {
                *uncertain |= create_may_arrive(&err);
                Err(Kind::of(&err))
            }
        }
    }
}

pub(super) fn create_may_arrive(err: &Error) -> bool {
    // A gateway can lose the answer after forwarding the request. Check
    // the HTTP status even when the body gives a more specific error code.
    let kind = Kind::of(err);
    matches!(err.status(), Some(408 | 429 | 499 | 500..=599))
        || (matches!(err.status(), Some(200..=299)) && kind != Kind::Precondition)
        || matches!(
            err.code(),
            Some(
                "RequestTimeout"
                    | "RequestTimeoutException"
                    | "GatewayTimeout"
                    | "ClientDisconnect"
            )
        )
        || matches!(err, Error::Io(_))
        || matches!(
            kind,
            Kind::Unreachable
                | Kind::Transport
                | Kind::BodyInterrupted
                | Kind::Timeout
                | Kind::Throttled
                | Kind::Server(_)
                | Kind::Protocol(_)
                | Kind::Conflict
        )
}

/// Why a provider that took `what` over an object cannot be a destination.
fn refused_nothing(what: &str) -> String {
    format!(
        "the provider wrote over an object with {what} that asked to create it only where \
         nothing is (If-None-Match: *): backup needs a provider that refuses it, or it could \
         write over a head, a catalog or the marker of a backup"
    )
}

#[cfg(test)]
mod tests {
    use super::super::{
        mock::{Answer, Mock, Reply, Request},
        r2::Mode,
        tests::{quick, store, store_with},
    };
    use super::{ObjectKey, Spooled};
    use crate::storage::{AlreadyThere, BlobStore, s3::Policy};
    use anyhow::{Context, Result};

    /// A request as the bucket would get it without the create condition.
    fn unconditional(request: &Request) -> Request {
        let mut request = request.clone();
        request.headers.remove("if-none-match");
        request
    }

    fn is_put(request: &Request) -> bool {
        request.method == "PUT" && !request.query.contains_key("partNumber")
    }

    fn is_completion(request: &Request) -> bool {
        request.method == "POST" && request.query.contains_key("uploadId")
    }

    fn nothing_left(mock: &Mock) -> bool {
        let state = mock.state();
        state.objects.is_empty() && state.uploads.is_empty()
    }

    #[tokio::test]
    async fn a_version_id_neither_confirms_a_put_nor_blocks_enrollment() -> Result<()> {
        for acknowledged in [true, false] {
            let (mock, store) = store().await?;
            mock.hook(move |request, state| {
                is_put(request).then(|| {
                    let mut reply = state.answer(request);
                    if !acknowledged {
                        reply.headers.retain(|(name, _)| name != "ETag");
                    }
                    reply.header("x-amz-version-id", "version").into()
                })
            });
            if acknowledged {
                store.prove_create_only().await?;
                assert!(nothing_left(&mock));
            }
            let blob = Spooled::of(vec![7; 16]);
            let key = ObjectKey::PruneCanary(blob.digest());
            let mut uncertain = false;
            let err = store
                .prove_canary_create(&key, &blob, &mut uncertain)
                .await
                .err()
                .context("versioned canary passed")?;
            assert_eq!(uncertain, !acknowledged, "{err:#}");
            assert!(mock.state().objects.contains_key(&store.name(&key)));
        }
        Ok(())
    }

    #[tokio::test]
    async fn r2_distinguishes_a_completed_overwrite_from_an_unreadable_answer() -> Result<()> {
        let result =
            b"<CompleteMultipartUploadResult><ETag>\xff</ETag></CompleteMultipartUploadResult>";
        for mut reply in [
            Some(Reply::new(200).into()),
            Some(
                Reply::new(200)
                    .body("<CompleteMultipartUploadResult>")
                    .into(),
            ),
            Some(Reply::new(200).body(result).into()),
            Some(Answer::Cut(Reply::error(200, "PreconditionFailed"), 12)),
            None,
        ] {
            let (mock, mut store) = store().await?;
            store.prune = Mode::R2(std::sync::Arc::default());
            let unreadable = reply.is_some();
            mock.hook(move |request, state| {
                is_completion(request).then(|| {
                    reply
                        .take()
                        .unwrap_or_else(|| state.answer(&unconditional(request)).into())
                })
            });
            let blob = Spooled::of(vec![7; 16]);
            let key = ObjectKey::PruneCanary(blob.digest());
            let mut uncertain = false;
            let err = store
                .prove_canary_create(&key, &blob, &mut uncertain)
                .await
                .err()
                .context("unproved completion passed")?;
            assert_eq!(uncertain, unreadable, "{err:#}");
            let message = format!("{err:#}");
            if unreadable {
                assert!(message.contains("did not confirm"), "{message}");
            } else {
                assert!(
                    message.contains("wrote over an object")
                        && message.contains("If-None-Match: *"),
                    "{message}"
                );
            }
        }
        Ok(())
    }

    /// A provider that refuses a second create passes, and the probe is
    /// gone after.
    #[tokio::test]
    async fn a_provider_that_refuses_a_second_create_passes() -> Result<()> {
        let (mock, store) = store().await?;
        store.prove_create_only().await?;
        assert!(nothing_left(&mock));
        Ok(())
    }

    #[tokio::test]
    async fn r2_admission_refuses_an_acknowledged_completion_overwrite() -> Result<()> {
        let (mock, mut store) = store().await?;
        store.prune = Mode::R2(std::sync::Arc::default());
        mock.hook(|request, state| {
            is_completion(request).then(|| state.answer(&unconditional(request)).into())
        });
        let error = store
            .prove_create_only()
            .await
            .err()
            .context("probe passed")?;
        assert!(format!("{error:#}").contains("wrote over an object"));
        assert!(nothing_left(&mock));
        Ok(())
    }

    #[tokio::test]
    async fn a_timeout_reported_as_412_does_not_authorize_parts() -> Result<()> {
        let (mock, store) = store_with(Policy { part: 4, ..quick() }).await?;
        mock.hook(|request, _| {
            is_completion(request).then(|| Reply::error(412, "RequestTimeout").into())
        });
        assert!(store.prove_create_only().await.is_err());
        mock.hook(|_, _| None);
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

    #[tokio::test]
    async fn an_ignored_key_only_canary_takes_away_permission_for_parts() -> Result<()> {
        let (mock, store) = store_with(Policy { part: 4, ..quick() }).await?;
        store.prove_create_only().await?;
        mock.hook(|request, state| {
            (is_completion(request) && request.key.ends_with(".canary"))
                .then(|| state.answer(&unconditional(request)).into())
        });
        let canary = Spooled::of(vec![7; 16]);
        let key = ObjectKey::PruneCanary(canary.digest());
        let mut uncertain = false;
        store
            .prove_canary_create(&key, &canary, &mut uncertain)
            .await?;
        assert!(!uncertain);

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

    #[tokio::test]
    async fn revocation_before_completion_or_retry_preserves_a_foreign_object() -> Result<()> {
        for retry in [false, true] {
            revocation_preserves_foreign_bytes(retry).await?;
        }
        Ok(())
    }

    #[tokio::test]
    async fn a_spent_upload_is_not_started_again_without_permission() -> Result<()> {
        let (mock, store) = store_with(Policy { part: 4, ..quick() }).await?;
        store.prove_create_only().await?;
        mock.state().log.clear();
        let shared = store.clone();
        mock.hook(move |request, _| {
            is_completion(request).then(|| {
                shared.record_completion(&super::Completion::Ignored);
                Reply::error(404, "NoSuchUpload").into()
            })
        });
        let blob = Spooled::of(b"long body".to_vec());
        let key = ObjectKey::CatalogManifest(blob.digest());
        let name = store.name(&key);
        store.create_spooled(&key, &blob).await?;
        let state = mock.state();
        assert_eq!(state.objects.get(&name), Some(&b"long body".to_vec()));
        let started = format!("POST {name}?uploads");
        assert_eq!(state.log.iter().filter(|line| **line == started).count(), 1);
        assert!(state.log.contains(&format!("PUT {name}?")));
        Ok(())
    }

    async fn revocation_preserves_foreign_bytes(retry: bool) -> Result<()> {
        let (mock, store) = store_with(Policy { part: 4, ..quick() }).await?;
        store.prove_create_only().await?;
        let blob = Spooled::of(b"long body".to_vec());
        let key = ObjectKey::CatalogManifest(blob.digest());
        let name = store.name(&key);
        let foreign = b"other".to_vec();
        mock.state().objects.insert(name.clone(), foreign.clone());
        mock.state().log.clear();
        let shared = store.clone();
        let mut first_completion = retry;
        mock.hook(move |request, state| {
            if !retry && request.query.contains_key("partNumber") {
                shared.record_completion(&super::Completion::Ignored);
            }
            is_completion(request).then(|| {
                if std::mem::take(&mut first_completion) {
                    shared.record_completion(&super::Completion::Ignored);
                    return Answer::Disconnect;
                }
                state.answer(&unconditional(request)).into()
            })
        });
        let error = store
            .create_spooled(&key, &blob)
            .await
            .err()
            .context("foreign bytes overwritten")?;
        assert!(error.is::<AlreadyThere>(), "{error:#}");
        let state = mock.state();
        assert_eq!(state.objects.get(&name), Some(&foreign));
        assert!(state.uploads.is_empty());
        assert!(state.log.contains(&format!("PUT {name}?")));
        assert!(state.log.contains(&format!("DELETE {name}?uploadId")));
        let completion = format!("POST {name}?uploadId");
        assert_eq!(
            state.log.iter().filter(|line| *line == &completion).count(),
            usize::from(retry)
        );
        Ok(())
    }

    /// Overwriting with a PUT still fails; overwriting with a completion
    /// leaves the destination usable with one PUT. Both clean up the probe.
    #[tokio::test]
    async fn overwriting_on_put_is_refused_but_overwriting_on_completion_is_accepted() -> Result<()>
    {
        for completion in [false, true] {
            let (mock, store) = store().await?;
            mock.hook(move |request, state| {
                let ignored = if completion {
                    is_completion(request)
                } else {
                    is_put(request)
                };
                ignored.then(|| state.answer(&unconditional(request)).into())
            });
            let proof = store.prove_create_only().await;
            if completion {
                proof?;
            } else {
                let err = proof.err().context("an unconditional PUT passed")?;
                assert!(
                    format!("{err:#}").contains("wrote over an object"),
                    "{err:#}"
                );
            }
            mock.hook(|_, _| None);
            assert!(mock.state().objects.is_empty(), "{completion}");
        }
        Ok(())
    }

    #[tokio::test]
    async fn only_a_refusal_permits_archival_parts_and_ignored_is_sticky() -> Result<()> {
        let (mock, store) = store_with(Policy { part: 4, ..quick() }).await?;
        let writer = store.clone();
        for (index, probe, multipart) in [
            (0, None, false),
            (1, Some("embedded refusal"), true),
            (2, Some("ignored"), false),
            (3, Some("refusal"), false),
        ] {
            if let Some(probe) = probe {
                mock.hook(move |request, state| {
                    if !is_completion(request) {
                        return None;
                    }
                    match probe {
                        "embedded refusal" => Some(Reply::error(200, "PreconditionFailed").into()),
                        "ignored" => Some(state.answer(&unconditional(request)).into()),
                        _ => None,
                    }
                });
                store.prove_create_only().await?;
            }
            mock.hook(|_, _| None);
            mock.state().log.clear();
            let blob = Spooled::of(vec![index; 9]);
            let key = ObjectKey::CatalogManifest(blob.digest());
            writer.create_spooled(&key, &blob).await?;
            let state = mock.state();
            assert_eq!(state.objects.get(&writer.name(&key)), Some(&vec![index; 9]));
            assert_eq!(
                state.log.iter().any(|entry| entry.ends_with("?uploads")),
                multipart,
                "{probe:?}: {:?}",
                state.log
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn an_unknown_completion_does_not_authorize_archival_parts() -> Result<()> {
        for case in ["bucket", "key", "tag", "malformed", "denial", "lost"] {
            let (mock, store) = store_with(Policy { part: 4, ..quick() }).await?;
            mock.hook(move |req, state| {
                if !is_completion(req) {
                    return None;
                }
                let (bucket, key, tag) = match case {
                    "bucket" => ("elsewhere", req.key.as_str(), "tag"),
                    "key" => ("bucket", "elsewhere", "tag"),
                    "tag" => ("bucket", req.key.as_str(), r#""""#),
                    "malformed" => {
                        return Some(
                            Reply::new(200)
                                .body("<CompleteMultipartUploadResult>")
                                .into(),
                        );
                    }
                    "denial" => return Some(Reply::error(403, "AccessDenied").into()),
                    _ => return Some(Answer::Cut(state.answer(&unconditional(req)), 0)),
                };
                Some(Reply::new(200).body(format!(
                    "<CompleteMultipartUploadResult><Bucket>{bucket}</Bucket><Key>{key}</Key>\
                     <ETag>{tag}</ETag></CompleteMultipartUploadResult>"
                )).into())
            });
            assert!(store.prove_create_only().await.is_err(), "{case}");
            mock.hook(|_, _| None);
            mock.state().log.clear();
            let blob = Spooled::of(b"long body".to_vec());
            let key = ObjectKey::CatalogManifest(blob.digest());
            store.create_spooled(&key, &blob).await?;
            assert_eq!(
                mock.state().log.as_slice(),
                [format!("PUT {}?", store.name(&key))]
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn conditional_single_put_retries_and_compares_without_overwriting() -> Result<()> {
        let (mock, store) = store_with(Policy {
            part: 4,
            single_put: 9,
            ..quick()
        })
        .await?;
        let blob = Spooled::of(b"long body".to_vec());
        let key = ObjectKey::CatalogManifest(blob.digest());
        let name = store.name(&key);
        let mut once = true;
        mock.hook(move |req, state| {
            (is_put(req) && std::mem::take(&mut once)).then(|| {
                let _reply = state.answer(req);
                Answer::Disconnect
            })
        });
        store.create_spooled(&key, &blob).await?;
        assert_eq!(
            mock.state()
                .log
                .iter()
                .filter(|entry| *entry == &format!("PUT {name}?"))
                .count(),
            2
        );
        store.create_spooled(&key, &blob).await?;
        mock.state().objects.insert(name.clone(), vec![7; 9]);
        let err = store
            .create_spooled(&key, &blob)
            .await
            .err()
            .context("foreign bytes accepted")?;
        assert!(err.is::<AlreadyThere>(), "{err:#}");
        assert_eq!(mock.state().objects.get(&name), Some(&vec![7; 9]));
        let large = Spooled::of(vec![0; 10]);
        mock.state().log.clear();
        let err = store
            .create_spooled(&ObjectKey::CatalogManifest(large.digest()), &large)
            .await
            .err()
            .context("oversize PUT accepted")?;
        assert!(err.to_string().contains("10 bytes") && err.to_string().contains("9 bytes"));
        assert_eq!(mock.state().log, Vec::<String>::new());
        store.prove_create_only().await?;
        mock.state().log.clear();
        assert!(
            store
                .create_spooled(&ObjectKey::Format1Marker, &blob)
                .await
                .is_err()
        );
        assert_eq!(mock.state().log, Vec::<String>::new());
        Ok(())
    }
}
