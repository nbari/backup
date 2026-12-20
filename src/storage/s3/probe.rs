//! The proof, when a destination is enrolled, that its provider refuses a
//! second create at a name (`If-None-Match: *`), for a single PUT and for a
//! completion of an upload in parts. Every write backup makes at an S3
//! destination that must not replace what is there rests on that refusal: a
//! provider that ignores the condition would write over a head, a catalog or
//! the marker. The probe is an object of its own in temporary storage,
//! deleted when the proof is done; one that could not be
//! deleted is swept when the destination is admitted.

use super::{
    S3Store, body,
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

impl S3Store {
    /// Prove that the provider refuses to create an object where one is,
    /// for a PUT and for a completion; the probe is deleted after, best
    /// effort.
    ///
    /// # Errors
    /// Returns an error if the provider wrote over the probe (it ignores the
    /// condition), or if the proof could not be made.
    pub async fn prove_create_only(&self) -> Result<()> {
        let mut nonce = [0_u8; 16];
        rand::rng().fill_bytes(&mut nonce);
        let name = self.root().probe(u128::from_be_bytes(nonce));
        let proved = self.prove_at(&name).await;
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
        proved
    }

    async fn prove_at(&self, name: &str) -> Result<()> {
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
        self.prove_put(name, &other, &mut false).await?;
        let upload = self.start(&WHAT, name, false).await?;
        let (completed, _) = self.prove_completion(name, &upload, &other).await;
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
        let abort = AbortMultipartUpload::new(&name, &started.upload_id);
        abort.request_if_open(self.s3()).await.map_err(|err| {
            *uncertain |= !self.policy_error(&err);
            self.error(Op::Abort, key, self.challenge_error(&name, &err))
        })?;
        completed
    }

    async fn create_canary(
        &self,
        key: &ObjectKey,
        name: &str,
        blob: &Spooled,
        uncertain: &mut bool,
    ) -> Result<()> {
        let mut tried = 0;
        loop {
            tried += 1;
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
            let retry = self.can_retry(Op::Create, kind, tried)
                || (kind == Kind::Conflict && tried < self.inner.policy.tries);
            if !retry {
                return Err(self.error(Op::Create, key, kind).into());
            }
            tokio::time::sleep(self.pause(tried)).await;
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
    ) -> (Result<()>, bool) {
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
                    Ok(()) => Ok(()),
                    Err(Kind::Precondition) => return (Ok(()), false),
                    Err(kind) => return (Err(self.error(Op::Complete, WHAT, kind).into()), true),
                },
                Err(err) => Err(err),
            }
        } else {
            completion.request(self.s3()).await.map(|_| ())
        };
        match completed {
            Err(err) if self.policy_error(&err) && self.root().is_probe(name) => (Ok(()), false),
            Err(err) if Kind::of(&err) == Kind::Precondition && !create_may_arrive(&err) => {
                (Ok(()), false)
            }
            Ok(()) => (
                Err(anyhow::anyhow!(refused_nothing(
                    "the completion of an upload in parts"
                ))),
                false,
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
        tests::store,
    };
    use super::{ObjectKey, Spooled};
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
            let blob = Spooled::of(b"canary".to_vec());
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
            let blob = Spooled::of(b"canary".to_vec());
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

    /// One that writes over the probe with a PUT, or with a completion,
    /// does not; the probe is gone all the same.
    #[tokio::test]
    async fn a_provider_that_writes_over_does_not_pass() -> Result<()> {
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
            let Err(err) = store.prove_create_only().await else {
                return Err(anyhow::anyhow!("a provider that writes over passed"));
            };
            assert!(format!("{err:#}").contains("If-None-Match"), "{err:#}");
            mock.hook(|_, _| None);
            assert!(mock.state().objects.is_empty(), "{completion}");
        }
        Ok(())
    }
}
