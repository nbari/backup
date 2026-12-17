//! The proof, when a destination is enrolled, that its provider refuses a
//! second create at a name (`If-None-Match: *`), for a single PUT and for a
//! completion of an upload in parts. Every write backup makes at an S3
//! destination that must not replace what is there rests on that refusal: a
//! provider that ignores the condition would write over a head, a catalog or
//! the marker. The probe is an object of its own under the backup's prefix
//! (`.tmp/probe-…`), deleted when the proof is done; one that could not be
//! deleted is swept when the destination is admitted.

use super::{
    S3Store, body,
    error::{Kind, Op},
    write::etagged,
};
use crate::storage::{ObjectKey, check_encoding, spool::Spooled};
use anyhow::{Result, bail};
use rand::Rng;
use s3m_core::s3::{
    Error, RequestOptions,
    actions::{
        AbortMultipartUpload, CompleteMultipartUpload, CreateMultipartUpload, DeleteObject,
        PutObjectReader,
    },
};
use sha2::{Digest, Sha256};

/// What a message calls the probe.
const WHAT: &str = "the probe of the create condition";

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
                    Err(err) => Err(Kind::of(&err)),
                }
            })
            .await;
        if let Err(err) = deleted {
            tracing::debug!(destination = %self.label(), "the probe was not deleted: {err:#}");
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
                Ok(()) | Err(Kind::Precondition) => Ok(()),
                Err(kind) => Err(kind),
            }
        })
        .await?;

        let other = Spooled::of(b"other".to_vec());
        self.prove_put(name, &other, &mut false).await?;
        let upload = self.start(&WHAT, name).await?;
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
        let request = CreateMultipartUpload::new(&name, None, None, None, None);
        let started = request.request(self.s3()).await.map_err(|err| {
            *uncertain |= create_may_arrive(&err);
            self.error(Op::Upload, key, Kind::of(&err))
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
            *uncertain = true;
            self.error(Op::Abort, key, Kind::of(&err))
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
            let Err(kind) = self.put_if_none(name, blob, uncertain).await else {
                return Ok(());
            };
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
            Ok(()) => bail!(refused_nothing("a PUT")),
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
        let completed = CompleteMultipartUpload::new(name, upload, parts, None)
            .if_none_match()
            .request(self.s3())
            .await;
        match completed {
            Err(err) if Kind::of(&err) == Kind::Precondition && !create_may_arrive(&err) => {
                (Ok(()), false)
            }
            Ok(_) => (
                Err(anyhow::anyhow!(refused_nothing(
                    "the completion of an upload in parts"
                ))),
                false,
            ),
            Err(err) => (
                Err(self.error(Op::Complete, WHAT, Kind::of(&err)).into()),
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
    ) -> Result<(), Kind> {
        let len = blob.digest().len;
        let sha256: [u8; 32] = Sha256::digest(blob.in_memory().unwrap_or_default()).into();
        let reader = body::PartReader::new(blob, 0..len);
        match PutObjectReader::new(name, reader, len, sha256)
            .if_none_match()
            .request(self.s3(), &RequestOptions::new())
            .await
        {
            Ok(answer) => {
                let checked = etagged(answer.get("ETag").map(String::as_str));
                *uncertain |= checked.is_err();
                checked
            }
            Err(err) => {
                *uncertain |= create_may_arrive(&err);
                Err(Kind::of(&err))
            }
        }
    }
}

fn create_may_arrive(err: &Error) -> bool {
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
        mock::{Mock, Request},
        tests::store,
    };
    use anyhow::Result;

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
