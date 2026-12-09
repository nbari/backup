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
use crate::storage::spool::Spooled;
use anyhow::{Result, bail};
use rand::Rng;
use s3m_core::s3::{
    RequestOptions,
    actions::{CompleteMultipartUpload, DeleteObject, PutObjectReader},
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
            match self.put_if_none(name, &first).await {
                Ok(()) | Err(Kind::Precondition) => Ok(()),
                Err(kind) => Err(kind),
            }
        })
        .await?;

        let other = Spooled::of(b"other".to_vec());
        match self.put_if_none(name, &other).await {
            Err(Kind::Precondition) => {}
            Ok(()) => bail!(refused_nothing("a PUT")),
            Err(kind) => bail!(self.error(Op::Create, WHAT, kind)),
        }

        let upload = self.start(&WHAT, name).await?;
        let parts = match self.send_parts(&WHAT, name, &upload, &other, 5).await {
            Ok(parts) => parts,
            Err(err) => {
                self.abort(name, &upload).await;
                return Err(err);
            }
        };
        let completed = CompleteMultipartUpload::new(name, &upload, parts, None)
            .if_none_match()
            .request(self.s3())
            .await;
        self.abort(name, &upload).await;
        match completed {
            Err(err) if Kind::of(&err) == Kind::Precondition => Ok(()),
            Ok(_) => bail!(refused_nothing("the completion of an upload in parts")),
            Err(err) => bail!(self.error(Op::Complete, WHAT, Kind::of(&err))),
        }
    }

    /// One PUT of `blob` at `name` where nothing is: its kind when it is not
    /// taken.
    async fn put_if_none(&self, name: &str, blob: &Spooled) -> Result<(), Kind> {
        let len = blob.digest().len;
        let sha256: [u8; 32] = Sha256::digest(blob.in_memory().unwrap_or_default()).into();
        let reader = body::PartReader::new(blob, 0..len);
        match PutObjectReader::new(name, reader, len, sha256)
            .if_none_match()
            .request(self.s3(), &RequestOptions::new())
            .await
        {
            Ok(answer) => etagged(answer.get("ETag").map(String::as_str)),
            Err(err) => Err(Kind::of(&err)),
        }
    }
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
