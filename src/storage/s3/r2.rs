//! Prune at a direct Cloudflare R2 account endpoint. Finality comes from
//! R2's contract, not from a denied read or an empty listing.

use super::{
    S3Store,
    error::{Kind, Op},
    proof_xml::{check_xml, read_body},
};
use anyhow::{Result, ensure};
use reqwest::StatusCode;
use s3m_core::s3::{
    Error,
    actions::{Action, GetBucketVersioning, GetObjectLockConfiguration, response_error},
    request,
    responses::ErrorResponse,
    tools,
};
use std::sync::{Arc, OnceLock};
use url::Url;

pub(super) const LOCKED: &str = "ObjectLockedByBucketPolicy";

#[cfg(test)]
mod tests;

#[derive(Clone)]
pub(super) enum Mode {
    Strict,
    // All pins of this destination share the first lock hit for this
    // invocation. A second barrier pass must not retry a refused delete.
    R2(Arc<OnceLock<String>>),
}

impl Mode {
    pub(super) fn at(url: &Url) -> Self {
        // s3m has already appended the bucket as one path segment.
        if url.scheme() == "https"
            && url.port().is_none()
            && url.path_segments().is_some_and(|parts| parts.count() == 1)
            && let Some((account, domain)) = url.domain().and_then(|host| host.split_once('.'))
            && domain == "r2.cloudflarestorage.com"
            && account.len() == 32
            && account.bytes().all(|byte| byte.is_ascii_hexdigit())
        {
            Self::R2(Arc::default())
        } else {
            Self::Strict
        }
    }
}

impl S3Store {
    pub(crate) fn prunes_r2(&self) -> bool {
        matches!(self.prune, Mode::R2(_))
    }

    // R2's x-amz-version-id identifies an upload, not history. A delete
    // marker still contradicts that contract, as does an ID on a delete.
    pub(super) fn check_marker(&self, headers: &reqwest::header::HeaderMap) -> Result<(), Kind> {
        if self.prunes_r2() && headers.contains_key("x-amz-delete-marker") {
            return Err(Kind::VersionedObject);
        }
        Ok(())
    }

    // Upload reports omit delete markers, even on a 412. Inspect the raw
    // answer before treating a refusal as proof of the create condition.
    pub(super) async fn r2_probe_upload(
        &self,
        action: &impl Action,
        body: &[u8],
    ) -> Result<reqwest::Response, Error> {
        let (url, headers) = action.sign(
            self.s3(),
            &tools::sha256_digest(body),
            None,
            Some(body.len()),
        )?;
        let method = action.http_method()?;
        let send = async {
            let response = request::upload(
                self.s3().client(),
                url,
                method,
                &headers,
                body.to_vec().into(),
            )
            .await?;
            self.check_marker(response.headers())
                .map_err(|kind| Error::Other(kind.to_string()))?;
            if response.status() != StatusCode::OK {
                return Err(response_error(response).await);
            }
            Ok(response)
        };
        tokio::time::timeout(std::time::Duration::from_mins(5), send)
            .await
            .map_err(|_| Error::ResponseTimeout {
                phase: "response",
                endpoint: self.label().to_owned(),
            })?
    }

    pub(crate) async fn check_prune_bucket(&self) -> Result<()> {
        if !self.prunes_r2() {
            return self.require_object_lock_off().await;
        }
        self.expect_denial(
            &GetObjectLockConfiguration::new(),
            "GetObjectLockConfiguration",
        )
        .await?;
        self.expect_denial(&GetBucketVersioning::new(), "GetBucketVersioning")
            .await
    }

    async fn expect_denial(&self, request: &impl Action, what: &str) -> Result<()> {
        let (status, xml) = self
            .control_response(request, None, StatusCode::FORBIDDEN)
            .await
            .map_err(|err| self.error(Op::Get, what, Kind::of_denial(&err)))?;
        let invalid = || {
            self.error(
                Op::Get,
                what,
                Kind::Protocol("expected 403 AccessDenied at R2"),
            )
        };
        ensure!(status == StatusCode::FORBIDDEN, invalid());
        check_xml(&xml, "Error", &[], |parent, name| {
            parent == "Error"
                && matches!(
                    name,
                    "Code" | "Message" | "Resource" | "RequestId" | "HostId" | "BucketName"
                )
        })
        .map_err(|_| invalid())?;
        let error: ErrorResponse =
            quick_xml::de::from_reader(xml.as_slice()).map_err(|_| invalid())?;
        ensure!(
            error.code == "AccessDenied",
            self.error(
                Op::Get,
                what,
                Kind::of_denial_status(403, Some(&error.code))
            )
        );
        Ok(())
    }

    pub(super) fn policy_error(&self, err: &Error) -> bool {
        self.prunes_r2() && err.status() == Some(409) && err.code() == Some(LOCKED)
    }

    pub(super) fn challenge_error(&self, name: &str, err: &Error) -> Kind {
        if self.policy_error(err) {
            self.record_lock(name);
            Kind::BucketLock
        } else {
            Kind::of(err)
        }
    }

    pub(super) fn record_lock(&self, name: &str) -> String {
        let message = if name.ends_with(".canary") {
            format!("R2 bucket lock: {name} remains; retention not applied")
        } else {
            format!("R2 bucket lock: {name} pending; history may already have expired")
        };
        self.remember_lock(message.clone());
        message
    }

    pub(super) fn remember_lock(&self, message: String) {
        if let Mode::R2(first) = &self.prune {
            first.get_or_init(|| message);
        }
    }

    pub(crate) fn bucket_lock(&self) -> Option<&str> {
        match &self.prune {
            Mode::Strict => None,
            Mode::R2(first) => first.get().map(String::as_str),
        }
    }
}

// A 200 can report either a completed write or an embedded error. Only
// an Error document can prove that the condition stopped the write.
pub(super) async fn completion(response: reqwest::Response) -> Result<(), Kind> {
    let unknown = Kind::Protocol("the completion did not confirm the create condition");
    let Ok(Ok(xml)) =
        tokio::time::timeout(std::time::Duration::from_mins(5), read_body(response)).await
    else {
        return Err(unknown);
    };
    if check_xml(&xml, "CompleteMultipartUploadResult", &[], |_, _| true).is_ok() {
        return Ok(());
    }
    check_xml(&xml, "Error", &[], |_, _| true).map_err(|_| unknown)?;
    let error: ErrorResponse = quick_xml::de::from_reader(xml.as_slice()).map_err(|_| unknown)?;
    Err(Kind::of_status(200, Some(&error.code)))
}
