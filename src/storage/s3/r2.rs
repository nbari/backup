//! A direct Cloudflare R2 account endpoint. Finality comes from
//! R2's contract, not from a denied read or an empty listing.

use super::{
    S3Store,
    error::{Kind, Op},
    proof_xml::{check_xml, read_body},
};
use crate::storage::ObjectKey;
use anyhow::{Result, ensure};
use reqwest::StatusCode;
use s3m_core::s3::{
    Error,
    actions::{Action, GetBucketVersioning, GetObjectLockConfiguration, response_error},
    request,
    responses::{CompleteMultipartUploadResult, ErrorResponse},
    tools,
};
use std::{
    collections::HashSet,
    sync::{Arc, Mutex, OnceLock},
};
use url::Url;

pub(super) const LOCKED: &str = "ObjectLockedByBucketPolicy";

#[cfg(test)]
mod tests;

#[derive(Clone)]
pub(super) enum Mode {
    Strict,
    Jurisdiction,
    R2(Arc<Locks>),
}

// Shared by this invocation's pins. Only a canary lock stops the proof.
// A later barrier pass skips individual refusals, not the destination.
#[derive(Default)]
pub(super) struct Locks {
    pub(super) probe: OnceLock<String>,
    canary: OnceLock<String>,
    archival: Mutex<HashSet<ObjectKey>>,
    overflow: Mutex<Option<rusqlite::Connection>>,
    extra: std::sync::atomic::AtomicUsize,
    example: Mutex<Option<String>>,
}

impl Mode {
    pub(super) fn at(url: &Url) -> Self {
        if Self::direct(url) {
            Self::R2(Arc::default())
        } else if Self::account(url).is_some_and(|host| {
            host.strip_suffix(".eu")
                .or_else(|| host.strip_suffix(".fedramp"))
                .is_some_and(Self::valid)
        }) {
            Self::Jurisdiction
        } else {
            Self::Strict
        }
    }

    pub(super) fn direct(url: &Url) -> bool {
        Self::account(url).is_some_and(Self::valid)
    }

    fn valid(account: &str) -> bool {
        account.len() == 32 && account.bytes().all(|byte| byte.is_ascii_hexdigit())
    }

    fn account(url: &Url) -> Option<&str> {
        // s3m has already appended the bucket as one path segment.
        if url.scheme() != "https" || url.port().is_some() || url.path_segments()?.count() != 1 {
            return None;
        }
        url.domain()?.strip_suffix(".r2.cloudflarestorage.com")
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

    pub(super) async fn check_r2_capabilities(&self) -> Result<()> {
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
            self.locked_canary(name);
            Kind::BucketLock
        } else {
            Kind::of(err)
        }
    }

    pub(super) fn locked_canary(&self, name: &str) -> String {
        let prefix = self.root().listing_prefix(name);
        let message = format!(
            "R2 bucket lock: {name} remains. Cannot prove deletion (locked canary). Narrow the bucket lock rule to exclude {prefix}, then prune again."
        );
        self.remember_lock(message.clone());
        message
    }

    pub(super) fn remember_lock(&self, message: String) {
        if let Mode::R2(locks) = &self.prune {
            locks.canary.get_or_init(|| message);
        }
    }

    pub(crate) fn canary_lock(&self) -> Option<&str> {
        match &self.prune {
            Mode::Strict | Mode::Jurisdiction => None,
            Mode::R2(locks) => locks.canary.get().map(String::as_str),
        }
    }

    pub(crate) fn locked_probe(&self) -> Option<&str> {
        match &self.prune {
            Mode::Strict | Mode::Jurisdiction => None,
            Mode::R2(locks) => locks.probe.get().map(String::as_str),
        }
    }

    pub(crate) const LOCK_REASON: &str = "R2 bucket lock: ";

    pub(super) fn record_lock(&self, key: &ObjectKey) -> Result<String> {
        let name = self.name(key);
        if matches!(key, ObjectKey::PruneCanary(_)) {
            return Ok(self.locked_canary(&name));
        }
        if let Mode::R2(locks) = &self.prune {
            let mut keys = locks
                .archival
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if keys.len() < 128 {
                keys.insert(key.clone());
            } else if !keys.contains(key) {
                let mut overflow = locks
                    .overflow
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if overflow.is_none() {
                    let db = rusqlite::Connection::open("")?;
                    db.execute_batch("PRAGMA cache_size=-1024; CREATE TABLE Refused(name TEXT PRIMARY KEY) WITHOUT ROWID")?;
                    *overflow = Some(db);
                }
                if let Some(db) = overflow.as_ref() {
                    let added = db.execute("INSERT OR IGNORE INTO Refused VALUES(?)", [&name])?;
                    locks
                        .extra
                        .fetch_add(added, std::sync::atomic::Ordering::Relaxed);
                }
            }
            let mut example = locks
                .example
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if example.as_ref().is_none_or(|prior| prior > &name) {
                *example = Some(name.clone());
            }
        }
        Ok(format!(
            "{}{name} pending; the next prune tries it again",
            Self::LOCK_REASON
        ))
    }

    pub(crate) fn locked(&self, key: &ObjectKey) -> Result<bool> {
        let Mode::R2(locks) = &self.prune else {
            return Ok(false);
        };
        if locks
            .archival
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .contains(key)
        {
            return Ok(true);
        }
        let overflow = locks
            .overflow
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match overflow.as_ref() {
            None => Ok(false),
            Some(db) => Ok(db.query_one(
                "SELECT EXISTS(SELECT 1 FROM Refused WHERE name=?)",
                [self.name(key)],
                |r| r.get(0),
            )?),
        }
    }

    pub(crate) fn locked_count(&self) -> usize {
        match &self.prune {
            Mode::Strict | Mode::Jurisdiction => 0,
            Mode::R2(locks) => {
                locks
                    .archival
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .len()
                    + locks.extra.load(std::sync::atomic::Ordering::Relaxed)
            }
        }
    }

    pub(crate) fn locked_summary(&self) -> Option<String> {
        let Mode::R2(locks) = &self.prune else {
            return None;
        };
        let example = locks
            .example
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()?;
        Some(format!(
            "R2 bucket lock: {example} pending; {} object(s) still locked. The next prune will try them again.",
            self.locked_count()
        ))
    }
}

// A 200 can report either a completed write or an embedded error. Only
// an Error document can prove that the condition stopped the write.
pub(super) async fn completion(
    response: reqwest::Response,
) -> Result<CompleteMultipartUploadResult, Kind> {
    let unknown = Kind::Protocol("the completion did not confirm the create condition");
    let Ok(Ok(xml)) =
        tokio::time::timeout(std::time::Duration::from_mins(5), read_body(response)).await
    else {
        return Err(unknown);
    };
    if check_xml(&xml, "CompleteMultipartUploadResult", &[], |_, _| true).is_ok() {
        return quick_xml::de::from_reader(xml.as_slice()).map_err(|_| unknown);
    }
    check_xml(&xml, "Error", &[], |_, _| true).map_err(|_| unknown)?;
    let error: ErrorResponse = quick_xml::de::from_reader(xml.as_slice()).map_err(|_| unknown)?;
    Err(Kind::of_status(200, Some(&error.code)))
}
