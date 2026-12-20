//! How a destination's bucket decides the way backup writes there: its
//! Object Lock configuration, read once for a command (at enrollment and at
//! each admission, before the first probe or write), and carried by the store
//! that command uses. Nothing is kept in the catalog or between commands.
//!
//! A bucket with Object Lock on, whether or not it has a default retention,
//! takes an upload only with a SHA-256 checksum: a single PUT carries it as a
//! signed `x-amz-checksum-sha256`, an upload in parts is created for SHA-256
//! and sends each part's checksum and names it again at the completion. That
//! is separate from `x-amz-content-sha256` and from the digest in the name of
//! an object, and it reuses the SHA-256 the request is signed with. A bucket
//! with the lock off keeps its requests as they were. Without explicit
//! retention, 501 `NotImplemented` and 403 `AccessDenied` also allow the
//! ordinary requests, without claiming the lock is off: a bucket that needs
//! a checksum will refuse them. Other failures refuse the destination.

use super::{
    S3Store,
    delete::object_lock,
    error::{Kind, Op, S3Error},
    protection::{Lock, Period, RetentionMode},
};
use crate::storage::retention::Retention;
use anyhow::{Context, Result, bail};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use s3m_core::s3::{
    Error as ClientError,
    actions::{
        CreateMultipartUpload, GetObjectLockConfiguration, PutObjectReader, UploadPartReader,
    },
    checksum::{Checksum, ChecksumAlgorithm},
    object_lock::{ObjectLock, ObjectLockMode},
};
use tokio::io::AsyncRead;

/// What the bucket said of its Object Lock configuration.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Found {
    Lock(Lock),
    /// The provider does not implement the query (501 `NotImplemented`).
    /// That is not proof that the bucket is unlocked.
    Unsupported,
}

/// The retention a destination may send, given what its bucket said: none
/// without a setting; with one, a bucket with Object Lock on, and where it has
/// a default in days, the same mode and no fewer days. A default in years is
/// not approximated.
pub(super) fn agreed(found: Found, wanted: Option<Retention>) -> Result<Option<Retention>> {
    let Some(wanted) = wanted else {
        return Ok(None);
    };
    match found {
        Found::Unsupported => bail!(
            "Cannot confirm the configured retention: the provider does not implement the \
             Object Lock query; use a bucket with S3 Object Lock or clear the setting"
        ),
        Found::Lock(Lock::Off) => bail!(
            "Cannot use the configured retention: the bucket has Object Lock off (backup never \
             turns it on); restore the intended bucket or clear the setting"
        ),
        Found::Lock(Lock::On(None)) => Ok(Some(wanted)),
        Found::Lock(Lock::On(Some(default))) => match default.period {
            Period::Years(_) => bail!(
                "Cannot set a retention: the bucket default is in years; use the default alone \
                 or change it first"
            ),
            Period::Days(_) if default.mode != wanted.mode() => {
                bail!("Cannot set a retention of another mode than the bucket default's")
            }
            Period::Days(days) if wanted.days() < days => {
                bail!("Cannot set a retention shorter than the bucket default's {days} days")
            }
            Period::Days(_) => Ok(Some(wanted)),
        },
    }
}

/// Whether `err` is the answer of a provider that does not implement
/// `GetObjectLockConfiguration`.
fn unsupported(err: &ClientError) -> bool {
    err.status() == Some(501) && err.code() == Some("NotImplemented")
}

impl S3Store {
    /// This store with the write settings of its bucket: reads its Object
    /// Lock configuration, and where the lock is on, every create carries a
    /// SHA-256 checksum.
    ///
    /// # Errors
    /// Refuses a setting that cannot be confirmed or does not agree with the
    /// bucket. Without a setting, an access denial allows ordinary writes.
    pub async fn with_write_settings(mut self, retention: Option<Retention>) -> Result<Self> {
        let found = match self.read_lock().await {
            Ok(found) => found,
            Err(err) if retention.is_none() && err.kind == Kind::AccessDenied => {
                self.retention = None;
                self.checksummed = false;
                return Ok(self);
            }
            Err(err) if retention.is_some() => {
                let key = if self.admin {
                    "admin key in the S3 admin config"
                } else {
                    "routine key"
                };
                return Err(err).context(format!(
                    "Cannot confirm the configured retention: allow s3:GetBucketObjectLockConfiguration \
                     for the {key}, or clear the setting if explicit retention is not wanted"
                ));
            }
            Err(err) => return Err(err.into()),
        };
        self.retention = agreed(found, retention)?;
        self.checksummed = matches!(found, Found::Lock(Lock::On(_)));
        Ok(self)
    }

    /// The explicit lock of an archival create, with its retain-until date
    /// from the clock now, kept for retries of this PUT or initiation.
    pub(super) fn object_lock(&self) -> Result<Option<ObjectLock>, Kind> {
        let Some(retention) = self.retention else {
            return Ok(None);
        };
        let until = retention
            .retain_until((self.clock)())
            .map_err(|_| Kind::Local)?;
        let mode = match retention.mode() {
            RetentionMode::Compliance => ObjectLockMode::Compliance,
            RetentionMode::Governance => ObjectLockMode::Governance,
        };
        Ok(Some(ObjectLock {
            retention: Some((mode, until)),
            legal_hold: None,
        }))
    }

    /// `put` of an archival object: checksummed where this store is, and
    /// with the explicit retention of the destination.
    pub(super) fn archival_put<'a, R: AsyncRead + Unpin + Send + 'static>(
        &self,
        put: PutObjectReader<'a, R>,
        lock: Option<ObjectLock>,
    ) -> PutObjectReader<'a, R> {
        let put = self.checksummed_put(put);
        match lock {
            Some(lock) => put.object_lock(lock),
            None => put,
        }
    }

    /// The initiation of an archival upload in parts: with the explicit
    /// retention, dated once for this initiation.
    pub(super) fn archival_initiation<'a>(
        &self,
        name: &'a str,
    ) -> Result<CreateMultipartUpload<'a>, Kind> {
        let algorithm = self
            .checksummed
            .then(|| Checksum::new(ChecksumAlgorithm::Sha256));
        Ok(CreateMultipartUpload::new(
            name,
            None,
            None,
            algorithm,
            self.object_lock()?,
        ))
    }

    /// A store with the clock `clock`, for tests of the dates.
    #[cfg(test)]
    pub(crate) fn with_clock(mut self, clock: crate::storage::retention::Clock) -> Self {
        self.clock = clock;
        self
    }

    /// The bucket's Object Lock configuration.
    pub(super) async fn read_lock(&self) -> Result<Found, S3Error> {
        let request = GetObjectLockConfiguration::new();
        self.retrying(Op::Get, &"the bucket Object Lock configuration", || async {
            match self.xml_response(&request, None, true).await {
                Ok((status, xml)) => object_lock(status, &xml).map(Found::Lock),
                Err(err) if unsupported(&err) => Ok(Found::Unsupported),
                Err(err) => Err(Kind::of_denial(&err)),
            }
        })
        .await
    }

    /// `put`, with the SHA-256 checksum where this store sends one.
    pub(super) fn checksummed_put<'a, R: AsyncRead + Unpin + Send + 'static>(
        &self,
        put: PutObjectReader<'a, R>,
    ) -> PutObjectReader<'a, R> {
        if self.checksummed {
            put.checksum_sha256()
        } else {
            put
        }
    }

    /// `part`, with the SHA-256 checksum where this store sends one.
    pub(super) fn checksummed_part<'a, R: AsyncRead + Unpin + Send + 'static>(
        &self,
        part: UploadPartReader<'a, R>,
    ) -> UploadPartReader<'a, R> {
        if self.checksummed {
            part.checksum_sha256()
        } else {
            part
        }
    }

    /// The initiation of an upload in parts at `name`, for SHA-256 where this
    /// store sends checksums.
    pub(super) fn initiation<'a>(&self, name: &'a str) -> CreateMultipartUpload<'a> {
        let algorithm = self
            .checksummed
            .then(|| Checksum::new(ChecksumAlgorithm::Sha256));
        CreateMultipartUpload::new(name, None, None, algorithm, None)
    }

    /// The checksum a part with this SHA-256 is named by at the completion,
    /// where this store sends checksums.
    pub(super) fn part_checksum(&self, sha256: &[u8; 32]) -> Option<Checksum> {
        self.checksummed.then(|| Checksum {
            algorithm: ChecksumAlgorithm::Sha256,
            checksum: STANDARD.encode(sha256),
        })
    }
}
