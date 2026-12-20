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
//! with the lock off, or at a provider that tells it does not implement the
//! query (501 `NotImplemented`, as R2 does), keeps its requests as they were.
//! Anything else (access denied, no bucket, malformed or unknown settings, no
//! answer) is no answer: the destination is not written to, never taken as
//! unlocked.

use super::{
    S3Store,
    delete::object_lock,
    error::{Kind, Op, S3Error},
    protection::Lock,
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use s3m_core::s3::{
    Error as ClientError,
    actions::{
        CreateMultipartUpload, GetObjectLockConfiguration, PutObjectReader, UploadPartReader,
    },
    checksum::{Checksum, ChecksumAlgorithm},
};
use tokio::io::AsyncRead;

/// What the bucket said of its Object Lock configuration.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Found {
    Lock(Lock),
    /// The provider does not implement the query (501 `NotImplemented`). That
    /// is not a proof that the bucket is unlocked, but nothing is configured
    /// there that could require a checksum.
    Unsupported,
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
    /// Returns an [`S3Error`] when the configuration cannot be read as one of
    /// the answers that are told.
    pub async fn with_write_settings(mut self) -> Result<Self, S3Error> {
        self.checksummed = matches!(self.read_lock().await?, Found::Lock(Lock::On(_)));
        Ok(self)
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
