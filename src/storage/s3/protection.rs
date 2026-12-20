//! What the keys of an S3 destination were allowed to do there just now, at
//! a few names, and the bucket's default retention (`verify --protection`):
//! the bucket's Object Lock configuration, a delete in each archival
//! directory at one new name no object of the backup has
//! (`Root::delete_probe`), and a PUT without `If-None-Match` at one new
//! name under `.tmp/`. These are samples: a policy that names objects one by
//! one, or another prefix, can answer them otherwise than it answers the
//! real objects, and nothing here speaks for every object.
//!
//! A probe is refused only by an access denial of keys the provider took
//! (403 `AccessDenied`, as `RustFS` and AWS S3 answer a request a policy does
//! not allow; [`Kind::of_denial`]), and accepted only by a 2xx answer. Keys,
//! a signature, a token or a clock that are not taken, a missing bucket, a
//! 404 and anything else are a probe that could not be made. The summary
//! says what was sent and how it was answered, and draws no conclusion
//! about the objects that are there: they were not tried.
//!
//! The probes write: a delete accepted on a versioned bucket leaves a delete
//! marker at a name that never held an object, and a PUT accepted leaves a
//! 5-byte object under `.tmp/`, locked only where the bucket has a default
//! retention. A request sent again after a lost answer can leave more than
//! one at the same name, and a request whose answer was lost may have taken
//! effect though it is a probe that could not be made. The delete probes are in the archival directories on purpose: a
//! policy may allow deletes under `.tmp/` alone, and a probe there would show
//! nothing of the archive. The marker's own name is never probed: a delete
//! there, if the keys may, would hide it.
//!
//! This check does not request `GetBucketVersioning`. It reports versioning
//! only where Object Lock implies it (a bucket with Object Lock is versioned).

use super::{
    S3Store, body,
    error::{Kind, Op},
    lock::Found,
};
use crate::storage::{CatalogObjects, PACK_DIR, spool::Spooled};
use rand::Rng;
use s3m_core::s3::{
    RequestOptions,
    actions::{DeleteObject, PutObjectReader},
};
use sha2::{Digest, Sha256};
use std::fmt;

/// The archival directories a delete is probed in, as a message names them.
pub const FAMILIES: [&str; 4] = [
    PACK_DIR,
    CatalogObjects::Pieces.directory(),
    CatalogObjects::Manifests.directory(),
    "heads",
];

/// How a summary says that the PUT probe was accepted.
const PUT_ACCEPTED: &str = "A PUT without the create-only condition at a new name under .tmp/ was \
     accepted. Whether this key can write over an object that is there was not tried.";

/// How a summary says that the PUT probe was refused, after an accepted
/// delete.
const PUT_REFUSED: &str =
    "The PUT without the create-only condition at a new name under .tmp/ was refused.";

/// What the lock line always ends with: the bucket's default is read, never
/// the retention of a version.
const VERSIONS_UNREAD: &str = "the retention of each version is not read by this command";

/// What a probe found.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Probe {
    /// An access denial of keys the provider took (403 `AccessDenied`).
    Refused,
    /// The provider took the request (a 2xx answer).
    Allowed,
    /// Any other answer, or none: what went wrong.
    Failed(Kind),
}

/// The default retention of a bucket with Object Lock.
#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct Retention {
    pub mode: RetentionMode,
    pub period: Period,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
pub enum RetentionMode {
    Governance,
    Compliance,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
pub enum Period {
    Days(u32),
    Years(u32),
}

/// A bucket's Object Lock configuration.
#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
pub enum Lock {
    /// None, or one that says it is disabled.
    Off,
    /// Enabled, with its default retention if it has one.
    On(Option<Retention>),
}

/// What reading the Object Lock configuration gave.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LockRead {
    Read(Lock),
    /// The provider does not implement the query (501 `NotImplemented`).
    Unsupported,
    /// An access denial of the keys: they may not read the bucket's settings.
    Refused,
    Failed(Kind),
}

/// What [`S3Store::protection`] found at a destination.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Protection {
    pub lock: LockRead,
    /// The delete probe in each of [`FAMILIES`], in that order.
    pub deletes: Vec<(&'static str, Probe)>,
    /// The PUT without `If-None-Match`.
    pub overwrite: Probe,
}

impl fmt::Display for Period {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Days(1) => f.write_str("1 day"),
            Self::Days(days) => write!(f, "{days} days"),
            Self::Years(1) => f.write_str("1 year"),
            Self::Years(years) => write!(f, "{years} years"),
        }
    }
}

impl fmt::Display for RetentionMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Governance => "GOVERNANCE",
            Self::Compliance => "COMPLIANCE",
        })
    }
}

impl Protection {
    /// The Object Lock configuration, in words: what was read of the
    /// bucket's default, never the retention of a version.
    #[must_use]
    pub fn lock_words(&self) -> String {
        match self.lock {
            LockRead::Read(Lock::Off) => {
                format!("off: no default retention was read; {VERSIONS_UNREAD}")
            }
            LockRead::Read(Lock::On(None)) => {
                format!("on: no default retention was read; {VERSIONS_UNREAD}")
            }
            LockRead::Read(Lock::On(Some(Retention { mode, period }))) => {
                format!("on, default retention {mode}, {period}; {VERSIONS_UNREAD}")
            }
            LockRead::Unsupported => {
                format!("not read (the provider does not implement the query); {VERSIONS_UNREAD}")
            }
            LockRead::Refused => {
                format!("not read (this key may not read the bucket's settings); {VERSIONS_UNREAD}")
            }
            LockRead::Failed(kind) => format!("not read ({kind}); {VERSIONS_UNREAD}"),
        }
    }

    /// Versioning, as far as the Object Lock configuration tells it.
    #[must_use]
    pub fn versioning_words(&self) -> &'static str {
        match self.lock {
            LockRead::Read(Lock::On(_)) => "on (Object Lock needs it)",
            _ => "not read (this check does not request bucket versioning)",
        }
    }

    /// The default retention, when the bucket has one.
    #[must_use]
    pub fn retention(&self) -> Option<Retention> {
        match self.lock {
            LockRead::Read(Lock::On(retention)) => retention,
            _ => None,
        }
    }

    /// What each delete probe was answered, one line each.
    #[must_use]
    pub fn delete_lines(&self) -> Vec<String> {
        self.deletes
            .iter()
            .map(|(dir, probe)| {
                format!("a delete at one new name under {dir}/ {}", answered(*probe))
            })
            .collect()
    }

    /// What the overwrite probe was answered.
    #[must_use]
    pub fn overwrite_line(&self) -> String {
        format!(
            "a PUT without the create-only condition at one new name under .tmp/ {}",
            answered(self.overwrite)
        )
    }

    /// The probes that could not be made, in words.
    #[must_use]
    pub fn failures(&self) -> Vec<String> {
        let mut failed: Vec<String> = self
            .deletes
            .iter()
            .filter_map(|(dir, probe)| match probe {
                Probe::Failed(kind) => Some(format!("the delete probe under {dir}/: {kind}")),
                _ => None,
            })
            .collect();
        if let Probe::Failed(kind) = self.overwrite {
            failed.push(format!("the overwrite probe under .tmp/: {kind}"));
        }
        failed
    }

    /// The directories where a delete probe was accepted, as `packs/, heads/`.
    fn deleted_under(&self) -> Vec<String> {
        self.deletes
            .iter()
            .filter(|(_, probe)| *probe == Probe::Allowed)
            .map(|(dir, _)| format!("{dir}/"))
            .collect()
    }

    /// What the probes were sent and how they were answered, in words;
    /// `None` when a probe could not be made, and nothing is said. It draws
    /// no conclusion about the objects that are there, which were not tried.
    #[must_use]
    pub fn summary(&self) -> Option<String> {
        if !self.failures().is_empty() {
            return None;
        }
        let deleted = self.deleted_under();
        let accepted = self.overwrite == Probe::Allowed;
        Some(match deleted.as_slice() {
            [] if accepted => format!(
                "the four deletes at new names were refused. The objects that are there, and \
                 the marker, were not tried. {PUT_ACCEPTED}"
            ),
            [] => "the four deletes at new names and the PUT without the create-only condition \
                 at a new name under .tmp/ were refused. The objects that are there, and the \
                 marker, were not tried."
                .to_string(),
            dirs => format!(
                "WARNING: a delete at a new name under {} was accepted. The objects that are \
                 there were not tried. {}",
                listed(dirs),
                if accepted { PUT_ACCEPTED } else { PUT_REFUSED },
            ),
        })
    }

    /// What the probes may have left at the destination, in words: what an
    /// accepted probe leaves or may leave, what makes it eligible for
    /// removal, and what one that could not be made may have left if its
    /// answer was lost.
    #[must_use]
    pub fn left_behind(&self) -> Vec<String> {
        let mut left = Vec::new();
        let deleted = self.deleted_under().len();
        if deleted > 0 {
            left.push(format!(
                "where the bucket keeps versions, the delete accepted at each of the {deleted} \
                 new name(s) may leave a delete marker at that name, more than one where a \
                 request was sent again after a lost answer (no ordinary listing shows them; a \
                 lifecycle rule that expires delete markers makes a marker eligible for removal \
                 when it is the only version left at its name, which does not hold while the \
                 name has more than one marker, and when the provider runs its lifecycle is the \
                 provider's; an administrator can delete them by version id)"
            ));
        }
        if self.overwrite == Probe::Allowed {
            left.push(
                "a 5-byte object under .tmp/ (more than one if a request was sent again after \
                 a lost answer), locked only where the bucket has a default \
                 retention; a lifecycle rule for .tmp/ makes it eligible for removal by its age \
                 and, where it is locked, once its retention has passed (when the provider runs \
                 its lifecycle is the provider's); the admission sweep of a key that may delete \
                 sends a delete for it, which on a versioned bucket writes a delete marker in \
                 front of it"
                    .to_string(),
            );
        }
        if !self.failures().is_empty() {
            left.push(
                "a probe that could not be made may still have taken effect if its answer was \
                 lost: a delete marker at its new name on a versioned bucket, or a 5-byte \
                 object under .tmp/"
                    .to_string(),
            );
        }
        left
    }
}

/// Directories as a sentence lists them: `heads/`, `each of packs/ and
/// heads/`, `each of packs/, catalog-pieces/ and heads/`.
fn listed(dirs: &[String]) -> String {
    match dirs {
        [rest @ .., last] if !rest.is_empty() => format!("each of {} and {last}", rest.join(", ")),
        _ => dirs.join(", "),
    }
}

/// How a probe was answered, as the end of a sentence.
fn answered(probe: Probe) -> String {
    match probe {
        Probe::Refused => "was refused".to_string(),
        Probe::Allowed => "was ACCEPTED".to_string(),
        Probe::Failed(kind) => format!("could not be probed ({kind})"),
    }
}

impl S3Store {
    /// What these keys may do at this destination right now: see the module
    /// documentation. Every failure is in what it gives.
    pub async fn protection(&self) -> Protection {
        let lock = self.lock_read().await;
        let mut deletes = Vec::with_capacity(FAMILIES.len());
        for dir in FAMILIES {
            deletes.push((dir, self.delete_probe(dir).await));
        }
        let overwrite = match lock {
            LockRead::Read(Lock::On(_)) => self.overwrite_probe(true).await,
            LockRead::Read(Lock::Off) | LockRead::Unsupported => self.overwrite_probe(false).await,
            LockRead::Refused | LockRead::Failed(_) => Probe::Failed(Kind::Protocol(
                "not tried: the bucket's Object Lock settings could not be read, so whether \
                 the PUT needs a checksum is not known",
            )),
        };
        Protection {
            lock,
            deletes,
            overwrite,
        }
    }

    async fn lock_read(&self) -> LockRead {
        match self.read_lock().await {
            Ok(Found::Lock(lock)) => LockRead::Read(lock),
            Ok(Found::Unsupported) => LockRead::Unsupported,
            Err(err) if err.kind == Kind::AccessDenied => LockRead::Refused,
            Err(err) => LockRead::Failed(err.kind),
        }
    }

    /// A delete at a fresh name in `dir` that no object has: refused only by
    /// an access denial of the keys, allowed only by a 2xx answer.
    async fn delete_probe(&self, dir: &'static str) -> Probe {
        let name = self.root().delete_probe(dir, nonce());
        let request = DeleteObject::new(&name);
        let what = format!("the delete probe under {dir}/");
        let sent = self
            .retrying(Op::Delete, &what, || async {
                match request.request(self.s3()).await {
                    Ok(_) => Ok(Probe::Allowed),
                    Err(err) => refused(&err),
                }
            })
            .await;
        sent.unwrap_or_else(|err| Probe::Failed(err.kind))
    }

    /// A PUT of five bytes without `If-None-Match` at a new probe name: a
    /// provider that enforces create-only refuses it whatever is at the
    /// name.
    async fn overwrite_probe(&self, checksum: bool) -> Probe {
        let name = self.root().probe(nonce());
        let bytes = b"probe";
        let blob = Spooled::of(bytes.to_vec());
        let len = blob.digest().len;
        let sha256: [u8; 32] = Sha256::digest(bytes).into();
        let sent = self
            .retrying(Op::Put, &"the overwrite probe", || async {
                let reader = body::PartReader::new(&blob, 0..len);
                let put = PutObjectReader::new(&name, reader, len, sha256);
                let put = if checksum { put.checksum_sha256() } else { put };
                match put.request(self.s3(), &RequestOptions::new()).await {
                    Ok(_) => Ok(Probe::Allowed),
                    Err(err) => refused(&err),
                }
            })
            .await;
        sent.unwrap_or_else(|err| Probe::Failed(err.kind))
    }
}

/// A probe's failure `err`: a refusal when it is an access denial of the
/// keys, else the kind of failure (tried again when it is transient).
fn refused(err: &s3m_core::s3::Error) -> Result<Probe, Kind> {
    match Kind::of_denial(err) {
        Kind::AccessDenied => Ok(Probe::Refused),
        kind => Err(kind),
    }
}

/// A fresh random name part.
fn nonce() -> u128 {
    let mut nonce = [0_u8; 16];
    rand::rng().fill_bytes(&mut nonce);
    u128::from_be_bytes(nonce)
}

#[cfg(test)]
mod tests;
