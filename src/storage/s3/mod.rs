//! S3 destinations: the target that names one (`target`), the client of its
//! host (`open`), the names of a backup's objects in its bucket (`names`),
//! and the store (`S3Store`) that reads (`read`, `list`) and writes them.
//!
//! The store fails closed: an answer counts only when it is the one S3
//! documents (the client is strict about the status), a page of a listing
//! only when it answers the request it was sent for, and an absence only when
//! a listing confirms it. What leaves this module as an error is an
//! [`S3Error`], which shows nothing of an answer.

mod body;
pub(crate) mod canary;
mod delete;
pub mod error;
pub(crate) mod head_history;
mod list;
mod lock;
mod multipart;
pub mod names;
mod objects;
pub mod open;
mod pack_history;
mod probe;
mod proof_xml;
pub mod protection;
mod r2;
mod read;
pub mod target;
mod versioning;
mod write;

#[cfg(test)]
pub(crate) mod mock;
#[cfg(test)]
pub(crate) use read::RANGE_UNREACHABLE;
pub(super) use read::strong_tag;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_answers;
#[cfg(test)]
mod tests_lock;
#[cfg(test)]
mod tests_outage;
#[cfg(test)]
mod tests_retention;

use self::{
    error::{Kind, Op, S3Error},
    names::Root,
    target::S3Target,
};
use crate::storage::{
    Namespace, ObjectKey,
    retention::{Clock, Retention},
};
use s3m_core::s3::S3;
use std::{
    any::Any,
    fmt,
    future::Future,
    sync::{Arc, Mutex},
    time::{Duration, SystemTime},
};
use tokio::time::Instant;

pub(crate) type OutageWarning = fn(&str);

/// Whether `etag` is an `ETag` that says something: a tag in quotes, weak or
/// not, with something in the quotes. A tag of quotes alone, or of blanks,
/// tells no object.
pub(super) fn is_etag(etag: &str) -> bool {
    let tag = etag.trim();
    let tag = tag.strip_prefix("W/").unwrap_or(tag);
    // Quoted, as HTTP has it; bare, as some providers give it. Either way
    // visible ASCII with no quote inside, and something there.
    let inner = match tag.strip_prefix('"') {
        Some(rest) => match rest.strip_suffix('"') {
            Some(inner) => inner,
            None => return false,
        },
        None => tag,
    };
    !inner.is_empty()
        && inner
            .bytes()
            .all(|byte| byte.is_ascii_graphic() && byte != b'"')
}

/// The parts of one upload that are sent at once.
const PARTS_PER_UPLOAD: usize = 4;
/// The parts of a store's uploads that are sent at once.
const PARTS_IN_FLIGHT: usize = 8;

/// How the store goes about its requests: the default, and others only in
/// this module's tests.
#[derive(Clone, Copy, Debug)]
struct Policy {
    /// How many times a request is sent under the ordinary rules.
    tries: u32,
    /// The pause before the first retry, doubled for each one after it.
    pause: Duration,
    /// How many keys a page of a listing asks for.
    page: u32,
    /// The length of a part, and the threshold for proved multipart uploads.
    part: u64,
    /// The maximum length of a single PUT.
    single_put: u64,
    /// The most parts an upload has: a blob longer than this many parts goes
    /// up in longer ones.
    max_parts: u64,
}

/// The length of a part (`Policy::part`), and of the parts whose SHA-256 a
/// spool takes as a blob is written for an S3 destination.
pub const PART: u64 = 128 << 20;

impl Default for Policy {
    fn default() -> Self {
        Self {
            tries: 4,
            pause: Duration::from_millis(500),
            page: 1000,
            part: PART,
            single_put: multipart::MAX_PART,
            max_parts: 10_000,
        }
    }
}

impl Policy {
    const OUTAGE_BOUND: Duration = Duration::from_mins(3);
    const OUTAGE_PAUSE_CAP: Duration = Duration::from_secs(15);
}

struct Patience {
    since: Option<Instant>,
    episode: u64,
    warn: Option<OutageWarning>,
    warned: bool,
}

#[derive(Default)]
struct Tries {
    spent: u32,
    losses: u32,
    extended: Option<u64>,
}

impl Tries {
    fn spend(&mut self) -> u32 {
        self.spent += std::mem::take(&mut self.losses) + 1;
        self.extended = None;
        self.spent
    }
}

#[derive(Debug, Default, Clone, Copy)]
enum Multipart {
    #[default]
    Unproved,
    Proved,
    Ignored,
}

/// The buckets a command has proved to refuse a create over an object, and
/// what the proof found of completions. A command that opens a bucket more
/// than once probes it once.
#[derive(Debug, Default)]
pub struct CreateProofs {
    pub(crate) keep_staging: std::sync::OnceLock<()>,
    found: Mutex<std::collections::BTreeMap<String, Multipart>>,
    /// The places that a prune found versioned: a key-only delete there
    /// leaves a delete marker, and its key may not allow one.
    versioned: Mutex<std::collections::BTreeSet<String>>,
}

struct Inner {
    history_proof: tokio::sync::OnceCell<bool>,
    s3: S3,
    root: Root,
    bucket: String,
    /// What the destination is called in a message.
    label: String,
    policy: Policy,
    multipart: Mutex<Multipart>,
    patience: Mutex<Option<Patience>>,
    #[cfg(test)]
    retry_time: Option<Arc<mock::RetryTime>>,
    /// The parts that may be on their way at once, from every upload of the
    /// store.
    parts: Arc<tokio::sync::Semaphore>,
}

/// The objects of a backup at an S3 destination.
#[derive(Clone)]
pub struct S3Store {
    inner: Arc<Inner>,
    /// What the store keeps alive while it is used (a share of the lock).
    guard: Option<Arc<dyn Any + Send + Sync>>,
    restoring: bool,
    admin: bool,
    prune: r2::Mode,
    prune_signer: Option<[u8; 32]>,
    /// Whether every create carries a SHA-256 checksum: the bucket has
    /// Object Lock on (`with_write_settings`).
    checksummed: bool,
    /// The explicit retention every archival create carries, agreed with the
    /// bucket at `with_write_settings`.
    retention: Option<Retention>,
    clock: Clock,
}

impl fmt::Debug for S3Store {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("S3Store").field(&self.inner.label).finish()
    }
}

/// Where the objects of an S3 destination are: the origin its client sends
/// to (scheme, host and port, as s3m builds them with the bucket; not the
/// signing region), and the parts of the whole path below it (the path of
/// the endpoint, the bucket of a path-style endpoint, and the prefix). Two
/// destinations whose places nest are one inside the other, whatever their
/// hosts are called and however the endpoint and the bucket share the path.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Place {
    origin: String,
    /// Bytes, as the server reads them: an escape need not be of text.
    path: Vec<Vec<u8>>,
    /// A prefixless R2 target already reserves its entire bucket.
    sibling: bool,
}

/// `segment` with each `%` and two hex digits as the byte they name (as a
/// server reads a path), whether or not the bytes are text.
fn percent_decoded(segment: &str) -> Vec<u8> {
    let bytes = segment.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while let Some(&byte) = bytes.get(at) {
        let hex = |offset: usize| {
            bytes
                .get(at + offset)
                .and_then(|digit| char::from(*digit).to_digit(16))
        };
        if let (b'%', Some(high), Some(low)) = (byte, hex(1), hex(2)) {
            out.push(u8::try_from(high * 16 + low).unwrap_or(b'%'));
            at += 3;
        } else {
            out.push(byte);
            at += 1;
        }
    }
    out
}

impl Place {
    /// The place of `target`, through the host in the s3m config `config`.
    ///
    /// # Errors
    /// Returns an [`open::OpenError`] when the host gives no client.
    pub fn of(
        target: &target::S3Target,
        config: &std::path::Path,
    ) -> Result<Self, open::OpenError> {
        let s3 = open::client(target, config)?;
        let url = s3
            .endpoint()
            .map_err(|_| open::OpenError::NoEndpoint(target.host().to_string()))?;
        Ok(Self::at(&url, target.prefix()))
    }

    /// The place of the objects under `prefix` at the URL `url`.
    fn at(url: &url::Url, prefix: Option<&str>) -> Self {
        // Compared as the server reads them: `%62` is `b`, and `%2F` is a
        // separator.
        let mut path: Vec<Vec<u8>> = url.path_segments().map_or_else(Vec::new, |segments| {
            segments
                .flat_map(|segment| {
                    percent_decoded(segment)
                        .split(|byte| *byte == b'/')
                        .filter(|part| !part.is_empty())
                        .map(<[u8]>::to_vec)
                        .collect::<Vec<_>>()
                })
                .collect()
        });
        if let Some(prefix) = prefix {
            path.extend(prefix.split('/').map(|part| part.as_bytes().to_vec()));
        }
        Self {
            origin: url.origin().ascii_serialization(),
            path,
            sibling: prefix.is_some() && r2::Mode::direct(url),
        }
    }

    /// Whether `segment` is one of the segments of the whole path (the
    /// endpoint's, the bucket's when it is in the path, the prefix's).
    #[must_use]
    pub fn has_segment(&self, segment: &str) -> bool {
        self.path.iter().any(|part| part == segment.as_bytes())
    }

    /// Whether one of `self` and `other` is in the other (or they are one).
    #[must_use]
    pub fn nests(&self, other: &Self) -> bool {
        self.origin == other.origin
            && (self.path.starts_with(&other.path) || other.path.starts_with(&self.path))
    }

    /// Whether `other` starts at or below this destination's R2 staging prefix.
    pub(crate) fn staging_contains(&self, other: &Self) -> bool {
        let Some((last, parent)) = self.path.split_last() else {
            return false;
        };
        self.sibling
            && self.origin == other.origin
            && other
                .path
                .strip_prefix(parent)
                .and_then(|tail| tail.first())
                .and_then(|segment| segment.strip_suffix(b".tmp"))
                == Some(last.as_slice())
    }
}

/// A store against a bucket on loopback, for the tests of what works
/// through any store.
#[cfg(test)]
pub(crate) async fn mocked() -> anyhow::Result<(mock::Mock, S3Store)> {
    tests::store().await
}

impl S3Store {
    #[cfg(test)]
    pub(crate) fn test_part_size(mut self, part: u64) -> anyhow::Result<Self> {
        let inner = Arc::get_mut(&mut self.inner)
            .ok_or_else(|| anyhow::anyhow!("the test store was already shared"))?;
        inner.policy.part = part;
        Ok(self)
    }

    /// The store of the backup of `namespace` at `target`, through the client
    /// of the target's host in the s3m config file `config`
    /// ([`open::client`], checked there).
    ///
    /// # Errors
    /// Returns an [`open::OpenError`].
    pub fn open(
        target: &S3Target,
        namespace: &Namespace,
        config: &std::path::Path,
    ) -> Result<Self, open::OpenError> {
        let s3 = open::client(target, config)?;
        Ok(Self::new(s3, target, namespace, Policy::default()))
    }

    pub(crate) fn for_prune(
        target: &S3Target,
        namespace: &Namespace,
        routine_config: &std::path::Path,
        admin_config: Option<&std::path::Path>,
    ) -> anyhow::Result<Self> {
        let (routine, admin, signer) = open::prune_clients(target, routine_config, admin_config)?;
        let endpoint = |client: &S3| {
            client
                .endpoint()
                .map_err(|_| anyhow::anyhow!("invalid S3 endpoint"))
        };
        let url = endpoint(admin.as_ref().unwrap_or(&routine))?;
        if admin.is_some() {
            anyhow::ensure!(
                Place::at(&endpoint(&routine)?, target.prefix())
                    == Place::at(&url, target.prefix()),
                "the S3 admin endpoint does not match the routine destination"
            );
        }
        let override_key = admin.is_some();
        let mut store = Self::new(
            admin.unwrap_or(routine),
            target,
            namespace,
            Policy::default(),
        );
        store.admin = override_key;
        store.prune_signer = Some(signer);
        Ok(store)
    }

    /// The store through `s3`, a client of the target's host and bucket
    /// that [`open`] made, with `policy`.
    fn new(s3: S3, target: &S3Target, namespace: &Namespace, policy: Policy) -> Self {
        // Classify the effective client, before test routing, for enrollment
        // and admission as well as prune. Never infer R2 from an error.
        let prune = s3
            .endpoint()
            .map_or(r2::Mode::Strict, |url| r2::Mode::at(&url));
        let root = match prune {
            r2::Mode::Strict | r2::Mode::Jurisdiction => Root::new(target.prefix(), namespace),
            r2::Mode::R2(_) => Root::r2(target.prefix(), namespace),
        };
        #[cfg(test)]
        let s3 = mock::route(s3);
        let policy = Policy {
            tries: policy.tries.max(1),
            page: policy.page.max(1),
            part: policy.part.max(1),
            max_parts: policy.max_parts.max(1),
            ..policy
        };
        Self {
            inner: Arc::new(Inner {
                history_proof: tokio::sync::OnceCell::new(),
                s3,
                root,
                bucket: target.bucket().to_string(),
                label: target.to_string(),
                policy,
                multipart: Mutex::default(),
                patience: Mutex::default(),
                #[cfg(test)]
                retry_time: mock::RETRY_TIME.try_with(Arc::clone).ok(),
                parts: Arc::new(tokio::sync::Semaphore::new(PARTS_IN_FLIGHT)),
            }),
            guard: None,
            restoring: false,
            admin: false,
            prune,
            prune_signer: None,
            checksummed: false,
            retention: None,
            clock: Arc::new(SystemTime::now),
        }
    }

    /// This store, keeping `guard` alive for as long as it or a clone of it
    /// is.
    #[must_use]
    pub fn holding(mut self, guard: Arc<dyn Any + Send + Sync>) -> Self {
        self.guard = Some(guard);
        self
    }

    /// Restore tries the other sources when a connection cannot be made.
    pub(crate) fn for_restore(mut self) -> Self {
        self.restoring = true;
        self
    }

    pub(crate) fn admitted_for_writes(&self, warn: Option<OutageWarning>) {
        self.inner
            .patience
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get_or_insert(Patience {
                since: None,
                episode: 0,
                warn,
                warned: false,
            });
    }

    fn is_admitted(&self) -> bool {
        self.inner
            .patience
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .is_some()
    }

    fn observe(&self, kind: Option<Kind>) -> Option<(Instant, u64)> {
        let mut state = self
            .inner
            .patience
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let state = state.as_mut()?;
        match kind {
            Some(kind) if kind.connection_lost() => {
                let since = *state.since.get_or_insert_with(|| retry_now(&self.inner));
                Some((since, state.episode))
            }
            Some(Kind::Timeout | Kind::Local) => None,
            _ => {
                if state.since.take().is_some() {
                    state.episode = state.episode.wrapping_add(1);
                }
                state.warned = false;
                None
            }
        }
    }

    async fn retry_after(&self, op: Op, kind: Kind, tries: &mut Tries, eligible: bool) -> bool {
        let since = self.observe(Some(kind));
        if !eligible || (self.restoring && op == Op::Get && kind == Kind::Unreachable) {
            return false;
        }
        let Some((since, episode)) = since else {
            return self.retry_ordinary(tries).await;
        };
        let deadline = since + Policy::OUTAGE_BOUND;
        let now = retry_now(&self.inner);
        // Another request answered between sends. Charge the loss in the
        // new episode to the ordinary budget before extending again.
        if tries.extended.is_some_and(|old| old != episode) {
            return self.retry_ordinary(tries).await;
        }
        if tries.extended.is_none() {
            if now >= deadline {
                return self.retry_ordinary(tries).await;
            }
            tries.losses += 1;
            let used = tries.spent + tries.losses;
            if used < self.inner.policy.tries {
                sleep_retry_until(&self.inner, (now + self.pause(used, None)).min(deadline)).await;
                return true;
            }
        }
        if now >= deadline {
            return false;
        }
        let pause = self
            .pause(self.inner.policy.tries, Some(Policy::OUTAGE_PAUSE_CAP))
            .max(Duration::from_millis(1));
        let next = now + pause;
        sleep_retry_until(&self.inner, next.min(deadline)).await;
        let warn = {
            let mut state = self
                .inner
                .patience
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let Some(state) = state.as_mut() else {
                return false;
            };
            if state.episode != episode {
                // The connection just came back: give an ordinary allowance
                // instead of an extended retry against the old clock. This
                // can happen once per episode change and spends ordinary budget.
                tries.losses = 0;
                return tries.spend() < self.inner.policy.tries;
            }
            if retry_now(&self.inner) >= deadline {
                return false;
            }
            let warn = (!state.warned).then_some(state.warn).flatten();
            state.warned = true;
            warn
        };
        // Once extended, this streak does not take ordinary tries away
        // from failures that occur after the outage.
        tries.losses = 0;
        tries.extended = Some(episode);
        if let Some(warn) = warn {
            warn(self.label());
        }
        true
    }

    async fn retry_ordinary(&self, tries: &mut Tries) -> bool {
        let used = tries.spend();
        if used >= self.inner.policy.tries {
            return false;
        }
        sleep_retry_until(&self.inner, retry_now(&self.inner) + self.pause(used, None)).await;
        true
    }

    /// What the destination is called in a message.
    #[must_use]
    pub fn label(&self) -> &str {
        &self.inner.label
    }

    pub(crate) fn uses_admin_config(&self) -> bool {
        self.admin
    }

    fn s3(&self) -> &S3 {
        &self.inner.s3
    }

    fn root(&self) -> &Root {
        &self.inner.root
    }

    pub(crate) fn name(&self, key: &ObjectKey) -> String {
        self.inner.root.name(key)
    }

    /// The error of `op` on `object` (as a message names it).
    fn error(&self, op: Op, object: impl fmt::Display, kind: Kind) -> S3Error {
        S3Error {
            op,
            destination: self.inner.label.clone(),
            object: object.to_string(),
            kind: match kind {
                Kind::AccessDenied if self.admin => Kind::AdminAccessDenied,
                Kind::NotAccepted(status, code) if self.admin => {
                    Kind::AdminNotAccepted(status, code)
                }
                other => other,
            },
            clock_skew: None,
            clock_refused: false,
            admin: self.admin,
        }
    }

    /// The error of a request that failed with `err`. A clock that the server
    /// names in its refusal changes the advice, never the kind.
    fn error_of(
        &self,
        op: Op,
        object: &dyn std::fmt::Display,
        err: &s3m_core::s3::Error,
    ) -> S3Error {
        let kind = Kind::of(err);
        S3Error {
            clock_refused: kind.refuses_keys() && err.code() == Some("RequestTimeTooSkewed"),
            ..self.error(op, object, kind)
        }
    }

    /// Send what `send` sends until it is answered, or fails in a way that
    /// is not transient, or the tries run out.
    async fn retrying<T, F, Fut>(
        &self,
        op: Op,
        object: &(dyn fmt::Display + Sync),
        mut send: F,
    ) -> Result<T, S3Error>
    where
        F: FnMut() -> Fut,
        Fut: Future<Output = Result<T, Kind>>,
    {
        let mut tries = Tries::default();
        loop {
            match send().await {
                Ok(answer) => {
                    self.observe(None);
                    return Ok(answer);
                }
                Err(kind) => {
                    if !self
                        .retry_after(op, kind, &mut tries, kind.is_transient())
                        .await
                    {
                        return Err(self.error(op, object, kind));
                    }
                }
            }
        }
    }

    /// The pause before try `tried + 1`: the policy's pause doubled for each
    /// try after the first, between half of it and all of it.
    fn pause(&self, tried: u32, cap: Option<Duration>) -> Duration {
        let full = self
            .inner
            .policy
            .pause
            .saturating_mul(1 << tried.saturating_sub(1).min(16));
        cap.map_or(full, |cap| full.min(cap))
            .mul_f64(0.5 + rand::random::<f64>() / 2.0)
    }
}

fn retry_now(#[cfg(test)] inner: &Inner, #[cfg(not(test))] _: &Inner) -> Instant {
    #[cfg(test)]
    if let Some(time) = &inner.retry_time {
        return time.now();
    }
    Instant::now()
}

async fn sleep_retry_until(#[cfg(test)] inner: &Inner, #[cfg(not(test))] _: &Inner, next: Instant) {
    #[cfg(test)]
    if let Some(time) = &inner.retry_time {
        time.advance_to(next);
        tokio::task::yield_now().await;
        return;
    }
    tokio::time::sleep_until(next).await;
}
