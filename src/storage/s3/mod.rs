//! S3 destinations: the target that names one (`target`), the client of its
//! host (`open`), the names of a backup's objects in its bucket (`names`),
//! and the store (`S3Store`) that reads (`read`, `list`) and writes them.
//!
//! The store fails closed: an answer counts only when it is the one S3
//! documents (the client is strict about the status), a page of a listing
//! only when it answers the request it was sent for, and an absence only when
//! a listing confirms it. What leaves this module as an error is an
//! [`S3Error`], which shows nothing of an answer.

// The engine does not open an S3 store yet (#34): until it does, what only
// the engine will call is not used.
#![allow(dead_code)]

mod body;
pub mod error;
mod list;
mod multipart;
pub mod names;
mod objects;
pub mod open;
mod read;
pub mod target;
mod write;

#[cfg(test)]
pub(crate) mod mock;
#[cfg(test)]
mod tests;

use self::{
    error::{Kind, Op, S3Error},
    names::Root,
    target::S3Target,
};
use crate::storage::{Namespace, ObjectKey};
use s3m_core::s3::S3;
use std::{any::Any, fmt, future::Future, sync::Arc, time::Duration};

/// The parts of one upload that are sent at once.
const PARTS_PER_UPLOAD: usize = 4;
/// The parts of a store's uploads that are sent at once.
const PARTS_IN_FLIGHT: usize = 8;

/// How the store goes about its requests.
#[derive(Clone, Copy, Debug)]
pub struct Policy {
    /// How many times a request is sent at most.
    pub tries: u32,
    /// The pause before the first retry, doubled for each one after it.
    pub pause: Duration,
    /// How many keys a page of a listing asks for.
    pub page: u32,
    /// The length of a part: a blob longer than one goes up in parts.
    pub part: u64,
    /// The most parts an upload has: a blob longer than this many parts goes
    /// up in longer ones.
    pub max_parts: u64,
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
            max_parts: 10_000,
        }
    }
}

struct Inner {
    s3: S3,
    root: Root,
    bucket: String,
    /// What the destination is called in a message.
    label: String,
    policy: Policy,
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
}

impl fmt::Debug for S3Store {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("S3Store").field(&self.inner.label).finish()
    }
}

impl S3Store {
    /// The store of the backup of `namespace` at `target`, through `s3`, a
    /// client of the target's host and bucket (`open`).
    #[must_use]
    pub fn new(s3: S3, target: &S3Target, namespace: &Namespace, policy: Policy) -> Self {
        Self {
            inner: Arc::new(Inner {
                s3,
                root: Root::new(target.prefix(), namespace),
                bucket: target.bucket().to_string(),
                label: target.to_string(),
                policy,
                parts: Arc::new(tokio::sync::Semaphore::new(PARTS_IN_FLIGHT)),
            }),
            guard: None,
        }
    }

    /// This store, keeping `guard` alive for as long as it or a clone of it
    /// is.
    #[must_use]
    pub fn holding(mut self, guard: Arc<dyn Any + Send + Sync>) -> Self {
        self.guard = Some(guard);
        self
    }

    /// What the destination is called in a message.
    #[must_use]
    pub fn label(&self) -> &str {
        &self.inner.label
    }

    fn s3(&self) -> &S3 {
        &self.inner.s3
    }

    fn root(&self) -> &Root {
        &self.inner.root
    }

    fn name(&self, key: &ObjectKey) -> String {
        self.inner.root.name(key)
    }

    /// The error of `op` on `object` (as a message names it).
    fn error(&self, op: Op, object: impl fmt::Display, kind: Kind) -> S3Error {
        S3Error {
            op,
            destination: self.inner.label.clone(),
            object: object.to_string(),
            kind,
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
        let mut tried = 0;
        loop {
            tried += 1;
            match send().await {
                Ok(answer) => return Ok(answer),
                Err(kind) => {
                    if !kind.is_transient() || tried >= self.inner.policy.tries {
                        return Err(self.error(op, object, kind));
                    }
                    tracing::debug!(destination = %self.inner.label, %op, %kind, tried, "retrying");
                    tokio::time::sleep(self.pause(tried)).await;
                }
            }
        }
    }

    /// The pause before try `tried + 1`: the policy's pause doubled for each
    /// try after the first, between half of it and all of it.
    fn pause(&self, tried: u32) -> Duration {
        let full = self
            .inner
            .policy
            .pause
            .saturating_mul(1 << tried.saturating_sub(1).min(16));
        full.mul_f64(0.5 + rand::random::<f64>() / 2.0)
    }
}
