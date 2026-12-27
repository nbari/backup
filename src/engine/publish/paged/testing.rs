use crate::utils::hash::BlobDigest;
use anyhow::Result;
use std::{path::PathBuf, sync::Arc};

#[derive(Debug, PartialEq)]
pub(in crate::engine) enum Event {
    Reserved,
    Snapshot(PathBuf),
    Hashed(PathBuf),
    Intent,
    KeepingAttempt(i64),
    Kept,
    Piece(i64, BlobDigest),
    /// Before anything of the end of a publication is sent there.
    Finishing(i64),
    Manifest(i64),
    Head(i64),
    Acknowledged(i64),
    Cleaned,
    CheckedCredit(i64, u64),
    WithdrewCredit(i64),
    CheckedHead(i64),
}

pub(super) type Hook = Arc<dyn Fn(Event) -> Result<()> + Send + Sync>;

tokio::task_local! {
    static PAGED: Hook;
}

pub(in crate::engine) fn with_hook<T>(
    hook: impl Fn(Event) -> Result<()> + Send + Sync + 'static,
    future: impl Future<Output = T>,
) -> impl Future<Output = T> {
    PAGED.scope(Arc::new(hook), Box::pin(future))
}

pub(super) fn hook() -> Hook {
    PAGED
        .try_with(Arc::clone)
        .unwrap_or_else(|_| Arc::new(|_| Ok(())))
}

pub(in crate::engine) fn hit(event: Event) -> Result<()> {
    PAGED.try_with(|hook| hook(event)).unwrap_or(Ok(()))
}
