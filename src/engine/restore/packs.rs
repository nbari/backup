//! Read a pack's needed bytes and authenticate each encoding before use.

use super::{
    Context, Source,
    plan::{Encoding, Pack, Plan},
};
use crate::{
    db::sqlite::SqliteCatalog,
    storage::{
        BlobStore, ObjectKey, OtherLength, Store,
        s3::error::{Kind, S3Error},
        spool::{Scratch, Spooled},
    },
    utils::{chunk::PackKey, hash::BlobDigest},
};
use anyhow::{Context as _, Result, ensure};
use std::{
    collections::{HashSet, VecDeque},
    ops::Range,
    sync::Mutex,
};
use tokio::task::JoinHandle;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

/// Two requested ranges this close go in one request.
const RANGE_GAP: u64 = 256 * 1024;
const KEY_CACHE_LEN: usize = 16;

#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Event {
    Fetching,
    Fetched,
    Decoding,
    Decoded,
}

#[cfg(test)]
pub(super) type Hook = std::sync::Arc<dyn Fn(Event, crate::storage::PackHash) + Send + Sync>;

#[cfg(test)]
tokio::task_local! {
    pub(super) static WATCH: Hook;
}

#[cfg(test)]
fn notify(event: Event, key: &ObjectKey) {
    if let ObjectKey::Pack(hash, _) = key {
        let _ = WATCH.try_with(|watch| watch(event, *hash));
    }
}

type CachedKey = (i64, Result<Box<PackKey>, String>);

pub(super) struct PackKeys {
    recipient: PublicKey,
    recent: Mutex<VecDeque<CachedKey>>,
}

impl PackKeys {
    pub fn new(recipient: PublicKey) -> Self {
        Self {
            recipient,
            recent: Mutex::default(),
        }
    }

    fn with_key<T>(
        &self,
        catalog: &SqliteCatalog,
        private_key: &StaticSecret,
        id: i64,
        open: impl FnOnce(&PackKey) -> Result<T>,
    ) -> Result<T> {
        let mut recent = self
            .recent
            .lock()
            .map_err(|_| anyhow::anyhow!("pack key cache failed"))?;
        let entry = recent
            .iter()
            .position(|(key, _)| *key == id)
            .and_then(|at| recent.remove(at));
        let entry = if let Some(entry) = entry {
            entry
        } else {
            let wrap = catalog.pack_key_wrap(id, &self.recipient)?;
            let key = PackKey::unwrap(&wrap, private_key)
                .map(Box::new)
                .map_err(|err| format!("cannot unwrap pack key: {err:#}"));
            (id, key)
        };
        let result = match &entry.1 {
            Ok(key) => open(key),
            Err(err) => Err(anyhow::anyhow!("{err}")),
        };
        recent.push_front(entry);
        recent.truncate(KEY_CACHE_LEN);
        result
    }
}

/// Choose the next merged range without retaining the ranges of the pack.
fn next_range(plan: &Plan, pack: &Pack, start: u64) -> Result<Option<Range<u64>>> {
    let mut after = (-1, 0);
    let mut merged: Option<Range<u64>> = None;
    loop {
        let encodings = plan.encodings(pack.id, after, &(start..pack.len))?;
        let mut more = false;
        for encoding in encodings {
            let encoding = encoding?;
            after = (encoding.offset, encoding.id);
            more = true;
            let start = u64::try_from(encoding.offset)?;
            let range = start..start + encoding.digest.len;
            match merged.as_mut() {
                None => merged = Some(range),
                Some(previous) if range.start <= previous.end.saturating_add(RANGE_GAP) => {
                    previous.end = previous.end.max(range.end);
                }
                Some(_) => return Ok(merged),
            }
        }
        if !more {
            return Ok(merged);
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
struct Request {
    pack: i64,
    source: i64,
    key: ObjectKey,
    range: Range<u64>,
    whole: bool,
}

impl Request {
    fn new(pack: &Pack, source: &Source, range: Range<u64>, whole: bool) -> Self {
        Self {
            pack: pack.id,
            source: source.id,
            key: ObjectKey::Pack(pack.hash, pack.len),
            range,
            whole,
        }
    }

    async fn fetch(&self, store: &Store, scratch: &Scratch) -> Result<Spooled> {
        #[cfg(test)]
        notify(Event::Fetching, &self.key);
        let pending = scratch.spool();
        let spool = if self.whole {
            store
                .get_whole_into(&self.key, self.range.end, pending)
                .await
                .map_err(|err| {
                    if err.is::<OtherLength>() {
                        err.context("cannot read bytes of the expected pack")
                    } else {
                        err
                    }
                })
        } else {
            store
                .get_range_into(&self.key, self.range.clone(), pending)
                .await
        }?;
        #[cfg(test)]
        notify(Event::Fetched, &self.key);
        Ok(spool.finish())
    }
}

struct Prefetch {
    request: Request,
    task: JoinHandle<Result<Spooled>>,
}

impl Drop for Prefetch {
    fn drop(&mut self) {
        self.task.abort();
    }
}

pub(super) struct Reads<'a, 'b> {
    context: &'a Context<'b>,
    plan: &'a Plan,
    scratch: &'a Scratch,
    down: HashSet<i64>,
    ahead: Option<Prefetch>,
}

impl<'a, 'b> Reads<'a, 'b> {
    pub fn new(context: &'a Context<'b>, plan: &'a Plan, scratch: &'a Scratch) -> Self {
        Self {
            context,
            plan,
            scratch,
            down: HashSet::new(),
            ahead: None,
        }
    }

    fn prefetch(&mut self, source: &Source, request: Request) {
        let store = source.store.clone();
        let scratch = self.scratch.clone();
        let fetch = request.clone();
        let (key, range) = (&request.key, &request.range);
        tracing::debug!(%key, ?range, "queued restore prefetch");
        let fetch = async move {
            let (key, range) = (&fetch.key, &fetch.range);
            tracing::debug!(%key, ?range, "started restore prefetch");
            let result = fetch.fetch(&store, &scratch).await;
            tracing::debug!(%key, ?range, "finished restore prefetch");
            result
        };
        #[cfg(test)]
        let fetch = WATCH.scope(
            WATCH
                .try_with(Clone::clone)
                .unwrap_or_else(|_| std::sync::Arc::new(|_, _| {})),
            fetch,
        );
        let task = tokio::spawn(fetch);
        self.ahead = Some(Prefetch { request, task });
    }

    fn prefetch_next_pack(&mut self, pack: &Pack) -> Result<()> {
        if self.ahead.is_some() || self.plan.bytes_needed(pack.id)? == 0 {
            return Ok(());
        }
        for recorded in [true, false] {
            for source in self.context.sources {
                if self.down.contains(&source.id)
                    || self.plan.holder(pack.id, source.id)? != recorded
                {
                    continue;
                }
                if let Some(request) = self.request(pack, source, 0)? {
                    self.prefetch(source, request);
                }
                return Ok(());
            }
        }
        Ok(())
    }

    fn request(&self, pack: &Pack, source: &Source, start: u64) -> Result<Option<Request>> {
        let whole = start == 0 && self.plan.bytes_needed(pack.id)? > pack.len / 2;
        let range = if whole {
            Some(0..pack.len)
        } else {
            next_range(self.plan, pack, start)?
        };
        Ok(range.map(|range| {
            // Earlier chunks may have narrowed this request while it was
            // in flight. The superset still holds every needed byte.
            if let Some(ahead) = &self.ahead
                && ahead.request.pack == pack.id
                && ahead.request.source == source.id
                && ahead.request.range.start >= start
                && ahead.request.range.start <= range.start
                && ahead.request.range.end >= range.end
            {
                return ahead.request.clone();
            }
            Request::new(pack, source, range, whole)
        }))
    }

    async fn fetch(&mut self, source: &Source, request: &Request) -> Result<Spooled> {
        if self
            .ahead
            .as_ref()
            .is_some_and(|ahead| ahead.request == *request)
            && let Some(mut ahead) = self.ahead.take()
        {
            return (&mut ahead.task).await?;
        }
        if self
            .ahead
            .as_ref()
            .is_some_and(|ahead| ahead.request.pack == request.pack)
            && let Some((id, err)) = self.settle_prefetch().await
            && id == source.id
        {
            return Err(err);
        }
        request.fetch(&source.store, self.scratch).await
    }

    async fn settle_prefetch(&mut self) -> Option<(i64, anyhow::Error)> {
        if let Some(mut ahead) = self.ahead.take() {
            // A blocking backend may still be filling the spool. Let it
            // finish before another request takes its slot.
            if let Ok(Err(err)) = (&mut ahead.task).await
                && source_failed(&err)
            {
                self.down.insert(ahead.request.source);
                return Some((ahead.request.source, err));
            }
        }
        None
    }

    /// Try recorded holders before the remaining destinations.
    pub async fn read_pack(
        &mut self,
        pack: &Pack,
        next: Option<&Pack>,
        mut consume: impl FnMut(i64, &[u8], bool) -> Result<()>,
    ) -> Result<()> {
        for recorded in [true, false] {
            for source in self.context.sources {
                if self.plan.bytes_needed(pack.id)? == 0 {
                    break;
                }
                if self.down.contains(&source.id)
                    || self.plan.holder(pack.id, source.id)? != recorded
                {
                    continue;
                }
                self.read_source(pack, next, source, u8::from(!recorded), &mut consume)
                    .await?;
            }
        }
        if self
            .ahead
            .as_ref()
            .is_some_and(|ahead| ahead.request.pack == pack.id)
        {
            let _ = self.settle_prefetch().await;
        }
        Ok(())
    }

    async fn read_source(
        &mut self,
        pack: &Pack,
        next: Option<&Pack>,
        source: &Source,
        priority: u8,
        consume: &mut impl FnMut(i64, &[u8], bool) -> Result<()>,
    ) -> Result<()> {
        let mut end = 0;
        while let Some(request) = self.request(pack, source, end)? {
            end = request.range.end;
            match self.fetch(source, &request).await {
                Ok(blob) => {
                    if self.ahead.is_none() {
                        if let Some(ahead) = self.request(pack, source, end)? {
                            self.prefetch(source, ahead);
                        } else if let Some(next) = next {
                            self.prefetch_next_pack(next)?;
                        }
                    }
                    let damaged = request.whole && blob.digest().hash != *pack.hash.as_bytes();
                    tracing::debug!(key = %request.key, range = ?request.range, prefetch = self.ahead.is_some(), "decoding restore bytes");
                    #[cfg(test)]
                    notify(Event::Decoding, &request.key);
                    decode(
                        self.context,
                        self.plan,
                        pack,
                        source,
                        request.range,
                        &blob,
                        priority,
                        damaged,
                        consume,
                    )?;
                    #[cfg(test)]
                    notify(Event::Decoded, &request.key);
                }
                Err(err) => {
                    let retry = retry_extents(&err);
                    if self.record_failure(pack, source, request.range.clone(), priority, &err)? {
                        break;
                    }
                    if retry {
                        self.read_extents(pack, source, request.range, priority, consume)
                            .await?;
                    }
                    if self.down.contains(&source.id) {
                        break;
                    }
                }
            }
        }
        Ok(())
    }

    async fn read_extents(
        &mut self,
        pack: &Pack,
        source: &Source,
        range: Range<u64>,
        priority: u8,
        consume: &mut impl FnMut(i64, &[u8], bool) -> Result<()>,
    ) -> Result<()> {
        let mut after = (-1, 0);
        loop {
            let mut more = false;
            for encoding in self.plan.encodings(pack.id, after, &range)? {
                let encoding = encoding?;
                after = (encoding.offset, encoding.id);
                more = true;
                if self.plan.done(encoding.chunk)? {
                    continue;
                }
                let start = u64::try_from(encoding.offset)?;
                let request = Request::new(pack, source, start..start + encoding.digest.len, false);
                match self.fetch(source, &request).await {
                    Ok(blob) => accept(
                        self.plan,
                        &encoding,
                        open(self.context, &blob, start, &encoding),
                        (source, pack, priority),
                        consume,
                    )?,
                    Err(err) if source_failed(&err) => {
                        self.record_failure(pack, source, range, priority, &err)?;
                        return Ok(());
                    }
                    Err(_err) => {} // The failed bulk read already explains this range.
                }
            }
            if !more {
                return Ok(());
            }
        }
    }

    fn record_failure(
        &mut self,
        pack: &Pack,
        source: &Source,
        range: Range<u64>,
        priority: u8,
        err: &anyhow::Error,
    ) -> Result<bool> {
        let reason = format!("{}: pack {}: {err:#}", source.name, pack.hash);
        self.plan.range_error(pack.id, range, priority, &reason)?;
        let down = source_failed(err);
        if down {
            tracing::debug!(destination = %source.name, %reason, "skipping failed restore source");
            self.down.insert(source.id);
        }
        Ok(down)
    }
}

fn s3_kind(err: &anyhow::Error) -> Option<Kind> {
    err.chain()
        .find_map(|cause| cause.downcast_ref::<S3Error>().map(|error| error.kind))
}

fn retry_extents(err: &anyhow::Error) -> bool {
    err.is::<OtherLength>()
        || matches!(
            s3_kind(err),
            Some(Kind::BodyInterrupted | Kind::Status(416, _) | Kind::Protocol(_))
        )
}

fn source_failed(err: &anyhow::Error) -> bool {
    matches!(
        s3_kind(err),
        Some(Kind::Transport | Kind::Timeout | Kind::Server(_) | Kind::Throttled)
    )
}

#[allow(clippy::too_many_arguments)]
fn decode(
    context: &Context<'_>,
    plan: &Plan,
    pack: &Pack,
    source: &Source,
    range: Range<u64>,
    blob: &Spooled,
    priority: u8,
    damaged: bool,
    consume: &mut impl FnMut(i64, &[u8], bool) -> Result<()>,
) -> Result<()> {
    let mut after = (-1, 0);
    loop {
        let mut more = false;
        for encoding in plan.encodings(pack.id, after, &range)? {
            let encoding = encoding?;
            after = (encoding.offset, encoding.id);
            more = true;
            if plan.done(encoding.chunk)? {
                continue;
            }
            let result = open(context, blob, range.start, &encoding);
            let result = if damaged {
                result.context("pack digest does not match")
            } else {
                result
            };
            accept(plan, &encoding, result, (source, pack, priority), consume)?;
        }
        if !more {
            return Ok(());
        }
    }
}

fn accept(
    plan: &Plan,
    encoding: &Encoding,
    result: Result<Zeroizing<Vec<u8>>>,
    (source, pack, priority): (&Source, &Pack, u8),
    consume: &mut impl FnMut(i64, &[u8], bool) -> Result<()>,
) -> Result<()> {
    match result {
        Ok(bytes) => {
            consume(encoding.chunk, &bytes, priority != 0)?;
            plan.complete(encoding.chunk)
        }
        Err(err) => plan.chunk_error(
            encoding.chunk,
            priority,
            &format!("{}: pack {}: {err:#}", source.name, pack.hash),
        ),
    }
}

fn open(
    context: &Context<'_>,
    blob: &Spooled,
    start: u64,
    encoding: &Encoding,
) -> Result<Zeroizing<Vec<u8>>> {
    let mut bytes = vec![0; usize::try_from(encoding.digest.len)?];
    let offset = u64::try_from(encoding.offset)?
        .checked_sub(start)
        .context("encoding starts before the fetched range")?;
    let mut filled = 0;
    while let Some(rest) = bytes.get_mut(filled..).filter(|rest| !rest.is_empty()) {
        let got = blob.read_at(rest, offset + filled as u64)?;
        ensure!(got != 0, "encoding is missing from the fetched range");
        filled += got;
    }
    ensure!(
        BlobDigest::of(&bytes) == encoding.digest,
        "encoding hash does not match"
    );
    context.keys.with_key(
        &context.catalog,
        &context.private_key,
        encoding.key,
        |key| {
            let opened = key.open(
                encoding.seq,
                &context.naming_key,
                encoding.hash,
                encoding.size,
                &bytes,
            )?;
            Ok(opened.plaintext)
        },
    )
}
