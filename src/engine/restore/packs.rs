//! Read a pack's needed bytes and authenticate each encoding before use.

use super::{
    Context, Source,
    plan::{Encoding, Pack, Plan},
};
use crate::{
    db::sqlite::SqliteCatalog,
    storage::{
        BlobStore, ObjectKey, OtherLength, Store,
        s3::error::{Kind, Op, S3Error},
        spool::{Scratch, Spool, Spooled},
    },
    utils::{chunk::PackKey, hash::BlobDigest},
};
use anyhow::{Context as _, Result, ensure};
use std::{
    collections::{HashSet, VecDeque},
    io::{self, Write},
    ops::Range,
    sync::Mutex,
    time::Duration,
};
use tokio::{sync::oneshot, task::JoinHandle};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

/// Two requested ranges this close go in one request.
const RANGE_GAP: u64 = 256 * 1024;
const KEY_CACHE_LEN: usize = 16;

#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Event {
    Attempt(i64),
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

    async fn fetch(
        &self,
        store: &Store,
        scratch: &Scratch,
        reader: Option<oneshot::Sender<()>>,
    ) -> Result<Spooled> {
        #[cfg(test)]
        {
            notify(Event::Attempt(self.source), &self.key);
            notify(Event::Fetching, &self.key);
        }
        let restoring;
        let store = if let Store::S3(s3) = store {
            restoring = Store::S3(s3.clone().for_restore());
            &restoring
        } else {
            store
        };
        let pending = PendingRead {
            spool: scratch.spool(),
            _reader: reader,
        };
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
        Ok(spool.spool.finish())
    }
}

// The blocking worker owns the sink while it can still write to scratch.
struct PendingRead {
    spool: Spool,
    _reader: Option<oneshot::Sender<()>>,
}

impl Write for PendingRead {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.spool.write(bytes)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.spool.flush()
    }
}

#[derive(Debug)]
pub(super) struct PrefetchStillRunning;

impl std::fmt::Display for PrefetchStillRunning {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a prefetch reader did not stop in time")
    }
}

impl std::error::Error for PrefetchStillRunning {}

struct Prefetch {
    request: Request,
    task: JoinHandle<Result<Spooled>>,
    reader: oneshot::Receiver<()>,
}

impl Prefetch {
    async fn stop(&mut self, limit: Duration) -> Result<()> {
        self.task.abort();
        // Aborting the task drops the read future. The worker can still be
        // in a blocking read or write until it drops the sink.
        let _ = tokio::time::timeout(limit, &mut self.reader)
            .await
            .map_err(|_| PrefetchStillRunning)?;
        Ok(())
    }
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
        let (reader_guard, reader) = oneshot::channel();
        let fetch = async move {
            let (key, range) = (&fetch.key, &fetch.range);
            tracing::debug!(%key, ?range, "started restore prefetch");
            let result = fetch.fetch(&store, &scratch, Some(reader_guard)).await;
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
        self.ahead = Some(Prefetch {
            request,
            task,
            reader,
        });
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
        Ok(range.map(|range| Request::new(pack, source, range, whole)))
    }

    async fn take_prefetch(&mut self, request: &Request) -> Result<Option<Prefetch>> {
        let Some(ahead) = self.ahead.as_ref() else {
            return Ok(None);
        };
        if ahead.request.pack != request.pack {
            return Ok(None);
        }
        if ahead.request.range.start <= request.range.start
            && ahead.request.range.end >= request.range.end
        {
            return Ok(self.ahead.take());
        }
        self.stop().await?;
        Ok(None)
    }

    /// Try reachable destinations first, with recorded holders first in each group.
    pub async fn read_pack(
        &mut self,
        pack: &Pack,
        next: Option<&Pack>,
        mut consume: impl FnMut(i64, &[u8], bool) -> Result<()>,
    ) -> Result<()> {
        // Snapshot the order so a newly failed source is tried only once.
        let mut sources = Vec::with_capacity(self.context.sources.len());
        for source in self.context.sources {
            let recorded = self.plan.holder(pack.id, source.id)?;
            sources.push((self.down.contains(&source.id), u8::from(!recorded), source));
        }
        sources.sort_by_key(|&(down, priority, _)| (down, priority));
        for (_, priority, source) in sources {
            if self.plan.bytes_needed(pack.id)? == 0 {
                break;
            }
            self.read_source(pack, next, source, priority, &mut consume)
                .await?;
        }
        if self
            .ahead
            .as_ref()
            .is_some_and(|ahead| ahead.request.pack == pack.id)
        {
            self.stop().await?;
        }
        Ok(())
    }

    pub(super) async fn stop(&mut self) -> Result<()> {
        if let Some(mut ahead) = self.ahead.take() {
            ahead.stop(Duration::from_secs(5)).await?;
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
        while let Some(mut request) = self.request(pack, source, end)? {
            let fetched = if let Some(mut ahead) = self.take_prefetch(&request).await? {
                let result = (&mut ahead.task)
                    .await
                    .map_err(anyhow::Error::from)
                    .and_then(std::convert::identity);
                if ahead.request.source == source.id {
                    request = ahead.request.clone();
                    result
                } else if let Ok(blob) = result {
                    self.decode_prefetch(pack, &ahead.request, &blob, consume)?;
                    continue;
                } else {
                    request.fetch(&source.store, self.scratch, None).await
                }
            } else {
                request.fetch(&source.store, self.scratch, None).await
            };
            end = request.range.end;
            match fetched {
                Ok(blob) => {
                    if self.ahead.is_none() {
                        if let Some(ahead) = self.request(pack, source, end)? {
                            self.prefetch(source, ahead);
                        } else if let Some(next) = next {
                            self.prefetch_next_pack(next)?;
                        }
                    }
                    self.decode(pack, source, &request, &blob, priority, consume)?;
                }
                Err(err) => {
                    if self.record_failure(pack, source, request.range.clone(), priority, &err)? {
                        break;
                    }
                    if retry_extents(&err)
                        && self
                            .read_extents(pack, source, request.range, priority, consume)
                            .await?
                    {
                        break;
                    }
                }
            }
        }
        Ok(())
    }

    fn decode_prefetch(
        &self,
        pack: &Pack,
        request: &Request,
        blob: &Spooled,
        consume: &mut impl FnMut(i64, &[u8], bool) -> Result<()>,
    ) -> Result<()> {
        let source = self
            .context
            .sources
            .iter()
            .find(|source| source.id == request.source)
            .context("the prefetched pack has no source")?;
        let priority = u8::from(!self.plan.holder(pack.id, source.id)?);
        self.decode(pack, source, request, blob, priority, consume)
    }

    fn decode(
        &self,
        pack: &Pack,
        source: &Source,
        request: &Request,
        blob: &Spooled,
        priority: u8,
        consume: &mut impl FnMut(i64, &[u8], bool) -> Result<()>,
    ) -> Result<()> {
        let damaged = request.whole && blob.digest().hash != *pack.hash.as_bytes();
        tracing::debug!(key = %request.key, range = ?request.range, prefetch = self.ahead.is_some(), "decoding restore bytes");
        #[cfg(test)]
        notify(Event::Decoding, &request.key);
        decode(
            self.context,
            self.plan,
            pack,
            source,
            request.range.clone(),
            blob,
            priority,
            damaged,
            consume,
        )?;
        #[cfg(test)]
        notify(Event::Decoded, &request.key);
        Ok(())
    }

    async fn read_extents(
        &mut self,
        pack: &Pack,
        source: &Source,
        range: Range<u64>,
        priority: u8,
        consume: &mut impl FnMut(i64, &[u8], bool) -> Result<()>,
    ) -> Result<bool> {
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
                match request.fetch(&source.store, self.scratch, None).await {
                    Ok(blob) => accept(
                        self.plan,
                        &encoding,
                        open(self.context, &blob, start, &encoding),
                        (source, pack, priority),
                        consume,
                    )?,
                    Err(err) if connection_failed(&err) => {
                        self.record_failure(pack, source, range, priority, &err)?;
                        return Ok(true);
                    }
                    Err(_err) => {} // The failed bulk read already explains this range.
                }
            }
            if !more {
                return Ok(false);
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
        let down = connection_failed(err);
        // A connection failure ends this source's attempt for the pack.
        let range = if down { 0..pack.len } else { range };
        self.plan.range_error(pack.id, range, priority, &reason)?;
        if down {
            tracing::debug!(destination = %source.name, %reason, "deprioritizing restore source after a connection failure");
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

fn connection_failed(err: &anyhow::Error) -> bool {
    err.chain().any(|cause| {
        matches!(
            cause.downcast_ref::<S3Error>(),
            Some(S3Error {
                op: Op::Get,
                kind: Kind::Unreachable,
                ..
            })
        )
    })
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        engine::{
            restore::{
                planned,
                tests::{Fixture, backed_up, packs::read_context},
            },
            testing::namespace_dir,
        },
        storage::local::LocalStore,
    };

    const CONTENT: &[u8] = b"content in one prefetched pack";

    fn two_sources(fx: &Fixture) -> Result<[Source; 2]> {
        let namespace = namespace_dir(&fx.out("dest0"))?;
        Ok([1, 2].map(|id| Source {
            id,
            name: format!("source {id}"),
            store: Store::Local(LocalStore::new(namespace.clone())),
        }))
    }

    fn one_pack(context: &Context<'_>, path: &std::path::Path) -> Result<(Plan, Pack)> {
        let plan = Plan::new(&context.catalog, path)?;
        let files = context.catalog.restore_entries(1)?;
        let entry = files.first().context("missing file on record")?;
        plan.add(0, entry.hash)?;
        plan.build()?;
        let pack = plan.next_pack()?.context("missing pack in plan")?;
        Ok((plan, pack))
    }

    #[tokio::test]
    async fn a_covering_prefetch_is_used_from_another_source() -> Result<()> {
        let fx = backed_up(&[("f", CONTENT)], 1).await?;
        let sources @ [_, alternate] = &two_sources(&fx)?;
        let out = fx.out("out");
        let context = read_context(&fx, &out, sources)?;
        let (directory, scratch) = planned::scratch(&fx.out("cfg"))?;
        let (plan, pack) = one_pack(&context, directory.path())?;
        let mut reads = Reads::new(&context, &plan, &scratch);
        let request = reads
            .request(&pack, alternate, 0)?
            .context("missing request")?;
        let attempts = std::sync::Arc::new(Mutex::new(Vec::new()));
        let observed = attempts.clone();
        WATCH
            .scope(
                std::sync::Arc::new(move |event, _| {
                    if let Event::Attempt(id) = event
                        && let Ok(mut observed) = observed.lock()
                    {
                        observed.push(id);
                    }
                }),
                async {
                    reads.prefetch(alternate, request);
                    reads
                        .read_pack(&pack, None, |_, bytes, unrecorded| {
                            assert_eq!(bytes, CONTENT);
                            assert!(unrecorded);
                            Ok(())
                        })
                        .await
                },
            )
            .await?;

        assert_eq!(
            *attempts
                .lock()
                .map_err(|_| anyhow::anyhow!("attempt lock failed"))?,
            [alternate.id]
        );
        assert_eq!(plan.bytes_needed(pack.id)?, 0);
        Ok(())
    }

    #[tokio::test]
    async fn a_failed_prefetch_from_another_source_is_ignored() -> Result<()> {
        let fx = backed_up(&[("f", CONTENT)], 1).await?;
        let sources @ [_, alternate] = &two_sources(&fx)?;
        let out = fx.out("out");
        let context = read_context(&fx, &out, sources)?;
        let (directory, scratch) = planned::scratch(&fx.out("cfg"))?;
        let (plan, pack) = one_pack(&context, directory.path())?;
        let mut reads = Reads::new(&context, &plan, &scratch);
        let request = reads
            .request(&pack, alternate, 0)?
            .context("missing request")?;
        let err = S3Error {
            op: Op::Get,
            kind: Kind::Unreachable,
            destination: alternate.name.clone(),
            object: pack.hash.to_string(),
        };
        reads.ahead = Some(Prefetch {
            request,
            task: tokio::spawn(async move { Err(err.into()) }),
            reader: oneshot::channel().1,
        });

        reads
            .read_pack(&pack, None, |_, bytes, _| {
                assert_eq!(bytes, CONTENT);
                Ok(())
            })
            .await?;
        assert_eq!(plan.bytes_needed(pack.id)?, 0);
        assert_eq!(reads.down, HashSet::new());
        Ok(())
    }

    #[tokio::test]
    async fn an_incompatible_prefetch_is_aborted_and_its_reader_is_waited_for() -> Result<()> {
        let fx = backed_up(&[("f", CONTENT)], 1).await?;
        let sources @ [primary, _] = &two_sources(&fx)?;
        let out = fx.out("out");
        let context = read_context(&fx, &out, sources)?;
        let (directory, scratch) = planned::scratch(&fx.out("cfg"))?;
        let (plan, pack) = one_pack(&context, directory.path())?;
        let mut reads = Reads::new(&context, &plan, &scratch);
        let mut request = reads
            .request(&pack, primary, 0)?
            .context("missing request")?;
        request.range.end -= 1;
        let (guard, reader) = oneshot::channel();
        let sink = PendingRead {
            spool: scratch.spool(),
            _reader: Some(guard),
        };
        let (working, started) = oneshot::channel();
        let (resume, paused) = oneshot::channel();
        let worker = tokio::task::spawn_blocking(move || {
            let _sink = sink;
            let _ = working.send(());
            let _ = paused.blocking_recv();
        });
        started.await?;
        let (aborted, cancelled) = oneshot::channel::<()>();
        let task = tokio::spawn(async move {
            let _aborted = aborted;
            std::future::pending().await
        });
        reads.ahead = Some(Prefetch {
            request,
            task,
            reader,
        });

        let deadline = Duration::from_secs(5);
        let attempted = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let watch = attempted.clone();
        let mut restore = Box::pin(WATCH.scope(
            std::sync::Arc::new(move |event, _| {
                if matches!(event, Event::Attempt(_)) {
                    watch.store(true, std::sync::atomic::Ordering::Relaxed);
                }
            }),
            reads.read_pack(&pack, None, |_, bytes, _| {
                assert_eq!(bytes, CONTENT);
                Ok(())
            }),
        ));
        assert!(futures::poll!(&mut restore).is_pending());
        assert!(tokio::time::timeout(deadline, cancelled).await?.is_err());
        assert!(futures::poll!(&mut restore).is_pending());
        assert!(!attempted.load(std::sync::atomic::Ordering::Relaxed));
        resume
            .send(())
            .map_err(|()| anyhow::anyhow!("reader stopped early"))?;
        tokio::time::timeout(deadline, restore).await??;
        worker.await?;
        assert_eq!(plan.bytes_needed(pack.id)?, 0);
        Ok(())
    }

    #[tokio::test]
    async fn prefetch_cancellation_has_a_deadline() -> Result<()> {
        let (_blocked, reader) = oneshot::channel();
        let mut prefetch = Prefetch {
            request: Request {
                pack: 1,
                source: 1,
                key: ObjectKey::Marker,
                range: 0..1,
                whole: true,
            },
            task: tokio::spawn(std::future::pending()),
            reader,
        };
        let Err(err) = prefetch.stop(Duration::ZERO).await else {
            anyhow::bail!("prefetch stopped while the blocking reader was still running");
        };
        assert!(err.is::<PrefetchStillRunning>());
        Ok(())
    }
}
