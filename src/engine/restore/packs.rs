//! Read a pack's needed bytes and authenticate each encoding before use.

use super::{
    Context, Reader, Source,
    plan::{Encoding, Pack, Plan},
};
use crate::{
    db::sqlite::SqliteCatalog,
    engine::pack::{cut_range, merge_range, wrong_extent},
    format1::{
        chunk,
        pack::round_range,
        tree::{Codec, PackKey},
    },
    storage::{
        BlobStore, ObjectKey, OtherLength, Store,
        s3::error::{Kind, Op, S3Error},
        spool::{Scratch, Spool, Spooled},
    },
    utils::{chunk::ChunkHash, hash::BlobDigest},
};
use anyhow::{Context as _, Result, ensure};
use std::{
    collections::{HashSet, VecDeque},
    io::{self, Write},
    ops::Range,
    sync::{Mutex, PoisonError},
    time::Duration,
};
use tokio::{sync::oneshot, task::JoinHandle};
use zeroize::Zeroizing;

const KEY_CACHE_LEN: usize = 16;
const STOP_LIMIT: Duration = Duration::from_secs(5);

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

/// Where an encoding is in the catalog: its pack key, sequence and codec.
#[derive(Clone, Copy)]
pub(in crate::engine) struct Sealed {
    pub key_id: i64,
    pub seq: u64,
    pub codec: u8,
}

/// The pack keys of one recipient, opened through their session wraps.
pub(in crate::engine) struct PackKeys {
    recipient: i64,
    recent: Mutex<VecDeque<CachedKey>>,
}

impl PackKeys {
    pub fn new(recipient: i64) -> Self {
        Self {
            recipient,
            recent: Mutex::default(),
        }
    }

    pub fn clear(&self) {
        self.recent
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clear();
    }

    /// Check the encoding's extent and hash, then its tags, length and keyed
    /// chunk ID, before any byte of it is used.
    pub(in crate::engine) fn open_encoding(
        &self,
        catalog: &SqliteCatalog,
        reader: Reader<'_>,
        sealed: Sealed,
        (hash, size): (ChunkHash, usize),
        digest: BlobDigest,
        bytes: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>> {
        let encoding = chunk::Encoding {
            id: blake3::Hash::from_bytes(*hash.as_bytes()),
            sequence: sealed.seq,
            codec: Codec::try_from(sealed.codec)?,
            plain_len: size,
            sealed_len: usize::try_from(digest.len)?,
            hash: blake3::Hash::from_bytes(digest.hash),
        };
        let naming = reader.keys.chunk_id_key()?;
        self.with_key(catalog, reader, sealed.key_id, |key| {
            Ok(encoding.open(bytes, key, &naming)?)
        })
    }

    fn with_key<T>(
        &self,
        catalog: &SqliteCatalog,
        reader: Reader<'_>,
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
            let key = open_pack_key(catalog, reader, self.recipient, id)
                .map(Box::new)
                .map_err(|err| format!("cannot open the pack key: {err:#}"));
            (id, key)
        };
        let result = match &entry.1 {
            Ok(key) => open(key),
            Err(err) => Err(anyhow::anyhow!("{err}")),
        };
        if entry.1.is_ok() {
            recent.push_front(entry);
        }
        recent.truncate(KEY_CACHE_LEN);
        result
    }
}

/// Open the session of pack key `key_id` with the recipient's words and
/// derive the key from its ident.
fn open_pack_key(
    catalog: &SqliteCatalog,
    reader: Reader<'_>,
    recipient: i64,
    key_id: i64,
) -> Result<PackKey> {
    let opening = catalog.key_opening(key_id, recipient)?;
    let session = reader
        .keys
        .open_session(reader.root, &opening.session, &opening.wrap)?;
    Ok(session.pack_key(&opening.key)?)
}

fn extent(encoding: &Encoding) -> Result<Range<u64>> {
    let start = u64::try_from(encoding.offset)?;
    Ok(start..start + encoding.digest.len)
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
            let range = round_range(&extent(&encoding)?, pack.len);
            match merged.as_mut() {
                None => merged = Some(range),
                Some(previous) => {
                    if !merge_range(previous, &range) {
                        return Ok(merged);
                    }
                }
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
        let pending = |reader| PendingRead {
            spool: scratch.spool(),
            _reader: reader,
        };
        let spool = if self.whole {
            store
                .get_whole_for_encodings(&self.key, self.range.end, pending(reader))
                .await
                .map_err(|err| {
                    if err.is::<OtherLength>() {
                        err.context("cannot read bytes of the expected pack")
                    } else {
                        err
                    }
                })
        } else {
            let read = store
                .get_range_into(&self.key, self.range.clone(), pending(reader))
                .await;
            match read {
                Ok(spool) => Ok(spool),
                // The encodings a cut pack still has are checked one by one.
                Err(err) => match cut_range(store, &self.key, &self.range, &err).await {
                    Some(left) => store.get_range_into(&self.key, left, pending(None)).await,
                    None => Err(err),
                },
            }
        }?;
        #[cfg(test)]
        notify(Event::Fetched, &self.key);
        Ok(spool.spool.finish())
    }
}

// The blocking worker owns the sink while it can still write to scratch.
struct PendingRead {
    // Drop the spool before notifying the restore that the reader is done.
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

struct Prefetch {
    request: Request,
    task: JoinHandle<Result<Spooled>>,
    reader: Option<oneshot::Receiver<()>>,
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
    stopping: Vec<oneshot::Receiver<()>>,
}

impl<'a, 'b> Reads<'a, 'b> {
    pub fn new(context: &'a Context<'b>, plan: &'a Plan, scratch: &'a Scratch) -> Self {
        Self {
            context,
            plan,
            scratch,
            down: HashSet::new(),
            ahead: None,
            stopping: Vec::new(),
        }
    }

    pub(super) fn sync_down(&mut self) -> Result<()> {
        for id in self.context.source_health.down() {
            if self.down.insert(id) {
                self.plan.reader_down(id)?;
            }
        }
        Ok(())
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
            reader: Some(reader),
        });
    }

    fn prefetch_next_pack(&mut self, pack: &Pack, current: &Pack) -> Result<()> {
        if pack.id == current.id
            || (current.holder.is_some() && pack.holder.is_none())
            || (!current.retiring && pack.retiring)
            || self.plan.prefetch_overlaps(pack.id, current.id)?
            || !self.plan.needs_pack(pack.id)?
        {
            return Ok(());
        }
        for source in self.context.sources {
            if !self.down.contains(&source.id) && self.has_turn(pack, source)? {
                self.plan.remove_invalid(pack)?;
                if let Some(request) = self.request(pack, source, 0)? {
                    self.prefetch(source, request);
                }
                break;
            }
        }
        Ok(())
    }

    fn has_turn(&self, pack: &Pack, source: &Source) -> Result<bool> {
        if let Some(holder) = pack.holder {
            Ok(holder == source.id)
        } else {
            Ok(self.plan.source_bound(source.id)?
                && !self.plan.holder(pack.id, source.id)?
                && !self.plan.retiring_holder(pack.id, source.id)?
                && self.plan.off_record_untried(pack.hash, source.id)?)
        }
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

    fn take_prefetch(&mut self, request: &Request) -> Option<Prefetch> {
        let ahead = self.ahead.as_ref()?;
        if ahead.request.pack != request.pack {
            return None;
        }
        if ahead.request.range.start <= request.range.start
            && ahead.request.range.end >= request.range.end
        {
            return self.ahead.take();
        }
        self.abandon_prefetch();
        None
    }

    /// The plan queues each counted location before offering any off-record reads.
    pub async fn read_pack(
        &mut self,
        pack: &Pack,
        next: Option<&Pack>,
        consume: impl FnMut(i64, &[u8], bool) -> Result<()>,
    ) -> Result<()> {
        self.plan.remove_invalid(pack)?;
        if !self.plan.needs_pack(pack.id)? {
            self.abandon_pack_prefetch(pack.id);
            return self.plan.finish_pack(pack.id);
        }
        let mut sources = Vec::new();
        for source in self.context.sources {
            if self.has_turn(pack, source)? {
                sources.push(source);
            }
        }
        sources.sort_by_key(|source| self.down.contains(&source.id));
        self.read_sources(
            pack,
            next,
            sources,
            if pack.holder.is_none() {
                2
            } else {
                u8::from(pack.retiring)
            },
            consume,
        )
        .await?;
        if !self.plan.needs_pack(pack.id)? {
            self.plan.finish_pack(pack.id)?;
        }
        Ok(())
    }

    async fn read_sources(
        &mut self,
        pack: &Pack,
        next: Option<&Pack>,
        sources: Vec<&Source>,
        priority: u8,
        mut consume: impl FnMut(i64, &[u8], bool) -> Result<()>,
    ) -> Result<()> {
        let mut prefetched_through = None;
        for source in sources {
            if !self.plan.needs_pack(pack.id)? {
                break;
            }
            if priority == 2 {
                self.plan.record_off_record(pack.hash, source.id)?;
            }
            let read = self
                .read_source(
                    pack,
                    next,
                    source,
                    priority,
                    &mut prefetched_through,
                    &mut consume,
                )
                .await;
            let settled = self
                .settle_prefetch(pack, (source, priority), &mut consume)
                .await;
            read.and(settled)?;
        }
        self.abandon_pack_prefetch(pack.id);
        Ok(())
    }

    fn abandon_pack_prefetch(&mut self, pack: i64) {
        if self
            .ahead
            .as_ref()
            .is_some_and(|ahead| ahead.request.pack == pack)
        {
            self.abandon_prefetch();
        }
    }

    async fn settle_prefetch(
        &mut self,
        pack: &Pack,
        source: (&Source, u8),
        consume: &mut impl FnMut(i64, &[u8], bool) -> Result<()>,
    ) -> Result<()> {
        let Some(ahead) = self
            .ahead
            .as_ref()
            .filter(|ahead| ahead.request.pack == pack.id && ahead.request.source == source.0.id)
        else {
            return Ok(());
        };
        // Use bytes that already arrived. An unfinished read is cancelled
        // and its worker is waited for before scratch cleanup.
        if !ahead.task.is_finished() {
            self.abandon_prefetch();
        } else if let Some(mut ahead) = self.ahead.take()
            && let Ok(Ok(blob)) = (&mut ahead.task).await
        {
            self.decode(pack, &ahead.request, &blob, source, false, consume)
                .await?;
        }
        Ok(())
    }

    fn abandon_prefetch(&mut self) {
        if let Some(mut ahead) = self.ahead.take() {
            let reader = ahead.reader.take();
            // Dropping the prefetch aborts its task. A blocking worker can
            // keep writing until it drops the sink and closes this channel.
            drop(ahead);
            self.stopping.extend(reader);
            self.stopping
                .retain_mut(|reader| reader.try_recv() == Err(oneshot::error::TryRecvError::Empty));
        }
    }

    pub(super) async fn stop(&mut self) -> bool {
        self.wait_for_readers(STOP_LIMIT).await
    }

    async fn wait_for_readers(&mut self, limit: Duration) -> bool {
        self.abandon_prefetch();
        tokio::time::timeout(limit, async {
            for reader in self.stopping.drain(..) {
                let _ = reader.await;
            }
        })
        .await
        .is_ok()
    }

    async fn read_source(
        &mut self,
        pack: &Pack,
        next: Option<&Pack>,
        source: &Source,
        priority: u8,
        prefetched_through: &mut Option<(i64, u64)>,
        consume: &mut impl FnMut(i64, &[u8], bool) -> Result<()>,
    ) -> Result<()> {
        let mut end = prefetched_through
            .filter(|&(id, _)| id == source.id)
            .map_or(0, |(_, end)| end);
        while end < pack.len
            && let Some(mut request) = self.request(pack, source, end)?
        {
            let fetched = if let Some(mut ahead) = self.take_prefetch(&request) {
                let result = (&mut ahead.task)
                    .await
                    .map_err(anyhow::Error::from)
                    .and_then(std::convert::identity);
                match result {
                    Ok(blob) if ahead.request.source == source.id => {
                        request = ahead.request.clone();
                        Ok(blob)
                    }
                    Ok(blob) => {
                        *prefetched_through = Some(
                            self.decode_prefetch(pack, &ahead.request, &blob, consume)
                                .await?,
                        );
                        continue;
                    }
                    Err(err) if ahead.request == request => Err(err),
                    Err(_) => Box::pin(request.fetch(&source.store, self.scratch, None)).await,
                }
            } else {
                Box::pin(request.fetch(&source.store, self.scratch, None)).await
            };
            end = request.range.end;
            match fetched {
                Ok(blob) => {
                    if self.ahead.is_none() {
                        if let Some(ahead) = self.request(pack, source, end)? {
                            self.prefetch(source, ahead);
                        } else if let Some(next) = next {
                            self.prefetch_next_pack(next, pack)?;
                        }
                    }
                    if self
                        .decode(pack, &request, &blob, (source, priority), true, consume)
                        .await?
                    {
                        break;
                    }
                }
                Err(err) => {
                    if self.record_failure(pack, source, request.range.clone(), priority, &err)? {
                        break;
                    }
                    if wrong_extent(&err)
                        && self
                            .read_extents(pack, &request, None, (source, priority), true, consume)
                            .await?
                    {
                        break;
                    }
                }
            }
        }
        Ok(())
    }

    async fn decode_prefetch(
        &mut self,
        pack: &Pack,
        request: &Request,
        blob: &Spooled,
        consume: &mut impl FnMut(i64, &[u8], bool) -> Result<()>,
    ) -> Result<(i64, u64)> {
        let source = self
            .context
            .sources
            .iter()
            .find(|source| source.id == request.source)
            .context("the prefetched pack has no source")?;
        let priority = if self.plan.holder(pack.id, source.id)? {
            0
        } else if self.plan.retiring_holder(pack.id, source.id)? {
            1
        } else {
            2
        };
        let down = self
            .decode(pack, request, blob, (source, priority), true, consume)
            .await?;
        // Resume after these bytes when this source's turn comes, so its exact
        // ranges are only retried once.
        let end = if down { pack.len } else { request.range.end };
        Ok((source.id, end))
    }

    async fn decode(
        &mut self,
        pack: &Pack,
        request: &Request,
        blob: &Spooled,
        source: (&Source, u8),
        retry: bool,
        consume: &mut impl FnMut(i64, &[u8], bool) -> Result<()>,
    ) -> Result<bool> {
        self.context.source_health.answered(source.0.id);
        tracing::debug!(key = %request.key, range = ?request.range, prefetch = self.ahead.is_some(), "decoding restore bytes");
        #[cfg(test)]
        notify(Event::Decoding, &request.key);
        let down = self
            .read_extents(pack, request, Some(blob), source, retry, consume)
            .await?;
        #[cfg(test)]
        notify(Event::Decoded, &request.key);
        Ok(down)
    }

    async fn read_extents(
        &mut self,
        pack: &Pack,
        request: &Request,
        bulk: Option<&Spooled>,
        (source, priority): (&Source, u8),
        retry: bool,
        consume: &mut impl FnMut(i64, &[u8], bool) -> Result<()>,
    ) -> Result<bool> {
        let range = &request.range;
        let damaged =
            request.whole && bulk.is_some_and(|blob| blob.digest().hash != *pack.hash.as_bytes());
        let mut after = (-1, 0);
        let mut down = false;
        // The blocks read again last. Neighbours in them share that read.
        let mut again: Option<(Range<u64>, Option<Spooled>)> = None;
        loop {
            let mut more = false;
            for encoding in self.plan.encodings(pack.id, after, range)? {
                let encoding = encoding?;
                after = (encoding.offset, encoding.id);
                more = true;
                if self.plan.done(encoding.chunk)? {
                    continue;
                }
                let mut opened = bulk.map(|blob| open(self.context, blob, range.start, &encoding));
                // Keep valid bytes from the bulk read and retry each missing
                // or rejected encoding once with the blocks around it.
                if retry && !down && !matches!(opened, Some(Ok(_))) {
                    let blocks = round_range(&extent(&encoding)?, pack.len);
                    if !again.as_ref().is_some_and(|(read, _)| {
                        read.start <= blocks.start && blocks.end <= read.end
                    }) {
                        let request = Request::new(pack, source, blocks.clone(), false);
                        let read = Box::pin(request.fetch(&source.store, self.scratch, None));
                        let read = match read.await {
                            Ok(blob) => {
                                self.context.source_health.answered(source.id);
                                Some(blob)
                            }
                            Err(err) if connection_failed(&err) => {
                                let extent = extent(&encoding)?;
                                down = self.record_failure(pack, source, extent, priority, &err)?;
                                if bulk.is_none() {
                                    return Ok(down);
                                }
                                None
                            }
                            Err(_) => None, // The bulk read already explains this extent.
                        };
                        again = Some((blocks, read));
                    }
                    if let Some((read, Some(blob))) = &again {
                        opened = Some(open(self.context, blob, read.start, &encoding));
                    }
                }
                if let Some(result) = opened {
                    let result = if damaged {
                        result.context("pack digest does not match")
                    } else {
                        result
                    };
                    accept(
                        self.plan,
                        &encoding,
                        result,
                        (source, pack, priority),
                        consume,
                    )?;
                }
            }
            if !more {
                return Ok(down);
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
            self.context.source_health.mark_down(source.id);
            if self.down.insert(source.id) {
                tracing::debug!(destination = %source.name, %reason, "deprioritizing restore source after a connection failure");
                self.plan.reader_down(source.id)?;
            }
        }
        Ok(down)
    }
}

pub(super) fn s3_kind(err: &anyhow::Error) -> Option<Kind> {
    err.chain()
        .find_map(|cause| cause.downcast_ref::<S3Error>().map(|error| error.kind))
}

pub(super) fn connection_failed(err: &anyhow::Error) -> bool {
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
            plan.complete(encoding.chunk)?;
            if priority == 2 {
                plan.record_off_record_success(pack.hash, source.id)?;
            }
            Ok(())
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
    let catalog = context
        .catalog
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    context.keys.open_encoding(
        &catalog,
        context.reader,
        encoding.sealed,
        (encoding.hash, encoding.size),
        encoding.digest,
        &bytes,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        engine::{
            restore::{
                RestoreReport, finish_scratch,
                tests::{
                    Fixture, backed_up, backup,
                    packs::{pack_chunks, put_manifest, read_context, record_pack_layout},
                },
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
        let catalog = context
            .catalog
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let plan = Plan::new(&catalog, path)?;
        let files = catalog.restore_entries(1)?;
        let entry = files.first().context("missing file on record")?;
        plan.add(0, entry.hash)?;
        plan.build(context.sources.iter().map(|source| source.id))?;
        let pack = plan.peek_pack()?.context("missing pack in plan")?;
        Ok((plan, pack))
    }

    #[tokio::test]
    async fn a_covering_prefetch_is_used_from_another_source() -> Result<()> {
        let fx = backed_up(&[("f", CONTENT)], 1).await?;
        let sources @ [_, alternate] = &two_sources(&fx)?;
        let out = fx.out("out");
        let context = read_context(&fx, &out, sources)?;
        let (directory, scratch) = crate::engine::scratch::scratch(&fx.out("cfg"))?;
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
                        .read_sources(
                            &pack,
                            None,
                            sources.iter().collect(),
                            0,
                            |_, bytes, unrecorded| {
                                assert_eq!(bytes, CONTENT);
                                assert!(unrecorded);
                                Ok(())
                            },
                        )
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
    async fn a_corrupt_prefetch_gets_one_exact_retry_on_its_source() -> Result<()> {
        let fx = backed_up(&[("f", CONTENT)], 1).await?;
        fx.damage(0, CONTENT, 0)?;
        let sources @ [primary, alternate] = &two_sources(&fx)?;
        let out = fx.out("out");
        let context = read_context(&fx, &out, sources)?;
        let (directory, scratch) = crate::engine::scratch::scratch(&fx.out("cfg"))?;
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
                        .read_sources(&pack, None, sources.iter().collect(), 0, |_, _, _| {
                            anyhow::bail!("expected corrupt bytes")
                        })
                        .await
                },
            )
            .await?;

        assert_eq!(
            *attempts
                .lock()
                .map_err(|_| anyhow::anyhow!("attempt lock failed"))?,
            [alternate.id, alternate.id, primary.id, primary.id]
        );
        assert!(plan.bytes_needed(pack.id)? > 0);
        Ok(())
    }

    #[tokio::test]
    async fn a_failed_prefetch_from_another_source_is_ignored() -> Result<()> {
        let fx = backed_up(&[("f", CONTENT)], 1).await?;
        let sources @ [_, alternate] = &two_sources(&fx)?;
        let out = fx.out("out");
        let context = read_context(&fx, &out, sources)?;
        let (directory, scratch) = crate::engine::scratch::scratch(&fx.out("cfg"))?;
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
            clock_skew: None,
            clock_refused: false,
            admin: false,
        };
        reads.ahead = Some(Prefetch {
            request,
            task: tokio::spawn(async move { Err(err.into()) }),
            reader: Some(oneshot::channel().1),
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
    async fn a_failed_whole_prefetch_leaves_the_smaller_request_its_turn() -> Result<()> {
        let fx = backup(1)?;
        let mut unused = vec![0; 1024 * 1024];
        rand::Rng::fill_bytes(&mut rand::rng(), &mut unused);
        pack_chunks(&fx, &[&unused, CONTENT]).await?;
        put_manifest(&fx, "f", &[CONTENT])?;
        record_pack_layout(&fx)?;
        let sources @ [primary, _] = &two_sources(&fx)?;
        let out = fx.out("out");
        let context = read_context(&fx, &out, sources)?;
        let (directory, scratch) = crate::engine::scratch::scratch(&fx.out("cfg"))?;
        let (plan, pack) = one_pack(&context, directory.path())?;
        let mut reads = Reads::new(&context, &plan, &scratch);
        let tail = reads.request(&pack, primary, 0)?.context("missing range")?;
        assert!(!tail.whole && tail.range.start > 0);
        let request = Request::new(&pack, primary, 0..pack.len, true);
        reads.ahead = Some(Prefetch {
            request,
            task: tokio::spawn(async {
                anyhow::bail!("the whole GET was refused");
            }),
            reader: None,
        });
        reads
            .read_pack(&pack, None, |_, bytes, _| {
                assert_eq!(bytes, CONTENT);
                Ok(())
            })
            .await?;
        assert_eq!(plan.bytes_needed(pack.id)?, 0);
        Ok(())
    }

    #[tokio::test]
    async fn finishing_an_unneeded_pack_abandons_its_prefetch() -> Result<()> {
        let fx = backed_up(&[("f", CONTENT)], 1).await?;
        let sources @ [primary, _] = &two_sources(&fx)?;
        let out = fx.out("out");
        let context = read_context(&fx, &out, sources)?;
        let (directory, scratch) = crate::engine::scratch::scratch(&fx.out("cfg"))?;
        let (plan, pack) = one_pack(&context, directory.path())?;
        let mut reads = Reads::new(&context, &plan, &scratch);
        let request = reads
            .request(&pack, primary, 0)?
            .context("missing request")?;
        reads.prefetch(primary, request);
        for encoding in plan.encodings(pack.id, (-1, 0), &(0..pack.len))? {
            plan.complete(encoding?.chunk)?;
        }

        reads
            .read_pack(&pack, None, |_, _, _| {
                anyhow::bail!("pack was already complete")
            })
            .await?;
        assert!(reads.ahead.is_none());
        assert!(reads.stop().await);
        Ok(())
    }

    #[tokio::test]
    async fn a_stuck_prefetch_does_not_stop_restore_and_leaves_scratch_reported() -> Result<()> {
        let fx = backed_up(&[("f", CONTENT)], 1).await?;
        let sources @ [primary, _] = &two_sources(&fx)?;
        let out = fx.out("out");
        let context = read_context(&fx, &out, sources)?;
        let (mut directory, scratch) = crate::engine::scratch::scratch(&fx.out("cfg"))?;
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
            reader: Some(reader),
        });

        let deadline = Duration::from_secs(5);
        tokio::time::timeout(
            deadline,
            reads.read_pack(&pack, None, |_, bytes, _| {
                assert_eq!(bytes, CONTENT);
                Ok(())
            }),
        )
        .await??;
        assert!(tokio::time::timeout(deadline, cancelled).await?.is_err());
        assert_eq!(plan.bytes_needed(pack.id)?, 0);
        directory.reader_still_running = !reads.wait_for_readers(Duration::ZERO).await;
        let mut report = RestoreReport::default();
        finish_scratch(&mut directory, Ok(()), &mut report)?;
        assert!(
            directory
                .path()
                .join(super::super::plan::PLAN_FILE)
                .is_file()
        );
        let [(path, reason)] = report.left_behind.as_slice() else {
            anyhow::bail!("expected scratch to be reported as left behind");
        };
        assert_eq!(path, directory.path());
        assert!(
            reason.contains("a prefetch reader is still running"),
            "{reason}"
        );
        resume
            .send(())
            .map_err(|()| anyhow::anyhow!("reader stopped early"))?;
        worker.await?;
        Ok(())
    }
}
