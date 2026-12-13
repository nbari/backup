//! Assemble a salted pack from authenticated encodings without opening them.

use super::{
    CHECK_BUFFER, PACK_MAX, PACK_MAX_ENCODINGS, PACK_TARGET, SALT_LEN, merge_range, start_pack,
};
use crate::{
    db::sqlite::{PackEntry, PackProposal, Supply},
    engine::write::Recorder,
    storage::{
        BlobCopy, BlobStore, ObjectKey, OtherLength, PackHash, SinkFailed, check_pack,
        s3::error::{Kind, S3Error},
        spool::{Scratch, Spool, Spooled},
    },
    utils::chunk::ChunkHash,
};
use anyhow::{Context, Result, ensure};
use std::{collections::HashSet, io::Write, ops::Range};

pub(crate) type Repacked = (Spooled, PackProposal);

const WHOLE_PACK_DIVISOR: u64 = 2;

pub(crate) fn needs_most(entries: &[PackEntry], len: u64) -> bool {
    entries.iter().map(|entry| entry.digest.len).sum::<u64>() > len / WHOLE_PACK_DIVISOR
}

pub(crate) struct Repack {
    spool: Spool,
    entries: Vec<PackEntry>,
    chunks: HashSet<ChunkHash>,
    len: u64,
    buffer: Vec<u8>,
}

impl Repack {
    fn new(scratch: &Scratch) -> Result<Self> {
        Ok(Self {
            spool: start_pack(scratch.pack_spool(PACK_MAX)?)?,
            entries: Vec::new(),
            chunks: HashSet::new(),
            len: SALT_LEN as u64,
            buffer: vec![0; CHECK_BUFFER],
        })
    }

    pub(crate) fn contains(&self, hash: ChunkHash) -> bool {
        self.chunks.contains(&hash)
    }

    fn would_exceed(&self, entry: PackEntry) -> bool {
        self.entries.len() >= PACK_MAX_ENCODINGS || self.len + entry.digest.len > PACK_TARGET as u64
    }

    fn append(&mut self, entry: PackEntry, bytes: &Spooled, base: u64) -> Result<bool> {
        let offset = entry
            .offset
            .checked_sub(base)
            .context("Encoding precedes the range")?;
        if let Some(bytes) = bytes.in_memory() {
            let end = usize::try_from(offset + entry.digest.len)?;
            let encoding = bytes
                .get(usize::try_from(offset)?..end)
                .context("Short encoding")?;
            if blake3::hash(encoding).as_bytes() != &entry.digest.hash {
                return Ok(false);
            }
            self.spool.write_all(encoding)?;
        } else if !self.append_spooled(entry, bytes, offset)? {
            return Ok(false);
        }
        self.entries.push(PackEntry {
            offset: self.len,
            ..entry
        });
        self.chunks.insert(entry.chunk);
        self.len += entry.digest.len;
        Ok(true)
    }

    fn append_spooled(&mut self, entry: PackEntry, bytes: &Spooled, offset: u64) -> Result<bool> {
        self.append_checked(entry, offset, |out, position| bytes.read_at(out, position))
    }

    fn append_checked(
        &mut self,
        entry: PackEntry,
        offset: u64,
        mut read: impl FnMut(&mut [u8], u64) -> std::io::Result<usize>,
    ) -> Result<bool> {
        // Salvage can skip a bad extent. Check before growing the pack, then
        // compare the bytes written too: scratch can change between reads.
        let first = self.hash_extent(entry, offset, &mut read, false)?;
        if first.as_bytes() != &entry.digest.hash {
            return Ok(false);
        }
        let appended = self.hash_extent(entry, offset, &mut read, true)?;
        ensure!(
            appended.as_bytes() == &entry.digest.hash,
            "Encoding changed while appending it from scratch"
        );
        Ok(true)
    }

    fn hash_extent(
        &mut self,
        entry: PackEntry,
        offset: u64,
        read: &mut impl FnMut(&mut [u8], u64) -> std::io::Result<usize>,
        append: bool,
    ) -> Result<blake3::Hash> {
        let mut position = 0;
        let mut hash = blake3::Hasher::new();
        while position < entry.digest.len {
            let len = usize::try_from(entry.digest.len - position)?.min(self.buffer.len());
            let out = self
                .buffer
                .get_mut(..len)
                .context("Missing encoding buffer")?;
            let n = read(out, offset + position)?;
            ensure!(n != 0, "Short encoding at offset {}", entry.offset);
            let bytes = out.get(..n).context("Invalid encoding read length")?;
            if append {
                self.spool.write_all(bytes)?;
            }
            hash.update(bytes);
            position += n as u64;
        }
        Ok(hash.finalize())
    }

    pub(crate) fn finish(self) -> Option<Repacked> {
        if self.entries.is_empty() {
            return None;
        }
        let spool = self.spool.finish();
        let digest = spool.digest();
        Some((
            spool,
            PackProposal {
                hash: PackHash::from_bytes(digest.hash),
                len: digest.len,
                entries: self.entries,
                wraps: Vec::new(),
            },
        ))
    }
}

/// Add checked encodings to a destination's current pack. Return full
/// packs so the writer can put them on record before taking more input.
pub(crate) async fn batch(
    scratch: Scratch,
    mut builder: Option<Repack>,
    spool: Spooled,
    entries: Vec<PackEntry>,
) -> Result<(Option<Repack>, Vec<Repacked>)> {
    tokio::task::spawn_blocking(move || {
        let mut ready = Vec::new();
        for entry in entries {
            if builder
                .as_ref()
                .is_some_and(|pack| pack.contains(entry.chunk))
            {
                continue;
            }
            if builder
                .as_ref()
                .is_some_and(|pack| pack.would_exceed(entry))
            {
                ready.extend(builder.take().and_then(Repack::finish));
            }
            if builder.is_none() {
                builder = Some(Repack::new(&scratch)?);
            }
            let pack = builder.as_mut().context("No repack builder")?;
            ensure!(
                pack.append(entry, &spool, 0)?,
                "Invalid encoding in a checked pack"
            );
        }
        Ok((builder, ready))
    })
    .await?
}

/// Give verified bytes a different name after a create-only conflict.
pub(crate) async fn resalt(
    scratch: Scratch,
    spool: Spooled,
    entries: Vec<PackEntry>,
) -> Result<Repacked> {
    tokio::task::spawn_blocking(move || {
        let mut pack = Repack::new(&scratch)?;
        for entry in entries {
            ensure!(
                pack.append(entry, &spool, 0)?,
                "Invalid encoding in a verified pack"
            );
        }
        pack.finish().context("No encodings to repack")
    })
    .await?
}

pub(crate) async fn salvage(
    recorder: &Recorder,
    scratch: &Scratch,
    store: &impl BlobStore,
    pack: i64,
    dest: i64,
    key: &ObjectKey,
) -> Result<BlobCopy<Option<Repacked>>> {
    let entries = recorder
        .call(move |catalog| catalog.pack_entries(pack, dest, Supply::Salvage))
        .await?;
    fetch(store, key, &entries, scratch, true).await
}

/// Fetch only the selected ranges. When salvaging confirmed damage, read
/// each surviving extent separately so a bad neighbor cannot hide it.
pub(crate) async fn fetch(
    store: &impl BlobStore,
    key: &ObjectKey,
    entries: &[PackEntry],
    scratch: &Scratch,
    salvage: bool,
) -> Result<BlobCopy<Option<Repacked>>> {
    let mut entries = entries.iter().copied().peekable();
    let mut pack = None;
    while let Some(first) = entries.next() {
        let mut range = extent(first);
        let mut group = vec![first];
        if !salvage {
            while entries
                .peek()
                .is_some_and(|next| merge_range(&mut range, &extent(*next)))
            {
                group.extend(entries.next());
            }
        }
        let read = store
            .get_range_into(key, range.clone(), scratch.spool())
            .await;
        let spool = match read {
            Ok(spool) => spool.finish(),
            Err(err) if err.is::<SinkFailed>() => return Err(err),
            Err(err) if salvage => match salvage_range_error(store, key, range.end, err).await {
                ShortRead::Outside => continue,
                ShortRead::Gone => break,
                ShortRead::Unread(err) => return Ok(BlobCopy::Unread(err)),
            },
            Err(err) => return classify(store, key, err).await,
        };
        if spool.digest().len != range.end - range.start {
            if salvage {
                continue;
            }
            return classify(store, key, anyhow::anyhow!("Incomplete encoding range")).await;
        }
        let scratch = scratch.clone();
        let (next, valid) = tokio::task::spawn_blocking(move || {
            append_range(pack, &scratch, &spool, range, group, salvage)
        })
        .await??;
        if !valid {
            return classify(store, key, anyhow::anyhow!("Encoding digest differs")).await;
        }
        pack = Some(next);
    }
    Ok(BlobCopy::Blob(pack.and_then(Repack::finish)))
}

fn extent(entry: PackEntry) -> Range<u64> {
    entry.offset..entry.offset + entry.digest.len
}

fn append_range(
    pack: Option<Repack>,
    scratch: &Scratch,
    spool: &Spooled,
    range: Range<u64>,
    group: Vec<PackEntry>,
    salvage: bool,
) -> Result<(Repack, bool)> {
    let mut pack = match pack {
        Some(pack) => pack,
        None => Repack::new(scratch)?,
    };
    for entry in group {
        if salvage && pack.contains(entry.chunk) {
            continue;
        }
        if !pack.append(entry, spool, range.start)? && !salvage {
            return Ok((pack, false));
        }
    }
    Ok((pack, true))
}

enum ShortRead {
    Outside,
    Gone,
    Unread(anyhow::Error),
}

async fn salvage_range_error(
    store: &impl BlobStore,
    key: &ObjectKey,
    end: u64,
    err: anyhow::Error,
) -> ShortRead {
    if err.is::<OtherLength>() {
        return ShortRead::Outside;
    }
    // A short S3 object can reject the range or reply with a shorter one.
    // The whole-object check has already established that the pack changed.
    let short_range = err
        .downcast_ref::<S3Error>()
        .is_some_and(|err| matches!(err.kind, Kind::Status(416, _) | Kind::Protocol(_)));
    match store.head(key).await {
        Ok(None) => ShortRead::Gone,
        Ok(Some(meta)) if short_range && meta.size < end => ShortRead::Outside,
        _ => ShortRead::Unread(err),
    }
}

/// The whole object matched after a failed range read.
#[derive(Debug)]
pub(crate) struct BadRange(anyhow::Error);

impl std::fmt::Display for BadRange {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}

impl std::error::Error for BadRange {}

async fn classify(
    store: &impl BlobStore,
    key: &ObjectKey,
    err: anyhow::Error,
) -> Result<BlobCopy<Option<Repacked>>> {
    let ObjectKey::Pack(hash, len) = *key else {
        return Ok(BlobCopy::Unread(err));
    };
    Ok(match check_pack(store, hash, len).await? {
        BlobCopy::Gone => BlobCopy::Gone,
        BlobCopy::Damaged => BlobCopy::Damaged,
        BlobCopy::Blob(()) => BlobCopy::Unread(BadRange(err).into()),
        BlobCopy::Unread(_) => BlobCopy::Unread(err),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        engine::{pack::PackBuilder, testing::TempRoot},
        storage::{
            Namespace,
            s3::{S3Store, mock, target::S3Target},
            store_pack,
        },
    };
    use rand::RngExt;
    use std::sync::{Arc, Mutex, PoisonError};
    use x25519_dalek::{PublicKey, StaticSecret};

    #[test]
    fn a_spilled_encoding_that_changes_between_reads_is_refused() -> Result<()> {
        let root = TempRoot::new()?;
        let scratch = Scratch::with_pack_budget(root.path(), 0);
        let recipient = PublicKey::from(&StaticSecret::from([42; 32]));
        let mut builder = PackBuilder::new(&scratch)?;
        builder.push(b"spill", &[13; 32])?;
        let (spool, proposal) = builder.finish(&recipient)?;
        let entry = *proposal.entries.first().context("missing encoding")?;
        let mut pack = Repack::new(&scratch)?;
        let mut reads = 0;
        let result = pack.append_checked(entry, entry.offset, |out, position| {
            let n = spool.read_at(out, position)?;
            if reads != 0
                && let Some(first) = out.first_mut()
            {
                *first ^= 1;
            }
            reads += 1;
            Ok(n)
        });
        assert!(matches!(result, Err(err) if err.to_string().contains("changed while appending")));
        assert!(pack.finish().is_none());
        Ok(())
    }

    #[tokio::test]
    async fn batches_split_at_the_size_and_encoding_limits() -> Result<()> {
        let root = TempRoot::new()?;
        let scratch = Scratch::with_pack_budget(root.path(), 0);
        let recipient = PublicKey::from(&StaticSecret::from([42; 32]));
        let mut builder = PackBuilder::new(&scratch)?;
        builder.push(b"extent", &[13; 32])?;
        let (_, proposal) = builder.finish(&recipient)?;
        let template = *proposal.entries.first().context("missing encoding")?;

        for (size, count) in [(1, PACK_MAX_ENCODINGS + 1), (1 << 20, 34)] {
            let spool = Spooled::of(vec![3; size]);
            let digest = spool.digest();
            let entries = (0..count)
                .map(|i| PackEntry {
                    chunk: ChunkHash::of(&i.to_le_bytes(), &[13; 32]),
                    offset: 0,
                    digest,
                    ..template
                })
                .collect();
            let (last, full) = batch(scratch.clone(), None, spool, entries).await?;
            let [(_, first)] = full.as_slice() else {
                anyhow::bail!("expected one full batch");
            };
            let (_, last) = last
                .and_then(Repack::finish)
                .context("missing final batch")?;
            assert_eq!(first.entries.len() + last.entries.len(), count);
            assert!(first.len <= PACK_TARGET as u64);
            assert!(first.entries.len() <= PACK_MAX_ENCODINGS);
            let next = last.entries.first().context("missing later encoding")?;
            assert!(
                first.entries.len() == PACK_MAX_ENCODINGS
                    || first.len + next.digest.len > PACK_TARGET as u64
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn s3_backfill_merges_only_nearby_requested_extents_and_spills() -> Result<()> {
        let root = TempRoot::new()?;
        let scratch = Scratch::with_pack_budget(root.path(), 0).keeping_in_memory(0);
        let (mock, config) = mock::shared();
        let prefix = format!("repack-{:016x}", rand::random::<u64>());
        let recipient = PublicKey::from(&StaticSecret::from([42; 32]));
        let store = S3Store::open(
            &S3Target::parse(&format!("s3://mock/bucket/{prefix}"))?,
            &Namespace::of(&recipient),
            config,
        )?;
        let mut builder = PackBuilder::new(&scratch)?;
        let filler: Vec<u8> = rand::rng().random_iter().take(300 * 1024).collect();
        for bytes in [
            b"first".as_slice(),
            b"small gap",
            b"third",
            &filler,
            b"last",
        ] {
            builder.push(bytes, &[13; 32])?;
        }
        let (pack, original) = builder.finish(&recipient)?;
        let [first, _, third, _, last] = original.entries.as_slice() else {
            anyhow::bail!("expected five encodings");
        };
        store_pack(&store, &pack).await?;
        let key = ObjectKey::Pack(original.hash, original.len);
        let requests = Arc::new(Mutex::new(Vec::new()));
        let watched = Arc::downgrade(&requests);
        mock.add_hook(move |req, _| {
            if req.method == "GET" && req.key.starts_with(&prefix) {
                watched
                    .upgrade()?
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .push(req.headers.get("range").cloned());
            }
            None
        });
        let BlobCopy::Blob(Some((spool, proposal))) =
            fetch(&store, &key, &[*first, *third, *last], &scratch, false).await?
        else {
            anyhow::bail!("expected a repack");
        };
        assert!(spool.in_memory().is_none());
        assert_ne!(proposal.hash, original.hash);
        assert_eq!(proposal.wraps.len(), 0);
        assert_eq!(
            proposal
                .entries
                .iter()
                .map(|entry| entry.digest)
                .collect::<Vec<_>>(),
            [first.digest, third.digest, last.digest]
        );
        assert_eq!(
            *requests.lock().unwrap_or_else(PoisonError::into_inner),
            [
                Some(format!("bytes={}-{}", first.offset, extent(*third).end - 1)),
                Some(format!("bytes={}-{}", last.offset, extent(*last).end - 1)),
            ]
        );
        Ok(())
    }
}
