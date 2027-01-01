//! Assemble a padded pack from authenticated encodings without opening them.

use super::{SALT_LEN, cut_range, finished, merge_range, read_encoding, spool_len};
use crate::{
    db::sqlite::{PackEntry, PackProposal},
    format1::pack::PackWriter,
    storage::{
        BlobCopy, BlobStore, ObjectKey, PackHash, SinkFailed, read_pack,
        spool::{Scratch, Spool, Spooled},
    },
    utils::chunk::ChunkHash,
};
use anyhow::{Context, Result, ensure};
use prune::{Gathered, groups};
use std::{collections::HashSet, ops::Range};

pub(crate) type Repacked = (Spooled, PackProposal);

const WHOLE_PACK_DIVISOR: u64 = 2;

pub(crate) fn needs_most(entries: &[PackEntry], len: u64) -> bool {
    entries.iter().map(|entry| entry.digest.len).sum::<u64>() > len / WHOLE_PACK_DIVISOR
}

/// A new pack of encodings already on record, copied unchanged with their
/// keys, sequences and codecs under a fresh salt and padding.
pub(crate) struct Repack {
    pack: PackWriter<Spool>,
    entries: Vec<PackEntry>,
    chunks: HashSet<ChunkHash>,
    buffer: Vec<u8>,
}

impl Repack {
    pub(crate) fn new(scratch: &Scratch) -> Result<Self> {
        Ok(Self {
            pack: PackWriter::new(scratch.growing_pack_spool(spool_len()?))?,
            entries: Vec::new(),
            chunks: HashSet::new(),
            buffer: Vec::new(),
        })
    }

    pub(crate) fn contains(&self, hash: ChunkHash) -> bool {
        self.chunks.contains(&hash)
    }

    #[cfg(test)]
    fn pack_holds_memory(&self) -> bool {
        self.pack.output().holds_pack_memory()
    }

    /// Finish after the encoding that reaches the target or the entry limit.
    pub(crate) fn full(&self) -> bool {
        self.pack.is_full()
    }

    /// Copy the encoding at `entry.offset - base` of `bytes` if its digest
    /// matches the map. It is read once and appended from that same read.
    pub(crate) fn append(&mut self, entry: PackEntry, bytes: &Spooled, base: u64) -> Result<bool> {
        let offset = entry
            .offset
            .checked_sub(base)
            .context("Encoding precedes the range")?;
        let encoding = read_encoding(bytes, offset, entry.digest.len, &mut self.buffer)?;
        if blake3::hash(encoding).as_bytes() != &entry.digest.hash {
            return Ok(false);
        }
        let extent = self.pack.append(encoding)?;
        self.entries.push(PackEntry {
            offset: extent.start,
            ..entry
        });
        self.chunks.insert(entry.chunk);
        Ok(true)
    }

    /// A merge discards the output on a bad extent.
    pub(super) fn append_for_merge(&mut self, entry: PackEntry, bytes: &Spooled) -> Result<()> {
        ensure!(
            self.append(entry, bytes, 0)?,
            "Invalid encoding in a partial pack"
        );
        Ok(())
    }

    /// Pad and check the pack. None when nothing was copied. The proposal
    /// brings no key: every encoding is on record already.
    pub(crate) fn finish(self) -> Result<Option<Repacked>> {
        if self.entries.is_empty() {
            return Ok(None);
        }
        let (spool, digest) = self.pack.finish()?;
        finished(spool, digest, self.entries, None).map(Some)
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
            if builder.is_none() {
                builder = Some(Repack::new(&scratch)?);
            }
            let pack = builder.as_mut().context("No repack builder")?;
            ensure!(
                pack.append(entry, &spool, 0)?,
                "Invalid encoding in a checked pack"
            );
            if pack.full() {
                ready.extend(builder.take().map(Repack::finish).transpose()?.flatten());
            }
        }
        Ok((builder, ready))
    })
    .await?
}

/// Give the encodings in a checked pack a fresh salt and name.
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
        pack.finish()?.context("No encodings to repack")
    })
    .await?
}

/// Repack matching extents from a complete read. An extent that is missing
/// or has a different digest contributes nothing to the new pack.
pub(crate) async fn salvage(
    scratch: &Scratch,
    evidence: Spooled,
    entries: Vec<PackEntry>,
) -> Result<Option<Repacked>> {
    let scratch = scratch.clone();
    tokio::task::spawn_blocking(move || {
        let mut pack = None;
        for entry in entries {
            if extent(entry).end <= evidence.digest().len {
                let builder = match &mut pack {
                    Some(builder) => builder,
                    None => pack.insert(Repack::new(&scratch)?),
                };
                builder.append(entry, &evidence, 0)?;
            }
        }
        Ok(pack.map(Repack::finish).transpose()?.flatten())
    })
    .await?
}

pub(crate) enum Fetched {
    Ranges {
        packs: Vec<Repacked>,
        remaining: Vec<PackEntry>,
        failure: Option<BlobCopy<()>>,
    },
    Whole(Spooled, anyhow::Error),
}

/// Keep checked ranges, or replace them with a verified whole read.
pub(crate) async fn fetch(
    store: &impl BlobStore,
    hash: PackHash,
    len: u64,
    entries: &[PackEntry],
    scratch: &Scratch,
) -> Result<Fetched> {
    let key = ObjectKey::Pack(hash, len);
    let mut ranges = Ranges::read(store, &key, len, entries, scratch).await?;
    let Some(err) = ranges.trouble.take() else {
        return Ok(Fetched::Ranges {
            packs: ranges.gathered.finish()?,
            remaining: Vec::new(),
            failure: None,
        });
    };
    let found = Box::pin(read_pack(store, hash, len, scratch)).await?;
    let failure = match found {
        BlobCopy::Blob(spool) => return Ok(Fetched::Whole(spool, err)),
        BlobCopy::Gone => {
            return Ok(Fetched::Ranges {
                packs: ranges.gathered.finish()?,
                remaining: ranges.rejected,
                failure: Some(BlobCopy::Gone),
            });
        }
        BlobCopy::Damaged => BlobCopy::Damaged,
        BlobCopy::Unread(_) => BlobCopy::Unread(err),
    };
    let (gathered, rejected) = ranges.retry(store, &key, len, scratch).await?;
    Ok(Fetched::Ranges {
        packs: gathered.finish()?,
        remaining: rejected,
        failure: Some(failure),
    })
}

fn extent(entry: PackEntry) -> Range<u64> {
    entry.offset..entry.offset + entry.digest.len
}

struct Ranges {
    gathered: Gathered,
    rejected: Vec<PackEntry>,
    trouble: Option<anyhow::Error>,
}

impl Ranges {
    async fn read(
        store: &impl BlobStore,
        key: &ObjectKey,
        len: u64,
        entries: &[PackEntry],
        scratch: &Scratch,
    ) -> Result<Self> {
        let mut ranges = Self {
            gathered: Gathered::default(),
            rejected: Vec::new(),
            trouble: None,
        };
        for (range, group) in groups(entries, len, merge_range) {
            match read_blocks(store, key, &range, scratch).await? {
                Ok(spool) => {
                    let rejected = ranges
                        .gathered
                        .append_from(group, spool, range.start, scratch)
                        .await?;
                    if !rejected.is_empty() {
                        ranges
                            .trouble
                            .get_or_insert_with(|| anyhow::anyhow!("Encoding digest differs"));
                        ranges.rejected.extend(rejected);
                    }
                }
                Err(err) => {
                    ranges.trouble.get_or_insert(err);
                    ranges.rejected.extend(group);
                }
            }
        }
        Ok(ranges)
    }

    async fn retry(
        self,
        store: &impl BlobStore,
        key: &ObjectKey,
        len: u64,
        scratch: &Scratch,
    ) -> Result<(Gathered, Vec<PackEntry>)> {
        let mut gathered = self.gathered;
        let mut remaining = Vec::new();
        for (range, group) in groups(&self.rejected, len, same_blocks) {
            match read_blocks(store, key, &range, scratch).await? {
                Ok(spool) => remaining.extend(
                    gathered
                        .append_from(group, spool, range.start, scratch)
                        .await?,
                ),
                Err(_) => remaining.extend(group),
            }
        }
        Ok((gathered, remaining))
    }
}

/// Encodings that share the blocks of the first share its read. One that
/// needs a further block has a read of its own.
fn same_blocks(blocks: &mut Range<u64>, next: &Range<u64>) -> bool {
    blocks.start <= next.start && next.end <= blocks.end
}

/// [`read_range`], or what a pack cut short still has of the range.
pub(in crate::engine) async fn read_blocks(
    store: &impl BlobStore,
    key: &ObjectKey,
    range: &Range<u64>,
    scratch: &Scratch,
) -> Result<Result<Spooled>> {
    let err = match read_range(store, key, range, scratch).await? {
        Ok(spool) => return Ok(Ok(spool)),
        Err(err) => err,
    };
    match cut_range(store, key, range, &err).await {
        Some(left) => read_range(store, key, &left, scratch).await,
        None => Ok(Err(err)),
    }
}

async fn read_range(
    store: &impl BlobStore,
    key: &ObjectKey,
    range: &Range<u64>,
    scratch: &Scratch,
) -> Result<Result<Spooled>> {
    match Box::pin(store.get_range_into(key, range.clone(), scratch.spool())).await {
        Ok(spool) => {
            let spool = spool.finish();
            if spool.digest().len == range.end - range.start {
                Ok(Ok(spool))
            } else {
                Ok(Err(anyhow::anyhow!("Incomplete encoding range")))
            }
        }
        Err(err) if err.is::<SinkFailed>() => Err(err),
        Err(err) => Ok(Err(err)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        engine::{pack::testing::Writing, testing::TempRoot},
        format1::pack::{MAX_ENCODINGS, PACK_TARGET},
        storage::{
            Namespace,
            s3::{S3Store, mock, target::S3Target},
            store_pack,
        },
        utils::hash::BlobDigest,
    };
    use rand::RngExt;
    use std::sync::{Arc, Mutex, PoisonError};

    fn entry(index: usize, digest: BlobDigest) -> PackEntry {
        PackEntry {
            chunk: ChunkHash::from_bytes(*blake3::hash(&index.to_le_bytes()).as_bytes()),
            size: digest.len,
            key: [7; 16],
            seq: index as u64,
            codec: 0,
            offset: 0,
            digest,
        }
    }

    #[tokio::test]
    async fn salvage_skips_a_damaged_extent_and_copies_the_rest_unchanged() -> Result<()> {
        let w = Writing::new()?;
        let scratch = Scratch::with_pack_budget(w.dir.path(), 0);
        let mut builder = w.builder(&scratch)?;
        for bytes in [b"first".as_slice(), b"second", b"third"] {
            w.push(&mut builder, bytes)?;
        }
        let (pack, original) = builder.finish()?;
        let [first, second, third] = original.entries.as_slice() else {
            anyhow::bail!("expected three encodings");
        };
        let mut bytes = Vec::new();
        pack.write_to(&mut bytes)?;
        *bytes
            .get_mut(usize::try_from(second.offset)?)
            .context("Missing encoding")? ^= 1;
        let (spool, proposal) = salvage(&scratch, Spooled::of(bytes), original.entries.clone())
            .await?
            .context("expected a repack")?;
        assert!(proposal.keys.is_none());
        assert_eq!(
            proposal
                .entries
                .iter()
                .map(|entry| (entry.seq, entry.digest))
                .collect::<Vec<_>>(),
            [(first.seq, first.digest), (third.seq, third.digest)]
        );
        let mut copied = Vec::new();
        spool.write_to(&mut copied)?;
        for entry in &proposal.entries {
            let at =
                usize::try_from(entry.offset)?..usize::try_from(entry.offset + entry.digest.len)?;
            assert!(entry.digest.is_of(copied.get(at).context("Missing copy")?));
        }
        assert_ne!(proposal.hash, original.hash);
        Ok(())
    }

    #[tokio::test]
    async fn batches_split_at_the_size_and_encoding_limits() -> Result<()> {
        let root = TempRoot::new()?;
        let scratch = Scratch::with_pack_budget(root.path(), 0);
        for (size, count) in [(17, MAX_ENCODINGS + 1), (1 << 20, 34)] {
            let spool = Spooled::of(vec![3; size]);
            let digest = spool.digest();
            let entries = (0..count).map(|i| entry(i, digest)).collect();
            let (last, full) = batch(scratch.clone(), None, spool, entries).await?;
            let [(_, first)] = full.as_slice() else {
                anyhow::bail!("expected one full batch");
            };
            let (_, last) = last
                .map(Repack::finish)
                .transpose()?
                .flatten()
                .context("missing final batch")?;
            assert_eq!(first.entries.len() + last.entries.len(), count);
            assert!(first.entries.len() <= MAX_ENCODINGS);
            let closing = first.entries.last().context("missing encoding")?;
            assert!(closing.offset < PACK_TARGET);
            assert!(first.entries.len() == MAX_ENCODINGS || first.body_len >= PACK_TARGET);
        }
        Ok(())
    }

    #[tokio::test]
    async fn a_batch_reserves_as_it_grows_and_spills_under_pressure() -> Result<()> {
        let root = TempRoot::new()?;
        let scratch = Scratch::with_pack_budget(root.path(), 64);
        let spool = Spooled::of(vec![3; 32]);
        let first = entry(0, spool.digest());
        let (builder, ready) = batch(scratch.clone(), None, spool.clone(), vec![first]).await?;
        assert!(ready.is_empty());
        assert!(builder.as_ref().is_some_and(Repack::pack_holds_memory));
        assert_eq!(scratch.pack_memory_left(), 16);

        let second = entry(1, spool.digest());
        let (builder, ready) = batch(scratch.clone(), builder, spool, vec![second]).await?;
        assert!(ready.is_empty());
        let (spool, proposal) = builder
            .map(Repack::finish)
            .transpose()?
            .flatten()
            .context("missing batch")?;
        assert_eq!(proposal.entries.len(), 2);
        assert!(spool.in_memory().is_none());
        assert_eq!(scratch.pack_memory_left(), 64);
        Ok(())
    }

    #[tokio::test]
    async fn s3_backfill_merges_only_nearby_requested_extents_and_spills() -> Result<()> {
        let w = Writing::new()?;
        let scratch = Scratch::with_pack_budget(w.dir.path(), 0).keeping_in_memory(0);
        let (mock, config) = mock::shared();
        let prefix = format!("repack-{:016x}", rand::random::<u64>());
        let store = S3Store::open(
            &S3Target::parse(&format!("s3://mock/bucket/{prefix}"))?,
            &Namespace::format1(&w.backup),
            config,
        )?;
        let mut builder = w.builder(&scratch)?;
        let filler: Vec<u8> = rand::rng().random_iter().take(800 * 1024).collect();
        for bytes in [
            b"first".as_slice(),
            b"small gap",
            b"third",
            &filler,
            b"last",
        ] {
            w.push(&mut builder, bytes)?;
        }
        let (pack, original) = builder.finish()?;
        let [first, _, third, _, last] = original.entries.as_slice() else {
            anyhow::bail!("expected five encodings");
        };
        store_pack(&store, &pack).await?;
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
        let Fetched::Ranges {
            packs,
            remaining,
            failure: None,
        } = Box::pin(fetch(
            &store,
            original.hash,
            original.len,
            &[*first, *third, *last],
            &scratch,
        ))
        .await?
        else {
            anyhow::bail!("expected a repack");
        };
        let [(spool, proposal)] = packs.as_slice() else {
            anyhow::bail!("expected one repack");
        };
        assert!(spool.in_memory().is_none());
        assert!(remaining.is_empty());
        assert_ne!(proposal.hash, original.hash);
        assert!(proposal.keys.is_none());
        assert_eq!(
            proposal
                .entries
                .iter()
                .map(|entry| entry.digest)
                .collect::<Vec<_>>(),
            [first.digest, third.digest, last.digest]
        );
        // Whole blocks: the provider does not see where an encoding starts.
        assert_eq!(
            *requests.lock().unwrap_or_else(PoisonError::into_inner),
            [
                Some("bytes=0-262143".to_owned()),
                Some(format!("bytes=786432-{}", original.len - 1)),
            ]
        );
        Ok(())
    }

    #[tokio::test]
    async fn a_range_read_again_after_a_full_pack_starts_another() -> Result<()> {
        let w = Writing::new()?;
        let scratch = Scratch::with_pack_budget(w.dir.path(), 0).keeping_in_memory(0);
        let (mock, config) = mock::shared();
        let prefix = format!("repack-full-{:016x}", rand::random::<u64>());
        let store = S3Store::open(
            &S3Target::parse(&format!("s3://mock/bucket/{prefix}"))?,
            &Namespace::format1(&w.backup),
            config,
        )?;
        let mut builder = w.builder(&scratch)?;
        w.push(&mut builder, b"early")?;
        for _ in 0..8 {
            let bytes: Vec<u8> = rand::rng()
                .random_iter()
                .take(crate::utils::chunk::MAX_CHUNK_LEN)
                .collect();
            w.push(&mut builder, &bytes)?;
        }
        let (pack, original) = builder.finish()?;
        store_pack(&store, &pack).await?;
        let mut damaged = false;
        mock.add_hook(move |request, state| {
            if request.method != "GET" || !request.key.starts_with(&prefix) {
                return None;
            }
            if !request.headers.contains_key("range") {
                return Some(mock::Reply::error(403, "AccessDenied").into());
            }
            if std::mem::replace(&mut damaged, true) {
                return None;
            }
            let mut reply = state.answer(request);
            reply.headers.retain(|(name, _)| name == "Content-Range");
            *reply.body.get_mut(usize::try_from(SALT_LEN).ok()?)? ^= 1;
            Some(reply.into())
        });
        let Fetched::Ranges {
            packs,
            remaining,
            failure: Some(BlobCopy::Unread(_)),
        } = Box::pin(fetch(
            &store,
            original.hash,
            original.len,
            &original.entries,
            &scratch,
        ))
        .await?
        else {
            anyhow::bail!("expected ranges after a refused whole read");
        };
        assert!(remaining.is_empty());
        let [(_, full), (_, last)] = packs.as_slice() else {
            anyhow::bail!("expected a full pack and another");
        };
        assert_eq!((full.entries.len(), last.entries.len()), (8, 1));
        assert_eq!(
            last.entries.first().map(|entry| entry.digest),
            original.entries.first().map(|entry| entry.digest)
        );
        Ok(())
    }
}

pub(crate) mod prune;
