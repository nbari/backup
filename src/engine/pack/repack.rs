//! Assemble a salted pack from authenticated encodings without opening them.

use super::{
    CHECK_BUFFER, PACK_MAX, PACK_MAX_ENCODINGS, PACK_TARGET, SALT_LEN, merge_range, start_pack,
};
use crate::{
    db::sqlite::{PackEntry, PackProposal},
    storage::{
        BlobCopy, BlobStore, ObjectKey, OtherLength, PackDamage, PackHash, SinkFailed,
        read_pack_evidence,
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
            spool: start_pack(scratch.growing_pack_spool(PACK_MAX))?,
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

    fn full(&self) -> bool {
        self.entries.len() == PACK_MAX_ENCODINGS || self.len >= PACK_TARGET as u64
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
            if pack.full() {
                ready.extend(builder.take().and_then(Repack::finish));
            }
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

pub(crate) struct Salvaged {
    pub(crate) pack: Option<Repacked>,
    pub(crate) trouble: Option<anyhow::Error>,
}

/// Retry each rejected range. Compare a wrong exact reply with the whole
/// read that confirmed damage before giving up on the encoding.
pub(crate) async fn salvage(
    scratch: &Scratch,
    store: &impl BlobStore,
    key: &ObjectKey,
    entries: &[PackEntry],
    damage: Option<&PackDamage>,
) -> Result<Salvaged> {
    if entries.is_empty() {
        return Ok(Salvaged {
            pack: None,
            trouble: None,
        });
    }
    let ranges = Ranges::read(store, key, entries, scratch).await?;
    let (pack, _, trouble) = ranges.retry(store, key, scratch, damage).await?;
    Ok(Salvaged {
        pack: pack.finish(),
        trouble,
    })
}

pub(crate) enum Fetched {
    Ranges {
        pack: Option<Repacked>,
        remaining: Vec<PackEntry>,
        failure: Option<(BlobCopy<()>, Option<PackDamage>)>,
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
    let mut ranges = Ranges::read(store, &key, entries, scratch).await?;
    let Some(err) = ranges.trouble.take() else {
        return Ok(Fetched::Ranges {
            pack: ranges.pack.finish(),
            remaining: Vec::new(),
            failure: None,
        });
    };
    let (found, damage) = Box::pin(read_pack_evidence(store, hash, len, scratch)).await?;
    let failure = match found {
        BlobCopy::Blob(spool) => return Ok(Fetched::Whole(spool, err)),
        BlobCopy::Gone => {
            return Ok(Fetched::Ranges {
                pack: ranges.pack.finish(),
                remaining: ranges.rejected,
                failure: Some((BlobCopy::Gone, None)),
            });
        }
        BlobCopy::Damaged => BlobCopy::Damaged,
        BlobCopy::Unread(_) => BlobCopy::Unread(err),
    };
    let (pack, rejected, _) = ranges.retry(store, &key, scratch, None).await?;
    Ok(Fetched::Ranges {
        pack: pack.finish(),
        remaining: rejected,
        failure: Some((failure, damage)),
    })
}

fn extent(entry: PackEntry) -> Range<u64> {
    entry.offset..entry.offset + entry.digest.len
}

struct Ranges {
    pack: Repack,
    rejected: Vec<PackEntry>,
    trouble: Option<anyhow::Error>,
}

impl Ranges {
    async fn read(
        store: &impl BlobStore,
        key: &ObjectKey,
        entries: &[PackEntry],
        scratch: &Scratch,
    ) -> Result<Self> {
        let mut entries = entries.iter().copied().peekable();
        let mut ranges = Self {
            pack: Repack::new(scratch)?,
            rejected: Vec::new(),
            trouble: None,
        };
        while let Some(first) = entries.next() {
            let mut range = extent(first);
            let mut group = vec![first];
            while entries
                .peek()
                .is_some_and(|next| merge_range(&mut range, &extent(*next)))
            {
                group.extend(entries.next());
            }
            match read_range(store, key, &range, scratch).await? {
                Ok(spool) => {
                    let (pack, rejected) =
                        append_range(ranges.pack, spool, range.start, group).await?;
                    ranges.pack = pack;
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
        scratch: &Scratch,
        damage: Option<&PackDamage>,
    ) -> Result<(Repack, Vec<PackEntry>, Option<anyhow::Error>)> {
        let mut pack = self.pack;
        let mut remaining = Vec::new();
        let mut trouble = None;
        for entry in self.rejected {
            let range = extent(entry);
            let err = match read_range(store, key, &range, scratch).await? {
                Ok(spool) => {
                    let (next, decided) = retry_encoding(pack, spool, entry, damage).await?;
                    pack = next;
                    if decided {
                        continue;
                    }
                    anyhow::anyhow!("Encoding digest differs")
                }
                Err(err) => {
                    if damage.is_some()
                        && (outside_whole(damage, range.end)
                            || err.is::<OtherLength>()
                            || s3_range_past_end(store, key, range.end, &err).await)
                    {
                        continue;
                    }
                    err
                }
            };
            remaining.push(entry);
            trouble.get_or_insert_with(|| {
                err.context(format!("cannot decide encoding at offset {}", entry.offset))
            });
        }
        Ok((pack, remaining, trouble))
    }
}

fn outside_whole(damage: Option<&PackDamage>, end: u64) -> bool {
    match damage {
        Some(PackDamage::Bytes(bytes)) => bytes.digest().len < end,
        Some(PackDamage::Length(Some(len))) => *len < end,
        _ => false,
    }
}

async fn s3_range_past_end(
    store: &impl BlobStore,
    key: &ObjectKey,
    end: u64,
    err: &anyhow::Error,
) -> bool {
    // A range refusal alone does not tell the object's length.
    if !err
        .downcast_ref::<S3Error>()
        .is_some_and(|err| matches!(err.kind, Kind::Status(416, _) | Kind::BodyInterrupted))
    {
        return false;
    }
    matches!(store.head(key).await, Ok(Some(meta)) if meta.size < end)
}

async fn retry_encoding(
    mut pack: Repack,
    spool: Spooled,
    entry: PackEntry,
    damage: Option<&PackDamage>,
) -> Result<(Repack, bool)> {
    let outside = outside_whole(damage, extent(entry).end);
    let whole = match damage {
        Some(PackDamage::Bytes(bytes)) if !outside => Some(bytes.clone()),
        _ => None,
    };
    tokio::task::spawn_blocking(move || {
        let decided = if pack.append(entry, &spool, entry.offset)? || outside {
            true
        } else if let Some(whole) = whole {
            let hash = pack.hash_extent(
                entry,
                entry.offset,
                &mut |out, position| whole.read_at(out, position),
                false,
            )?;
            hash.as_bytes() != &entry.digest.hash
        } else {
            false
        };
        Ok((pack, decided))
    })
    .await?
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

async fn append_range(
    mut pack: Repack,
    spool: Spooled,
    base: u64,
    group: impl IntoIterator<Item = PackEntry> + Send + 'static,
) -> Result<(Repack, Vec<PackEntry>)> {
    tokio::task::spawn_blocking(move || {
        let mut rejected = Vec::new();
        for entry in group {
            if !pack.append(entry, &spool, base)? {
                rejected.push(entry);
            }
        }
        Ok((pack, rejected))
    })
    .await?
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
    async fn a_batch_reserves_as_it_grows_and_spills_under_pressure() -> Result<()> {
        let root = TempRoot::new()?;
        let scratch = Scratch::with_pack_budget(root.path(), 64);
        let recipient = PublicKey::from(&StaticSecret::from([42; 32]));
        let mut template = PackBuilder::new(&scratch)?;
        template.push(b"template", &[13; 32])?;
        let (_, proposal) = template.finish(&recipient)?;
        let template = *proposal.entries.first().context("missing encoding")?;
        let spool = Spooled::of(vec![3; 32]);
        let first = PackEntry {
            digest: spool.digest(),
            offset: 0,
            ..template
        };
        let (builder, ready) = batch(scratch.clone(), None, spool.clone(), vec![first]).await?;
        assert!(ready.is_empty());
        assert!(
            builder
                .as_ref()
                .is_some_and(|pack| pack.spool.holds_pack_memory())
        );
        assert_eq!(scratch.pack_memory_left(), 16);

        let second = PackEntry {
            chunk: ChunkHash::of(b"second", &[13; 32]),
            ..first
        };
        let (builder, ready) = batch(scratch.clone(), builder, spool, vec![second]).await?;
        assert!(ready.is_empty());
        let (spool, proposal) = builder.and_then(Repack::finish).context("missing batch")?;
        assert_eq!(proposal.entries.len(), 2);
        assert!(spool.in_memory().is_none());
        assert_eq!(scratch.pack_memory_left(), 64);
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
            pack: Some((spool, proposal)),
            remaining,
            failure: None,
        } = fetch(
            &store,
            original.hash,
            original.len,
            &[*first, *third, *last],
            &scratch,
        )
        .await?
        else {
            anyhow::bail!("expected a repack");
        };
        assert!(spool.in_memory().is_none());
        assert!(remaining.is_empty());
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
