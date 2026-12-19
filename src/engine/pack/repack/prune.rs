//! Gather one source pack's needed extents into the destination's builder.

use super::{Repack, Repacked, SALT_LEN, extent, merge_range, needs_most, read_range};
use crate::{
    db::sqlite::{PackEntry, PackToCheck},
    storage::{
        Absent, BlobCopy, BlobStore, ObjectKey, check_pack, read_pack,
        spool::{Scratch, Spooled},
    },
    utils::chunk::ChunkHash,
};
use anyhow::{Context, Result};
use std::{collections::HashSet, ops::Range};

#[derive(Default)]
pub(crate) struct Gathered {
    pub(crate) builder: Option<Repack>,
    pub(crate) ready: Vec<Repacked>,
    pub(crate) chunks: HashSet<ChunkHash>,
}

impl Gathered {
    fn covers(&self, entries: &[PackEntry]) -> bool {
        entries
            .iter()
            .all(|entry| self.chunks.contains(&entry.chunk))
    }

    fn append(
        &mut self,
        entries: &[PackEntry],
        spool: &Spooled,
        base: u64,
        scratch: &Scratch,
    ) -> Result<Vec<PackEntry>> {
        let mut rejected = Vec::new();
        for &entry in entries {
            if self.chunks.contains(&entry.chunk) {
                continue;
            }
            if self
                .builder
                .as_ref()
                .is_some_and(|pack| pack.would_exceed(entry))
            {
                self.ready
                    .extend(self.builder.take().and_then(Repack::finish));
            }
            if self.builder.is_none() {
                self.builder = Some(Repack::new(scratch)?);
            }
            let pack = self.builder.as_mut().context("No replacement builder")?;
            if pack.append(entry, spool, base)? {
                self.chunks.insert(entry.chunk);
            } else {
                rejected.push(entry);
            }
            if pack.full() {
                self.ready
                    .extend(self.builder.take().and_then(Repack::finish));
            }
        }
        Ok(rejected)
    }

    async fn append_from(
        &mut self,
        entries: &[PackEntry],
        spool: Spooled,
        base: u64,
        scratch: &Scratch,
    ) -> Result<Vec<PackEntry>> {
        let mut gathered = std::mem::take(self);
        let entries = entries.to_vec();
        let scratch = scratch.clone();
        let (gathered, rejected) = tokio::task::spawn_blocking(move || {
            let rejected = gathered.append(&entries, &spool, base, &scratch)?;
            Ok::<_, anyhow::Error>((gathered, rejected))
        })
        .await??;
        *self = gathered;
        Ok(rejected)
    }
}

fn groups(entries: &[PackEntry]) -> impl Iterator<Item = (Range<u64>, &[PackEntry])> {
    let mut remaining = entries;
    std::iter::from_fn(move || {
        let (first, tail) = remaining.split_first()?;
        let mut range = extent(*first);
        let count = 1 + tail
            .iter()
            .take_while(|entry| merge_range(&mut range, &extent(**entry)))
            .count();
        let (group, rest) = remaining.split_at(count);
        remaining = rest;
        Some((range, group))
    })
}

fn prefer_whole(entries: &[PackEntry], len: u64) -> bool {
    // One whole read is cheaper when merged requests would read all
    // encoding bytes anyway, and also checks the pack's salt.
    needs_most(entries, len)
        || groups(entries)
            .map(|(range, _)| range.end - range.start)
            .sum::<u64>()
            >= len.saturating_sub(SALT_LEN as u64)
}

/// Check the selected encoding bytes without writing a replacement.
pub(crate) async fn prove_survivor(
    store: &impl BlobStore,
    source: &PackToCheck,
    scratch: &Scratch,
    entries: &[PackEntry],
) -> Result<BlobCopy<()>> {
    let mut buffer = vec![0; super::CHECK_BUFFER];
    if prefer_whole(entries, source.len) {
        return match read_pack(store, source.hash, source.len, scratch).await? {
            BlobCopy::Blob(spool) => Ok(if check_extents(entries, &spool, 0, &mut buffer)? {
                BlobCopy::Blob(())
            } else {
                BlobCopy::Unread(anyhow::anyhow!("pack encoding does not match its map"))
            }),
            other => Ok(other.map(|_| ())),
        };
    }
    let key = ObjectKey::Pack(source.hash, source.len);
    for (range, group) in groups(entries) {
        let problem = match read_range(store, &key, &range, scratch).await? {
            Ok(spool) if check_extents(group, &spool, range.start, &mut buffer)? => continue,
            Ok(_) => anyhow::anyhow!("encoding digest differs"),
            Err(err) => err,
        };
        // Establish loss from the object itself. A range that failed while
        // the whole object checks out is still an uncertain read.
        return Ok(match check_pack(store, source.hash, source.len).await? {
            BlobCopy::Blob(()) => BlobCopy::Unread(problem),
            other => other,
        });
    }
    Ok(BlobCopy::Blob(()))
}

fn check_extents(
    entries: &[PackEntry],
    spool: &Spooled,
    base: u64,
    buffer: &mut [u8],
) -> Result<bool> {
    for entry in entries {
        let offset = entry
            .offset
            .checked_sub(base)
            .context("encoding precedes its range")?;
        let mut done = 0;
        let mut hash = blake3::Hasher::new();
        while done < entry.digest.len {
            let size = usize::try_from(entry.digest.len - done)?.min(buffer.len());
            let out = buffer.get_mut(..size).context("encoding buffer")?;
            let n = spool.read_at(out, offset + done)?;
            anyhow::ensure!(n != 0, "short encoding in proof spool");
            hash.update(out.get(..n).context("encoding read length")?);
            done += u64::try_from(n)?;
        }
        if hash.finalize().as_bytes() != &entry.digest.hash {
            return Ok(false);
        }
    }
    Ok(true)
}

pub(crate) async fn gather(
    store: &impl BlobStore,
    source: &PackToCheck,
    scratch: &Scratch,
    entries: &[PackEntry],
    builder: Option<Repack>,
) -> Result<Gathered> {
    let mut gathered = Gathered {
        builder,
        ..Gathered::default()
    };
    let whole = prefer_whole(entries, source.len);
    if whole {
        let found = read_whole(store, source, scratch, entries, &mut gathered).await?;
        if matches!(found, BlobCopy::Gone) || gathered.covers(entries) {
            return Ok(gathered);
        }
    }
    let key = ObjectKey::Pack(source.hash, source.len);
    let mut rejected = Vec::new();
    for (range, group) in groups(entries) {
        match read_range(store, &key, &range, scratch).await? {
            Ok(spool) => rejected.extend(
                gathered
                    .append_from(group, spool, range.start, scratch)
                    .await?,
            ),
            Err(err) if err.is::<Absent>() => return Ok(gathered),
            Err(_) => {}
        }
    }
    if gathered.covers(entries) {
        return Ok(gathered);
    }
    if !whole {
        let found = read_whole(store, source, scratch, entries, &mut gathered).await?;
        if matches!(found, BlobCopy::Gone) || gathered.covers(entries) {
            return Ok(gathered);
        }
    }
    for entry in rejected {
        if gathered.chunks.contains(&entry.chunk) {
            continue;
        }
        match read_range(store, &key, &extent(entry), scratch).await? {
            Ok(spool) => {
                gathered
                    .append_from(&[entry], spool, entry.offset, scratch)
                    .await?;
            }
            Err(err) if err.is::<Absent>() => break,
            Err(_) => {}
        }
    }
    Ok(gathered)
}

async fn read_whole(
    store: &impl BlobStore,
    source: &PackToCheck,
    scratch: &Scratch,
    entries: &[PackEntry],
    gathered: &mut Gathered,
) -> Result<BlobCopy<()>> {
    match read_pack(store, source.hash, source.len, scratch).await? {
        BlobCopy::Blob(spool) => {
            gathered.append_from(entries, spool, 0, scratch).await?;
            Ok(BlobCopy::Blob(()))
        }
        outcome => Ok(outcome.map(|_| ())),
    }
}

#[test]
fn prune_repack_builder_bounds_bytes_and_entries_across_sources() -> Result<()> {
    use super::super::{PACK_MAX_ENCODINGS, PACK_TARGET};
    use crate::{engine::testing::TempRoot, utils::chunk::MAX_CHUNK_LEN};

    let root = TempRoot::new()?;
    let scratch = Scratch::with_pack_budget(root.path(), 0);
    for (size, count, first_count) in [
        (1, PACK_MAX_ENCODINGS + 1, PACK_MAX_ENCODINGS),
        (MAX_CHUNK_LEN, 8, 7),
    ] {
        let mut first = Gathered::default();
        let spool = Spooled::of(vec![7; size]);
        let digest = spool.digest();
        let entries: Vec<_> = (0..count)
            .map(|i| PackEntry {
                chunk: ChunkHash::of(&i.to_le_bytes(), &[7; 32]),
                size: size as u64,
                key: [7; 16],
                seq: i as u64,
                codec: 0,
                offset: 0,
                digest,
            })
            .collect();
        let (early, later) = entries.split_at(count / 2);
        first.append(early, &spool, 0, &scratch)?;
        assert!(first.ready.is_empty());
        let mut second = Gathered {
            builder: first.builder.take(),
            ..Gathered::default()
        };
        second.append(later, &spool, 0, &scratch)?;
        let [(_, full)] = second.ready.as_slice() else {
            anyhow::bail!("Expected one full pack")
        };
        assert_eq!(full.entries.len(), first_count);
        assert_eq!(full.len, u64::try_from(SALT_LEN + size * first_count)?);
        assert!(full.len <= PACK_TARGET as u64);
        let (_, tail) = second
            .builder
            .and_then(Repack::finish)
            .context("Expected tail")?;
        assert_eq!(tail.entries.len(), 1);
    }
    Ok(())
}

#[tokio::test]
async fn prune_repack_stops_reading_a_missing_pack_and_uses_the_next_source() -> Result<()> {
    use crate::{
        engine::{pack::PackBuilder, testing::TempRoot},
        storage::{
            Namespace,
            s3::{S3Store, mock, target::S3Target},
            store_pack,
        },
    };
    use std::sync::{Arc, Mutex, PoisonError};
    use x25519_dalek::{PublicKey, StaticSecret};

    let root = TempRoot::new()?;
    let scratch = Scratch::new(root.path()).keeping_in_memory(0);
    let recipient = PublicKey::from(&StaticSecret::from([42; 32]));
    let namespace = Namespace::of(&recipient);
    let (mock, config) = mock::shared();
    let prefix = format!("prune-missing-{:016x}", rand::random::<u64>());
    let missing = S3Store::open(
        &S3Target::parse(&format!("s3://mock/bucket/{prefix}"))?,
        &namespace,
        config,
    )?;
    let healthy = S3Store::open(
        &S3Target::parse(&format!("s3://mock/bucket/{prefix}-healthy"))?,
        &namespace,
        config,
    )?;
    let mut builder = PackBuilder::new(&scratch)?;
    for value in 0..256_u32 {
        builder.push(&value.to_le_bytes(), &[13; 32])?;
    }
    let (pack, proposal) = builder.finish(&[recipient])?;
    store_pack(&healthy, &pack).await?;
    let source = PackToCheck {
        id: 1,
        hash: proposal.hash,
        len: proposal.len,
        recorded_gen: None,
    };
    let requests = Arc::new(Mutex::new(Vec::new()));
    let watched = Arc::downgrade(&requests);
    let missing_prefix = format!("{prefix}/");
    mock.add_hook(move |request, _| {
        let kind = match request.method.as_str() {
            "GET" if request.key.starts_with(&missing_prefix) => {
                if request.headers.contains_key("range") {
                    "range"
                } else {
                    "whole"
                }
            }
            "HEAD" if request.key.starts_with(&missing_prefix) => "head",
            "GET"
                if request
                    .query
                    .get("prefix")
                    .is_some_and(|name| name.starts_with(&missing_prefix)) =>
            {
                "list"
            }
            _ => return None,
        };
        watched
            .upgrade()?
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(kind);
        None
    });
    for (count, expected) in [
        (200, &["whole", "head", "list"][..]),
        (100, &["range", "whole", "head", "list"][..]),
    ] {
        let entries = proposal.entries.get(..count).context("Missing encodings")?;
        let skipped = gather(&missing, &source, &scratch, entries, None).await?;
        assert!(skipped.chunks.is_empty());
        let received =
            std::mem::take(&mut *requests.lock().unwrap_or_else(PoisonError::into_inner));
        assert_eq!(received, expected);
        let gathered = gather(&healthy, &source, &scratch, entries, skipped.builder).await?;
        assert!(gathered.covers(entries));
        let (_, replacement) = gathered
            .builder
            .and_then(Repack::finish)
            .context("Missing replacement")?;
        assert_ne!(replacement.hash, source.hash);
        assert_eq!(replacement.entries.len(), count);
    }
    Ok(())
}
