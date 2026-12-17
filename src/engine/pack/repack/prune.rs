//! Gather one source pack's needed extents into the destination's builder.

use super::{Repack, Repacked, SALT_LEN, extent, merge_range, needs_most, read_range};
use crate::{
    db::sqlite::{PackEntry, PackToCheck},
    storage::{
        BlobCopy, BlobStore, ObjectKey, read_pack,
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
    fn append(
        &mut self,
        entries: &[PackEntry],
        spool: &Spooled,
        base: u64,
        scratch: &Scratch,
    ) -> Result<()> {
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
            }
            if pack.full() {
                self.ready
                    .extend(self.builder.take().and_then(Repack::finish));
            }
        }
        Ok(())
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
    if whole && read_whole(store, source, scratch, entries, &mut gathered).await? {
        return Ok(gathered);
    }
    let key = ObjectKey::Pack(source.hash, source.len);
    for (range, group) in groups(entries) {
        if let Ok(spool) = read_range(store, &key, &range, scratch).await? {
            gathered.append(group, &spool, range.start, scratch)?;
        }
    }
    if entries
        .iter()
        .all(|entry| gathered.chunks.contains(&entry.chunk))
        || (!whole && read_whole(store, source, scratch, entries, &mut gathered).await?)
    {
        return Ok(gathered);
    }
    for entry in entries {
        if gathered.chunks.contains(&entry.chunk) {
            continue;
        }
        if let Ok(spool) = read_range(store, &key, &extent(*entry), scratch).await? {
            gathered.append(std::slice::from_ref(entry), &spool, entry.offset, scratch)?;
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
) -> Result<bool> {
    if let BlobCopy::Blob(spool) = read_pack(store, source.hash, source.len, scratch).await? {
        gathered.append(entries, &spool, 0, scratch)?;
        return Ok(entries
            .iter()
            .all(|entry| gathered.chunks.contains(&entry.chunk)));
    }
    Ok(false)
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
