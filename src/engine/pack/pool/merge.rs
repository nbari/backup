//! Combine the last packs of a sealing pass before the writer sees them.

use super::{FinishedPack, PackClaims, PackPool};
use crate::{
    engine::pack::{PACK_MAX_ENCODINGS, PACK_TARGET, SALT_LEN, repack::Repack},
    utils::hash::BlobDigester,
};
use anyhow::{Context, Result, ensure};
use std::{
    collections::{HashMap, HashSet},
    sync::Arc,
};

pub(super) fn send(
    pool: &PackPool,
    mut partials: Vec<FinishedPack>,
    before_copy: impl Fn() -> Result<()>,
) -> Result<()> {
    if partials.len() <= 1 {
        return partials.pop().map_or(Ok(()), |pack| pool.send(pack));
    }
    let entries = partials
        .iter()
        .enumerate()
        .flat_map(|(source, pack)| {
            pack.proposal
                .entries
                .iter()
                .enumerate()
                .map(move |(index, entry)| Placement {
                    source,
                    index,
                    len: entry.digest.len,
                })
        })
        .collect();
    let batches = plan(entries);
    if batches.len() >= partials.len() {
        return partials.into_iter().try_for_each(|pack| pool.send(pack));
    }
    for batch in batches {
        let (spool, proposal) = match copy(pool, &partials, &batch.entries, &before_copy) {
            Ok(pack) => pack,
            Err(err) => {
                tracing::warn!("Cannot merge partial packs: {err:#}");
                return send_originals(pool, partials);
            }
        };
        let mut hashes = HashSet::with_capacity(batch.entries.len());
        for (placement, entry) in batch.entries.into_iter().zip(&proposal.entries) {
            let source = partials
                .get_mut(placement.source)
                .context("Missing partial pack")?;
            if source.claims.hashes.remove(&entry.chunk) {
                hashes.insert(entry.chunk);
            }
        }
        pool.send(FinishedPack {
            spool,
            proposal,
            claims: PackClaims {
                chunks: Arc::clone(&pool.chunks),
                hashes,
            },
        })?;
    }
    Ok(())
}

fn send_originals(pool: &PackPool, partials: Vec<FinishedPack>) -> Result<()> {
    let mut result = Ok(());
    for pack in partials
        .into_iter()
        .filter(|pack| !pack.claims.hashes.is_empty())
    {
        // The original owns every claim that hasn't been queued. Check its
        // whole digest again because a bad scratch read can fail the merge.
        match check_original(&pack) {
            Ok(()) => pool.send(pack)?,
            Err(err) => result = result.and(Err(err)),
        }
    }
    result
}

fn check_original(pack: &FinishedPack) -> Result<()> {
    let mut digester = BlobDigester::default();
    pack.spool.write_to(&mut digester)?;
    let digest = digester.digest();
    ensure!(
        digest.len == pack.proposal.len && &digest.hash == pack.proposal.hash.as_bytes(),
        "Partial pack {} changed in scratch",
        pack.proposal.hash
    );
    Ok(())
}

struct Placement {
    source: usize,
    index: usize,
    len: u64,
}

struct Batch {
    entries: Vec<Placement>,
    len: u64,
}

fn plan(mut entries: Vec<Placement>) -> Vec<Batch> {
    let len = SALT_LEN as u64 + entries.iter().map(|entry| entry.len).sum::<u64>();
    if entries.len() <= PACK_MAX_ENCODINGS && len <= PACK_TARGET as u64 {
        return vec![Batch { entries, len }];
    }

    // Place the largest encodings first, then read each batch in source
    // order. Both limits apply even when the encodings are very small.
    entries.sort_unstable_by_key(|entry| std::cmp::Reverse(entry.len));
    let mut batches: Vec<Batch> = Vec::new();
    for entry in entries {
        if let Some(batch) = batches.iter_mut().find(|batch| {
            batch.entries.len() < PACK_MAX_ENCODINGS && batch.len + entry.len <= PACK_TARGET as u64
        }) {
            batch.len += entry.len;
            batch.entries.push(entry);
        } else {
            batches.push(Batch {
                len: SALT_LEN as u64 + entry.len,
                entries: vec![entry],
            });
        }
    }
    for batch in &mut batches {
        batch
            .entries
            .sort_unstable_by_key(|entry| (entry.source, entry.index));
    }
    batches
}

fn copy(
    pool: &PackPool,
    partials: &[FinishedPack],
    entries: &[Placement],
    before_copy: &impl Fn() -> Result<()>,
) -> Result<crate::engine::pack::repack::Repacked> {
    let mut pack = Repack::new(&pool.scratch)?;
    let mut wraps = HashMap::new();
    for placement in entries {
        let source = partials
            .get(placement.source)
            .context("Missing partial pack")?;
        let entry = *source
            .proposal
            .entries
            .get(placement.index)
            .context("Missing partial encoding")?;
        let wrap = source
            .proposal
            .wraps
            .first()
            .context("Missing partial pack wrap")?;
        wraps.entry(wrap.key_id).or_insert(wrap);
        before_copy()?;
        pack.append_for_merge(entry, &source.spool)?;
    }
    let (spool, mut proposal) = pack.finish().context("No encodings to merge")?;
    // The original maps checked lengths and headers. The copy checks each
    // digest, and the proposal validates the new extents and key wraps.
    proposal.wraps = wraps.into_values().cloned().collect();
    Ok((spool, proposal))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        engine::testing::TempRoot,
        storage::spool::{Scratch, Spooled},
        utils::chunk::ChunkHash,
    };
    use x25519_dalek::{PublicKey, StaticSecret};

    #[test]
    fn merge_batches_respect_the_byte_and_encoding_limits() -> Result<()> {
        for (count, len) in [(36, 1 << 20), (PACK_MAX_ENCODINGS + 1, 32)] {
            let entries = (0..count)
                .map(|index| Placement {
                    source: index % 3,
                    index,
                    len,
                })
                .collect();
            let batches = plan(entries);
            let [first, second] = batches.as_slice() else {
                anyhow::bail!("expected two batches");
            };
            assert_eq!(first.entries.len() + second.entries.len(), count);
            assert!(
                first.entries.len() == PACK_MAX_ENCODINGS || first.len + len > PACK_TARGET as u64
            );
            for batch in batches {
                assert!(batch.entries.len() <= PACK_MAX_ENCODINGS);
                assert!(batch.len <= PACK_TARGET as u64);
                assert_eq!(
                    batch.len,
                    SALT_LEN as u64 + batch.entries.len() as u64 * len
                );
            }
        }
        Ok(())
    }

    #[test]
    fn a_damaged_partial_is_refused_but_the_other_original_is_sent() -> Result<()> {
        let root = TempRoot::new()?;
        let recipient = PublicKey::from(&StaticSecret::from([42; 32]));
        let (pool, mut receiver) =
            PackPool::new(Scratch::with_pack_budget(root.path(), 0), recipient, 2, 2);
        let partial = |bytes: &[u8]| {
            let mut worker = pool.checkout().context("Missing worker")?;
            let naming = [7; 32];
            worker.seal(ChunkHash::of(bytes, &naming), bytes, &naming, |_| Ok(true))?;
            let builder = worker.builder.take().context("Missing builder")?;
            pool.finish_builder(builder)?
                .context("Missing partial pack")
        };
        let mut damaged = partial(b"damaged")?;
        let intact = partial(b"intact")?;
        let intact_hash = intact.proposal.hash;
        let mut bytes = Vec::new();
        damaged.spool.write_to(&mut bytes)?;
        *bytes.last_mut().context("Missing encoding")? ^= 1;
        damaged.spool = Spooled::of(bytes);

        let result = send(&pool, vec![damaged, intact], || Ok(()));
        assert!(matches!(result, Err(err) if err.to_string().contains("changed in scratch")));
        let sent = receiver.try_recv()?;
        assert_eq!(sent.proposal.hash, intact_hash);
        sent.claims.release();
        assert!(receiver.try_recv().is_err());
        assert!(receiver.lost());
        Ok(())
    }
}
