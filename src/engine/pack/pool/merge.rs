//! Combine the last packs of a sealing pass before the writer sees them.

use super::{FinishedPack, PackClaims, PackPool};
use crate::{
    engine::pack::{
        PACK_MAX_ENCODINGS, PACK_TARGET, SALT_LEN,
        repack::{Repack, Repacked},
    },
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
    send_batches(pool, partials, batches, &before_copy)
}

fn send_batches(
    pool: &PackPool,
    partials: Vec<FinishedPack>,
    batches: Vec<Batch>,
    before_copy: &impl Fn() -> Result<()>,
) -> Result<()> {
    let mut partials: Vec<_> = partials.into_iter().map(Some).collect();
    for batch in batches {
        if let Some(source) = batch.take_whole_source(&mut partials) {
            pool.send(source)?;
            continue;
        }
        let (spool, proposal) = match copy(pool, &partials, &batch.entries, before_copy) {
            Ok(pack) => pack,
            Err(err) => {
                tracing::warn!("Cannot merge partial packs: {err:#}");
                return send_remaining(pool, partials);
            }
        };
        let mut claims = PackClaims {
            chunks: Arc::clone(&pool.chunks),
            hashes: HashSet::with_capacity(batch.entries.len()),
        };
        for (placement, entry) in batch.entries.into_iter().zip(&proposal.entries) {
            let slot = partials
                .get_mut(placement.source)
                .context("Missing partial pack")?;
            let source = slot.as_mut().context("Missing partial pack")?;
            ensure!(
                source.claims.hashes.remove(&entry.chunk),
                "Missing partial pack claim"
            );
            claims.hashes.insert(entry.chunk);
            // The copied bytes now belong to the output. Release the original
            // spool before reserving memory for another batch.
            if source.claims.hashes.is_empty() {
                *slot = None;
            }
        }
        pool.send(FinishedPack {
            spool,
            proposal,
            claims,
        })?;
    }
    Ok(())
}

fn send_remaining(pool: &PackPool, partials: Vec<Option<FinishedPack>>) -> Result<()> {
    let mut first_error = None;
    for pack in partials.into_iter().flatten() {
        match remaining_original(pool, pack) {
            Ok(pack) => {
                if let Err(err) = pool.send(pack) {
                    return Err(match first_error {
                        Some(earlier) => err.context(format!("{earlier:#}")),
                        None => err,
                    });
                }
            }
            Err(err) => {
                first_error.get_or_insert(err);
            }
        }
    }
    first_error.map_or(Ok(()), Err)
}

fn remaining_original(pool: &PackPool, pack: FinishedPack) -> Result<FinishedPack> {
    if pack.claims.hashes.len() == pack.proposal.entries.len() {
        // A bad scratch read may have failed the merge. Recheck the whole
        // object before forwarding it unchanged.
        check_original(&pack)?;
        return Ok(pack);
    }

    // Earlier batches already contain the other encodings. Check only the
    // bytes still needed and keep their original key and wrap.
    let mut remaining = Repack::new(&pool.scratch)?;
    for entry in &pack.proposal.entries {
        if pack.claims.hashes.contains(&entry.chunk) {
            remaining.append_for_merge(*entry, &pack.spool)?;
        }
    }
    let (spool, mut proposal) = remaining
        .finish()
        .context("No remaining partial encodings")?;
    proposal.wraps = pack.proposal.wraps;
    Ok(FinishedPack {
        spool,
        proposal,
        claims: pack.claims,
    })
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

impl Batch {
    fn take_whole_source(&self, partials: &mut [Option<FinishedPack>]) -> Option<FinishedPack> {
        // Batches are sorted by source and then by entry.
        let (first, last) = (self.entries.first()?, self.entries.last()?);
        let slot = partials.get_mut(first.source)?;
        if first.source == last.source
            && self.entries.len() == slot.as_ref()?.proposal.entries.len()
        {
            return slot.take();
        }
        None
    }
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
    partials: &[Option<FinishedPack>],
    entries: &[Placement],
    before_copy: &impl Fn() -> Result<()>,
) -> Result<Repacked> {
    let mut pack = Repack::new(&pool.scratch)?;
    let mut wraps = HashMap::new();
    for placement in entries {
        let source = partials
            .get(placement.source)
            .and_then(Option::as_ref)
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
    use std::cell::Cell;
    use x25519_dalek::{PublicKey, StaticSecret};

    fn pool(scratch: Scratch) -> (Arc<PackPool>, super::super::PackReceiver) {
        let recipient = PublicKey::from(&StaticSecret::from([42; 32]));
        PackPool::new(scratch, recipient, 1, 3)
    }

    fn partial(pool: &Arc<PackPool>, bytes: &[u8]) -> Result<FinishedPack> {
        let mut worker = pool.checkout().context("Missing worker")?;
        let naming = [7; 32];
        worker.seal(ChunkHash::of(bytes, &naming), bytes, &naming, |_| Ok(true))?;
        let builder = worker.builder.take().context("Missing builder")?;
        pool.finish_builder(builder)?
            .context("Missing partial pack")
    }

    fn damage(pack: &mut FinishedPack) -> Result<()> {
        let mut bytes = Vec::new();
        pack.spool.write_to(&mut bytes)?;
        *bytes.last_mut().context("Missing encoding")? ^= 1;
        pack.spool = Spooled::of(bytes);
        Ok(())
    }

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
        let (pool, mut receiver) = pool(Scratch::with_pack_budget(root.path(), 0));
        let mut damaged = partial(&pool, b"damaged")?;
        let intact = partial(&pool, b"intact")?;
        let intact_hash = intact.proposal.hash;
        damage(&mut damaged)?;

        let result = send(&pool, vec![damaged, intact], || Ok(()));
        assert!(matches!(result, Err(err) if err.to_string().contains("changed in scratch")));
        let sent = receiver.try_recv()?;
        assert_eq!(sent.proposal.hash, intact_hash);
        sent.claims.release();
        assert!(receiver.try_recv().is_err());
        assert!(receiver.lost());
        Ok(())
    }

    #[test]
    fn fallback_reports_a_bad_original_and_a_stopped_writer() -> Result<()> {
        let root = TempRoot::new()?;
        let (pool, receiver) = pool(Scratch::with_pack_budget(root.path(), 0));
        let mut damaged = partial(&pool, b"damaged")?;
        let intact = partial(&pool, b"intact")?;
        damage(&mut damaged)?;
        drop(receiver);

        let err = send(&pool, vec![damaged, intact], || Ok(()))
            .err()
            .context("Expected fallback to fail")?;
        assert!(err.is::<super::super::PackWriterStopped>());
        let report = format!("{err:#}");
        assert!(report.contains("changed in scratch"));
        assert!(report.contains("The pack writer stopped"));
        assert!(pool.lost());
        Ok(())
    }

    #[test]
    fn a_single_source_batch_keeps_its_pack_and_copied_sources_release_memory() -> Result<()> {
        let root = TempRoot::new()?;
        let scratch = Scratch::with_pack_budget(root.path(), 64 << 20);
        let (pool, mut receiver) = pool(scratch.clone());
        let partials = (0..5)
            .map(|i| partial(&pool, &[i]))
            .collect::<Result<Vec<_>>>()?;
        let original = partials.first().context("Missing original")?.proposal.hash;
        let batch = |sources: &[usize]| -> Result<Batch> {
            let mut entries = Vec::new();
            let mut len = SALT_LEN as u64;
            for &source in sources {
                let entry = partials
                    .get(source)
                    .and_then(|pack| pack.proposal.entries.first())
                    .context("Missing partial encoding")?;
                entries.push(Placement {
                    source,
                    index: 0,
                    len: entry.digest.len,
                });
                len += entry.digest.len;
            }
            Ok(Batch { entries, len })
        };
        let batches = vec![batch(&[0])?, batch(&[1, 2])?, batch(&[3, 4])?];
        let before = scratch.pack_memory_left();
        let calls = Cell::new(0);
        send_batches(&pool, partials, batches, &|| {
            if calls.get() == 2 {
                // Two originals were replaced by one output with just one salt.
                // The next output has reserved only its salt so far.
                assert_eq!(scratch.pack_memory_left(), before);
            }
            calls.set(calls.get() + 1);
            Ok(())
        })?;
        assert_eq!(calls.get(), 4);
        let first = receiver.try_recv()?;
        assert_eq!(first.proposal.hash, original);
        first.claims.release();
        for _ in 0..2 {
            let merged = receiver.try_recv()?;
            assert_eq!(merged.proposal.entries.len(), 2);
            merged.claims.release();
        }
        assert!(!receiver.lost());
        Ok(())
    }
}
