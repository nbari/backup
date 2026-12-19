//! Combine the last packs of a sealing pass before the writer sees them.

use super::{FinishedPack, PackClaims, PackPool, PackWriterStopped};
use crate::{
    engine::pack::{
        PACK_MAX_ENCODINGS, PACK_TARGET, SALT_LEN,
        repack::{Repack, Repacked},
    },
    utils::hash::BlobDigester,
};
use anyhow::{Context, Result, ensure};
use std::{
    cmp::Reverse,
    collections::{HashMap, HashSet},
    mem,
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
    let batches = plan(
        partials
            .iter()
            .map(|pack| (pack.proposal.len, pack.proposal.entries.len())),
    );
    if batches.len() == partials.len() {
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
        if let [source] = batch.sources.as_slice() {
            pool.send(take_original(&mut partials, *source)?)?;
            continue;
        }
        let (spool, proposal) = match copy(pool, &partials, &batch.sources, before_copy) {
            Ok(pack) => pack,
            Err(err) => {
                tracing::warn!("Cannot merge partial packs: {err:#}");
                return send_remaining(pool, partials);
            }
        };
        let mut claims = PackClaims {
            chunks: Arc::clone(&pool.chunks),
            hashes: HashSet::with_capacity(batch.encodings),
        };
        // Only a complete copy takes the claims. Drop each original spool
        // before reserving memory for the next batch.
        for source in batch.sources {
            let mut pack = take_original(&mut partials, source)?;
            claims.hashes.extend(mem::take(&mut pack.claims.hashes));
        }
        pool.send(FinishedPack {
            spool,
            proposal,
            claims,
        })?;
    }
    Ok(())
}

fn take_original(partials: &mut [Option<FinishedPack>], source: usize) -> Result<FinishedPack> {
    partials
        .get_mut(source)
        .and_then(Option::take)
        .context("Missing partial pack")
}

fn send_remaining(pool: &PackPool, partials: Vec<Option<FinishedPack>>) -> Result<()> {
    let mut failure = None;
    for pack in partials.into_iter().flatten() {
        // A scratch read may have failed the merge. Recheck the whole
        // object before forwarding it unchanged.
        let Err(err) = check_original(&pack).and_then(|()| pool.send(pack)) else {
            continue;
        };
        let stopped = err.is::<PackWriterStopped>();
        failure = Some(match failure {
            Some(earlier) => err.context(format!("{earlier:#}")),
            None => err,
        });
        if stopped {
            break;
        }
    }
    failure.map_or(Ok(()), Err)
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

struct Batch {
    sources: Vec<usize>,
    len: u64,
    encodings: usize,
}

fn plan(originals: impl IntoIterator<Item = (u64, usize)>) -> Vec<Batch> {
    let mut originals: Vec<_> = originals.into_iter().enumerate().collect();
    originals.sort_unstable_by_key(|(_, (len, _))| Reverse(*len));

    let mut batches: Vec<Batch> = Vec::new();
    for (source, (len, encodings)) in originals {
        // Each batch uses one salt, regardless of how many originals it holds.
        let payload = len - SALT_LEN as u64;
        if let Some(batch) = batches.iter_mut().find(|batch| {
            batch.encodings + encodings <= PACK_MAX_ENCODINGS
                && batch.len + payload <= PACK_TARGET as u64
        }) {
            batch.len += payload;
            batch.encodings += encodings;
            batch.sources.push(source);
        } else {
            batches.push(Batch {
                sources: vec![source],
                len,
                encodings,
            });
        }
    }
    batches
}

fn copy(
    pool: &PackPool,
    partials: &[Option<FinishedPack>],
    sources: &[usize],
    before_copy: &impl Fn() -> Result<()>,
) -> Result<Repacked> {
    let mut pack = Repack::new(&pool.scratch)?;
    let mut wraps = HashMap::with_capacity(sources.len());
    for &index in sources {
        let source = partials
            .get(index)
            .and_then(Option::as_ref)
            .context("Missing partial pack")?;
        // A partial pack has one key, wrapped to each recipient.
        let key = source
            .proposal
            .wraps
            .first()
            .context("Missing partial pack wrap")?
            .wrap
            .key_id;
        wraps.entry(key).or_insert(&source.proposal.wraps);
        for &entry in &source.proposal.entries {
            before_copy()?;
            pack.append_for_merge(entry, &source.spool)?;
        }
    }
    let (spool, mut proposal) = pack.finish().context("No encodings to merge")?;
    // The original maps checked lengths and headers. The copy checks each
    // digest, and the proposal validates the new extents and key wraps.
    proposal.wraps = wraps.into_values().flatten().cloned().collect();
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
        PackPool::new(scratch, Arc::from([recipient]), 1, 3)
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
    fn merge_batches_respect_the_byte_and_encoding_limits() {
        let salt = SALT_LEN as u64;
        let mib = 1 << 20;
        for (sizes, groups) in [
            (
                [(8 * mib + salt, 8), (12 * mib + salt, 12), (24 * mib, 24)],
                [vec![2, 0], vec![1]],
            ),
            (
                [(4 * mib, 32_770), (6 * mib, 32_769), (8 * mib, 32_767)],
                [vec![2, 1], vec![0]],
            ),
        ] {
            let batches = plan(sizes);
            assert_eq!(batches.len(), groups.len());
            for (batch, group) in batches.into_iter().zip(groups) {
                assert_eq!(batch.sources, group);
                assert!(batch.len <= PACK_TARGET as u64);
                assert!(batch.encodings <= PACK_MAX_ENCODINGS);
            }
        }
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
        let batches = [vec![0], vec![1, 2], vec![3, 4]]
            .into_iter()
            .map(|sources| Batch {
                len: 0,
                encodings: sources.len(),
                sources,
            })
            .collect();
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
