//! Combine the last packs of a sealing pass before the writer sees them.

use super::{FinishedPack, PackClaims, PackPool, PackWriterStopped};
use crate::{
    engine::pack::{
        SALT_LEN,
        repack::{Repack, Repacked},
    },
    format1::pack::{MAX_ENCODINGS, PACK_TARGET},
    utils::hash::BlobDigester,
};
use anyhow::{Context, Result, ensure};
use std::{cmp::Reverse, collections::HashSet, mem, sync::Arc};

pub(super) fn send(
    pool: &PackPool,
    mut partials: Vec<FinishedPack>,
    before_copy: impl Fn() -> Result<()>,
) -> Result<()> {
    if partials.len() <= 1 {
        return partials.pop().map_or(Ok(()), |pack| pool.send(pack));
    }
    let batches = plan(partials.iter().map(|pack| {
        (
            pack.proposal.body_len,
            pack.proposal.entries.len(),
            session_of(pack, &partials),
        )
    }));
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

/// The first partial of the same sealing session: only packs of one
/// session merge, as a proposal brings the keys of one session.
fn session_of(pack: &FinishedPack, partials: &[FinishedPack]) -> usize {
    partials
        .iter()
        .position(|other| match (&pack.proposal.keys, &other.proposal.keys) {
            (Some(keys), Some(others)) => keys.of_same_session(others),
            _ => false,
        })
        .unwrap_or_default()
}

struct Batch {
    sources: Vec<usize>,
    len: u64,
    encodings: usize,
    session: usize,
}

/// Plan merges from the body length, encoding count and session of each
/// original.
fn plan(originals: impl IntoIterator<Item = (u64, usize, usize)>) -> Vec<Batch> {
    let mut originals: Vec<_> = originals.into_iter().enumerate().collect();
    originals.sort_unstable_by_key(|(_, (len, _, _))| Reverse(*len));

    let mut batches: Vec<Batch> = Vec::new();
    for (source, (len, encodings, session)) in originals {
        // Each batch uses one salt, regardless of how many originals it holds.
        let payload = len - SALT_LEN;
        if let Some(batch) = batches.iter_mut().find(|batch| {
            batch.session == session
                && batch.encodings + encodings <= MAX_ENCODINGS
                && batch.len + payload <= PACK_TARGET
        }) {
            batch.len += payload;
            batch.encodings += encodings;
            batch.sources.push(source);
        } else {
            batches.push(Batch {
                sources: vec![source],
                len,
                encodings,
                session,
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
    let mut keys = None;
    for &index in sources {
        let source = partials
            .get(index)
            .and_then(Option::as_ref)
            .context("Missing partial pack")?;
        // A partial pack brings the one key it was sealed under.
        let key = source
            .proposal
            .keys
            .clone()
            .context("Missing partial pack key")?;
        match &mut keys {
            None => keys = Some(key),
            Some(keys) => keys.extend(key)?,
        }
        for &entry in &source.proposal.entries {
            before_copy()?;
            pack.append_for_merge(entry, &source.spool)?;
        }
    }
    let (spool, mut proposal) = pack.finish()?.context("No encodings to merge")?;
    // The copy checks each digest, and the proposal brings every key of
    // the originals.
    proposal.keys = keys;
    Ok((spool, proposal))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        engine::{pack::testing::Writing, testing::TempRoot},
        format1::padding::padme,
        storage::spool::{Scratch, Spooled},
    };
    use std::cell::Cell;

    fn pool(w: &Writing, scratch: Scratch) -> (Arc<PackPool>, super::super::PackReceiver) {
        PackPool::new(scratch, Arc::clone(&w.sessions), 1, 3)
    }

    fn partial(w: &Writing, pool: &Arc<PackPool>, bytes: &[u8]) -> Result<FinishedPack> {
        let mut worker = pool.checkout().context("Missing worker")?;
        worker.seal(w.keys.chunk(bytes), bytes, |_| Ok(true))?;
        let builder = worker.builder.take().context("Missing builder")?;
        pool.finish_builder(builder)?
            .context("Missing partial pack")
    }

    fn damage(pack: &mut FinishedPack) -> Result<()> {
        let mut bytes = Vec::new();
        pack.spool.write_to(&mut bytes)?;
        let offset = usize::try_from(pack.proposal.body_len - 1)?;
        *bytes.get_mut(offset).context("Missing encoding")? ^= 1;
        pack.spool = Spooled::of(bytes);
        Ok(())
    }

    #[test]
    fn merge_batches_respect_the_byte_and_encoding_limits_and_sessions() {
        let mib = 1 << 20;
        for (sizes, groups) in [
            (
                [
                    (8 * mib + SALT_LEN, 8, 0),
                    (12 * mib + SALT_LEN, 12, 0),
                    (24 * mib, 24, 0),
                ],
                &[vec![2, 0], vec![1]][..],
            ),
            (
                [
                    (4 * mib, 32_770, 0),
                    (6 * mib, 32_769, 0),
                    (8 * mib, 32_767, 0),
                ],
                &[vec![2, 1], vec![0]][..],
            ),
            (
                [(4 * mib, 1, 0), (6 * mib, 1, 1), (8 * mib, 1, 0)],
                &[vec![2, 0], vec![1]][..],
            ),
        ] {
            let batches = plan(sizes);
            assert_eq!(batches.len(), groups.len());
            for (batch, group) in batches.into_iter().zip(groups) {
                assert_eq!(&batch.sources, group);
                assert!(batch.len <= PACK_TARGET);
                assert!(batch.encodings <= MAX_ENCODINGS);
            }
        }
    }

    #[test]
    fn a_damaged_partial_is_refused_but_the_other_original_is_sent() -> Result<()> {
        let w = Writing::new()?;
        let root = TempRoot::new()?;
        let (pool, mut receiver) = pool(&w, Scratch::with_pack_budget(root.path(), 0));
        let mut damaged = partial(&w, &pool, b"damaged")?;
        let intact = partial(&w, &pool, b"intact")?;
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
        let w = Writing::new()?;
        let root = TempRoot::new()?;
        let (pool, receiver) = pool(&w, Scratch::with_pack_budget(root.path(), 0));
        let mut damaged = partial(&w, &pool, b"damaged")?;
        let intact = partial(&w, &pool, b"intact")?;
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
    fn a_merged_pack_brings_the_keys_of_its_originals() -> Result<()> {
        let w = Writing::new()?;
        let root = TempRoot::new()?;
        let (pool, mut receiver) = pool(&w, Scratch::with_pack_budget(root.path(), 64 << 20));
        let partials = (0..3)
            .map(|i| partial(&w, &pool, &[i]))
            .collect::<Result<Vec<_>>>()?;
        let mut keys = partials
            .iter()
            .map(|pack| {
                let keys = pack.proposal.keys.as_ref().context("Missing key")?;
                Ok(keys
                    .keys()
                    .first()
                    .context("Missing key")?
                    .as_bytes()
                    .to_vec())
            })
            .collect::<Result<Vec<_>>>()?;
        send(&pool, partials, || Ok(()))?;
        let merged = receiver.try_recv()?;
        assert!(receiver.try_recv().is_err());
        let proposal = &merged.proposal;
        assert_eq!(proposal.entries.len(), 3);
        let mut brought = proposal
            .keys
            .as_ref()
            .context("Missing merged keys")?
            .keys()
            .iter()
            .map(|key| key.as_bytes().to_vec())
            .collect::<Vec<_>>();
        keys.sort();
        brought.sort();
        assert_eq!(brought, keys);
        assert_eq!(proposal.len, padme(proposal.body_len)?);
        assert!(proposal.entries.iter().all(|entry| entry.seq == 0));
        merged.claims.release();
        assert!(!receiver.lost());
        Ok(())
    }

    #[test]
    fn a_single_source_batch_keeps_its_pack_and_copied_sources_release_memory() -> Result<()> {
        let w = Writing::new()?;
        let root = TempRoot::new()?;
        let scratch = Scratch::with_pack_budget(root.path(), 64 << 20);
        let (pool, mut receiver) = pool(&w, scratch.clone());
        let partials = (0..5)
            .map(|i| partial(&w, &pool, &[i]))
            .collect::<Result<Vec<_>>>()?;
        let original = partials.first().context("Missing original")?.proposal.hash;
        let original_len =
            usize::try_from(partials.first().context("Missing original")?.proposal.len)?;
        let encoding_len = partials
            .first()
            .and_then(|pack| pack.proposal.entries.first())
            .context("Missing encoding")?
            .digest
            .len;
        let merged_len = usize::try_from(padme(SALT_LEN + 2 * encoding_len)?)?;
        let batches = [vec![0], vec![1, 2], vec![3, 4]]
            .into_iter()
            .map(|sources| Batch {
                len: 0,
                encodings: sources.len(),
                session: 0,
                sources,
            })
            .collect();
        let before = scratch.pack_memory_left();
        let calls = Cell::new(0);
        send_batches(&pool, partials, batches, &|| {
            if calls.get() == 2 {
                // Two originals were replaced by one padded output. The next
                // output has reserved only its salt so far.
                assert_eq!(
                    scratch.pack_memory_left(),
                    before + 2 * original_len - merged_len - usize::try_from(SALT_LEN).unwrap_or(0)
                );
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
