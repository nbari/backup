use super::*;
use crate::engine::pack::SALT_LEN;
use anyhow::Context;
use std::{thread, time::Duration};
use x25519_dalek::StaticSecret;

#[test]
fn two_workers_seal_the_same_chunk_once() -> Result<()> {
    two_workers(false)
}

#[test]
fn a_waiting_worker_seals_after_the_first_builder_fails() -> Result<()> {
    two_workers(true)
}

fn two_workers(fail_first: bool) -> Result<()> {
    let dir = tempfile::tempdir()?;
    let recipient = PublicKey::from(&StaticSecret::from([42; 32]));
    let (pool, finished) = PackPool::new(Scratch::with_pack_budget(dir.path(), 0), recipient, 2);
    let bytes = b"one shared chunk";
    let hash = ChunkHash::of(bytes, &[7; 32]);

    thread::scope(|scope| -> Result<()> {
        let mut first = pool.worker();
        if fail_first {
            let scratch = Scratch::with_pack_budget(dir.path().join("missing"), SALT_LEN);
            first.builder = Some(PackBuilder::with_spool(scratch.pack_spool(SALT_LEN)?)?);
        }
        let claim = pool.chunks.claim(hash).context("first claim was skipped")?;
        let (started, then) = mpsc::channel();
        let (completed, done) = mpsc::channel();
        let shared = &pool;
        let waiter = scope.spawn(move || -> Result<()> {
            let mut second = shared.worker();
            started.send(())?;
            let sealed = second.seal(hash, bytes, |_| true);
            completed.send(())?;
            sealed?;
            second.finish()
        });
        then.recv_timeout(Duration::from_secs(5))?;
        let early = done.recv_timeout(Duration::from_millis(50));
        let first_seal = first.seal_claimed(claim, bytes);
        first.finish()?;
        waiter
            .join()
            .map_err(|_| anyhow!("second worker panicked"))??;
        assert_eq!(early, Err(mpsc::RecvTimeoutError::Timeout));
        assert_eq!(first_seal.is_err(), fail_first);
        Ok(())
    })?;

    let proposal = finished.try_recv()?.proposal;
    assert_eq!(proposal.entries.len(), 1);
    assert_eq!(
        proposal.entries.first().map(|entry| entry.chunk),
        Some(hash)
    );
    assert!(finished.try_recv().is_err());
    Ok(())
}

#[test]
fn a_released_chunk_can_be_sealed_again_when_still_needed() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let recipient = PublicKey::from(&StaticSecret::from([42; 32]));
    let (pool, finished) = PackPool::new(Scratch::with_pack_budget(dir.path(), 0), recipient, 1);
    let bytes = b"one chunk";
    let hash = ChunkHash::of(bytes, &[7; 32]);
    let mut first = pool.worker();
    first.seal(hash, bytes, |_| true)?;
    first.finish()?;
    let pack = finished.try_recv()?;
    assert_eq!(in_flight(&pool), 1);

    let mut second = pool.worker();
    second.seal(hash, bytes, |_| true)?;
    assert!(second.builder.is_none());
    pack.claims.release();
    assert_eq!(in_flight(&pool), 0);

    second.seal(hash, bytes, |_| false)?;
    assert!(second.builder.is_none());
    second.seal(hash, bytes, |_| true)?;
    second.finish()?;
    let other = finished.try_recv()?;
    assert_eq!(other.proposal.entries.len(), 1);
    assert_eq!(
        other.proposal.entries.first().map(|entry| entry.chunk),
        Some(hash)
    );
    assert_ne!(pack.proposal.hash, other.proposal.hash);

    drop(other);
    assert_eq!(in_flight(&pool), 0);
    let mut retry = pool.worker();
    retry.seal(hash, bytes, |_| true)?;
    retry.finish()?;
    assert_eq!(
        finished
            .try_recv()?
            .proposal
            .entries
            .first()
            .map(|entry| entry.chunk),
        Some(hash)
    );
    Ok(())
}

#[test]
fn only_packs_in_flight_keep_chunk_claims() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let recipient = PublicKey::from(&StaticSecret::from([42; 32]));
    let (pool, finished) = PackPool::new(Scratch::with_pack_budget(dir.path(), 0), recipient, 2);

    for batch in 0_u8..20 {
        for pack in 0_u8..2 {
            let mut worker = pool.worker();
            for index in 0_u8..3 {
                let bytes = [batch, pack, index];
                worker.seal(ChunkHash::of(&bytes, &[7; 32]), &bytes, |_| true)?;
                assert_eq!(in_flight(&pool), usize::from(pack * 3 + index + 1));
            }
            worker.finish()?;
        }
        let first = finished.try_recv()?;
        assert_eq!(in_flight(&pool), 6);
        first.claims.release();
        assert_eq!(in_flight(&pool), 3);
        finished.try_recv()?.claims.release();
        assert_eq!(in_flight(&pool), 0);
    }
    Ok(())
}

#[test]
fn a_closed_queue_releases_the_pack_claims() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let recipient = PublicKey::from(&StaticSecret::from([42; 32]));
    let (pool, finished) = PackPool::new(Scratch::with_pack_budget(dir.path(), 0), recipient, 1);
    let bytes = b"one chunk";
    let hash = ChunkHash::of(bytes, &[7; 32]);
    let mut worker = pool.worker();
    worker.seal(hash, bytes, |_| true)?;
    assert_eq!(in_flight(&pool), 1);
    drop(finished);
    assert!(worker.finish().is_err());
    assert_eq!(in_flight(&pool), 0);
    Ok(())
}

fn in_flight(pool: &PackPool) -> usize {
    pool.chunks
        .states
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .len()
}
