use super::*;
use crate::engine::pack::{SALT_LEN, testing::Writing};
use anyhow::Context;
use anyhow::anyhow;
use std::{sync::mpsc as mpsc_test, thread};

const BYTES: &[u8] = b"one shared chunk";

fn pool(w: &Writing, workers: usize, queued: usize) -> (Arc<PackPool>, PackReceiver) {
    PackPool::new(
        Scratch::with_pack_budget(w.dir.path(), 0),
        Arc::clone(&w.sessions),
        workers,
        queued,
    )
}

fn seal_chunk(w: &Writing, worker: &mut PackWorker) -> Result<()> {
    worker.seal(w.keys.chunk(BYTES), BYTES, |_| Ok(true))
}

#[test]
fn two_workers_seal_the_same_chunk_once() -> Result<()> {
    two_workers(false)
}

#[test]
fn a_waiting_worker_seals_after_the_first_builder_fails() -> Result<()> {
    two_workers(true)
}

fn two_workers(fail_first: bool) -> Result<()> {
    let w = Writing::new()?;
    let (pool, mut finished) = pool(&w, 2, 2);
    let hash = w.keys.chunk(BYTES);

    thread::scope(|scope| -> Result<()> {
        let mut first = pool.checkout().context("No first worker available")?;
        if fail_first {
            let salt = usize::try_from(SALT_LEN)?;
            let scratch = Scratch::with_pack_budget(w.dir.path().join("missing"), salt);
            first.builder = Some(PackBuilder::with_spool(
                scratch.pack_spool(salt)?,
                w.sessions.pack_key()?,
            )?);
        }
        let claim = pool.chunks.claim(hash).context("first claim was skipped")?;
        let mut second = pool.checkout().context("No second worker available")?;
        let waiter = scope.spawn(move || -> Result<()> {
            seal_chunk(&w, &mut second)?;
            second.finish()
        });
        wait_until_parked(&pool.chunks);
        let first_seal = PackWorker::seal_claimed(&pool, &mut first.builder, claim, BYTES);
        first.finish()?;
        waiter
            .join()
            .map_err(|_| anyhow!("second worker panicked"))??;
        assert_eq!(first_seal.is_err(), fail_first);
        Ok(())
    })?;

    let FinishedPack {
        proposal, claims, ..
    } = finished.try_recv()?;
    assert_eq!(proposal.entries.len(), 1);
    assert_eq!(
        proposal.entries.first().map(|entry| entry.chunk),
        Some(hash)
    );
    claims.release();
    assert!(finished.try_recv().is_err());
    assert!(!pool.lost());
    Ok(())
}

fn wait_until_parked(chunks: &Chunks) {
    let states = chunks.states.lock().unwrap_or_else(PoisonError::into_inner);
    // The waiter releases this mutex when it parks on its claim's signal.
    drop(
        chunks
            .waiter_parked
            .wait_while(states, |_| chunks.waiters.load(Ordering::Relaxed) == 0)
            .unwrap_or_else(PoisonError::into_inner),
    );
}

#[test]
fn a_released_chunk_can_be_sealed_again_when_still_needed() -> Result<()> {
    let w = Writing::new()?;
    let (pool, mut finished) = pool(&w, 2, 1);
    let hash = w.keys.chunk(BYTES);
    let mut first = pool.checkout().context("No first worker available")?;
    seal_chunk(&w, &mut first)?;
    first.finish()?;
    let pack = finished.try_recv()?;
    assert_eq!(in_flight(&pool), 1);

    let mut second = pool.checkout().context("No second worker available")?;
    let mut asked = false;
    second.seal(hash, BYTES, |_| {
        asked = true;
        Ok(true)
    })?;
    assert!(!asked);
    assert!(second.builder.is_none());
    pack.claims.release();
    assert_eq!(in_flight(&pool), 0);

    second.seal(hash, BYTES, |_| Ok(false))?;
    assert!(second.builder.is_none());
    seal_chunk(&w, &mut second)?;
    second.finish()?;
    let other = finished.try_recv()?;
    assert_eq!(other.proposal.entries.len(), 1);
    assert_eq!(
        other.proposal.entries.first().map(|entry| entry.chunk),
        Some(hash)
    );
    assert_ne!(pack.proposal.hash, other.proposal.hash);

    other.claims.release();
    assert_eq!(in_flight(&pool), 0);
    assert!(!pool.lost());
    Ok(())
}

#[test]
fn only_packs_in_flight_keep_chunk_claims() -> Result<()> {
    let w = Writing::new()?;
    let (pool, mut finished) = pool(&w, 1, 2);
    let mut worker = pool.checkout().context("No worker available")?;

    for batch in 0_u8..20 {
        for pack in 0_u8..2 {
            for index in 0_u8..3 {
                let bytes = [batch, pack, index];
                worker.seal(w.keys.chunk(&bytes), &bytes, |_| Ok(true))?;
                assert_eq!(in_flight(&pool), usize::from(pack * 3 + index + 1));
            }
            PackWorker::send_pack(&pool, &mut worker.builder, None)?;
        }
        let first = finished.try_recv()?;
        assert_eq!(in_flight(&pool), 6);
        first.claims.release();
        assert_eq!(in_flight(&pool), 3);
        finished.try_recv()?.claims.release();
        assert_eq!(in_flight(&pool), 0);
    }
    worker.finish()?;
    assert!(!pool.lost());
    Ok(())
}

#[test]
fn a_closed_queue_reports_the_lost_pack_and_forgets_its_claims() -> Result<()> {
    let w = Writing::new()?;
    let (pool, finished) = pool(&w, 1, 1);
    let mut worker = pool.checkout().context("No worker available")?;
    seal_chunk(&w, &mut worker)?;
    assert_eq!(in_flight(&pool), 1);
    drop(finished);
    assert!(worker.finish().is_err());
    assert_eq!(in_flight(&pool), 0);
    assert!(pool.lost());
    Ok(())
}

#[test]
fn dropping_a_worker_reports_the_loss_of_a_chunk_another_worker_skipped() -> Result<()> {
    let w = Writing::new()?;
    let (pool, mut finished) = pool(&w, 2, 1);
    let mut first = pool.checkout().context("No first worker available")?;
    let mut second = pool.checkout().context("No second worker available")?;
    seal_chunk(&w, &mut first)?;
    seal_chunk(&w, &mut second)?;
    assert!(second.builder.is_none());
    assert!(!pool.lost());

    drop(first);
    second.finish()?;
    assert_eq!(in_flight(&pool), 0);
    assert!(pool.lost());
    assert!(finished.try_recv().is_err());
    Ok(())
}

#[test]
fn a_dropped_worker_keeps_its_slot_and_a_returned_one_is_not_counted_twice() -> Result<()> {
    let w = Writing::new()?;
    let (pool, _finished) = pool(&w, 2, 1);
    let first = pool.checkout().context("No first worker available")?;
    let second = pool.checkout().context("No second worker available")?;
    assert!(pool.checkout().is_none());

    // An empty worker dropped on an error path: nothing is lost, and its
    // slot comes back.
    drop(first);
    assert!(!pool.lost());
    let again = pool
        .checkout()
        .context("The dropped worker's slot is gone")?;

    // Returned and finished workers give back exactly their own slot.
    second.check_in();
    again.check_in();
    let one = pool.checkout().context("No worker after check-in")?;
    let two = pool.checkout().context("No second worker after check-in")?;
    assert!(pool.checkout().is_none());
    one.finish()?;
    two.finish()?;
    assert!(pool.checkout().is_none());
    Ok(())
}

#[test]
fn a_failed_pack_finish_reports_the_loss_and_forgets_its_claims() -> Result<()> {
    let w = Writing::new()?;
    let (pool, mut finished) = pool(&w, 1, 1);
    let mut worker = pool.checkout().context("No worker available")?;
    // The salt and one sealed byte fit in memory; the padding needs a file.
    let held = usize::try_from(SALT_LEN)? + 1 + 16;
    let scratch = Scratch::with_pack_budget(w.dir.path().join("missing"), held);
    worker.builder = Some(PackBuilder::with_spool(
        scratch.pack_spool(held)?,
        w.sessions.pack_key()?,
    )?);
    worker.seal(w.keys.chunk(b"x"), b"x", |_| Ok(true))?;
    let err = worker.finish().err().context("Padding was written")?;
    assert_eq!(
        err.downcast_ref::<std::io::Error>()
            .map(std::io::Error::kind),
        Some(std::io::ErrorKind::NotFound)
    );
    assert_eq!(in_flight(&pool), 0);
    assert!(pool.lost());
    assert!(finished.try_recv().is_err());
    Ok(())
}

#[test]
fn a_failed_map_check_reports_the_loss_and_forgets_its_claims() -> Result<()> {
    let w = Writing::new()?;
    let (pool, mut finished) = pool(&w, 1, 1);
    let mut worker = pool.checkout().context("No worker available")?;
    seal_chunk(&w, &mut worker)?;
    worker
        .builder
        .as_mut()
        .and_then(|builder| builder.entries.first_mut())
        .context("No encoding to corrupt")?
        .digest
        .hash = [0; 32];
    let err = worker.finish().err().context("Invalid pack accepted")?;
    assert!(err.to_string().contains("Invalid encoding digest"));
    assert_eq!(in_flight(&pool), 0);
    assert!(pool.lost());
    assert!(finished.try_recv().is_err());
    Ok(())
}

#[test]
fn dropping_a_received_pack_reports_the_loss_even_after_the_pool_closes() -> Result<()> {
    let w = Writing::new()?;
    let (pool, mut finished) = pool(&w, 1, 1);
    let mut worker = pool.checkout().context("No worker available")?;
    seal_chunk(&w, &mut worker)?;
    worker.finish()?;
    let pack = finished.recv_blocking().context("Missing finished pack")?;
    assert_eq!(in_flight(&pool), 1);
    assert!(!pool.lost());

    drop(pool);
    drop(pack);
    assert!(finished.recv_blocking().is_none());
    assert!(finished.lost());
    assert!(
        finished
            .chunks
            .states
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .is_empty()
    );
    Ok(())
}

#[test]
fn closing_with_an_unfinished_checked_in_worker_reports_a_loss() -> Result<()> {
    let w = Writing::new()?;
    let (pool, mut finished) = pool(&w, 1, 1);
    let mut worker = pool.checkout().context("No worker available")?;
    seal_chunk(&w, &mut worker)?;
    worker.check_in();
    assert_eq!(in_flight(&pool), 1);
    assert!(!pool.lost());

    drop(pool);
    assert!(finished.recv_blocking().is_none());
    assert!(finished.lost());
    Ok(())
}

fn in_flight(pool: &PackPool) -> usize {
    pool.chunks
        .states
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .len()
}

#[test]
fn a_full_queue_blocks_a_worker_with_a_spilled_pack() -> Result<()> {
    let w = Writing::new()?;
    let (pool, mut receiver) = pool(&w, 1, 1);
    let mut worker = pool.checkout().context("No worker available")?;
    seal_chunk(&w, &mut worker)?;
    PackWorker::send_pack(&pool, &mut worker.builder, None)?;
    assert_eq!(pool.finished.capacity(), 0);
    let bytes = b"another chunk";
    worker.seal(w.keys.chunk(bytes), bytes, |_| Ok(true))?;
    let (started, start) = mpsc_test::channel();
    let (settled, finish) = mpsc_test::channel();
    thread::scope(|scope| -> Result<()> {
        scope.spawn(move || {
            let _ = started.send(());
            let _ = settled.send(worker.finish());
        });
        start.recv()?;
        let early = finish.recv_timeout(std::time::Duration::from_millis(100));
        let first = receiver.recv_blocking().context("Missing queued pack")?;
        assert!(first.spool.in_memory().is_none());
        first.claims.release();
        assert!(matches!(early, Err(mpsc_test::RecvTimeoutError::Timeout)));
        finish.recv()??;
        let second = receiver.recv_blocking().context("Missing spilled pack")?;
        assert!(second.spool.in_memory().is_none());
        second.claims.release();
        Ok(())
    })?;
    drop(pool);
    assert!(receiver.recv_blocking().is_none());
    assert!(!receiver.lost());
    Ok(())
}
