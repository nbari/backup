use std::{cell::RefCell, os::unix::process::ExitStatusExt as _, path::Path, process::Command};

use anyhow::Context as _;

use super::*;
use crate::db::sqlite::format1::tests::Fixture;
use crate::{
    db::sqlite::SqliteCatalog,
    engine::{lock::CatalogLock, testing::crash},
};
use std::sync::Arc;

const ROOT: &str = "BACKUP_TEST_SESSION_CRASH_ROOT";
const POINT: &str = "BACKUP_TEST_SESSION_CRASH_POINT";
const CHILD: &str = "db::sqlite::format1::sessions::tests::crash_child";

const PROPOSAL: [Boundary; 6] = [
    Boundary::Session,
    Boundary::Wraps,
    Boundary::Key,
    Boundary::Map,
    Boundary::Intents,
    Boundary::Committed,
];

type Hook = Box<dyn Fn(Boundary) -> Result<()>>;

thread_local! {
    static CHECKPOINT: RefCell<Option<Hook>> = const { RefCell::new(None) };
}

pub(super) fn checkpoint(at: Boundary) -> Result<()> {
    CHECKPOINT.with(|hook| hook.borrow().as_ref().map_or(Ok(()), |hook| hook(at)))
}

#[test]
fn first_proposal_is_atomic_after_process_kills() -> Result<()> {
    // Points: before the session, after it, after the pack, then each
    // boundary of the proposal on its running path, the last after commit.
    for point in 0..=PROPOSAL.len() + 2 {
        let Fixture {
            dir,
            catalog,
            lock,
            dest,
            db,
        } = Fixture::new()?;
        drop(lock);
        drop(catalog);
        let status = Command::new(std::env::current_exe()?)
            .args(["--exact", CHILD, "--ignored"])
            .env(ROOT, dir.path())
            .env(POINT, point.to_string())
            .status()?;
        assert_eq!(
            status.signal(),
            Some(libc::SIGKILL),
            "Crash boundary {point}"
        );
        let lock = Arc::new(CatalogLock::try_acquire(dir.path(), "t")?);
        let catalog = SqliteCatalog::open(&dir.path().join("t.db"))?;
        let committed = i64::from(point == PROPOSAL.len() + 2);
        let counts: [i64; 7] = db.query_one(
            "SELECT (SELECT count(*) FROM Sessions), (SELECT count(*) FROM SessionWraps),
                (SELECT count(*) FROM Keys), (SELECT count(*) FROM Encodings),
                (SELECT count(*) FROM Packs), (SELECT count(*) FROM WriteIntents),
                (SELECT count(*) FROM PackCopies)",
            [],
            |r| {
                Ok([
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                    r.get(6)?,
                ])
            },
        )?;
        assert_eq!(
            counts,
            [
                committed, committed, committed, committed, committed, committed, 0
            ]
        );
        let spent: Option<Vec<u8>> = db
            .query_row("SELECT ident FROM SessionIdents", [], |r| r.get(0))
            .optional()?;
        assert_eq!(spent.is_some(), point != 0);
        let writer = catalog.format1_writer(&lock)?;
        let retry = writer.session_sealer(&lock, 42)?;
        assert_ne!(spent.as_deref(), Some(retry.ident().as_bytes()));
        let mut pack = retry.begin_pack(Vec::new())?;
        pack.append(b"crash proof")?;
        let (wire, pack) = pack.finish()?;
        pack.digest.verify(wire.as_slice())?;
        assert_eq!(pack.entries.first().context("Missing encoding")?.seq, 0);
        retry.propose(&pack, &[dest])?;
        assert!(retry.propose(&pack, &[dest]).is_err());
        catalog.check()?;
    }
    Ok(())
}

#[test]
#[ignore = "child process for the format 1 session crash test"]
fn crash_child() -> Result<()> {
    let root = std::env::var_os(ROOT).context("Missing crash directory")?;
    let root = Path::new(&root);
    let point: usize = std::env::var(POINT)?.parse()?;
    let lock = Arc::new(CatalogLock::try_acquire(root, "t")?);
    let catalog = SqliteCatalog::open(&root.join("t.db"))?;
    let writer = catalog.format1_writer(&lock)?;
    if point == 0 {
        crash();
    }
    let session = writer.session_sealer(&lock, 29)?;
    if point == 1 {
        crash();
    }
    let mut pack = session.begin_pack(Vec::new())?;
    pack.append(b"crash proof")?;
    let (_, pack) = pack.finish()?;
    if point == 2 {
        crash();
    }
    let boundary = *point
        .checked_sub(3)
        .and_then(|at| PROPOSAL.get(at))
        .context("Missing proposal crash boundary")?;
    CHECKPOINT.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(move |at| {
            if at == boundary {
                crash();
            }
            Ok(())
        }));
    });
    session.propose(&pack, &[1])?;
    anyhow::bail!("Process survived the requested crash boundary")
}

#[test]
fn failed_seals_spend_sequences_and_new_packs_spend_keys() -> Result<()> {
    let f = Fixture::new()?;
    let writer = f.writer()?;
    let session = writer.session_sealer(&f.lock, 41)?;
    let mut first = session.begin_pack(Vec::new())?;
    assert!(first.append(b"").is_err());
    first.append(b"first chunk")?;
    let (_, first) = first.finish()?;
    assert_eq!(first.entries.first().context("Missing encoding")?.seq, 1);
    assert!(session.propose(&first, &[-1]).is_err());
    session.propose(&first, &[f.dest])?;
    let mut second = session.begin_pack(Vec::new())?;
    second.append(b"second chunk")?;
    let (_, second) = second.finish()?;
    assert!(first.keys.keys() != second.keys.keys());
    assert_eq!(second.entries.first().context("Missing encoding")?.seq, 0);
    session.propose(&second, &[f.dest])?;
    assert_eq!(
        f.db.query_one("SELECT count(*) FROM Sessions", [], |r| r.get::<_, i64>(0))?,
        1
    );
    writer.end_session()?;
    assert!(session.propose(&second, &[f.dest]).is_err());
    assert!(session.begin_pack(Vec::new()).is_err());
    Ok(())
}

#[test]
fn the_last_key_of_a_session_opens_the_next_one_and_earlier_keys_stay_valid() -> Result<()> {
    let f = Fixture::new()?;
    let writer = f.writer()?;
    let session = writer.session_sealer(&f.lock, 43)?;
    let first = session.ident();
    let mut keys = (0..MAX_SESSION_KEYS)
        .map(|_| session.pack_key())
        .collect::<Result<Vec<_>>>()?;
    assert!(session.ident() == first);
    let next = session.pack_key()?;
    let second = session.ident();
    assert!(second != first);
    assert!(next.new_keys().session() == &second);
    let open: Vec<u8> =
        f.db.query_one("SELECT open_ident FROM Format1State", [], |r| r.get(0))?;
    assert_eq!(open, second.as_bytes());

    // A key of the ended session is still recorded with its own session.
    let mut db = f.catalog.pool.get()?;
    let tx = db.transaction()?;
    let early = keys.pop().context("Missing key")?.new_keys();
    let mut merged = keys.pop().context("Missing key")?.new_keys();
    assert!(merged.extend(next.new_keys()).is_err());
    merged.extend(early)?;
    let recorded = record_new_keys(&tx, Some(&merged))?;
    assert_eq!(recorded.len(), 2);
    assert!(record_new_keys(&tx, Some(&merged)).is_err());
    record_new_keys(&tx, Some(&next.new_keys()))?;
    let sessions: i64 = tx.query_one("SELECT count(*) FROM Sessions", [], |r| r.get(0))?;
    assert_eq!(sessions, 2);
    Ok(())
}

#[test]
fn a_sealer_needs_the_lock_of_its_writer_and_keeps_a_share() -> Result<()> {
    let f = Fixture::new()?;
    let writer = f.writer()?;
    let other = Arc::new(CatalogLock::try_acquire(f.dir.path(), "other")?);
    refusal_of(
        writer.session_sealer(&other, 45),
        "needs the lock its writer holds",
    )?;
    let session = writer.session_sealer(&f.lock, 45)?;
    assert_eq!(Arc::strong_count(&f.lock), 2);
    drop(session);
    assert_eq!(Arc::strong_count(&f.lock), 1);
    Ok(())
}

fn refusal_of<T>(result: Result<T>, expected: &str) -> Result<()> {
    let error = result.err().context("Expected a refusal")?;
    assert!(format!("{error:#}").contains(expected), "{error:#}");
    Ok(())
}

#[test]
fn keys_of_an_earlier_epoch_are_refused() -> Result<()> {
    let f = Fixture::new()?;
    let writer = f.writer()?;
    let session = writer.session_sealer(&f.lock, 44)?;
    let key = session.pack_key()?;
    writer.rotate_epoch()?;
    let mut db = f.catalog.pool.get()?;
    let tx = db.transaction()?;
    let refused = record_new_keys(&tx, Some(&key.new_keys()));
    assert!(matches!(refused, Err(err) if err.to_string().contains("session has ended")));
    assert!(session.pack_key().is_err());
    assert!(record_new_keys(&tx, None)?.is_empty());
    Ok(())
}
