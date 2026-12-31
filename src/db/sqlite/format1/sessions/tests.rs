use std::{os::unix::process::ExitStatusExt as _, path::Path, process::Command};

use anyhow::Context as _;

use super::*;
use crate::db::sqlite::format1::tests::Fixture;
use crate::{db::sqlite::SqliteCatalog, engine::lock::CatalogLock};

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

#[test]
fn first_proposal_is_atomic_after_process_kills() -> Result<()> {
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
        let lock = CatalogLock::try_acquire(dir.path(), "t")?;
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
        let mut retry = writer.open_session(42)?;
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
    let lock = CatalogLock::try_acquire(root, "t")?;
    let catalog = SqliteCatalog::open(&root.join("t.db"))?;
    let writer = catalog.format1_writer(&lock)?;
    if point == 0 {
        kill()?;
    }
    let mut session = writer.open_session(29)?;
    if point == 1 {
        kill()?;
    }
    let mut pack = session.begin_pack(Vec::new())?;
    pack.append(b"crash proof")?;
    let (_, pack) = pack.finish()?;
    if point == 2 {
        kill()?;
    }
    let boundary = PROPOSAL
        .get(point - 3)
        .context("Missing proposal crash boundary")?;
    session.propose_with(&pack, &[1], |at| {
        if &at == boundary {
            kill()?;
        }
        Ok(())
    })?;
    anyhow::bail!("Process survived the requested crash boundary")
}

fn kill() -> Result<()> {
    rustix::process::kill_process(rustix::process::getpid(), rustix::process::Signal::KILL)?;
    Ok(())
}

#[test]
fn failed_seals_spend_sequences_and_new_packs_spend_keys() -> Result<()> {
    let f = Fixture::new()?;
    let writer = f.writer()?;
    let mut session = writer.open_session(41)?;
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
    assert_ne!(first.key.as_bytes(), second.key.as_bytes());
    assert_eq!(second.entries.first().context("Missing encoding")?.seq, 2);
    session.propose(&second, &[f.dest])?;
    assert_eq!(
        f.db.query_one("SELECT count(*) FROM Sessions", [], |r| r.get::<_, i64>(0))?,
        1
    );
    for _ in 2..MAX_SESSION_KEYS {
        session.begin_pack(std::io::sink())?;
    }
    assert!(session.begin_pack(Vec::new()).is_err());
    writer.end_session()?;
    assert!(session.propose(&second, &[f.dest]).is_err());
    assert!(session.begin_pack(Vec::new()).is_err());
    Ok(())
}
