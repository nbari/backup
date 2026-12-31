//! Destination writes overlap without advancing to the next pack.

use super::{Forget, mock, packs_under, prefix, run_request, seals};
use crate::{
    db::sqlite::SqliteCatalog,
    engine::{
        create::{CreateBackupRequest, created, make_config_dir},
        run::{
            DestinationOutcome,
            pack_testing::{HOOKS, Hooks},
            run,
        },
        testing::TempRoot,
    },
};
use anyhow::{Context, Result, anyhow, ensure};
use std::{
    collections::HashMap,
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::{
    sync::{Notify, mpsc, oneshot},
    time::timeout,
};

const GATE_TIMEOUT: Duration = Duration::from_secs(60);

struct Backup {
    _root: TempRoot,
    _prefixes: Vec<Forget>,
    cfg: PathBuf,
    ids: Vec<i64>,
}

impl Backup {
    fn new(prefixes: &[String], disk: bool) -> Result<Self> {
        let root = TempRoot::new()?;
        let cfg = root.path().join("cfg");
        let src = root.path().join("src");
        make_config_dir(&cfg)?;
        std::fs::create_dir(&src)?;
        std::fs::write(src.join("data"), b"one small pack at all destinations")?;
        let mut targets: Vec<_> = prefixes
            .iter()
            .map(|p| format!("s3://mock/bucket/{p}"))
            .collect();
        if disk {
            let path = root.path().join("disk");
            std::fs::create_dir(&path)?;
            targets.push(path.to_str().context("fixture disk path")?.to_owned());
        }
        created(CreateBackupRequest {
            name: "t".into(),
            config_dir: cfg.clone(),
            directories: vec![src],
            files: Vec::new(),
            destinations: targets.clone(),
            retention: Vec::new(),
        })?;
        let destinations = SqliteCatalog::open_to_read(&cfg.join("t.db"))?.destinations()?;
        assert!(destinations.iter().map(|at| &at.target).eq(&targets));
        Ok(Self {
            _root: root,
            _prefixes: prefixes.iter().cloned().map(Forget).collect(),
            cfg,
            ids: destinations.iter().map(|at| at.id).collect(),
        })
    }

    fn disk(&self) -> Result<i64> {
        self.ids.last().copied().context("missing disk")
    }

    fn db(&self) -> Result<rusqlite::Connection> {
        Ok(rusqlite::Connection::open(self.cfg.join("t.db"))?)
    }
}

#[derive(Clone, Copy)]
enum Reply {
    Store,
    Deny,
    Foreign,
}

struct HeldPut {
    key: String,
    answer: Option<(oneshot::Sender<mock::Reply>, mock::Reply)>,
}

impl HeldPut {
    fn release(mut self) -> Result<()> {
        let (send, reply) = self.answer.take().context("missing held reply")?;
        send.send(reply)
            .map_err(|_| anyhow!("mock stopped waiting for {}", self.key))
    }
}

impl Drop for HeldPut {
    fn drop(&mut self) {
        if let Some((send, _)) = self.answer.take() {
            drop(send.send(mock::Reply::error(403, "AccessDenied")));
        }
    }
}

/// Hold the first matching PUT per prefix, with no lock held while it waits.
fn hold_puts(
    prefixes: impl IntoIterator<Item = (String, Reply)>,
    object: &'static str,
) -> mpsc::UnboundedReceiver<HeldPut> {
    let mut prefixes: HashMap<_, _> = prefixes.into_iter().collect();
    let (entered, puts) = mpsc::unbounded_channel();
    mock::shared().0.add_hook(move |request, state| {
        if request.method != "PUT" || !request.key.contains(object) || entered.is_closed() {
            return None;
        }
        let (prefix, _) = request.key.split_once('/')?;
        let reply = match prefixes.remove(prefix)? {
            Reply::Store => state.answer(request),
            Reply::Deny => mock::Reply::error(403, "AccessDenied"),
            Reply::Foreign => {
                state
                    .objects
                    .insert(request.key.clone(), b"not the pack".to_vec());
                state.answer(request)
            }
        };
        let (send, answer) = oneshot::channel();
        let _ = entered.send(HeldPut {
            key: request.key.clone(),
            answer: Some((send, reply)),
        });
        Some(mock::Answer::Await(answer))
    });
    puts
}

async fn put(puts: &mut mpsc::UnboundedReceiver<HeldPut>) -> Result<HeldPut> {
    timeout(GATE_TIMEOUT, puts.recv())
        .await
        .context("expected another concurrent PUT")?
        .context("mock PUT gate closed")
}

async fn wait_for(description: &str, mut observed: impl FnMut() -> Result<bool>) -> Result<()> {
    timeout(GATE_TIMEOUT, async {
        while !observed()? {
            tokio::task::yield_now().await;
        }
        Ok::<_, anyhow::Error>(())
    })
    .await
    .with_context(|| format!("S3 PUT still held while waiting for {description}"))?
}

fn copies(db: &rusqlite::Connection, dest: i64, hash: Option<&str>) -> Result<i64> {
    Ok(db.query_row(
        "SELECT count(*) FROM PackCopies JOIN Packs USING (pack_id)
         WHERE dest_id = ?1 AND (?2 IS NULL OR lower(hex(hash)) = ?2)",
        (dest, hash),
        |row| row.get(0),
    )?)
}

async fn disk_before_s3_pack(reply: Reply) -> Result<()> {
    let remote = prefix();
    let backup = Backup::new(std::slice::from_ref(&remote), true)?;
    let disk = backup.disk()?;
    let puts = hold_puts([(remote, reply)], "/packs/");
    let db = backup.db()?;
    let (result, gate) = tokio::join!(run(run_request(&backup.cfg)?), async {
        let mut puts = puts;
        let held = put(&mut puts).await?;
        let hash = held.key.rsplit('/').next().context("pack name")?;
        wait_for("the same pack to be on record at the disk", || {
            Ok(copies(&db, disk, Some(hash))? == 1)
        })
        .await?;
        held.release()
    });
    gate?;
    let result = result?;
    let remote_ok = matches!(reply, Reply::Store);
    assert_eq!(
        seals(&backup.cfg, 1)?,
        [(remote_ok, remote_ok), (true, true)]
    );
    if !remote_ok {
        let [remote, _] = result.destinations.as_slice() else {
            return Err(anyhow!("expected two destinations"));
        };
        assert!(
            matches!(&remote.outcome, DestinationOutcome::Failed(why)
            if why.starts_with("cannot store pack ")
                && why.contains("access denied") && why.contains("rerun the command")),
            "{remote:?}"
        );
    }
    Ok(())
}

#[tokio::test]
async fn first_s3_pack_put_waits_for_the_same_disk_copy() -> Result<()> {
    disk_before_s3_pack(Reply::Store).await
}

#[tokio::test]
async fn a_failed_s3_pack_put_leaves_the_disk_held_and_sealed() -> Result<()> {
    disk_before_s3_pack(Reply::Deny).await
}

#[tokio::test]
async fn first_s3_head_put_waits_for_the_disk_acknowledgment() -> Result<()> {
    let remote = prefix();
    let backup = Backup::new(std::slice::from_ref(&remote), true)?;
    let disk = backup.disk()?;
    let db = backup.db()?;
    let heads = hold_puts([(remote, Reply::Store)], "/heads/");
    let (result, gate) = tokio::join!(run(run_request(&backup.cfg)?), async {
        let mut heads = heads;
        let head = put(&mut heads).await?;
        let generation: i64 = head.key.rsplit('/').next().context("head name")?.parse()?;
        wait_for("the disk to acknowledge that generation", || {
            let ack: Option<i64> = db.query_row(
                "SELECT acked_gen FROM DestinationState WHERE dest_id = ?1",
                [disk],
                |row| row.get(0),
            )?;
            Ok(ack == Some(generation))
        })
        .await?;
        head.release()
    });
    gate?;
    result?;
    assert_eq!(seals(&backup.cfg, 1)?, [(true, true), (true, true)]);
    Ok(())
}

async fn conflicting_pack(stop: bool) -> Result<()> {
    let (first, second) = (prefix(), prefix());
    let backup = Backup::new(&[first.clone(), second.clone()], false)?;
    let [conflicted, healthy] = backup.ids.as_slice() else {
        return Err(anyhow!("expected two destinations"));
    };
    let (conflicted, healthy) = (*conflicted, *healthy);
    let first_put = hold_puts([(first.clone(), Reply::Foreign)], "/packs/");
    let second_put = hold_puts([(second.clone(), Reply::Store)], "/packs/");
    let retry = Arc::new(Notify::new());
    let hooks = Hooks {
        before_write: stop.then(|| {
            let retry = retry.clone();
            let first = AtomicBool::new(true);
            Arc::new(move |dest, _| {
                if dest == conflicted && !first.swap(false, Ordering::Relaxed) {
                    retry.notify_one();
                    return Err(anyhow!("stopped at the replacement write"));
                }
                Ok(())
            }) as _
        }),
        ..Hooks::default()
    };
    let db = backup.db()?;
    let (result, gate) = tokio::join!(HOOKS.scope(hooks, run(run_request(&backup.cfg)?)), async {
        let (mut first_put, mut second_put) = (first_put, second_put);
        let original = put(&mut first_put).await?;
        let sibling = put(&mut second_put).await?;
        assert_eq!(
            original.key.rsplit('/').next(),
            sibling.key.rsplit('/').next()
        );
        original.release()?;
        if stop {
            timeout(GATE_TIMEOUT, retry.notified())
                .await
                .context("replacement hook not reached")?;
        } else {
            wait_for(
                "the conflicting destination to record a replacement",
                || Ok(copies(&db, conflicted, None)? == 1),
            )
            .await?;
        }
        let hash = sibling
            .key
            .rsplit('/')
            .next()
            .context("pack name")?
            .to_owned();
        sibling.release()?;
        Ok::<_, anyhow::Error>(hash)
    });
    let hash = gate?;
    assert_eq!(copies(&db, healthy, Some(&hash))?, 1);
    let unfinished: i64 = db.query_row(
        "SELECT count(*) FROM WriteIntents WHERE dest_id = ?1",
        [healthy],
        |row| row.get(0),
    )?;
    assert_eq!(unfinished, 0, "finished sibling left a write intent");
    if stop {
        let Err(err) = result else {
            return Err(anyhow!("the hard error was ignored"));
        };
        assert!(format!("{err:#}").contains("stopped at the replacement write"));
        assert_eq!(
            SqliteCatalog::open_to_read(&backup.cfg.join("t.db"))?.latest_version()?,
            None
        );
        run(run_request(&backup.cfg)?).await?;
    } else {
        result?;
        assert_eq!(copies(&db, conflicted, None)?, 1);
        assert_eq!(copies(&db, conflicted, Some(&hash))?, 0);
        assert_eq!(packs_under(&first).len(), 2, "original and replacement");
        assert_eq!(packs_under(&second).len(), 1);
    }
    assert_eq!(seals(&backup.cfg, 1)?, [(true, true), (true, true)]);
    Ok(())
}

#[tokio::test]
async fn a_conflict_resalts_while_the_other_put_is_in_flight() -> Result<()> {
    conflicting_pack(false).await
}

#[tokio::test]
async fn a_hard_pack_error_drains_an_in_flight_sibling() -> Result<()> {
    conflicting_pack(true).await
}

#[tokio::test]
async fn at_most_four_pack_writes_start_together() -> Result<()> {
    let prefixes: Vec<_> = (0..5).map(|_| prefix()).collect();
    let backup = Backup::new(&prefixes, false)?;
    let db = backup.db()?;
    let [_, _, _, _, fifth] = backup.ids.as_slice() else {
        return Err(anyhow!("expected five destinations"));
    };
    let fifth = *fifth;
    let db_path = backup.cfg.join("t.db");
    let hooks = Hooks {
        before_write: Some(Arc::new(move |dest, _| {
            if dest == fifth {
                let db = rusqlite::Connection::open(&db_path)?;
                let settled: i64 =
                    db.query_row("SELECT count(*) FROM PackCopies", [], |row| row.get(0))?;
                ensure!(
                    settled == 4,
                    "fifth pack write started with {settled} of the first four settled"
                );
            }
            Ok(())
        })),
        ..Hooks::default()
    };
    let puts = hold_puts(
        prefixes.into_iter().take(4).map(|p| (p, Reply::Store)),
        "/packs/",
    );
    let (result, gate) = tokio::join!(HOOKS.scope(hooks, run(run_request(&backup.cfg)?)), async {
        let mut puts = puts;
        let mut concurrent = Vec::new();
        for _ in 0..4 {
            concurrent.push(put(&mut puts).await?);
        }
        let settled: i64 = db.query_row("SELECT count(*) FROM PackCopies", [], |row| row.get(0))?;
        assert_eq!(settled, 0);
        let last = concurrent.pop().context("no fourth PUT")?;
        for held in concurrent {
            held.release()?;
        }
        // The fourth is still in flight: the fifth waits for it too.
        wait_for("three copies on record", || {
            let settled: i64 =
                db.query_row("SELECT count(*) FROM PackCopies", [], |row| row.get(0))?;
            Ok(settled == 3)
        })
        .await?;
        last.release()?;
        Ok::<_, anyhow::Error>(())
    });
    gate?;
    result?;
    assert_eq!(seals(&backup.cfg, 1)?, [(true, true); 5]);
    Ok(())
}

fn acknowledged(db: &rusqlite::Connection) -> Result<usize> {
    let settled: i64 = db.query_row(
        "SELECT count(*) FROM DestinationState WHERE acked_gen > 0",
        [],
        |row| row.get(0),
    )?;
    Ok(usize::try_from(settled)?)
}

#[tokio::test]
async fn at_most_four_publications_finish_together() -> Result<()> {
    let prefixes: Vec<_> = (0..5).map(|_| prefix()).collect();
    let backup = Backup::new(&prefixes, false)?;
    let fifth = prefixes.last().context("missing fifth prefix")?.clone();
    let db = backup.db()?;
    let path = backup.cfg.join("t.db");
    let heads = hold_puts(
        prefixes.into_iter().take(4).map(|p| (p, Reply::Store)),
        "/heads/",
    );
    // Check before the first archival PUT of the fifth destination, not just before its head.
    let fifth_started = Arc::new(AtomicUsize::new(usize::MAX));
    let observed = fifth_started.clone();
    let fifth = format!("{fifth}/");
    mock::shared().0.add_hook(move |request, _| {
        if request.method == "PUT"
            && request.key.starts_with(&fifth)
            && (request.key.contains("/catalog-pieces/")
                || request.key.contains("/catalog-manifests/")
                || request.key.contains("/heads/"))
            && observed.load(Ordering::SeqCst) == usize::MAX
        {
            let count = rusqlite::Connection::open(&path)
                .ok()
                .and_then(|db| acknowledged(&db).ok())
                .unwrap_or(usize::MAX - 1);
            observed.store(count, Ordering::SeqCst);
        }
        None
    });
    let (result, gate) = tokio::join!(run(run_request(&backup.cfg)?), async {
        let mut heads = heads;
        let mut held = Vec::new();
        for _ in 0..4 {
            held.push(put(&mut heads).await?);
        }
        let last = held.pop().context("no fourth head")?;
        for head in held {
            head.release()?;
        }
        wait_for("three acknowledgments", || Ok(acknowledged(&db)? == 3)).await?;
        last.release()
    });
    result?;
    gate?;
    assert_eq!(fifth_started.load(Ordering::SeqCst), 4);
    assert_eq!(seals(&backup.cfg, 1)?, [(true, true); 5]);
    Ok(())
}
