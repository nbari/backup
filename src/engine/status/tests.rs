use super::*;
use crate::{
    cli::{actions::Action, exit, globals::GlobalArgs},
    db::sqlite::SqliteCatalog,
    engine::{
        create::{CreateBackupRequest, created},
        lock::CatalogLock,
        run::{RunBackupRequest, RunBackupResult, run},
        testing::{TempRoot, tree},
        walk::IgnoreRules,
    },
    utils::stat::Unchecked,
};
use anyhow::{Context, anyhow};
use rusqlite::{Connection, params};
use serde_json::{Value, json};
use std::{collections::BTreeMap, ffi::OsString, fs, path::PathBuf};

mod losses;

#[cfg(target_os = "linux")]
mod measurement;

/// A backup with sources and disk destinations, run as `run` runs it.
struct Backup {
    _root: TempRoot,
    cfg: PathBuf,
    src: PathBuf,
    disks: Vec<PathBuf>,
}

impl Backup {
    fn new(disks: usize) -> Result<Self> {
        let root = TempRoot::new()?;
        let cfg = root.path().join("cfg");
        let src = root.path().join("src");
        crate::engine::create::make_config_dir(&cfg)?;
        fs::create_dir(&src)?;
        let disks: Vec<PathBuf> = (0..disks)
            .map(|i| root.path().join(format!("disk-{i}")))
            .collect();
        created(CreateBackupRequest {
            retention: Vec::new(),
            name: "t".into(),
            config_dir: cfg.clone(),
            directories: vec![src.clone()],
            files: Vec::new(),
            destinations: disks
                .iter()
                .map(|disk| disk.to_str().map(str::to_owned).context("disk path"))
                .collect::<Result<_>>()?,
        })?;
        Ok(Self {
            _root: root,
            cfg,
            src,
            disks,
        })
    }

    async fn run(&self) -> Result<RunBackupResult> {
        run(RunBackupRequest {
            label: None,
            name: "t".into(),
            config_dir: self.cfg.clone(),
            ignore_rules: IgnoreRules::backupignore_only(),
            dry_run: false,
            rehash: false,
            unchecked: Unchecked::NONE,
            accept_unmounted: Vec::new(),
            carry_unmounted: None,
            allow_absent: false,
            temp_dir: None,
            progress: None,
            lock: CatalogLock::try_acquire(&self.cfg, "t")?,
        })
        .await
    }

    fn status(&self, now: i64, max_age: Option<Duration>) -> Result<Report> {
        status(&self.cfg, "t", now, max_age, None)
    }

    fn completed_at(&self) -> Result<i64> {
        self.status(0, None)?
            .catalog
            .latest
            .map(|latest| latest.completed_at)
            .context("no completed version")
    }
}

fn text(report: &Report) -> Result<String> {
    let mut out = Vec::new();
    report.write_text(&mut out)?;
    Ok(String::from_utf8(out)?)
}

/// A probe is given up after [`capacity::PROBE_LIMIT`], and status then ends and
/// frees what it holds. So a gate found free later than that proves nothing (the
/// machine was too busy), and the probe is looked at again.
#[tokio::test]
async fn status_releases_the_reader_gate_before_probing_a_disk() -> Result<()> {
    use std::{
        sync::{Arc, mpsc},
        time::Instant,
    };

    let backup = Backup::new(1)?;
    for _ in 0..10 {
        let catalog = backup.cfg.join("t.db");
        let (send, receive) = mpsc::channel();
        let started = Instant::now();
        let report = capacity::TEST_PROBE
            .scope(
                Arc::new(move |_| {
                    // A thread of the pool can still be closing a connection
                    // after the catalog is dropped. A gate that status itself
                    // holds stays held for all of this wait.
                    let until = Instant::now() + capacity::PROBE_LIMIT / 2;
                    let mut free = crate::engine::lock::reader_lock(&catalog, true).is_ok();
                    while !free && Instant::now() < until {
                        std::thread::sleep(Duration::from_millis(5));
                        free = crate::engine::lock::reader_lock(&catalog, true).is_ok();
                    }
                    let _ = send.send((free, started.elapsed()));
                    None
                }),
                async { backup.status(0, None) },
            )
            .await?;
        let (_, measurement) = report.capacity.first_key_value().context("capacity")?;
        assert_eq!(measurement.pressure, capacity::Pressure::Unknown);
        match receive.try_recv() {
            Ok((false, _)) => anyhow::bail!("reader gate was held during disk probe"),
            Ok((true, after)) if after < capacity::PROBE_LIMIT => return Ok(()),
            _ => {}
        }
    }
    anyhow::bail!("no disk probe in time")
}

#[tokio::test]
async fn a_run_can_finish_and_release_its_lock_with_a_disk_probe_still_blocked() -> Result<()> {
    use std::{
        sync::{Arc, Mutex, mpsc},
        time::Instant,
    };

    let backup = Backup::new(2)?;
    fs::write(backup.src.join("a"), b"one file")?;
    let (release, blocked) = mpsc::channel::<()>();
    let blocked = Mutex::new(blocked);
    let (send, started_probes) = mpsc::channel();
    let report = capacity::TEST_PROBE
        .scope(
            Arc::new(move |_| {
                let _ = send.send(Instant::now());
                let _ = blocked.lock().ok()?.recv();
                None
            }),
            backup.run(),
        )
        .await?;
    let finished = Instant::now();
    let starts: Vec<_> = started_probes.try_iter().collect();
    let [first, second] = starts.as_slice() else {
        anyhow::bail!("expected two disk probes, got {}", starts.len());
    };
    // The shared deadline bounds the probe wait. Scan and publication precede it.
    assert!(*first.max(second) <= finished);
    let wait = finished.duration_since(*first.min(second));
    assert!(wait < Duration::from_millis(3900), "probe wait: {wait:?}");
    assert_eq!(report.destinations.len(), 2);
    assert!(report.destinations.iter().all(|site| {
        site.sealed
            && site
                .capacity
                .as_ref()
                .is_some_and(|measure| measure.pressure == capacity::Pressure::Unknown)
    }));
    let _writer = CatalogLock::try_acquire(&backup.cfg, "t")?;
    drop(release);
    Ok(())
}

#[test]
fn a_backup_without_a_completed_version_is_not_ok() -> Result<()> {
    let backup = Backup::new(1)?;
    let report = backup.status(1_000, None)?;
    assert!(!report.ok());
    assert_eq!(report.reasons, ["No completed version"]);
    let json: Value = serde_json::from_str(&report.json()?)?;
    assert_eq!(json.pointer("/latest"), Some(&Value::Null));
    assert_eq!(
        json.pointer("/destinations/0/owed_chunks"),
        Some(&Value::Null)
    );
    assert!(text(&report)?.ends_with("\nNo completed version\n"));
    Ok(())
}

#[tokio::test]
async fn a_version_sealed_at_its_only_destination_is_ok() -> Result<()> {
    let backup = Backup::new(1)?;
    fs::write(backup.src.join("a"), b"the only file")?;
    let version = backup.run().await?.version;
    let report = backup.status(backup.completed_at()?, None)?;
    assert!(report.ok(), "{:?}", report.reasons);
    let [destination] = report.catalog.destinations.as_slice() else {
        return Err(anyhow!("expected one destination"));
    };
    assert!(destination.holds_latest && destination.sealed_latest);
    assert_eq!(
        (
            destination.latest_held,
            destination.latest_sealed.map(|sealed| sealed.version)
        ),
        (Some(version), Some(version))
    );
    // Held: nothing was counted.
    assert_eq!(destination.coverage, None);
    assert!(text(&report)?.starts_with("Backup \"t\": ok\n"));
    Ok(())
}

/// The second disk is gone during the second run: it keeps the first version,
/// the second is held and sealed at the first disk alone, and what the second
/// disk lacks is the new file, counted from what the test wrote.
#[tokio::test]
async fn a_destination_left_behind_is_named_with_what_it_lacks() -> Result<()> {
    let backup = Backup::new(2)?;
    let kept = vec![b'k'; 3_000];
    let added: Vec<u8> = (0..5_000_u32)
        .map(|i| u8::try_from(i % 251).unwrap_or(0))
        .collect();
    fs::write(backup.src.join("kept"), &kept)?;
    let first = backup.run().await?.version;
    fs::write(backup.src.join("added"), &added)?;
    let second_disk = backup.disks.get(1).context("second disk")?;
    let away = second_disk.with_extension("away");
    fs::rename(second_disk, &away)?;
    let second = backup.run().await;
    fs::rename(&away, second_disk)?;
    // A disk that is not there is skipped: the run completes the version at
    // the other one.
    second?;

    let report = backup.status(backup.completed_at()?, None)?;
    let latest = report.catalog.latest.context("latest")?.version;
    assert_eq!(latest, first + 1);
    let [one, two] = report.catalog.destinations.as_slice() else {
        return Err(anyhow!("expected two destinations"));
    };
    assert_eq!(
        (
            one.latest_held,
            one.latest_sealed.map(|sealed| sealed.version)
        ),
        (Some(latest), Some(latest))
    );
    assert_eq!(
        (
            two.latest_held,
            two.latest_sealed.map(|sealed| sealed.version)
        ),
        (Some(first), Some(first))
    );
    let coverage = two.coverage.context("the disk behind is counted")?;
    let conn = Connection::open_with_flags(
        backup.cfg.join("t.db"),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )?;
    let chunks_of = |len: usize| -> Result<u64> {
        Ok(u64::try_from(conn.query_row(
            "SELECT chunks FROM Contents WHERE size = ?1",
            [i64::try_from(len)?],
            |row| row.get::<_, i64>(0),
        )?)?)
    };
    assert_eq!(
        coverage,
        crate::db::sqlite::Coverage {
            owed_chunks: chunks_of(added.len())?,
            owed_bytes: u64::try_from(added.len())?,
            held_chunks: chunks_of(kept.len())?,
            held_bytes: u64::try_from(kept.len())?,
        }
    );
    let label = second_disk.to_str().context("disk path")?;
    assert_eq!(
        report.reasons,
        [format!(
            "Not sealed at destination {} (disk {label}): {} chunk(s) ({}) of version {latest} \
             not stored there",
            two.dest_id,
            coverage.owed_chunks,
            bytes(coverage.owed_bytes)
        )]
    );
    assert!(text(&report)?.ends_with(&format!("\n{}\n", report.reasons.join("\n"))));

    // Through the command: the same report, and status 1.
    let globals = GlobalArgs::new(&backup.cfg, false);
    let mut out = Vec::new();
    let err = crate::cli::actions::status::handle_to(
        Action::Status {
            losses: false,
            s3_limits: Vec::new(),
            name: "t".into(),
            json: true,
            max_age: None,
            max_read_age: None,
            allow_behind: None,
        },
        &globals,
        backup.completed_at()?,
        &mut out,
    )
    .err()
    .context("a backup that is not ok fails")?;
    assert_eq!(exit::status(&err), exit::FAILURE);
    let json: Value = serde_json::from_slice(&out)?;
    assert_eq!(json.pointer("/ok"), Some(&Value::Bool(false)));
    assert_eq!(json.pointer("/reasons"), Some(&json!(report.reasons)));
    assert_eq!(String::from_utf8(out)?.lines().count(), 1);
    Ok(())
}

/// A publication sent and not acknowledged: the version is held there, and
/// the catalog that seals it is pending and owed.
#[tokio::test]
async fn a_pending_publication_is_told() -> Result<()> {
    let backup = Backup::new(1)?;
    fs::write(backup.src.join("a"), b"first")?;
    backup.run().await?;
    fs::write(backup.src.join("b"), b"second")?;
    let version = backup.run().await?.version;
    // The publication of that version stopped before its head was
    // confirmed: it is pending, and the version needs it to be sealed.
    let pending: i64 = {
        let conn = Connection::open(backup.cfg.join("t.db"))?;
        let (dest, generation): (i64, i64) = conn.query_row(
            "SELECT dest_id, acked_gen + 1 FROM DestinationState",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
        conn.execute(
            "INSERT INTO Format1Publications
                 (gen, term, term_salt, epoch, parent, published_at, latest_version,
                  image_commitment)
             SELECT ?1, term, term_salt, epoch, image_commitment, 0, ?2, randomblob(32)
             FROM Format1Publications WHERE gen = ?1 - 1",
            params![generation, version],
        )?;
        conn.execute(
            "INSERT INTO Format1PublicationHeads
                 (dest_id, gen, head, head_hash, manifest_hash, manifest_len, baseline_hash,
                  stage, state)
             VALUES (?1, ?2, zeroblob(8956), randomblob(32), randomblob(32), 200,
                     randomblob(32), 'pending-test', 'pending')",
            params![dest, generation],
        )?;
        conn.execute(
            "UPDATE Versions SET needs_gen = ?1 WHERE version_id = ?2",
            params![generation, version],
        )?;
        conn.execute(
            "UPDATE HeldVersions SET seal_gen = ?1 WHERE version_id = ?2",
            params![generation, version],
        )?;
        generation
    };
    let report = backup.status(backup.completed_at()?, None)?;
    let [destination] = report.catalog.destinations.as_slice() else {
        return Err(anyhow!("expected one destination"));
    };
    assert!(destination.holds_latest && !destination.sealed_latest);
    let pending = u64::try_from(pending)?;
    assert_eq!(destination.publication.pending_gen, Some(pending));
    assert!(destination.publication.owed);
    assert!(destination.publication.credited_gen < Some(pending));
    assert_eq!(
        report.reasons,
        [format!(
            "Not sealed at destination {} (disk {}): publication pending (generation {pending})",
            destination.dest_id,
            destination.label()
        )]
    );
    Ok(())
}

#[tokio::test]
async fn max_read_age_checks_each_copy_from_storage_until_read() -> Result<()> {
    let backup = Backup::new(2)?;
    fs::write(backup.src.join("a"), b"aging")?;
    backup.run().await?;
    let db = Connection::open(backup.cfg.join("t.db"))?;
    let now = backup.completed_at()?;
    db.execute("UPDATE PackCopies SET uploaded_at=?1", [now - 61])?;
    db.execute(
        "INSERT OR REPLACE INTO PackReads SELECT dest_id,pack_id,?1 FROM PackCopies
                WHERE dest_id=(SELECT min(dest_id) FROM PackCopies)",
        [now - 60],
    )?;
    let check = |json: bool, time| -> Result<(bool, String)> {
        let mut args = vec!["backup", "status", "t", "--max-read-age", "1m"];
        if json {
            args.push("--json");
        }
        let matches = crate::cli::commands::new(backup.cfg.clone()).try_get_matches_from(args)?;
        let action = crate::cli::dispatch::handler(&matches)?;
        let mut out = Vec::new();
        let result = crate::cli::actions::status::handle_to(
            action,
            &GlobalArgs::new(&backup.cfg, false),
            time,
            &mut out,
        );
        if let Err(error) = &result {
            assert_eq!(exit::status(error), exit::FAILURE);
        }
        Ok((result.is_ok(), String::from_utf8(out)?))
    };
    assert!(backup.status(now, None)?.ok());
    let (ok, body) = check(true, now)?;
    assert!(!ok);
    let report: Value = serde_json::from_str(&body)?;
    assert_eq!(
        report.pointer("/destinations/0/read_age/ok"),
        Some(&json!(true))
    );
    assert_eq!(
        report.pointer("/destinations/1/read_age/seconds"),
        Some(&json!(61))
    );
    assert_eq!(
        report.pointer("/destinations/1/read_age/ok"),
        Some(&json!(false))
    );
    assert_eq!(report.get("ok"), Some(&json!(false)));
    let (ok, text) = check(false, now)?;
    assert!(
        !ok && text.contains("disk-1") && text.contains("1m 1s"),
        "{text}"
    );
    db.execute("UPDATE PackCopies SET uploaded_at=NULL", [])?;
    assert!(check(false, now)?.1.contains("unknown storage date"));
    db.execute(
        "INSERT OR REPLACE INTO PackReads SELECT dest_id,pack_id,?1 FROM PackCopies",
        [now],
    )?;
    assert!(check(true, now + 60)?.0);
    assert!(!check(false, now + 61)?.0);
    // A full check reads only counted packs: one that waits for its delete,
    // under a lock for weeks, must not keep an alarm that no check can end.
    db.execute("DELETE FROM PackReads", [])?;
    db.execute("UPDATE PackCopies SET uploaded_at=NULL", [])?;
    for state in ["retiring", "deleted"] {
        db.execute(
            "UPDATE PackCopies SET state=?1, retired_gen=recorded_gen",
            [state],
        )?;
        let (_, text) = check(false, now)?;
        assert!(!text.contains("unknown storage date"), "{state}: {text}");
    }
    Ok(())
}

#[tokio::test]
async fn max_age_is_compared_with_the_time_given() -> Result<()> {
    let backup = Backup::new(1)?;
    fs::write(backup.src.join("a"), b"aging")?;
    backup.run().await?;
    let done = backup.completed_at()?;
    let limit = Duration::from_hours(36);
    let at_limit = backup.status(done + 129_600, Some(limit))?;
    assert!(at_limit.ok(), "{:?}", at_limit.reasons);
    assert_eq!(at_limit.age, Some(129_600));
    let past = backup.status(done + 129_601, Some(limit))?;
    assert_eq!(
        past.reasons,
        ["Latest version is 1d 12h 0m 1s old (limit 1d 12h 0m 0s)"]
    );
    assert!(backup.status(done + 129_601, None)?.ok());
    Ok(())
}

/// The entries of the configuration directory: the bytes of the catalog, the
/// length of every other file.
type Listing = BTreeMap<OsString, (u64, Option<Vec<u8>>)>;

fn configuration(cfg: &Path) -> Result<Listing> {
    fs::read_dir(cfg)?
        .map(|entry| {
            let entry = entry?;
            let name = entry.file_name();
            let bytes = (name == "t.db")
                .then(|| fs::read(entry.path()))
                .transpose()?;
            Ok((name, (entry.metadata()?.len(), bytes)))
        })
        .collect()
}

/// Status writes nothing to the catalog, the configuration directory or a
/// destination, and answers while a writer holds the backup's lock. What it
/// may leave in the directory is what every reader of the catalog leaves
/// (`SqliteCatalog::open_to_read`): the file of the readers' lock, and the
/// files through which `SQLite` shares a catalog with a writer, the
/// write-ahead log empty.
#[tokio::test]
async fn status_changes_nothing_and_answers_while_a_writer_works() -> Result<()> {
    let backup = Backup::new(2)?;
    fs::write(backup.src.join("a"), b"unchanged")?;
    backup.run().await?;
    let disks_before = backup
        .disks
        .iter()
        .map(|disk| tree(disk))
        .collect::<Result<Vec<_>>>()?;
    let before = configuration(&backup.cfg)?;

    let writer = CatalogLock::try_acquire(&backup.cfg, "t")?;
    let report = backup.status(backup.completed_at()?, Some(Duration::from_hours(1)))?;
    assert!(report.ok(), "{:?}", report.reasons);
    report.json()?;
    drop(writer);

    let mut after = configuration(&backup.cfg)?;
    for name in ["t.read", "t.db-shm", "t.db-wal"] {
        let name = OsString::from(name);
        if !before.contains_key(&name)
            && let Some((len, _)) = after.remove(&name)
        {
            assert!(
                name != "t.db-wal" || len == 0,
                "a write-ahead log of {len} bytes"
            );
        }
    }
    assert_eq!(after, before);
    for (disk, earlier) in backup.disks.iter().zip(disks_before) {
        assert_eq!(tree(disk)?, earlier);
    }
    Ok(())
}

/// A destination whose stored target may name S3, enrolled or not, is told
/// by its label: no part of the stored target is printed.
#[tokio::test]
async fn a_stored_s3_target_is_never_printed() -> Result<()> {
    let backup = Backup::new(1)?;
    fs::write(backup.src.join("a"), b"labelled")?;
    backup.run().await?;
    let conn = Connection::open(backup.cfg.join("t.db"))?;
    conn.execute_batch(
        "INSERT INTO Destinations (kind, target) VALUES
             ('s3', 's3://AKIDSECRET:KEYSECRET@host/bucket/prefix');
         INSERT INTO Destinations (kind, target, ident) VALUES
             ('filesystem', '/mnt/s3:KEYSECRET', zeroblob(16));",
    )?;
    drop(conn);
    let report = backup.status(backup.completed_at()?, None)?;
    let shown = format!("{}{}{:?}", text(&report)?, report.json()?, report.reasons);
    assert!(!shown.contains("SECRET"), "{shown}");
    let labels: Vec<String> = SqliteCatalog::open_to_read(&backup.cfg.join("t.db"))?
        .destinations()?
        .iter()
        .map(crate::db::sqlite::Destination::label)
        .collect();
    let json: Value = serde_json::from_str(&report.json()?)?;
    let shown_labels: Vec<&str> = json
        .pointer("/destinations")
        .context("destinations")?
        .as_array()
        .context("destinations")?
        .iter()
        .filter_map(|destination| destination["label"].as_str())
        .collect();
    assert_eq!(shown_labels, labels);
    assert_eq!(
        json.pointer("/destinations/1/enrolled"),
        Some(&Value::Bool(false))
    );
    assert!(
        report
            .reasons
            .iter()
            .any(|reason| reason.ends_with("never enrolled, nothing is on record there"))
    );
    Ok(())
}

/// A disk on record at a path that may name S3 is refused by its store
/// from its record alone, as `verify`
/// and `run` refuse it: held and sealed there on record, the backup is not ok,
/// with the words of that refusal, and the stored path is printed nowhere.
#[tokio::test]
async fn a_disk_its_store_refuses_by_its_record_is_not_ok() -> Result<()> {
    let backup = Backup::new(2)?;
    fs::write(backup.src.join("a"), b"held on both disks")?;
    backup.run().await?;
    let stored = "/mnt/s3:AKIDSECRET/disk";
    let dest: i64 = {
        let conn = Connection::open(backup.cfg.join("t.db"))?;
        let dest = conn.query_row("SELECT max(dest_id) FROM Destinations", [], |row| {
            row.get(0)
        })?;
        conn.execute(
            "UPDATE Destinations SET target = ?1 WHERE dest_id = ?2",
            params![stored, dest],
        )?;
        dest
    };
    let refused = crate::storage::refused_by_record(DestinationKind::Filesystem, stored)
        .context("the store refuses the path")?;

    let report = backup.status(backup.completed_at()?, None)?;
    assert!(!report.ok());
    let reason = format!("Not used: destination {dest} (disk destination #{dest}): {refused}");
    assert_eq!(report.reasons, std::slice::from_ref(&reason));
    let disk = report
        .catalog
        .destinations
        .iter()
        .find(|d| d.dest_id == dest)
        .context("the refused disk")?;
    assert!(disk.holds_latest && disk.sealed_latest);

    let shown = text(&report)?;
    let json = report.json()?;
    assert!(shown.ends_with(&format!("\n{reason}\n")), "{shown}");
    let object: Value = serde_json::from_str(&json)?;
    assert_eq!(object.pointer("/ok"), Some(&Value::Bool(false)));
    assert_eq!(object.pointer("/reasons"), Some(&json!([reason])));
    for output in [&shown, &json] {
        for part in [stored, "/mnt/s3", "SECRET"] {
            assert!(!output.contains(part), "{output}");
        }
    }
    Ok(())
}

/// Credit is the newest head this catalog saw acknowledged at a destination,
/// read from that record alone: once that record is gone no credit is left
/// that nothing backs, the version is not sealed there, and status is not ok
/// and says so. It never vouches for a credit without its evidence.
#[tokio::test]
async fn a_credit_without_its_evidence_is_not_ok() -> Result<()> {
    let backup = Backup::new(1)?;
    fs::write(backup.src.join("a"), b"evidence")?;
    backup.run().await?;
    let healthy = backup.status(backup.completed_at()?, None)?;
    assert!(healthy.ok(), "{:?}", healthy.reasons);
    let removed = Connection::open(backup.cfg.join("t.db"))?.execute(
        "DELETE FROM Format1PublicationHeads WHERE state = 'acknowledged'",
        [],
    )?;
    assert!(removed > 0);

    let report = backup.status(backup.completed_at()?, None)?;
    let [destination] = report.catalog.destinations.as_slice() else {
        return Err(anyhow!("expected one destination"));
    };
    assert_eq!(destination.publication.credited_gen, None);
    assert!(destination.holds_latest && !destination.sealed_latest);
    assert!(!report.ok());
    assert!(
        report
            .reasons
            .iter()
            .any(|reason| reason.starts_with(&format!(
                "Not sealed at destination {}",
                destination.dest_id
            ))),
        "{:?}",
        report.reasons
    );
    let json: Value = serde_json::from_str(&report.json()?)?;
    assert_eq!(
        json.pointer("/destinations/0/catalog/credited_generation"),
        Some(&Value::Null)
    );
    Ok(())
}

/// A file of the latest version whose chunk a person gave up makes the
/// version complete except that file, never plain complete: the backup is
/// not ok, the text says so with the latest version, and the JSON object
/// lists the path.
#[tokio::test]
async fn files_given_up_are_told_with_the_latest_version() -> Result<()> {
    let backup = Backup::new(1)?;
    fs::write(backup.src.join("a"), b"given up")?;
    fs::write(backup.src.join("b"), b"kept")?;
    backup.run().await?;
    let healthy = backup.status(backup.completed_at()?, None)?;
    assert!(healthy.ok(), "{:?}", healthy.reasons);
    assert!(!text(&healthy)?.contains("given up"));

    Connection::open(backup.cfg.join("t.db"))?.execute(
        "INSERT INTO LostChunks (chunk_id, accepted_at, shown_version)
         SELECT chunk_id, 1,1 FROM Chunks WHERE size = 8",
        [],
    )?;
    let report = backup.status(backup.completed_at()?, None)?;
    assert!(!report.ok());
    let [reason] = report.reasons.as_slice() else {
        return Err(anyhow!("expected one reason: {:?}", report.reasons));
    };
    assert!(
        reason.starts_with("Latest version is complete except 1 file(s) given up"),
        "{reason}"
    );
    assert!(text(&report)?.contains(", complete except 1 file(s) given up"));
    let json: Value = serde_json::from_str(&report.json()?)?;
    let given_up = json
        .pointer("/given_up_paths")
        .context("given up paths")?
        .to_string();
    assert!(given_up.contains("/a"), "{given_up}");
    assert!(!given_up.contains("/b\""), "{given_up}");
    Ok(())
}

/// A destination detached with its holdings kept (as a recovery at the path
/// of another disk leaves the disk it took the place of) holds the latest
/// version on record, and still nothing is counted or owed there: its four
/// numbers are null, as at a destination never enrolled.
#[tokio::test]
async fn a_detached_destination_that_holds_the_latest_counts_nothing() -> Result<()> {
    let backup = Backup::new(2)?;
    fs::write(backup.src.join("a"), b"detached")?;
    backup.run().await?;
    let dest: i64 = {
        let conn = Connection::open(backup.cfg.join("t.db"))?;
        let (dest, ident): (i64, Vec<u8>) = conn.query_row(
            "SELECT dest_id, ident FROM Destinations ORDER BY dest_id DESC LIMIT 1",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
        conn.execute(
            "UPDATE Destinations SET kind = 'detached', target = ?1 WHERE dest_id = ?2",
            params![
                DestinationKind::detached_target(ident.as_slice().try_into()?),
                dest
            ],
        )?;
        conn.execute(
            "DELETE FROM Format1PublicationHeads WHERE dest_id = ?1",
            [dest],
        )?;
        dest
    };
    let report = backup.status(backup.completed_at()?, None)?;
    assert!(!report.ok());
    assert!(
        report
            .reasons
            .iter()
            .any(|reason| reason.ends_with("detached, at no place")),
        "{:?}",
        report.reasons
    );
    let json: Value = serde_json::from_str(&report.json()?)?;
    let detached = json
        .pointer("/destinations")
        .and_then(Value::as_array)
        .and_then(|all| all.iter().find(|d| d["id"] == json!(dest)))
        .context("the detached destination")?;
    assert_eq!(detached["kind"], json!("detached"));
    assert_eq!(detached["holds_latest"], json!(true));
    for count in ["owed_chunks", "owed_bytes", "held_chunks", "held_bytes"] {
        assert_eq!(detached[count], Value::Null, "{count}");
    }
    Ok(())
}

/// A catalog written row by row, so that every number of the report is known.
fn fixed_catalog(cfg: &Path) -> Result<()> {
    drop(SqliteCatalog::initialize(&cfg.join("t.db"))?);
    let conn = Connection::open(cfg.join("t.db"))?;
    conn.execute_batch(
        "INSERT INTO Destinations (dest_id, kind, target, ident, floor_gen, floor_head) VALUES
            (1, 'filesystem', '/mnt/a', x'01010101010101010101010101010101', 3, zeroblob(32)),
            (2, 'filesystem', '/mnt/b', x'02020202020202020202020202020202', 2, zeroblob(32));
         INSERT INTO Destinations (dest_id, kind, target, s3_retention_mode, s3_retention_days)
             VALUES (3, 's3', 's3://host/bucket/p', 'COMPLIANCE', 30);
         UPDATE Generations SET copies_changed_gen = 3;
         INSERT INTO PrunedVersions (version_id, created_gen) VALUES (1, 1);
         INSERT INTO Versions (version_id, started_at, scanned_at, completed_at, created_gen, needs_gen, system) VALUES
             (2, 1700000000, 1700000000, 1700000000, 2, 2, 'linux'),
             (3, 1700172800, 1700172800, 1700172800, 3, 3, 'linux');
         INSERT INTO Paths (path_id, path) VALUES (1, CAST('/src' AS BLOB));
         INSERT INTO Chunks (chunk_id, hash, size) VALUES
             (1, randomblob(32), 200), (2, randomblob(32), 100), (3, randomblob(32), 100);
         INSERT INTO Contents (content_id, form, hash, chunk_id, size, chunks, profile) VALUES
             (1, 2, randomblob(32), NULL, 300, 2, 1), (2, 1, NULL, 3, 100, 1, 1);
         INSERT INTO ContentChunks (content_id, seq, chunk_id, offset) VALUES
             (1, 0, 1, 0), (1, 1, 2, 200);
         INSERT INTO Entries (path_id, name, kind, content_id, first_version, size, mode,
                              uid, gid, mtime_sec, mtime_nsec, state) VALUES
             (1, CAST('one' AS BLOB), 'file', 1, 2, 300, 420, 0, 0, 0, 0, 0),
             (1, CAST('same' AS BLOB), 'file', 1, 3, 300, 420, 0, 0, 0, 0, 0),
             (1, CAST('two' AS BLOB), 'file', 2, 3, 100, 420, 0, 0, 0, 0, 0);
         INSERT INTO SessionIdents (ident) VALUES (x'03030303030303030303030303030303');
         INSERT INTO Sessions (session_id, ident, created_at, term, epoch)
             VALUES (1, x'03030303030303030303030303030303', 0, 1, 1);
         INSERT INTO Keys (key_id, ident, session_id) VALUES (1, randomblob(16), 1);
         INSERT INTO Encodings (enc_id, chunk_id, key_id, seq, codec, enc_len, enc_hash) VALUES
             (1, 1, 1, 0, 0, 10, zeroblob(32)), (2, 2, 1, 1, 0, 10, zeroblob(32)),
             (3, 3, 1, 2, 0, 10, zeroblob(32));
         INSERT INTO Packs (pack_id, hash, len, body_len) VALUES
             (1, randomblob(32), 1000, 1000), (2, randomblob(32), 500, 500), (3, randomblob(32), 700, 700),
             (4, randomblob(32), 300, 300);
         INSERT INTO PackEntries (pack_id, offset, enc_id) VALUES (1, 0, 1), (1, 10, 2), (2, 0, 3);
         INSERT INTO PackCopies (pack_id, dest_id, state, recorded_gen, retired_gen) VALUES
             (1, 1, 'uploaded', 1, NULL), (2, 1, 'verified', 1, NULL),
             (3, 1, 'retiring', 1, 2), (1, 2, 'uploaded', 1, NULL);
         INSERT INTO WriteIntents (pack_id, dest_id, state, attempt) VALUES
             (2, 2, 'intended', 1), (4, 2, 'conflict', 1);
         INSERT INTO HeldVersions (version_id, dest_id, seal_gen) VALUES
             (2, 1, 2), (3, 1, 3), (2, 2, 2);
         INSERT INTO Format1Publications (gen, term, term_salt, epoch, parent, published_at,
                                          latest_version, image_commitment, acknowledged) VALUES
             (2, 1, zeroblob(32), 1, zeroblob(32), 0, 2, randomblob(32), 1),
             (3, 1, zeroblob(32), 1, zeroblob(32), 0, 3, randomblob(32), 1),
             (4, 1, zeroblob(32), 1, zeroblob(32), 0, 3, randomblob(32), 0);
         INSERT INTO Format1PublicationHeads (dest_id, gen, head_hash, state) VALUES
             (2, 2, zeroblob(32), 'acknowledged'), (1, 3, zeroblob(32), 'acknowledged');
         INSERT INTO Format1PublicationHeads (dest_id, gen, head, head_hash, manifest_hash,
                                              manifest_len, baseline_hash, stage, state)
             VALUES (2, 4, zeroblob(8956), randomblob(32), randomblob(32), 200, randomblob(32),
                     'pending-test', 'pending');",
    )?;
    for (n, reason) in [(1_u8, Some("denied by the provider")), (2, None)] {
        conn.execute(
            "INSERT INTO DeleteIntents (ident, kind, name, receipt, hash, object_len, generation,
                                        attempt, barrier_gen, reason, delete_mode)
             VALUES (x'01010101010101010101010101010101', 'pack', ?1, ?2, zeroblob(32), 10, 0,
                     1, 0, ?3, 'disk')",
            params![format!("pack-{n}"), [n; 16].as_slice(), reason],
        )?;
    }
    Ok(())
}

/// The object `the_json_object_is_the_documented_one` expects of
/// [`fixed_catalog`] an hour after its latest version.
#[allow(clippy::too_many_lines)]
fn expected_json() -> Result<Value> {
    let tally = |count: u64, bytes: u64| json!({ "count": count, "bytes": bytes });
    let catalog = |credited: Option<u64>, floor: Option<u64>, pending: Option<u64>, owed: bool| {
        json!({
            "credited_generation": credited,
            "floor_generation": floor,
            "pending_generation": pending,
            "publication_owed": owed,
            "fresh_publication_required": false,
            "recovered_generation": null,
        })
    };
    let history = json!({
            "started_at": 1_700_172_800,
            "scanned_at": 1_700_172_800,
            "completed_at": 1_700_172_800,
            "as_of": null,
            "label": null,
            "pinned": false,
            "system": "linux",
            "files_read": 0,
            "files_carried": 0,
            "files_unread": 0,
            "files_torn": 0,
            "meta_omitted": 0,
    });
    let mut report = json!({
        "schema": 3,
        "name": "t",
        "ok": false,
        "reasons": [
            "Not sealed at destination 2 (disk /mnt/b): 1 chunk(s) (100 B) of version 3 not \
             stored there",
            "Not sealed at destination 3 (S3 s3://host/bucket/p): never enrolled, nothing is on \
             record there",
        ],
        "catalog_format": crate::db::sqlite::CATALOG_FORMAT,
        "versions": { "completed": 2, "pruned": 1 },
        "latest": {
            "version": 3,
            "completed_at": "2023-11-16T22:13:20Z",
            "completed_at_unix": 1_700_172_800,
            "age_seconds": 3_600,
        },
        "destinations": [
            {
                "id": 1, "label": "/mnt/a", "kind": "filesystem", "enrolled": true,
                "latest_held_version": 3, "latest_sealed_version": 3,
                "holds_latest": true, "sealed_latest": true,
                "owed_chunks": 0, "owed_bytes": 0, "held_chunks": null, "held_bytes": null,
                "packs": tally(2, 1_500),
                "unconfirmed_writes": tally(0, 0),
                "conflicts": tally(0, 0),
                "s3_retention": null,
                "catalog": catalog(Some(3), Some(3), None, false),
                "prune": {
                    "barrier_pending": false,
                    "retiring": tally(1, 700),
                    "pending_deletes": 2,
                    "timed_deletes": 0, "held_deletes": 0, "earliest_retry_unix": null,
                    "overdue_deletes": 0, "other_pending_deletes": 2,
                    "refused_deletes": 1,
                    "refusals": ["pack: denied by the provider"],
                },
            },
            {
                "id": 2, "label": "/mnt/b", "kind": "filesystem", "enrolled": true,
                "latest_held_version": 2, "latest_sealed_version": 2,
                "holds_latest": false, "sealed_latest": false,
                "owed_chunks": 1, "owed_bytes": 100, "held_chunks": 2, "held_bytes": 300,
                "packs": tally(1, 1_000),
                "unconfirmed_writes": tally(1, 500),
                "conflicts": tally(1, 300),
                "s3_retention": null,
                "catalog": catalog(Some(2), Some(2), Some(4), true),
                "prune": {
                    "barrier_pending": false,
                    "retiring": tally(0, 0),
                    "pending_deletes": 0,
                    "timed_deletes": 0, "held_deletes": 0, "earliest_retry_unix": null,
                    "overdue_deletes": 0, "other_pending_deletes": 0,
                    "refused_deletes": 0,
                    "refusals": [],
                },
            },
            {
                "id": 3, "label": "s3://host/bucket/p", "kind": "s3", "enrolled": false,
                "latest_held_version": null, "latest_sealed_version": null,
                "holds_latest": false, "sealed_latest": false,
                "owed_chunks": null, "owed_bytes": null, "held_chunks": null, "held_bytes": null,
                "packs": tally(0, 0),
                "unconfirmed_writes": tally(0, 0),
                "conflicts": tally(0, 0),
                "s3_retention": { "mode": "COMPLIANCE", "days": 30 },
                "catalog": catalog(None, None, None, true),
                "prune": {
                    "barrier_pending": false,
                    "retiring": tally(0, 0),
                    "pending_deletes": 0,
                    "timed_deletes": 0, "held_deletes": 0, "earliest_retry_unix": null,
                    "overdue_deletes": 0, "other_pending_deletes": 0,
                    "refused_deletes": 0,
                    "refusals": [],
                },
            },
        ],
    });
    let object = report.as_object_mut().context("expected status object")?;
    let empty = json!({"count": 0, "paths": [], "truncated": false});
    object.insert("history".into(), history);
    object.insert("unread_reasons".into(), json!([]));
    object.insert("unreadable_paths".into(), empty.clone());
    object.insert("torn_paths".into(), empty.clone());
    object.insert("given_up_paths".into(), empty);
    object.insert("oldest_restorable_version".into(), json!(2));
    expected_destination_details(object)?;
    Ok(report)
}

fn expected_destination_details(object: &mut serde_json::Map<String, Value>) -> Result<()> {
    let destinations = object
        .get_mut("destinations")
        .and_then(Value::as_array_mut)
        .context("destinations")?;
    assert_eq!(destinations.len(), 3);
    for (dest, packs_never_read) in destinations.iter_mut().zip([2, 1, 0]) {
        let dest = dest.as_object_mut().context("destination")?;
        let capacity = if dest.get("kind") == Some(&json!("s3")) {
            crate::engine::capacity::Capacity::s3(Some(0), None, None)
        } else {
            crate::engine::capacity::Capacity::disk(None, None, None)
        };
        dest.insert("capacity".into(), serde_json::to_value(capacity)?);
        dest.insert("oldest_full_read_unix".into(), Value::Null);
        dest.insert("packs_never_read".into(), json!(packs_never_read));
    }
    Ok(())
}

/// The JSON object of a catalog whose every row is known, compared whole.
#[test]
fn the_json_object_is_the_documented_one() -> Result<()> {
    let root = TempRoot::new()?;
    fixed_catalog(root.path())?;
    let report = status(
        root.path(),
        "t",
        1_700_176_400,
        Some(Duration::from_hours(2)),
        None,
    )?;
    let json: Value = serde_json::from_str(&report.json()?)?;
    assert_eq!(json, expected_json()?);

    // The text tells the same, one block per destination in their order, and
    // the reasons last.
    let shown = text(&report)?;
    let blocks: Vec<usize> = [
        "Destination 1: /mnt/a",
        "Destination 2: /mnt/b",
        "Destination 3:",
    ]
    .iter()
    .map(|heading| shown.find(heading).context("destination block"))
    .collect::<Result<_>>()?;
    assert!(blocks.is_sorted(), "{shown}");
    assert!(shown.ends_with(&format!("\n{}\n", report.reasons.join("\n"))));
    assert!(shown.contains("\n  Refused delete:     pack: denied by the provider\n"));
    // Only an S3 destination tells a retention: the one on record, not the
    // bucket's.
    assert_eq!(shown.matches("  Retention:").count(), 1, "{shown}");
    assert!(
        shown.contains("\n  Retention:          compliance, 30 days\n"),
        "{shown}"
    );
    Ok(())
}

/// With `-q` the text is left out and the verdict stays: a backup that is not
/// ok fails, with the reasons in the error. The JSON object is what was asked
/// for, and is written also with `-q`.
#[test]
fn quiet_leaves_the_text_out_and_keeps_the_verdict() -> Result<()> {
    let root = TempRoot::new()?;
    fixed_catalog(root.path())?;
    let quiet = GlobalArgs::new(root.path(), true);
    for json in [false, true] {
        let mut out = Vec::new();
        let err = crate::cli::actions::status::handle_to(
            Action::Status {
                losses: false,
                s3_limits: Vec::new(),
                name: "t".into(),
                json,
                max_age: None,
                max_read_age: None,
                allow_behind: None,
            },
            &quiet,
            1_700_176_400,
            &mut out,
        )
        .err()
        .context("not ok")?;
        assert_eq!(exit::status(&err), exit::FAILURE);
        assert!(err.to_string().contains("never enrolled"), "{err}");
        if json {
            let object: Value = serde_json::from_slice(&out)?;
            assert_eq!(object.pointer("/schema"), Some(&json!(JSON_SCHEMA)));
        } else {
            assert_eq!(out, Vec::<u8>::new());
        }
    }
    Ok(())
}

/// Text kept from elsewhere is written on its line: the control characters of
/// a refusal and of a label are escaped in the text and in the error, and the
/// JSON keeps them as they are, escaped as JSON escapes them.
#[test]
fn text_escapes_control_characters() -> Result<()> {
    let root = TempRoot::new()?;
    fixed_catalog(root.path())?;
    let conn = Connection::open(root.path().join("t.db"))?;
    let refusal = "denied\nby \u{1b}[31mthe provider";
    conn.execute(
        "UPDATE DeleteIntents SET reason = ?1 WHERE reason IS NOT NULL",
        [refusal],
    )?;
    conn.execute(
        "UPDATE Destinations SET target = ?1 WHERE dest_id = 2",
        ["/mnt/b\nX"],
    )?;
    drop(conn);
    let report = status(root.path(), "t", 1_700_176_400, None, None)?;
    let shown = text(&report)?;
    assert!(!shown.contains('\u{1b}'), "{shown}");
    assert!(
        shown.contains("\n  Refused delete:     pack: denied\\x0Aby \\x1B[31mthe provider\n"),
        "{shown}"
    );
    for line in ["\n  Oldest full read:   none\n", "\n  Never read in full: "] {
        assert!(shown.contains(line), "{line:?} is not in\n{shown}");
    }
    assert!(
        shown.contains("\nDestination 2: /mnt/b\\x0AX (disk)\n"),
        "{shown}"
    );
    assert!(
        shown.contains("\nNot sealed at destination 2 (disk /mnt/b\\x0AX): "),
        "{shown}"
    );
    let json: Value = serde_json::from_str(&report.json()?)?;
    assert_eq!(
        json.pointer("/destinations/0/prune/refusals/0"),
        Some(&json!(format!("pack: {refusal}")))
    );
    assert_eq!(
        json.pointer("/destinations/1/label"),
        Some(&json!("/mnt/b\nX"))
    );

    let err = crate::cli::actions::status::handle_to(
        Action::Status {
            losses: false,
            s3_limits: Vec::new(),
            name: "t".into(),
            json: false,
            max_age: None,
            max_read_age: None,
            allow_behind: None,
        },
        &GlobalArgs::new(root.path(), true),
        1_700_176_400,
        Vec::new(),
    )
    .err()
    .context("not ok")?;
    let message = err.to_string();
    assert!(
        !message.contains('\n') && message.contains("(disk /mnt/b\\x0AX)"),
        "{message}"
    );
    Ok(())
}

/// With no destination, nothing is sealed anywhere: not ok, however recent
/// the version.
#[test]
fn a_backup_without_a_destination_is_not_ok() -> Result<()> {
    let root = TempRoot::new()?;
    drop(SqliteCatalog::initialize(&root.path().join("t.db"))?);
    Connection::open(root.path().join("t.db"))?.execute_batch(
        "INSERT INTO Versions (version_id, started_at, scanned_at, completed_at, created_gen, needs_gen, system)
         VALUES (1, 1700000000, 1700000000, 1700000000, 1, 1, 'linux');",
    )?;
    let report = status(root.path(), "t", 1_700_000_060, None, None)?;
    assert!(!report.ok());
    assert_eq!(report.reasons, ["No destination configured"]);
    let json: Value = serde_json::from_str(&report.json()?)?;
    assert_eq!(json.pointer("/ok"), Some(&Value::Bool(false)));
    assert_eq!(json.pointer("/destinations"), Some(&json!([])));
    Ok(())
}

/// A destination where `verify --repair` found part of the catalog published
/// there gone or damaged is asked for a fresh publication: until one is
/// acknowledged there, no version is sealed there (the rule `view` and
/// `verify` use), its credit stays, and status is not ok and says both.
/// The next run publishes one, and status is ok again.
#[tokio::test]
async fn a_catalog_to_be_published_afresh_is_not_ok() -> Result<()> {
    let backup = Backup::new(1)?;
    fs::write(backup.src.join("a"), b"published")?;
    backup.run().await?;
    let label = backup
        .disks
        .first()
        .and_then(|disk| disk.to_str())
        .context("disk path")?
        .to_owned();
    let catalog = SqliteCatalog::open(&backup.cfg.join("t.db"))?;
    let dest = catalog.destinations()?.first().context("destination")?.id;
    require_fresh(&backup, dest)?;
    let report = backup.status(backup.completed_at()?, None)?;
    let latest = report.catalog.latest.context("latest")?.version;
    let seals: Vec<bool> = catalog
        .version_seals(latest)?
        .iter()
        .map(|seal| seal.sealed)
        .collect();
    assert_eq!(seals, [false]);
    drop(catalog);
    let [destination] = report.catalog.destinations.as_slice() else {
        return Err(anyhow!("expected one destination"));
    };
    assert!(destination.holds_latest && !destination.sealed_latest);
    assert!(
        destination.publication.fresh_required && destination.publication.credited_gen.is_some()
    );
    assert_eq!(
        report.reasons,
        [
            format!("Not sealed at destination {dest} (disk {label}): publication owed"),
            format!(
                "Catalog at destination {dest} (disk {label}) to be published afresh: part of the one \
                 there is gone or damaged, or a run found an older copy in its place (the next run or `verify --repair` publishes a fresh one \
                 there once it admits the destination; `backup verify t` tells what is there). \
                 Where that finds it behind its record, put back what is gone, or add a new, \
                 empty destination and repair: removing this one and adding it again does not help"
            )
        ]
    );
    backup.run().await?;
    let published = backup.status(backup.completed_at()?, None)?;
    assert!(published.ok(), "{:?}", published.reasons);
    Ok(())
}

/// What `verify --repair` asks when part of the catalog at `dest` is lost.
fn require_fresh(backup: &Backup, dest: i64) -> Result<()> {
    let lock = CatalogLock::try_acquire(&backup.cfg, "t")?;
    SqliteCatalog::open(&backup.cfg.join("t.db"))?
        .format1_writer(&lock)?
        .require_fresh(dest)
}

/// A floor above the credit is a head a recovery adopted: the version is not
/// sealed there until this catalog publishes there, and both the text and
/// the JSON object tell the generation it was recovered from.
#[tokio::test]
async fn a_recovered_catalog_is_told_until_it_publishes() -> Result<()> {
    let backup = Backup::new(1)?;
    fs::write(backup.src.join("a"), b"recovered")?;
    backup.run().await?;
    let target = backup
        .disks
        .first()
        .and_then(|disk| disk.to_str())
        .context("disk path")?
        .to_owned();
    let (dest, floor): (i64, i64) = {
        let conn = Connection::open(backup.cfg.join("t.db"))?;
        let found = conn.query_row("SELECT dest_id, floor_gen FROM Destinations", [], |row| {
            Ok((row.get(0)?, row.get(1)?))
        })?;
        // What a recovery leaves: the floor it adopted, no head of its own
        // acknowledged there.
        conn.execute("DELETE FROM Format1PublicationHeads", [])?;
        found
    };
    let named = format!("destination {dest} (disk {target})");
    let report = backup.status(backup.completed_at()?, None)?;
    assert_eq!(
        report.reasons,
        [format!(
            "Not sealed at {named}: this catalog was recovered and has not published there yet \
             (the next run or `verify --repair` publishes there once it admits the destination; \
             `backup verify t` tells whether it is the one on record)"
        )]
    );
    assert!(text(&report)?.contains(&format!(
        "not published since the catalog was recovered (from generation {floor})"
    )));
    let json: Value = serde_json::from_str(&report.json()?)?;
    assert_eq!(
        json.pointer("/destinations/0/catalog/recovered_generation"),
        Some(&json!(floor))
    );
    assert_eq!(
        json.pointer("/destinations/0/catalog/credit_withdrawn"),
        None
    );

    backup.run().await?;
    let published = backup.status(backup.completed_at()?, None)?;
    assert!(published.ok(), "{:?}", published.reasons);
    Ok(())
}

/// Status reads a catalog it cannot write in a directory it cannot write, as
/// a reader does (`SqliteCatalog::open_to_read`), and leaves nothing there.
#[tokio::test]
async fn status_reads_a_catalog_it_cannot_write() -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    // Root writes whatever the modes say.
    if rustix::process::geteuid().is_root() {
        return Ok(());
    }
    let backup = Backup::new(1)?;
    fs::write(backup.src.join("a"), b"read only")?;
    backup.run().await?;
    let done = backup.completed_at()?;
    let catalog = backup.cfg.join("t.db");
    let before = configuration(&backup.cfg)?;
    fs::set_permissions(&catalog, fs::Permissions::from_mode(0o444))?;
    fs::set_permissions(&backup.cfg, fs::Permissions::from_mode(0o555))?;
    let report = backup.status(done, None);
    let after = configuration(&backup.cfg);
    fs::set_permissions(&backup.cfg, fs::Permissions::from_mode(0o700))?;
    fs::set_permissions(&catalog, fs::Permissions::from_mode(0o600))?;
    let report = report?;
    assert!(report.ok(), "{:?}", report.reasons);
    assert_eq!(after?, before);
    Ok(())
}

/// A latest version dated ahead of the clock has no negative age: its age is
/// 0 and `--max-age` passes. Dated more than [`CLOCK_TOLERANCE`] ahead, the
/// backup is not ok with or without a limit, as no limit could be passed
/// before the clock reaches that date.
#[tokio::test]
async fn a_version_dated_ahead_of_the_clock() -> Result<()> {
    let backup = Backup::new(1)?;
    fs::write(backup.src.join("a"), b"ahead")?;
    backup.run().await?;
    let done = backup.completed_at()?;
    let skewed = backup.status(done - 50, Some(Duration::from_secs(1)))?;
    assert!(skewed.ok(), "{:?}", skewed.reasons);
    assert_eq!(skewed.age, Some(0));
    let json: Value = serde_json::from_str(&skewed.json()?)?;
    assert_eq!(json.pointer("/latest/age_seconds"), Some(&json!(0)));
    assert!(text(&skewed)?.contains("(0s ago)"));
    assert!(backup.status(done - CLOCK_TOLERANCE, None)?.ok());
    for max_age in [None, Some(Duration::from_hours(36))] {
        let ahead = backup.status(done - CLOCK_TOLERANCE - 1, max_age)?;
        assert_eq!(
            ahead.reasons,
            [format!(
                "Latest version is dated 5m 1s in the future ({}): check the clock",
                utc(done)
            )]
        );
    }
    Ok(())
}

/// A backup that does not exist is the ordinary failure.
#[test]
fn a_missing_backup_is_an_error() -> Result<()> {
    let root = TempRoot::new()?;
    let err = status(root.path(), "t", 0, None, None)
        .err()
        .context("a missing backup is refused")?;
    assert!(err.to_string().contains("No backup named \"t\""), "{err}");
    assert_eq!(exit::status(&err), exit::FAILURE);
    Ok(())
}

/// A backup of two disks that both seal the first version. The second run
/// records a new version while either the second disk or both are away.
async fn rotated(both_away: bool) -> Result<(Backup, i64, i64, i64)> {
    let backup = Backup::new(2)?;
    fs::write(backup.src.join("a"), b"one")?;
    let first = backup.run().await?.version;
    let sealed_at = backup.completed_at()?;
    let away: Vec<(PathBuf, PathBuf)> = backup
        .disks
        .iter()
        .skip(usize::from(!both_away))
        .map(|disk| (disk.clone(), disk.with_extension("away")))
        .collect();
    for (disk, moved) in &away {
        fs::rename(disk, moved)?;
    }
    if both_away {
        // An offline run can record a rename because the file bytes are already stored.
        fs::rename(backup.src.join("a"), backup.src.join("b"))?;
    } else {
        fs::write(backup.src.join("a"), b"two, longer")?;
    }
    let second = backup.run().await;
    for (disk, moved) in &away {
        fs::rename(moved, disk)?;
    }
    second?;
    let latest_at = backup.completed_at()?;
    Ok((backup, first, sealed_at, latest_at))
}

/// With `--allow-behind`, a rotated disk that does not seal the latest
/// version is no reason while the newest version it seals is no older than
/// the duration and the other disk seals the latest; past the duration it
/// is a reason again, told with that version and its age. The JSON object
/// keeps its fields: only `ok` and the reasons change.
#[tokio::test]
async fn allow_behind_lets_a_rotated_disk_lag_within_the_duration() -> Result<()> {
    let (backup, first, sealed_at, latest_at) = rotated(false).await?;
    let day = Some(Duration::from_hours(24));
    let strict = backup.status(latest_at, None)?;
    assert_eq!(strict.reasons.len(), 1, "{:?}", strict.reasons);

    let within = status(&backup.cfg, "t", latest_at, None, day)?;
    assert!(within.ok(), "{:?}", within.reasons);
    let mut strict_json: Value = serde_json::from_str(&strict.json()?)?;
    let mut within_json: Value = serde_json::from_str(&within.json()?)?;
    assert_eq!(
        within_json.pointer("/destinations/1/latest_sealed_version"),
        Some(&json!(first))
    );
    *strict_json.pointer_mut("/ok").context("ok")? = json!(true);
    *strict_json.pointer_mut("/reasons").context("reasons")? = json!([]);
    // Each call samples the filesystem independently of the catalog health.
    for report in [&mut within_json, &mut strict_json] {
        let sites = report
            .get_mut("destinations")
            .and_then(Value::as_array_mut)
            .context("destinations")?;
        for site in sites {
            site.as_object_mut()
                .context("destination")?
                .remove("capacity");
        }
    }
    assert_eq!(within_json, strict_json);
    assert!(text(&within)?.contains(
        "
  Latest sealed:      1, completed "
    ));

    let beyond = status(&backup.cfg, "t", sealed_at + 86_460, None, day)?;
    let [reason] = beyond.reasons.as_slice() else {
        return Err(anyhow!("expected one reason: {:?}", beyond.reasons));
    };
    let label = backup
        .disks
        .get(1)
        .and_then(|disk| disk.to_str())
        .context("disk")?;
    assert!(
        reason.starts_with(&format!("Not sealed at destination 2 (disk {label}): ")),
        "{reason}"
    );
    assert!(
        reason.ends_with(&format!(
            "; the newest version sealed there is {first}, completed 1d 0h 1m 0s ago \
             (--allow-behind 1d 0h 0m 0s)"
        )),
        "{reason}"
    );
    Ok(())
}

/// `--allow-behind` lets no destination lag when none seals the latest
/// version: each one is a reason, told with the version it seals.
#[tokio::test]
async fn allow_behind_needs_one_destination_that_seals_the_latest() -> Result<()> {
    let (backup, first, _, latest_at) = rotated(true).await?;
    let report = status(
        &backup.cfg,
        "t",
        latest_at,
        None,
        Some(Duration::from_hours(24)),
    )?;
    assert_eq!(
        report.catalog.latest.map(|latest| latest.version),
        Some(first + 1)
    );
    assert!(!report.ok());
    assert_eq!(report.reasons.len(), 2, "{:?}", report.reasons);
    for reason in &report.reasons {
        assert!(
            reason.contains(&format!(
                "; the newest version sealed there is {first}, completed "
            )) && reason.ends_with(", and no destination seals the latest"),
            "{reason}"
        );
    }
    Ok(())
}

/// The JSON object of [`fixed_catalog`] with `--allow-behind`, compared
/// whole: the disk that seals version 2 (completed 2d 1h before) is no
/// reason with three days and is one with two, told with its age; the S3
/// destination that seals nothing stays one.
#[test]
fn allow_behind_changes_only_ok_and_the_reasons_of_the_json_object() -> Result<()> {
    let root = TempRoot::new()?;
    fixed_catalog(root.path())?;
    let never = "Not sealed at destination 3 (S3 s3://host/bucket/p): never enrolled, nothing \
                 is on record there; no version is sealed there";
    let lagging = "Not sealed at destination 2 (disk /mnt/b): 1 chunk(s) (100 B) of version 3 \
                   not stored there; the newest version sealed there is 2, completed 2d 1h 0m \
                   0s ago";
    for (days, reasons) in [
        (3, vec![format!("{never} (--allow-behind 3d 0h 0m 0s)")]),
        (
            2,
            vec![
                format!("{lagging} (--allow-behind 2d 0h 0m 0s)"),
                format!("{never} (--allow-behind 2d 0h 0m 0s)"),
            ],
        ),
    ] {
        let report = status(
            root.path(),
            "t",
            1_700_176_400,
            Some(Duration::from_hours(2)),
            Some(Duration::from_hours(24 * days)),
        )?;
        let json: Value = serde_json::from_str(&report.json()?)?;
        let mut expected = expected_json()?;
        *expected.pointer_mut("/reasons").context("reasons")? = json!(reasons);
        assert_eq!(json, expected, "{days}d");
    }
    Ok(())
}

/// The second disk of a [`rotated`] backup: its number and its label.
fn second_disk(backup: &Backup) -> Result<(i64, String)> {
    let label = backup
        .disks
        .get(1)
        .and_then(|disk| disk.to_str())
        .context("disk")?
        .to_owned();
    let dest = Connection::open(backup.cfg.join("t.db"))?.query_row(
        "SELECT dest_id FROM Destinations WHERE target = ?1",
        [&label],
        |row| row.get(0),
    )?;
    Ok((dest, label))
}

/// A rotated disk whose newest seal was recent, with a fresh publication
/// required there: the fresh requirement takes every seal off that disk, so
/// `--allow-behind` has no recent seal to go by and waives nothing there;
/// the fresh publication is a reason with and without the flag.
#[tokio::test]
async fn allow_behind_keeps_the_reason_of_a_fresh_publication() -> Result<()> {
    let (backup, _, _, latest_at) = rotated(false).await?;
    let (dest, label) = second_disk(&backup)?;
    require_fresh(&backup, dest)?;
    let fresh = format!(
        "Catalog at destination {dest} (disk {label}) to be published afresh: part of the one \
         there is gone or damaged, or a run found an older copy in its place (the next run or `verify --repair` publishes a fresh one there \
         once it admits the destination; `backup verify t` tells what is there). Where that \
         finds it behind its record, put back what is gone, or add a new, empty destination and \
         repair: removing this one and adding it again does not help"
    );

    let strict = backup.status(latest_at, None)?;
    assert!(!strict.ok());
    let [unsealed, told] = strict.reasons.as_slice() else {
        return Err(anyhow!("expected two reasons: {:?}", strict.reasons));
    };
    assert!(unsealed.starts_with("Not sealed at "), "{unsealed}");
    assert_eq!(told, &fresh);

    let relaxed = status(
        &backup.cfg,
        "t",
        latest_at,
        None,
        Some(Duration::from_hours(24 * 8)),
    )?;
    assert!(!relaxed.ok());
    let [unsealed, told] = relaxed.reasons.as_slice() else {
        return Err(anyhow!("expected two reasons: {:?}", relaxed.reasons));
    };
    assert!(
        unsealed.starts_with("Not sealed at ") && unsealed.contains("no version is sealed there"),
        "{unsealed}"
    );
    assert_eq!(told, &fresh);
    let json: Value = serde_json::from_str(&relaxed.json()?)?;
    assert_eq!(json.pointer("/ok"), Some(&Value::Bool(false)));
    assert_eq!(json.pointer("/reasons"), Some(&json!([unsealed, fresh])));
    Ok(())
}

/// Every reason of a rotated disk but that it does not seal the latest
/// version stands with `--allow-behind`: its store refused by its record, a
/// fresh publication required there. A fresh requirement also takes the
/// disk's seals away, so its unsealed reason stands too; a refused store
/// keeps them, and that reason is waived.
#[tokio::test]
async fn allow_behind_waives_no_other_reason_of_a_destination() -> Result<()> {
    let day = Some(Duration::from_hours(24));
    for refused in [true, false] {
        let case = if refused { "refused" } else { "fresh" };
        let (backup, _, _, latest_at) = rotated(false).await?;
        let (dest, _) = second_disk(&backup)?;
        let waived = status(&backup.cfg, "t", latest_at, None, day)?;
        assert!(waived.ok(), "{case}: {:?}", waived.reasons);
        let wanted = if refused {
            Connection::open(backup.cfg.join("t.db"))?.execute(
                "UPDATE Destinations SET target = '/mnt/s3:AKID/disk' WHERE dest_id = ?1",
                [dest],
            )?;
            "Not used: "
        } else {
            require_fresh(&backup, dest)?;
            "Catalog at "
        };
        let report = status(&backup.cfg, "t", latest_at, None, day)?;
        assert!(!report.ok(), "{case}");
        assert!(
            report
                .reasons
                .iter()
                .any(|reason| reason.starts_with(wanted)
                    && reason.contains(&format!("destination {dest} "))),
            "{case}: {:?}",
            report.reasons
        );
        assert_eq!(
            report
                .reasons
                .iter()
                .any(|reason| reason.starts_with("Not sealed at ")),
            !refused,
            "{case}: {:?}",
            report.reasons
        );
    }
    Ok(())
}

/// The newest version sealed at a rotated disk is checked against the clock
/// as the latest version is: dated more than [`CLOCK_TOLERANCE`] ahead (a
/// clock that was corrected since), it is no seal to wait on, and the reason
/// says its date is ahead of the clock; within the tolerance it is waived.
#[tokio::test]
async fn allow_behind_takes_no_seal_dated_ahead_of_the_clock() -> Result<()> {
    let (backup, first, _, latest_at) = rotated(false).await?;
    let minute = Some(Duration::from_secs(60));
    let date = |completed_at: i64| -> Result<()> {
        Connection::open(backup.cfg.join("t.db"))?.execute(
            "UPDATE Versions SET completed_at = ?1 WHERE version_id = ?2",
            params![completed_at, first],
        )?;
        Ok(())
    };
    date(latest_at + CLOCK_TOLERANCE)?;
    let within = status(&backup.cfg, "t", latest_at, None, minute)?;
    assert!(within.ok(), "{:?}", within.reasons);

    date(latest_at + 3_600)?;
    let ahead = status(&backup.cfg, "t", latest_at, None, minute)?;
    let [reason] = ahead.reasons.as_slice() else {
        return Err(anyhow!("expected one reason: {:?}", ahead.reasons));
    };
    assert!(
        reason.starts_with("Not sealed at destination 2 ")
            && reason.ends_with(&format!(
                "; the newest version sealed there is {first}, dated 1h 0m 0s in the future \
                 ({}): check the clock (--allow-behind 1m 0s)",
                utc(latest_at + 3_600)
            )),
        "{reason}"
    );
    Ok(())
}
