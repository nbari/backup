use super::*;
use crate::{
    cli::exit,
    engine::prune::{
        fault::{HOOK, Point},
        live::{Event, Request, Summary},
    },
    engine::testing::tree,
};
use std::{io::Write, os::unix::fs::OpenOptionsExt};

const LIMITS: RepackLimits = RepackLimits {
    min_dead_percent: 1,
    max_repack: 0,
};

impl Backup {
    fn admin(&self) -> Result<PathBuf> {
        let path = self.cfg.join("admin.yml");
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)?;
        writeln!(
            file,
            "hosts:\n  mock:\n    endpoint: {}\n    region: us-east-1\n    access_key: archival\n    secret_key: archival-secret",
            mock::shared().0.endpoint()
        )?;
        Ok(path)
    }

    async fn prune(&self, admin: Option<&Path>, last: u64) -> (Result<()>, Option<Summary>) {
        self.prune_in(admin, last, false).await
    }

    async fn prune_in(
        &self,
        admin: Option<&Path>,
        last: u64,
        deep: bool,
    ) -> (Result<()>, Option<Summary>) {
        let mut summary = None;
        let lock = match CatalogLock::try_acquire(&self.cfg, "t") {
            Ok(lock) => lock,
            Err(error) => return (Err(error), None),
        };
        let result = Box::pin(crate::engine::prune::run(
            &Request {
                config: &self.cfg,
                name: "t",
                admin,
                deep,
                allow_large: None,
                limits: LIMITS,
                policy: &Retention {
                    last,
                    ..Retention::default()
                },
            },
            Arc::new(lock),
            || Ok(Zeroizing::new(self.mnemonic.clone())),
            |event| {
                if let Event::Summary(value) = event {
                    summary = Some(value.clone());
                }
                Ok(())
            },
        ))
        .await;
        (result, summary)
    }

    async fn stopped(&self, admin: Option<&Path>, last: u64, point: Point) -> Result<Summary> {
        let hits = Arc::new(AtomicUsize::new(0));
        let count = hits.clone();
        let (result, summary) = HOOK
            .scope(
                Box::new(move |at| {
                    if at == point {
                        count.fetch_add(1, Relaxed);
                        anyhow::bail!("stopped at {at:?}");
                    }
                    Ok(())
                }),
                self.prune(admin, last),
            )
            .await;
        assert_eq!(exit::status(&result.err().context("prune must stop")?), 1);
        assert!(hits.load(Relaxed) > 0, "{point:?}");
        summary.context("missing summary after stop")
    }

    fn db(&self) -> Result<Connection> {
        Ok(Connection::open(self.cfg.join("t.db"))?)
    }

    fn remote_object(&self, i: usize, relative: &str) -> Result<String> {
        let namespace = Namespace::format1(&self.catalog()?.backup_id()?);
        let actual = relative
            .strip_prefix("heads/")
            .and_then(|rest| rest.parse::<u64>().ok())
            .map(|g| testing::name(&self.catalog()?, g).map(|n| n.to_string()))
            .transpose()?;
        let relative = actual.as_deref().unwrap_or(relative);
        Ok(format!("{}{namespace}/{relative}", remote_prefix(self, i)?))
    }

    fn remote_pack(&self, i: usize, hash: PackHash) -> Result<String> {
        let hex = hash.to_string();
        self.remote_object(
            i,
            &format!("packs/{}/{hex}", hex.get(..2).context("shard")?),
        )
    }

    async fn recover_at(&self, index: usize, generation: Option<u64>) -> Result<PathBuf> {
        let cfg = crate::engine::testing::temp_config_in(self.root.path())?.keep();
        Box::pin(Recovery::begin(&cfg, "t")?.recover(
            self.targets.get(index).context("destination")?,
            generation,
            || Ok(Zeroizing::new(self.mnemonic.clone())),
            crate::engine::recover::CONFIRMED,
        ))
        .await?;
        Ok(cfg)
    }

    async fn assert_version(
        &self,
        cfg: &Path,
        version: i64,
        expected: &[(&str, &[u8])],
    ) -> Result<()> {
        let into = tempfile::tempdir_in(self.root.path())?;
        let selection = select(cfg, "t", None, Some(version))?.context("kept version")?;
        let result = Box::pin(restore(
            selection,
            crate::engine::recipients::parse_phrase(&self.mnemonic)?,
            &RestoreOptions {
                into: into.path().to_path_buf(),
                overwrite: false,
                wider_modes: false,
                temp_dir: None,
            },
        ))
        .await?;
        assert!(result.is_complete(), "{result:?}");
        let src = into.path().join(self.src.strip_prefix("/")?);
        for (name, bytes) in expected {
            assert_eq!(fs::read(src.join(name))?, *bytes, "{name} in {version}");
        }
        Ok(())
    }

    async fn assert_kept(&self, cfg: &Path) -> Result<()> {
        self.assert_version(cfg, 2, &[("kept", KEPT), ("changed", b"two")])
            .await?;
        self.assert_version(cfg, 3, &[("kept", KEPT), ("changed", b"three")])
            .await
    }

    async fn each_alone(&self) -> Result<()> {
        let catalog = self.catalog()?;
        for at in catalog.destinations()? {
            let cfg = tempfile::tempdir_in(self.root.path())?;
            let db = cfg.path().join("t.db");
            testing::snapshot(&catalog, &db)?;
            keep_destination(&db, &at.target)?;
            self.assert_kept(cfg.path()).await?;
        }
        Ok(())
    }

    async fn history_with_mixed_pack(&self) -> Result<PackHash> {
        let original = self.seed(&[KEPT, DEAD]).await?;
        self.history().await?;
        Ok(original)
    }
}

fn keep_destination(db: &Path, target: &str) -> Result<()> {
    Connection::open(db)?.execute(
        "UPDATE Destinations SET kind = 'detached', target = 'detached:' || dest_id WHERE target != ?1",
        [target],
    )?;
    Ok(())
}

fn archive_requests(backup: &Backup, index: usize) -> Result<Arc<AtomicUsize>> {
    let prefix = remote_prefix(backup, index)?;
    let count = Arc::new(AtomicUsize::new(0));
    let traffic = count.clone();
    mock::shared().0.add_hook(move |req, _| {
        let body = String::from_utf8_lossy(&req.body);
        if req.query.contains_key("delete") && body.contains(&prefix) && !body.contains(".canary") {
            traffic.fetch_add(1, Relaxed);
        }
        None
    });
    Ok(count)
}

fn survivor_gets(backup: &Backup, index: usize, pack: PackHash) -> Result<Arc<AtomicUsize>> {
    let name = backup.remote_pack(index, pack)?;
    let count = Arc::new(AtomicUsize::new(0));
    let reads = count.clone();
    mock::shared().0.add_hook(move |req, _| {
        if req.method == "GET" && req.key == name {
            reads.fetch_add(1, Relaxed);
        }
        None
    });
    Ok(count)
}

type PruneHook = Box<dyn Fn(Point) -> Result<()> + Send + Sync>;

fn disk_survivor_reads(backup: &Backup) -> Result<(Arc<AtomicUsize>, PruneHook)> {
    let id = dest(&backup.catalog()?)?.id;
    let count = Arc::new(AtomicUsize::new(0));
    let reads = count.clone();
    Ok((
        count,
        Box::new(move |at| {
            if at == Point::SurvivorRead(id) {
                reads.fetch_add(1, Relaxed);
            }
            Ok(())
        }),
    ))
}

fn assert_barriers_pending(backup: &Backup) -> Result<()> {
    let ready: i64 = backup.db()?.query_row(
        "SELECT min(prune_barrier_gen) FROM DestinationState",
        [],
        |r| r.get(0),
    )?;
    assert!(ready > 0);
    Ok(())
}

fn deny_pack_delete(backup: &Backup, pack: PackHash) -> Result<Arc<AtomicBool>> {
    let name = backup.remote_pack(1, pack)?;
    let deny = Arc::new(AtomicBool::new(true));
    let blocked = deny.clone();
    mock::shared().0.add_hook(move |req, _| {
        (blocked.load(Relaxed)
            && req.query.contains_key("delete")
            && String::from_utf8_lossy(&req.body).contains(&name))
        .then(|| Reply::error(403, "AccessDenied").into())
    });
    Ok(deny)
}

/// A prune stopped with a pack delete refused at the S3 destination: `status`
/// tells, at each destination, the retiring copies and the pending deletes
/// the catalog has on record there, with the reason the provider gave.
#[tokio::test]
async fn status_tells_what_a_stopped_prune_left_to_do() -> Result<()> {
    let backup = Backup::new(&[false, true])?;
    let original = backup.history_with_mixed_pack().await?;
    let admin = backup.admin()?;
    let deny = deny_pack_delete(&backup, original)?;
    // The disk is first and does not fail: after a failure there, nothing
    // would be sent to the bucket.
    assert!(backup.prune(Some(&admin), 2).await.0.is_err());
    deny.store(false, Relaxed);

    let report =
        crate::engine::status::status(&backup.cfg, "t", Timestamp::now().as_second(), None, None)?;
    let conn = backup.db()?;
    for at in &report.catalog.destinations {
        let (retiring, bytes): (i64, i64) = conn.query_row(
            "SELECT count(*), coalesce(sum(p.len), 0) FROM PackCopies AS pc
             JOIN Packs AS p USING (pack_id) WHERE pc.dest_id = ?1 AND pc.state = 'retiring'",
            [at.dest_id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
        assert_eq!(
            (at.retiring.count, at.retiring.bytes),
            (u64::try_from(retiring)?, u64::try_from(bytes)?)
        );
        let (pending, refused): (i64, i64) = conn.query_row(
            "SELECT count(*), count(i.reason) FROM DeleteIntents AS i
             JOIN Destinations AS d ON d.ident = i.ident
             WHERE d.dest_id = ?1 AND i.active = 1 AND i.state = 'pending'",
            [at.dest_id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
        assert_eq!(
            (at.deletes.pending, at.deletes.refused),
            (u64::try_from(pending)?, u64::try_from(refused)?)
        );
    }
    let remote = report
        .catalog
        .destinations
        .get(1)
        .context("S3 destination")?;
    assert!(remote.retiring.count > 0, "{remote:?}");
    assert!(
        remote.deletes.pending > 0 && remote.deletes.refused > 0,
        "{remote:?}"
    );
    assert!(!remote.deletes.refusals.is_empty(), "{remote:?}");
    let json = report.json()?;
    assert!(json.contains("\"retiring\":{\"count\":"), "{json}");
    Ok(())
}

async fn assert_resumes_at(point: Point) -> Result<()> {
    for last in [0, 3] {
        let backup = Backup::new(&[false, true])?;
        let original = backup.history_with_mixed_pack().await?;
        let admin = backup.admin()?;
        let archive = archive_requests(&backup, 1)?;
        // The disk has already settled at this stop. Leave the peer's delete
        // pending so the retry must still prove the peer's survivors.
        let deny = (point == Point::BeforeBarrierClear)
            .then(|| deny_pack_delete(&backup, original))
            .transpose()?;
        backup.stopped(Some(&admin), 2, point).await?;
        if let Some(deny) = deny {
            deny.store(false, Relaxed);
        }
        Box::pin(backup.each_alone()).await?;
        let catalog = backup.catalog()?;
        let has_old_version = select(&backup.cfg, "t", None, Some(1)).is_ok();
        assert_eq!(has_old_version, point == Point::BeforeMark);
        if point == Point::BeforeMark {
            assert!(
                catalog.catalog_generation()? > 3,
                "replacement baseline was published"
            );
            assert_eq!(barrier(&catalog)?, 0);
        } else {
            assert_barriers_pending(&backup)?;
        }
        if point == Point::AfterMark {
            let earliest: i64 = backup.db()?.query_row(
                "SELECT min(retired_gen) FROM PackCopies WHERE state = 'retiring'",
                [],
                |r| r.get(0),
            )?;
            assert_eq!(u64::try_from(earliest)?, catalog.catalog_generation()? + 1);
        }
        {
            let report = Box::pin(verify::verify(&backup.cfg, "t", None)).await?;
            assert_eq!(
                (report.missing, report.damaged),
                (0, 0),
                "{point:?}: {:?}",
                report.retention_pending
            );
            assert!(
                report.lost_catalogs.is_empty(),
                "{:?}",
                report.lost_catalogs
            );
            assert!(
                report
                    .retention_pending
                    .iter()
                    .all(|reason| reason.contains("retention publication is pending"))
            );
        }
        let before = archive.load(Relaxed);
        let retained = [
            backup.path(original)?.exists(),
            mock::shared()
                .0
                .state()
                .objects
                .contains_key(&backup.remote_pack(1, original)?),
        ];
        backup.run().await?;
        backup.repair().await?;
        assert_eq!(archive.load(Relaxed), before, "{point:?}");
        assert_eq!(
            [
                backup.path(original)?.exists(),
                mock::shared()
                    .0
                    .state()
                    .objects
                    .contains_key(&backup.remote_pack(1, original)?)
            ],
            retained,
            "{point:?}"
        );
        retry_after_stop(&backup, &admin, original, last, point).await?;
        Box::pin(backup.each_alone()).await?;
        assert!(!backup.path(original)?.exists(), "{point:?}");
        assert!(
            !mock::shared()
                .0
                .state()
                .objects
                .contains_key(&backup.remote_pack(1, original)?)
        );
        assert_eq!(barrier(&catalog)?, 0, "{point:?}");
    }
    Ok(())
}

async fn retry_after_stop(
    backup: &Backup,
    admin: &Path,
    original: PackHash,
    last: u64,
    point: Point,
) -> Result<()> {
    let remote_reads = survivor_gets(backup, 1, counted_survivor_at(backup, original, 1, KEPT)?)?;
    let (disk_reads, watch_disk) = disk_survivor_reads(backup)?;
    HOOK.scope(watch_disk, async {
        let (result, summary) = backup.prune(Some(admin), last).await;
        if point == Point::BeforeMark || last == 0 {
            result?;
            if point == Point::BeforeMark && last == 0 {
                assert!(backup.path(original)?.exists());
                backup.prune(Some(admin), 3).await.0?;
            }
        } else {
            assert!(result.is_err());
            assert_eq!(summary.context("deferred rule")?.versions, 0);
            backup.prune(Some(admin), last).await.0?;
        }
        Ok::<_, anyhow::Error>(())
    })
    .await?;
    assert!(
        remote_reads.load(Relaxed) > 0,
        "{point:?}: retry did not read the S3 survivor"
    );
    if point != Point::BeforeBarrierClear {
        assert!(
            disk_reads.load(Relaxed) > 0,
            "{point:?}: retry did not read the disk survivor"
        );
    }
    Ok(())
}

#[tokio::test]
async fn live_prune_resumes_after_committing_the_mark() -> Result<()> {
    assert_resumes_at(Point::AfterMark).await
}

#[tokio::test]
async fn live_prune_reproves_a_journaled_delete_after_survivor_damage() -> Result<()> {
    let backup = Backup::new(&[false])?;
    let original = backup.history_with_mixed_pack().await?;
    backup.stopped(None, 2, Point::BeforePackRequest).await?;
    damage(&backup, false, counted_survivor(&backup, original)?, false)?;
    let (result, summary) = backup.prune(None, 0).await;
    assert!(
        backup.path(original)?.is_file(),
        "retry deleted the fallback after survivor damage"
    );
    assert!(result.is_err());
    assert!(
        summary
            .context("summary")?
            .destinations
            .iter()
            .flat_map(|at| &at.reasons)
            .any(|reason| reason.contains("counted survivor pack") && reason.contains("was lost"))
    );
    backup.assert_kept(&backup.cfg).await
}

#[tokio::test]
async fn live_prune_resumes_after_writing_replacements() -> Result<()> {
    assert_resumes_at(Point::BeforeMark).await
}

#[tokio::test]
async fn live_prune_resumes_after_one_barrier_acknowledgment() -> Result<()> {
    assert_resumes_at(Point::BarrierAcknowledged).await
}

#[tokio::test]
async fn live_prune_resumes_after_syncing_delete_intents() -> Result<()> {
    assert_resumes_at(Point::BeforePackRequest).await
}

#[tokio::test]
async fn live_prune_resumes_after_provider_deletion() -> Result<()> {
    assert_resumes_at(Point::AfterPackRequest).await
}

#[tokio::test]
async fn live_prune_resumes_after_settlement_before_clearing_barriers() -> Result<()> {
    assert_resumes_at(Point::BeforeBarrierClear).await
}

const MARK_TABLES: &[&str] = &[
    "Versions",
    "Entries",
    "HeldVersions",
    "VersionSeals",
    "MountPoints",
    "UnreadRoots",
    "ContentChunks",
    "Chunks",
    "PackCopies",
];

fn mark_rows(conn: &Connection) -> Result<Vec<Vec<Vec<rusqlite::types::Value>>>> {
    MARK_TABLES
        .iter()
        .map(|table| {
            let mut stmt = conn.prepare(&format!("SELECT * FROM {table}"))?;
            let width = stmt.column_count();
            let rows =
                stmt.query_map([], |row| (0..width).map(|column| row.get(column)).collect())?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
        .collect()
}

#[tokio::test]
async fn live_prune_rolls_back_failed_mark_after_writing_replacements() -> Result<()> {
    let backup = Backup::new(&[false, true])?;
    let original = backup.history_with_mixed_pack().await?;
    let admin = backup.admin()?;
    let conn = backup.db()?;
    conn.execute_batch(
        "CREATE TRIGGER fail_mark BEFORE INSERT ON PrunedVersions BEGIN SELECT RAISE(ABORT, 'mark interrupted'); END;",
    )?;
    let before = Arc::new(std::sync::Mutex::new(None));
    let snapshot = before.clone();
    let db = backup.catalog()?.db_path().to_path_buf();
    let (result, summary) = HOOK
        .scope(
            Box::new(move |at| {
                if at == Point::BeforeMark {
                    *snapshot
                        .lock()
                        .map_err(|_| anyhow::anyhow!("snapshot lock"))? =
                        Some(mark_rows(&Connection::open(&db)?)?);
                }
                Ok(())
            }),
            backup.prune(Some(&admin), 2),
        )
        .await;
    let before = before
        .lock()
        .map_err(|_| anyhow::anyhow!("snapshot lock"))?
        .take()
        .context("pre-mark snapshot")?;
    for ((table, before), after) in MARK_TABLES.iter().zip(before).zip(mark_rows(&conn)?) {
        assert_eq!(before, after, "{table} changed across the failed mark");
    }
    assert_eq!(
        exit::status(&result.err().context("mark transaction must fail")?),
        1
    );
    let summary = summary.context("summary")?;
    assert!(
        summary
            .retention_pending
            .is_some_and(|reason| reason.contains("mark interrupted"))
    );
    backup
        .assert_version(&backup.cfg, 1, &[("kept", KEPT), ("dead", DEAD)])
        .await?;
    assert_eq!(barrier(&backup.catalog()?)?, 0);
    assert_eq!(state(&backup.catalog()?, original)?.0, "uploaded");
    backup.each_alone().await?;
    conn.execute_batch("DROP TRIGGER fail_mark")?;
    let archive = archive_requests(&backup, 1)?;
    backup.run().await?;
    backup.repair().await?;
    assert_eq!(archive.load(Relaxed), 0);
    backup.prune(Some(&admin), 0).await.0?;
    assert!(backup.path(original)?.is_file());
    backup.prune(Some(&admin), 3).await.0?;
    backup.each_alone().await?;
    assert!(!backup.path(original)?.exists());
    Ok(())
}

#[tokio::test]
async fn live_prune_reports_removal_before_later_error_and_preserves_barrier() -> Result<()> {
    let backup = Backup::new(&[false])?;
    let original = backup.history_with_mixed_pack().await?;
    let summary = backup.stopped(None, 2, Point::AfterHeads).await?;
    assert!(summary.destinations.first().context("disk summary")?.heads > 0);
    assert!(backup.path(original)?.exists());
    let summary = backup.stopped(None, 0, Point::BeforeBarrierClear).await?;
    assert!(summary.destinations.first().context("disk summary")?.packs > 0);
    assert!(!backup.path(original)?.exists());
    assert!(barrier(&backup.catalog()?)? > 0);
    backup.prune(None, 0).await.0?;
    assert_eq!(barrier(&backup.catalog()?)?, 0);
    Ok(())
}

#[tokio::test]
async fn live_prune_checks_local_work_before_building_a_preview_mark() -> Result<()> {
    let backup = Backup::new(&[false])?;
    backup.history_with_mixed_pack().await?;
    let no_preview = |at| {
        assert_ne!(at, Point::Preview);
        Ok(())
    };
    HOOK.scope(Box::new(no_preview), backup.prune(None, 2))
        .await
        .0?;
    fs::write(backup.src.join("changed"), b"four")?;
    backup.run().await?;
    backup.stopped(None, 2, Point::BeforePackRequest).await?;
    let (_, summary) = HOOK
        .scope(Box::new(no_preview), backup.prune(None, 2))
        .await;
    assert_eq!(summary.context("old work summary")?.versions, 0);
    assert_eq!(barrier(&backup.catalog()?)?, 0);
    Ok(())
}

fn deny_pack_deletes(backup: &Backup, index: usize) -> Result<Arc<AtomicBool>> {
    let prefix = remote_prefix(backup, index)?;
    let deny = Arc::new(AtomicBool::new(true));
    let active = deny.clone();
    mock::shared().0.add_hook(move |req, _| {
        let body = String::from_utf8_lossy(&req.body);
        (active.load(Relaxed)
            && req.query.contains_key("delete")
            && body.contains(&prefix)
            && body.contains("/packs/")
            && !body.contains(".canary"))
        .then(|| Reply::error(403, "AccessDenied").into())
    });
    Ok(deny)
}

#[tokio::test]
async fn live_prune_journals_a_late_denial_and_waits_for_the_offline_disk() -> Result<()> {
    let backup = Backup::new(&[false, true])?;
    let original = backup.history_with_mixed_pack().await?;
    let admin = backup.admin()?;
    let deny = deny_pack_deletes(&backup, 1)?;
    let (result, _) = backup.prune(Some(&admin), 2).await;
    assert_eq!(exit::status(&result.err().context("late denial")?), 1);
    let conn = backup.db()?;
    let reason: String = conn.query_row(
        "SELECT reason FROM DeleteIntents WHERE kind = 'pack' AND active = 1 AND state = 'pending' LIMIT 1",
        [], |r| r.get(0),
    )?;
    assert!(
        reason.contains("403") || reason.contains("denied") || reason.contains("AccessDenied"),
        "{reason}"
    );
    let offline = backup.root.path().join("offline");
    fs::rename(backup.disk()?, &offline)?;
    let (result, _) = backup.prune(Some(&admin), 1).await;
    assert!(format!("{:#}", result.err().context("offline refusal")?).contains("Cannot admit"));
    fs::rename(&offline, backup.disk()?)?;
    let (result, summary) = backup.prune(Some(&admin), 1).await;
    assert!(result.is_err());
    assert_eq!(summary.context("denial summary")?.versions, 0);
    assert!(select(&backup.cfg, "t", None, Some(2)).is_ok());
    deny.store(false, Relaxed);
    let (result, summary) = backup.prune(Some(&admin), 1).await;
    assert!(result.is_err());
    assert_eq!(summary.context("settlement summary")?.versions, 0);
    assert!(select(&backup.cfg, "t", None, Some(2)).is_ok());
    assert!(
        !mock::shared()
            .0
            .state()
            .objects
            .contains_key(&backup.remote_pack(1, original)?)
    );
    backup.prune(Some(&admin), 1).await.0?;
    assert!(select(&backup.cfg, "t", None, Some(2)).is_err());
    Ok(())
}

#[tokio::test]
async fn live_prune_delayed_delete_after_recovery_removes_only_an_orphan() -> Result<()> {
    let backup = Backup::new(&[true])?;
    let original = backup.history_with_mixed_pack().await?;
    let admin = backup.admin()?;
    let prefix = remote_prefix(&backup, 0)?;
    let held = Arc::new(std::sync::Mutex::new(None));
    let delayed = held.clone();
    mock::shared().0.add_hook(move |req, _| {
        let body = String::from_utf8_lossy(&req.body);
        if req.query.contains_key("delete")
            && body.contains(&prefix)
            && body.contains("/packs/")
            && !body.contains(".canary")
            && let Ok(mut saved) = delayed.lock()
        {
            *saved = Some(req.clone());
            return Some(Reply::error(403, "AccessDenied").into());
        }
        None
    });
    assert!(backup.prune(Some(&admin), 2).await.0.is_err());
    let existing: i64 = backup.db()?.query_row(
        "SELECT count(*) FROM DeleteIntents WHERE kind = 'pack' AND active = 1 AND state = 'pending'",
        [], |r| r.get(0),
    )?;
    assert!(existing > 0);
    assert_eq!(backup.run().await?, 4);
    let cfg = backup.recover_at(0, None).await?;
    let conn = Connection::open(cfg.join("t.db"))?;
    let orphan: bool = conn.query_row(
        "SELECT orphaned FROM Packs WHERE hash = ?1",
        [original.as_bytes().as_slice()],
        |r| r.get(0),
    )?;
    assert!(orphan);
    let count = |sql| conn.query_row(sql, [], |r| r.get::<_, i64>(0));
    assert_eq!(
        count("SELECT count(*) FROM PackCopies WHERE state IN ('retiring', 'deleted')")?,
        0
    );
    assert_eq!(count("SELECT count(*) FROM DeleteIntents")?, 0);
    let catalog = SqliteCatalog::open(&cfg.join("t.db"))?;
    let marker = dest(&catalog)?;
    let len: u32 = conn.query_row(
        "SELECT len FROM Packs WHERE hash = ?1",
        [original.as_bytes().as_slice()],
        |row| row.get(0),
    )?;
    assert!(
        catalog
            .record_archival_deletes(
                marker.id,
                marker.ident.context("recovered marker")?,
                &[ObjectKey::Pack(original, u64::from(len))],
                i64::try_from(catalog.catalog_generation()?)?,
            )
            .is_err(),
        "the adopted map alone cannot journal an archival delete"
    );
    let request = held
        .lock()
        .map_err(|_| anyhow::anyhow!("delayed request"))?
        .take()
        .context("archival request")?;
    assert_eq!(mock::shared().0.state().answer(&request).status, 200);
    assert!(
        !mock::shared()
            .0
            .state()
            .objects
            .contains_key(&backup.remote_pack(0, original)?)
    );
    backup.assert_kept(&cfg).await?;
    let checked = Box::pin(verify::verify(&cfg, "t", None)).await?;
    assert_eq!((checked.missing, checked.damaged), (0, 0));
    Ok(())
}

fn newest_pair(backup: &Backup) -> Result<Vec<u64>> {
    let catalog = backup.catalog()?;
    Ok(
        crate::engine::prune::testing::witnesses(&catalog, dest(&catalog)?.id)?
            .into_iter()
            .map(|at| at.generation)
            .collect(),
    )
}

fn counted_survivor(backup: &Backup, original: PackHash) -> Result<PackHash> {
    counted_survivor_at(backup, original, 0, KEPT)
}

fn counted_survivor_at(
    backup: &Backup,
    original: PackHash,
    index: usize,
    bytes: &[u8],
) -> Result<PackHash> {
    let id = backup
        .catalog()?
        .destinations()?
        .get(index)
        .context("survivor destination")?
        .id;
    let chunk = crate::engine::seal::SealKeys::new(backup.keys()?.backup_keys())?.chunk(bytes);
    let hash: [u8; 32] = backup.db()?.query_row(
        "SELECT p.hash FROM Chunks c JOIN Encodings e USING (chunk_id)
         JOIN PackEntries pe USING (enc_id) JOIN Packs p USING (pack_id)
         JOIN PackCopies pc USING (pack_id)
         WHERE c.hash = ?1 AND p.hash != ?2 AND pc.state IN ('uploaded', 'verified')
           AND pc.dest_id = ?3
         ORDER BY p.pack_id DESC LIMIT 1",
        params![
            chunk.as_bytes().as_slice(),
            original.as_bytes().as_slice(),
            id
        ],
        |r| r.get(0),
    )?;
    Ok(PackHash::from_bytes(hash))
}

fn damage(backup: &Backup, remote: bool, pack: PackHash, gone: bool) -> Result<()> {
    let flip = |bytes: &mut Vec<u8>| -> Result<()> {
        *bytes.last_mut().context("pack bytes")? ^= 1;
        Ok(())
    };
    if remote {
        let name = backup.remote_pack(0, pack)?;
        let mut bus = mock::shared().0.state();
        if gone {
            bus.objects.remove(&name).context("replacement pack")?;
        } else {
            flip(bus.objects.get_mut(&name).context("replacement pack")?)?;
        }
    } else {
        let path = backup.path(pack)?;
        if gone {
            fs::remove_file(path)?;
        } else {
            let mut bytes = fs::read(&path)?;
            flip(&mut bytes)?;
            fs::write(path, bytes)?;
        }
    }
    Ok(())
}

fn pack_exists(backup: &Backup, remote: bool, pack: PackHash) -> Result<bool> {
    if remote {
        let key = backup.remote_pack(0, pack)?;
        Ok(mock::shared().0.state().objects.contains_key(&key))
    } else {
        Ok(backup.path(pack)?.is_file())
    }
}

#[tokio::test]
async fn locked_barrier_head_can_restore_from_retiring_map() -> Result<()> {
    use crate::engine::prune::r2_testing::{BUCKET, answers};
    let _guard = BUCKET.lock().await;
    answers(|_, _| None);
    let backup = Backup::with_host(&[true], "cloud")?;
    let original = backup.seed(&[KEPT, DEAD]).await?;
    let survivor = backup.seed(&[KEPT]).await?;
    backup.history().await?;
    backup.retire().await?;
    let db = backup.catalog()?;
    let id = dest(&db)?.id;
    {
        let pass = Pass::new(&backup).await?;
        pass.clean_catalog(true).await?;
    }
    let h = testing::witnesses(&db, id)?.pop().context("barrier head")?;
    let held = h.name.to_string();
    let remove = |hash: PackHash| {
        mock::cloud()
            .state()
            .objects
            .retain(|key, _| !key.ends_with(&hash.to_string()));
    };
    remove(survivor);
    assert_eq!(backup.repair().await?.missing, 0);
    backup.run().await?;
    backup.run().await?;
    answers(move |r, state| state.r2_rule(r, |key| key.ends_with(&held)));
    backup.prune(None, 0).await.0?;
    assert!(
        mock::cloud()
            .state()
            .objects
            .keys()
            .any(|key| key.ends_with(&original.to_string())),
        "locked head lost retiring fallback"
    );
    let cfg = backup.recover_at(0, Some(h.generation)).await?;
    backup.assert_kept(&cfg).await
}

#[tokio::test]
async fn gone_at_retirement_leaves_no_retiring_copy() -> Result<()> {
    let backup = Backup::new(&[true])?;
    let hash = backup.seed(&[DEAD]).await?;
    backup.history().await?;
    let name = backup.remote_pack(0, hash)?;
    mock::shared().0.add_hook(move |r, s| {
        if r.key == name && r.method == "GET" {
            s.objects.remove(&name);
        }
        None
    });
    backup.stopped(None, 2, Point::AfterMark).await?;
    assert!(!pack_exists(&backup, true, hash)?);
    assert_eq!(backup.db()?.query_one(
        "SELECT count(*) FROM PackCopies JOIN Packs USING(pack_id) WHERE hash=? AND state!='deleted'",
        [hash.as_bytes().as_slice()], |row| row.get::<_,i64>(0))?, 0);
    Ok(())
}

#[tokio::test]
async fn contradictory_listing_cancels_target_proof() -> Result<()> {
    let backup = Backup::new(&[false])?;
    let hash = backup.history_with_mixed_pack().await?;
    let db = backup.catalog()?;
    let id = dest(&db)?.id;
    let index = crate::db::sqlite::PackListing::new(&db, backup.root.path())?;
    let len = fs::metadata(backup.path(hash)?)?.len();
    index.verify_target(id, hash, len)?;
    index.begin(id)?;
    index.note(id, hash, 1)?;
    index.end(id, true)?;
    assert!(!index.verified_target(id, hash, len)?, "stale target proof");
    Ok(())
}

#[tokio::test]
async fn changed_piece_at_an_aged_name_stays() -> Result<()> {
    let backup = Backup::new(&[true])?;
    backup.history().await?;
    let db = backup.catalog()?;
    let at = dest(&db)?;
    let store = Store::open(at.kind, &at.target, &Namespace::format1(&db.backup_id()?))?
        .context("bucket")?;
    let name = store.object_name(&ObjectKey::CatalogPiece(BlobDigest::of(b"original")));
    let sibling = store.object_name(&ObjectKey::CatalogPiece(BlobDigest::of(b"sibling")));
    mock::shared()
        .0
        .state()
        .objects
        .insert(sibling.clone(), b"sibling".to_vec());
    mock::shared()
        .0
        .state()
        .objects
        .insert(name.clone(), b"replaced".to_vec());
    let (result, summary) = backup.prune(None, 0).await;
    assert!(
        mock::shared().0.state().objects.contains_key(&name),
        "replaced piece deleted"
    );
    assert!(
        result.is_err() && format!("{summary:?}").contains(&name),
        "{summary:?}"
    );
    let _second = backup.prune(None, 1).await;
    assert!(
        !mock::shared().0.state().objects.contains_key(&sibling),
        "good piece blocked"
    );
    assert_eq!(
        backup
            .db()?
            .query_one("SELECT count(*) FROM Versions", [], |r| r.get::<_, i64>(0))?,
        1,
        "later rule blocked"
    );
    assert!(mock::shared().0.state().objects.contains_key(&name));
    Ok(())
}

#[tokio::test]
async fn changed_pack_bytes_stay_on_disk_and_key_only_bucket() -> Result<()> {
    let mut kept = Vec::new();
    for remote in [false, true] {
        let mixed = Mixed::new(&[remote]).await?;
        let backup = &mixed.backup;
        damage(backup, remote, mixed.original, false)?;
        let (_, summary) = backup.prune(None, 0).await;
        kept.push((
            pack_exists(backup, remote, mixed.original)?,
            format!("{summary:?}").contains(&mixed.original.to_string()),
        ));
    }
    assert_eq!(kept, [(true, true); 2], "kept and named");
    Ok(())
}

#[tokio::test]
async fn committed_conflict_does_not_block_a_later_rule() -> Result<()> {
    for remote in [false, true] {
        let backup = Backup::new(&[remote])?;
        let hash = backup.history_with_mixed_pack().await?;
        backup.stopped(None, 2, Point::AfterMark).await?;
        damage(&backup, remote, hash, false)?;
        for last in [0, 1] {
            let (_, report) = backup.prune(None, last).await;
            assert!(
                format!("{report:?}").contains(&hash.to_string()),
                "{report:?}"
            );
            assert!(pack_exists(&backup, remote, hash)?);
        }
        assert_eq!(
            backup.catalog()?.status()?.completed,
            1,
            "retirement conflict blocked next mark"
        );
    }
    Ok(())
}

#[tokio::test]
async fn prune_reads_returned_pack_even_when_metadata_misses_it() -> Result<()> {
    let backup = Backup::new(&[true])?;
    let hash = backup.seed(&[KEPT]).await?;
    fs::write(backup.src.join("kept"), KEPT)?;
    backup.run().await?;
    backup.run().await?;
    let db = backup.catalog()?;
    db.record_pack_lost(hash, dest(&db)?.id)?;
    backup
        .db()?
        .execute("INSERT INTO LostChunks SELECT chunk_id,1,1 FROM Chunks", [])?;
    let name = backup.remote_pack(0, hash)?;
    mock::shared().0.add_hook(move |r, _| {
        (r.key == name && r.method == "HEAD").then(|| Reply::error(404, "NoSuchKey").into())
    });
    let (result, summary) = backup.prune(None, 0).await;
    assert!(
        !db.any_prune_loss()?,
        "intact returned pack skipped: {result:?} {summary:?}"
    );
    Ok(())
}

#[tokio::test]
async fn live_prune_checks_same_length_and_missing_replacements_after_old_heads_go() -> Result<()> {
    for remote in [false, true] {
        for gone in [false, true] {
            let backup = Backup::new(&[remote])?;
            let original = backup.history_with_mixed_pack().await?;
            let admin = remote.then(|| backup.admin()).transpose()?;
            backup
                .stopped(admin.as_deref(), 2, Point::AfterHeads)
                .await?;
            let old = counted_survivor(&backup, original)?;
            damage(&backup, remote, old, gone)?;
            let (result, _) = backup.prune(admin.as_deref(), 0).await;
            assert!(result.is_err());
            assert!(pack_exists(&backup, remote, original)?);
            let cfg = backup.recover_at(0, None).await?;
            backup.assert_kept(&cfg).await?;
            fs::remove_file(backup.src.join("kept"))?;
            let report = backup.repair().await?;
            assert_eq!(report.missing, 0);
            let new = counted_survivor(&backup, original)?;
            assert_ne!(new, old);
            assert!(pack_exists(&backup, remote, new)?);
            backup.prune(admin.as_deref(), 0).await.0?;
            assert!(!pack_exists(&backup, remote, original)?);
            for generation in newest_pair(&backup)? {
                backup
                    .assert_kept(&backup.recover_at(0, Some(generation)).await?)
                    .await?;
            }
        }
    }
    Ok(())
}

#[tokio::test]
async fn live_prune_waits_for_both_images_after_run_backfill_is_corrupted() -> Result<()> {
    for remote in [false, true] {
        let backup = Backup::new(&[remote])?;
        let original = backup.history_with_mixed_pack().await?;
        let admin = remote.then(|| backup.admin()).transpose()?;
        backup
            .stopped(admin.as_deref(), 2, Point::AfterHeads)
            .await?;
        let survivor = counted_survivor(&backup, original)?;
        damage(&backup, remote, survivor, true)?;
        assert!(backup.prune(admin.as_deref(), 0).await.0.is_err());
        fs::write(backup.src.join("new-name"), KEPT)?;
        assert_eq!(backup.run().await?, 4);
        let backfilled = counted_survivor(&backup, original)?;
        assert_ne!(backfilled, survivor);
        damage(&backup, remote, backfilled, false)?;
        assert!(backup.prune(admin.as_deref(), 0).await.0.is_err());
        assert!(pack_exists(&backup, remote, original)?);
        backup.repair().await?;
        let repaired = counted_survivor(&backup, original)?;
        assert_ne!(repaired, backfilled);
        let before = backup.catalog()?.catalog_generation()?;
        backup.prune(admin.as_deref(), 0).await.0?;
        assert!(
            newest_pair(&backup)?
                .into_iter()
                .min()
                .context("older witness")?
                >= before
        );
        assert!(!pack_exists(&backup, remote, original)?);
        for generation in newest_pair(&backup)? {
            let cfg = backup.recover_at(0, Some(generation)).await?;
            backup
                .assert_version(&cfg, 4, &[("new-name", KEPT), ("kept", KEPT)])
                .await?;
        }
    }
    Ok(())
}

#[tokio::test]
async fn live_prune_keeps_disk_pack_when_s3_cannot_publish_the_mark() -> Result<()> {
    let backup = Backup::new(&[false, true])?;
    let original = backup.history_with_mixed_pack().await?;
    let admin = backup.admin()?;
    let heads = backup.remote_object(1, "heads/")?;
    let fail = Arc::new(AtomicBool::new(false));
    let flag = fail.clone();
    mock::shared().0.add_hook(move |req, _| {
        (flag.load(Relaxed) && req.method == "PUT" && req.key.starts_with(&heads))
            .then(|| Reply::error(403, "AccessDenied").into())
    });
    let (result, summary) = HOOK
        .scope(
            Box::new(move |point| {
                if point == Point::BeforeMark {
                    fail.store(true, Relaxed);
                }
                Ok(())
            }),
            backup.prune(Some(&admin), 2),
        )
        .await;
    assert_eq!(exit::status(&result.err().context("a refused mark")?), 1);
    // The disk goes on with its own old heads.
    assert_eq!(head_files(&backup, 0)?.len(), 2);
    let summary = summary.context("publication failure summary")?;
    assert_eq!(summary.versions, 1);
    let remote = backup.catalog()?.destinations()?.get(1).context("S3")?.id;
    let recorded = crate::engine::prune::testing::witnesses(&backup.catalog()?, remote)?.len();
    assert!(recorded > 0);
    assert_eq!(
        summary.destinations.get(1).context("S3 summary")?.witnesses,
        u64::try_from(recorded)?
    );

    assert!(backup.path(original)?.exists());
    let retirement: i64 = backup.db()?.query_row(
        "SELECT retired_gen FROM PackCopies JOIN Packs USING (pack_id)
         WHERE hash = ?1 AND state = 'retiring' LIMIT 1",
        [original.as_bytes().as_slice()],
        |r| r.get(0),
    )?;
    let pair = newest_pair(&backup)?;
    assert_eq!(pair.len(), 2);
    assert!(
        pair.iter()
            .all(|&generation| generation >= u64::try_from(retirement).unwrap_or(u64::MAX)),
        "{pair:?}"
    );
    // The disk holds a newer catalog than the bucket, which could not publish
    // the mark: the bucket's own is asked for by its generation.
    let at_bucket = crate::engine::prune::testing::witnesses(&backup.catalog()?, remote)?
        .iter()
        .map(|head| head.generation)
        .max();
    // A default recovery from the bucket takes that generation, and the
    // disk's newer one refuses it.
    let at = at_bucket.context("no generation at the bucket")?;
    let Err(refused) = backup.recover_at(1, None).await else {
        anyhow::bail!("a default recovery from the bucket was not refused");
    };
    let refused = format!("{refused:#}");
    assert!(
        refused.contains(&format!("newer than generation {at} at")),
        "{refused}"
    );
    let cfg = backup.recover_at(1, at_bucket).await?;
    keep_destination(&cfg.join("t.db"), backup.targets.first().context("disk")?)?;
    // Recovery binds the remote source. Reattach the disk at the same marker
    // before using its copy records alone.
    let disk = backup.targets.first().context("disk")?;
    Connection::open(cfg.join("t.db"))?.execute(
        "UPDATE Destinations SET kind = 'filesystem', target = ?1 WHERE dest_id = 1",
        [disk],
    )?;
    backup.assert_kept(&cfg).await
}

/// A bucket that takes no head from `from` on, or none at all: the disk still
/// removes its own old heads, no version expires, and no pack goes anywhere.
async fn assert_refused_bucket_leaves_the_disk_its_cleanup(
    backup: &Backup,
    original: PackHash,
    from: Option<Point>,
) -> Result<Summary> {
    let admin = backup.admin()?;
    let heads = backup.remote_object(1, "heads/")?;
    let fail = Arc::new(AtomicBool::new(from.is_none()));
    let refusals = Arc::new(AtomicUsize::new(0));
    let (flag, count) = (fail.clone(), refusals.clone());
    mock::shared().0.add_hook(move |req, _| {
        (flag.load(Relaxed) && req.method == "PUT" && req.key.starts_with(&heads)).then(|| {
            count.fetch_add(1, Relaxed);
            Reply::error(403, "AccessDenied").into()
        })
    });
    assert!(head_files(backup, 0)?.len() > 2);
    let (result, summary) = HOOK
        .scope(
            Box::new(move |point| {
                assert_ne!(point, Point::AfterMark);
                if Some(point) == from {
                    fail.store(true, Relaxed);
                }
                Ok(())
            }),
            backup.prune(Some(&admin), 2),
        )
        .await;
    assert_eq!(exit::status(&result.err().context("a refused bucket")?), 1);
    assert!(refusals.load(Relaxed) > 0);
    assert_eq!(head_files(backup, 0)?.len(), 2);
    assert!(backup.path(original)?.exists());
    let remote = backup.remote_pack(1, original)?;
    assert!(mock::shared().0.state().objects.contains_key(&remote));
    let summary = summary.context("summary")?;
    assert_eq!(summary.versions, 0);
    assert!(summary.retention_pending.is_some());
    backup.assert_kept(&backup.cfg).await?;
    Ok(summary)
}

#[tokio::test]
async fn a_refused_baseline_leaves_the_disk_its_cleanup() -> Result<()> {
    let backup = Backup::new(&[false, true])?;
    let original = backup.history_with_mixed_pack().await?;
    assert_refused_bucket_leaves_the_disk_its_cleanup(
        &backup,
        original,
        Some(Point::BeforeSelection),
    )
    .await?;
    Ok(())
}

#[tokio::test]
async fn a_refused_publication_of_copies_found_again_leaves_the_disk_its_cleanup() -> Result<()> {
    let backup = Backup::new(&[false, true])?;
    let original = backup.history_with_mixed_pack().await?;
    backup.db()?.execute(
        "INSERT INTO LostChunks (chunk_id, accepted_at, shown_version)
         SELECT chunk_id, 1,1 FROM PackEntries JOIN Encodings USING (enc_id)
         JOIN Packs USING (pack_id) WHERE hash = ?1 LIMIT 1",
        [original.as_bytes().as_slice()],
    )?;
    let summary =
        assert_refused_bucket_leaves_the_disk_its_cleanup(&backup, original, None).await?;
    // The copies that were found stay on record.
    assert!(!backup.catalog()?.any_prune_loss()?);
    assert!(
        summary
            .retention_pending
            .is_some_and(|why| why.contains("refused"))
    );
    Ok(())
}

#[cfg(target_os = "linux")]
mod measurement;

#[tokio::test]
async fn live_prune_leaves_invalid_heads_but_uncertain_heads_block_deletion() -> Result<()> {
    use crate::format1::head::HEAD_LEN;
    for remote in [false, true] {
        let backup = Backup::new(&[remote])?;
        let original = backup.history_with_mixed_pack().await?;
        let admin = remote.then(|| backup.admin()).transpose()?;
        backup
            .stopped(admin.as_deref(), 2, Point::AfterHeads)
            .await?;
        let above = newest_pair(&backup)?
            .into_iter()
            .max()
            .context("retained head")?
            + 50;
        let mut fake = [7; HEAD_LEN];
        if remote {
            let below = backup.remote_object(0, "heads/1")?;
            let upper = backup.remote_object(0, &format!("heads/{above}"))?;
            let short = backup.remote_object(0, &format!("heads/{}", above + 1))?;
            mock::shared()
                .0
                .state()
                .objects
                .insert(short.clone(), b"short".to_vec());
            mock::shared()
                .0
                .state()
                .objects
                .insert(below.clone(), b"foreign".to_vec());
            mock::shared()
                .0
                .state()
                .objects
                .insert(upper.clone(), fake.to_vec());
            let denied = Arc::new(AtomicUsize::new(1));
            let gate = denied.clone();
            let low = below.clone();
            let high = short;
            mock::shared().0.add_hook(move |req, _| {
                let name = match gate.load(Relaxed) {
                    1 => &high,
                    2 => &low,
                    _ => return None,
                };
                (req.method == "GET" && req.key == *name)
                    .then(|| Reply::error(403, "AccessDenied").into())
            });
            assert!(backup.prune(admin.as_deref(), 0).await.0.is_err());
            assert!(pack_exists(&backup, remote, original)?);
            denied.store(2, Relaxed);
            assert!(backup.prune(admin.as_deref(), 0).await.0.is_err());
            assert!(pack_exists(&backup, remote, original)?);
            denied.store(0, Relaxed);
            let (_, summary) = backup.prune(admin.as_deref(), 0).await;
            assert_eq!(
                summary
                    .context("summary")?
                    .destinations
                    .first()
                    .context("S3")?
                    .foreign_heads,
                3
            );
            assert!(mock::shared().0.state().objects.contains_key(&below));
            assert!(mock::shared().0.state().objects.contains_key(&upper));
        } else {
            let heads = namespace_dir(backup.disk()?)?
                .join(testing::name(&backup.catalog()?, 1)?.directory.to_string());
            let below = heads.join(format!("{:020}", 1));
            let upper = heads.join(format!("{above:020}"));
            fs::write(&below, b"foreign")?;
            fs::create_dir(&upper)?;
            assert!(backup.prune(None, 0).await.0.is_err());
            assert!(backup.path(original)?.exists());
            fs::remove_dir(&upper)?;
            fake.fill(9);
            fs::write(&upper, fake)?;
            fs::write(heads.join(format!("{:020}", above + 1)), b"short")?;
            let (_, summary) = backup.prune(None, 0).await;
            assert_eq!(
                summary
                    .context("summary")?
                    .destinations
                    .first()
                    .context("disk")?
                    .foreign_heads,
                3
            );
            assert_eq!(fs::read(below)?, b"foreign");
            assert_eq!(fs::read(upper)?, fake);
        }
        assert!(!pack_exists(&backup, remote, original)?);
    }
    Ok(())
}

#[tokio::test]
async fn live_prune_reseals_a_retiring_only_chunk_with_a_destination_offline() -> Result<()> {
    assert_revived_chunk(true).await
}

pub(super) async fn assert_revived_chunk(offline: bool) -> Result<()> {
    let backup = Backup::new(&[false, true])?;
    let original = backup.history_with_mixed_pack().await?;
    let admin = backup.admin()?;
    backup.stopped(Some(&admin), 2, Point::AfterHeads).await?;
    let catalog = backup.catalog()?;
    let disk = dest(&catalog)?.id;
    let parked = backup.root.path().join("offline");
    if offline {
        fs::rename(backup.disk()?, &parked)?;
    }
    fs::write(backup.src.join("revived"), DEAD)?;
    assert_eq!(backup.run().await?, 4);
    assert_eq!(
        catalog.without_latest_catalog(&[disk])?,
        if offline { vec![disk] } else { vec![] }
    );
    if offline {
        fs::rename(parked, backup.disk()?)?;
    }
    assert!(backup.path(original)?.is_file());
    let remote_reads = survivor_gets(&backup, 1, counted_survivor_at(&backup, original, 1, DEAD)?)?;
    let (disk_reads, watch_disk) = disk_survivor_reads(&backup)?;
    let (result, summary) = HOOK.scope(watch_disk, backup.prune(Some(&admin), 0)).await;
    if offline {
        assert!(
            backup.path(original)?.is_file(),
            "prune lost the revived chunk's disk fallback"
        );
        assert!(result.is_err());
        let summary = summary.context("summary")?;
        assert!(
            summary
                .destinations
                .first()
                .context("disk")?
                .reasons
                .iter()
                .any(
                    |reason| reason.contains("lack a counted pack at its exact size")
                        && reason.contains("Version 4:")
                        && reason.contains("revived")
                ),
            "{:?} {summary:?}",
            result.err()
        );
    } else {
        result?;
        assert!(!backup.path(original)?.exists());
        assert!(
            disk_reads.load(Relaxed) > 0,
            "prune did not read the disk survivor"
        );
    }
    // With the disk away nothing is deleted, so there is nothing to prove.
    assert!(
        offline || remote_reads.load(Relaxed) > 0,
        "prune did not read the revived chunk’s S3 survivor"
    );
    for destination in catalog.destinations()? {
        let cfg = tempfile::tempdir_in(backup.root.path())?;
        let db = cfg.path().join("t.db");
        testing::snapshot(&catalog, &db)?;
        keep_destination(&db, &destination.target)?;
        backup
            .assert_version(cfg.path(), 4, &[("revived", DEAD)])
            .await?;
    }
    Ok(())
}

async fn recovered_without_debt() -> Result<(Backup, PackHash, PathBuf, PathBuf)> {
    let backup = Backup::new(&[true])?;
    let original = backup.history_with_mixed_pack().await?;
    let admin = backup.admin()?;
    backup.stopped(Some(&admin), 2, Point::AfterHeads).await?;
    let cfg = backup.recover_at(0, None).await?;
    let prefix = backup.remote_object(0, "packs/")?;
    let creates = Arc::new(AtomicUsize::new(0));
    let writes = creates.clone();
    mock::shared().0.add_hook(move |req, _| {
        if req.method == "PUT" && req.key.starts_with(&prefix) {
            writes.fetch_add(1, Relaxed);
        }
        None
    });
    for _ in 0..2 {
        let checked = Box::pin(verify::verify(
            &cfg,
            "t",
            Some(CatalogLock::try_acquire(&cfg, "t")?),
        ))
        .await?;
        assert_eq!((checked.missing, checked.from_unrecorded), (0, 0));
        assert!(pack_exists(&backup, true, original)?);
    }
    assert_eq!(creates.load(Relaxed), 0);
    backup.assert_kept(&cfg).await?;
    Ok((backup, original, cfg, admin))
}

#[tokio::test]
async fn live_prune_recovery_from_retiring_image_repairs_twice_without_creating_packs() -> Result<()>
{
    recovered_without_debt().await?;
    Ok(())
}

#[tokio::test]
async fn live_prune_reclaims_a_recovered_orphan_only_under_a_new_policy() -> Result<()> {
    let (mut backup, original, cfg, admin) = recovered_without_debt().await?;
    backup.cfg = cfg;
    backup.prune(Some(&admin), 0).await.0?;
    assert!(pack_exists(&backup, true, original)?);
    backup.prune(Some(&admin), 2).await.0?;
    assert!(!pack_exists(&backup, true, original)?);
    Ok(())
}

async fn cancelled_gap(backup: &Backup, index: usize) -> Result<u64> {
    use crate::engine::format1::with_stop;
    let catalog = backup.catalog()?;
    let id = catalog
        .destinations()?
        .get(index)
        .context("destination")?
        .id;
    let newer = crate::engine::prune::testing::witnesses(&catalog, id)?
        .first()
        .context("newer head")?
        .generation;
    catalog.advance_prune_barrier(id, newer)?;
    let pass = Pass::new(backup).await?;
    let reported = with_stop("head", pass.publisher().publish(false)).await?;
    assert!(reported.troubles.iter().any(|(dest, _)| *dest == id));
    let generation = testing::pending_generation(&catalog, id)?;
    let writer = catalog.format1_writer(&pass.recorder.lock)?;
    writer.cancel_head(
        id,
        crate::format1::tree::Generation::new(generation)?,
        false,
    )?;
    let sent = pass.publisher().publish(false).await?;
    assert!(sent.troubles.is_empty(), "{sent:?}");
    Ok(generation)
}

#[tokio::test]
async fn live_prune_acknowledges_and_cleans_a_cancelled_head_in_the_gap() -> Result<()> {
    let backup = Backup::new(&[false])?;
    backup.history_with_mixed_pack().await?;
    backup.stopped(None, 2, Point::AfterHeads).await?;
    let catalog = backup.catalog()?;
    let generation = cancelled_gap(&backup, 0).await?;
    let head =
        namespace_dir(backup.disk()?)?.join(testing::name(&catalog, generation)?.to_string());
    assert!(head.is_file());
    let pair = newest_pair(&backup)?;
    assert!(
        pair.first().context("newer")? > &generation && pair.last().context("older")? < &generation
    );
    backup.prune(None, 0).await.0?;
    assert!(!head.exists());
    assert_eq!(catalog.latest_version()?, Some(3));
    Ok(())
}

#[tokio::test]
async fn a_late_head_above_the_floor_counts_only_when_it_was_sent() -> Result<()> {
    use crate::engine::format1::with_stop;
    for sent in [true, false] {
        // A disk has its answer before the writer goes on: only a bucket can
        // show a head late.
        let backup = Backup::new(&[true])?;
        let admin = backup.admin()?;
        backup.history_with_mixed_pack().await?;
        let prefix = backup.remote_object(0, "heads/")?;
        let heads = || {
            let state = mock::shared().0.state();
            let heads = state.objects.keys().filter(|key| key.starts_with(&prefix));
            heads.cloned().collect::<Vec<_>>()
        };
        let generation = {
            let catalog = backup.catalog()?;
            let id = dest(&catalog)?.id;
            let newest = newest_pair(&backup)?.into_iter().max().context("floor")?;
            catalog.advance_prune_barrier(id, newest)?;
            let pass = Pass::new(&backup).await?;
            with_stop("head", pass.publisher().publish(false)).await?;
            let generation = testing::pending_generation(&catalog, id)?;
            catalog.format1_writer(&pass.recorder.lock)?.cancel_head(
                id,
                crate::format1::tree::Generation::new(generation)?,
                false,
            )?;
            generation
        };
        if !sent {
            // Not on record as sent: whoever wrote it, it is not taken over.
            backup.db()?.execute(
                "UPDATE Format1PublicationHeads
                 SET sent = 0, manifest_hash = NULL, manifest_len = NULL WHERE gen = ?1",
                [i64::try_from(generation)?],
            )?;
        }
        let before = heads();
        assert!(before.len() > 3, "{before:?}");
        let (result, summary) = backup.prune(Some(&admin), 0).await;
        if sent {
            result.with_context(|| format!("{summary:#?}"))?;
            assert_eq!(heads().len(), 2);
            assert!(newest_pair(&backup)?.iter().all(|&at| at >= generation));
        } else {
            let error = format!("{:#}", result.err().context("took over an unsent head")?);
            assert!(
                error.contains("does not match the recorded floor"),
                "{error}"
            );
            assert_eq!(heads(), before);
        }
    }
    Ok(())
}

/// The names of the heads at the disk `index`, in order.
fn head_files(backup: &Backup, index: usize) -> Result<Vec<String>> {
    let heads = namespace_dir(Path::new(backup.targets.get(index).context("disk")?))?.join("heads");
    let mut names = Vec::new();
    for directory in fs::read_dir(heads)? {
        let directory = directory?;
        for head in fs::read_dir(directory.path())? {
            names.push(format!(
                "heads/{}/{}",
                directory.file_name().to_str().context("term")?,
                head?.file_name().to_str().context("head")?
            ));
        }
    }
    names.sort();
    Ok(names)
}

#[tokio::test]
async fn a_head_past_the_end_of_its_term_stops_deletion_only_at_its_disk() -> Result<()> {
    let mut backup = Backup::new(&[false, false])?;
    let original = backup.history_with_mixed_pack().await?;
    let [ahead, behind] = backup.targets.as_slice() else {
        anyhow::bail!("expected two disks");
    };
    let (ahead, behind) = (PathBuf::from(ahead), PathBuf::from(behind));
    let away = backup.root.path().join("away");
    // Another version reaches only the first disk.
    fs::rename(&behind, &away)?;
    fs::write(backup.src.join("changed"), b"four")?;
    let _ = backup.run().await;
    fs::rename(&away, &behind)?;
    let last = head_files(&backup, 0)?.pop().context("newest head")?;
    assert!(!head_files(&backup, 1)?.contains(&last));
    // The backup is recovered from the second one alone.
    fs::rename(&ahead, &away)?;
    backup.cfg = backup.recover_at(1, None).await?;
    fs::rename(&away, &ahead)?;
    let kind: String = backup.db()?.query_row(
        "SELECT kind FROM Destinations WHERE target = ?1",
        [&backup.targets.first().context("first disk")?],
        |row| row.get(0),
    )?;
    assert_eq!(kind, "filesystem");
    for change in [b"five", b"last"] {
        fs::write(backup.src.join("changed"), change)?;
        let _ = backup.run().await;
    }
    let kept = head_files(&backup, 0)?;
    assert!(head_files(&backup, 1)?.len() > 2);

    let (result, summary) = backup.prune(None, 2).await;
    let error = result.err().context("prune passed the head")?;
    assert_eq!(exit::status(&error), 1);
    let error = format!("{error:#}");
    assert!(
        error.contains(&last) && error.contains("ended before generation"),
        "{error}"
    );
    assert_eq!(head_files(&backup, 0)?, kept);
    assert_eq!(head_files(&backup, 1)?.len(), 2);
    // Nothing proves what the first disk holds: no pack goes anywhere.
    for disk in [&ahead, &behind] {
        assert!(crate::engine::testing::pack_path(disk, original)?.is_file());
    }
    let summary = summary.context("summary")?;
    assert_eq!(summary.versions, 0);
    assert!(
        summary
            .destinations
            .iter()
            .any(|at| at.reasons.iter().any(|why| why.contains(&last))),
        "{summary:?}"
    );
    Ok(())
}

fn edit_disk(backup: &Backup, remove: bool) -> Result<()> {
    use crate::engine::edit::{EditBackupRequest, edit};
    let disk = backup.targets.first().context("lost disk")?.clone();
    edit(EditBackupRequest {
        retention: Vec::new(),
        name: "t".into(),
        config_dir: backup.cfg.clone(),
        add_directories: vec![],
        add_files: vec![],
        add_destinations: if remove { vec![] } else { vec![disk.clone()] },
        remove_directories: vec![],
        remove_files: vec![],
        remove_destinations: if remove { vec![disk] } else { vec![] },
        remove_destination_ids: vec![],
        size_limits: Vec::new(),
        version_edits: Vec::new(),
        ask_phrase: None,
    })?;
    Ok(())
}

#[tokio::test]
async fn live_prune_lost_disk_edit_archives_intents_without_replaying_them() -> Result<()> {
    let backup = Backup::new(&[false, true])?;
    let original = backup.history_with_mixed_pack().await?;
    let admin = backup.admin()?;
    backup
        .stopped(Some(&admin), 2, Point::BeforePackRequest)
        .await?;
    let ident = dest(&backup.catalog()?)?.ident.context("marker")?;
    let archive = archive_requests(&backup, 1)?;
    let lost = backup.root.path().join("lost");
    fs::rename(backup.disk()?, &lost)?;
    edit_disk(&backup, true)?;
    let conn = backup.db()?;
    let journal = conn.query_row(
        "SELECT intent_id, active FROM DeleteIntents WHERE ident = ?1 AND kind = 'pack' LIMIT 1",
        [ident.as_slice()],
        |r| Ok((r.get::<_, i64>(0)?, r.get::<_, bool>(1)?)),
    )?;
    assert!(!journal.1);
    assert_eq!(archive.load(Relaxed), 0);
    fs::rename(&lost, backup.disk()?)?;
    edit_disk(&backup, false)?;
    assert!(backup.path(original)?.exists());
    assert_eq!(archive.load(Relaxed), 0);
    // Nothing is counted at the disk that returned until a repair stores it
    // there again, and a prune deletes nothing before that.
    let (result, summary) = backup.prune(Some(&admin), 0).await;
    assert!(result.is_err());
    assert!(
        summary
            .context("summary")?
            .destinations
            .first()
            .context("disk")?
            .reasons
            .iter()
            .any(|reason| reason.contains("lack a counted pack at its exact size"))
    );
    assert!(backup.path(original)?.is_file());
    Box::pin(crate::engine::verify::verify(
        &backup.cfg,
        "t",
        Some(CatalogLock::try_acquire(&backup.cfg, "t")?),
    ))
    .await?;
    for _ in 0..2 {
        let (result, summary) = backup.prune(Some(&admin), 0).await;
        result.with_context(|| format!("{summary:?}"))?;
        assert!(backup.path(original)?.is_file());
        let active: bool = conn.query_row(
            "SELECT active FROM DeleteIntents WHERE intent_id = ?1",
            [journal.0],
            |r| r.get(0),
        )?;
        assert!(!active);
    }
    Ok(())
}

#[tokio::test]
async fn live_prune_allows_lock_free_restore_and_verify_to_finish_across_deletion() -> Result<()> {
    use crate::storage::s3::mock::Answer;
    let backup = Backup::new(&[true])?;
    let original = backup.history_with_mixed_pack().await?;
    let admin = backup.admin()?;
    let name = backup.remote_pack(0, original)?;
    let mut releases = Vec::new();
    let mut holds = Vec::new();
    for _ in 0..2 {
        let (release, hold) = tokio::sync::oneshot::channel();
        releases.push(release);
        holds.push(hold);
    }
    let ready = Arc::new(tokio::sync::Notify::new());
    let arrived = ready.clone();
    mock::shared().0.add_hook(move |req, _| {
        if req.method == "GET"
            && req.key == name
            && let Some(reply) = holds.pop()
        {
            if holds.is_empty() {
                arrived.notify_one();
            }
            return Some(Answer::Await(reply));
        }
        None
    });
    let backup = Arc::new(backup);
    let reader = backup.clone();
    let restoring = tokio::spawn(async move {
        reader
            .assert_version(&reader.cfg, 3, &[("kept", KEPT), ("changed", b"three")])
            .await
    });
    let reader = backup.clone();
    let checking = tokio::spawn(async move {
        Box::pin(verify::verify_to(
            &reader.cfg,
            "t",
            None,
            verify::Depth::Bytes,
            None,
        ))
        .await
    });
    tokio::time::timeout(std::time::Duration::from_secs(5), ready.notified()).await?;
    let (result, summary) = backup.prune(Some(&admin), 2).await;
    result?;
    assert!(
        summary
            .context("prune summary")?
            .destinations
            .first()
            .context("S3")?
            .heads
            > 0
    );
    assert!(!pack_exists(&backup, true, original)?);
    for release in releases {
        release
            .send(Reply::error(404, "NoSuchKey"))
            .map_err(|_| anyhow::anyhow!("reader stopped before deletion"))?;
    }
    tokio::time::timeout(std::time::Duration::from_secs(5), restoring).await???;
    let checked = tokio::time::timeout(std::time::Duration::from_secs(5), checking).await???;
    assert_eq!((checked.missing, checked.damaged), (0, 0));
    assert!(
        checked.lost_catalogs.is_empty(),
        "{:?}",
        checked.lost_catalogs
    );
    Ok(())
}

#[tokio::test]
async fn live_prune_frees_chunks_unpinned_by_the_last_deleted_copy() -> Result<()> {
    let backup = Backup::new(&[false, true])?;
    let original = backup.history_with_mixed_pack().await?;
    let admin = backup.admin()?;
    backup.prune(Some(&admin), 2).await.0?;
    let conn = backup.db()?;
    let present = |data| -> Result<bool> {
        let chunk = crate::engine::seal::SealKeys::new(backup.keys()?.backup_keys())?.chunk(data);
        Ok(conn.query_row(
            "SELECT EXISTS (SELECT 1 FROM Chunks WHERE hash = ?1)",
            [chunk.as_bytes().as_slice()],
            |r| r.get(0),
        )?)
    };
    assert!(!present(DEAD)?);
    assert!(present(KEPT)?);
    reclaimed(&backup.catalog()?, original)?;
    backup.each_alone().await
}

#[tokio::test]
async fn prune_barrier_rejects_corrupt_seal_and_copy_generations_by_name() -> Result<()> {
    let backup = Backup::new(&[false])?;
    let pack = backup.history_with_mixed_pack().await?;
    let catalog = backup.catalog()?;
    let id = dest(&catalog)?.id;
    let high = catalog.catalog_generation()? + 2;
    let conn = backup.db()?;
    conn.execute(
        "UPDATE HeldVersions SET seal_gen = ?1 WHERE version_id = 3",
        [i64::try_from(high)?],
    )?;
    let error = catalog
        .advance_prune_barrier(id, high)
        .err()
        .context("corrupt seal accepted")?;
    assert!(error.to_string().contains("seal for version 3"));
    assert_eq!(barrier(&catalog)?, 0);
    conn.execute(
        "UPDATE HeldVersions SET seal_gen = ?1 WHERE version_id = 3",
        [i64::try_from(high - 1)?],
    )?;
    conn.execute(
        "UPDATE PackCopies SET recorded_gen = ?1 WHERE pack_id = (SELECT pack_id FROM Packs WHERE hash = ?2)",
        params![i64::try_from(high)?, pack.as_bytes().as_slice()],
    )?;
    let error = catalog
        .advance_prune_barrier(id, high)
        .err()
        .context("corrupt copy accepted")?;
    assert!(error.to_string().contains(&format!("copy of pack {pack}")));
    assert_eq!(barrier(&catalog)?, 0);
    Ok(())
}

#[tokio::test]
async fn live_prune_explains_why_a_published_catalog_without_versions_cannot_add_a_witness()
-> Result<()> {
    let backup = Backup::new(&[false])?;
    let original = backup.history_with_mixed_pack().await?;
    backup.stopped(None, 2, Point::BarrierAcknowledged).await?;
    backup.db()?.execute_batch(
        "DELETE FROM Format1PublicationHeads WHERE gen < (SELECT max(gen) FROM Format1PublicationHeads);
         UPDATE Versions SET completed_at = NULL;",
    )?;
    let (result, summary) = backup.prune(None, 0).await;
    assert!(result.is_err());
    let disk = summary.context("summary")?;
    assert!(disk.destinations.first().context("disk summary")?.reasons.iter()
        .any(|reason| reason.contains("no completed version cannot publish a retained witness")));
    assert!(backup.path(original)?.is_file());
    Ok(())
}

#[tokio::test]
async fn sweep_uses_selection_time() -> Result<()> {
    use crate::storage::spool::Spooled;
    let backup = Backup::new(&[false])?;
    backup.history().await?;
    let db = backup.catalog()?;
    let disk = dest(&db)?;
    let store = Store::open(
        disk.kind,
        &disk.target,
        &Namespace::format1(&db.backup_id()?),
    )?
    .context("store")?;
    let loose = Spooled::of(b"loose piece".to_vec());
    let key = ObjectKey::CatalogPiece(loose.digest());
    store.create_spooled(&key, &loose).await?;
    let future = std::time::SystemTime::now() + std::time::Duration::from_hours(48);
    crate::engine::prune::live::CLOCK
        .scope(Arc::new(move || future), backup.prune(None, 0))
        .await
        .0?;
    assert!(
        store.head(&key).await?.is_none(),
        "piece older than one day at selection survived"
    );
    Ok(())
}

#[tokio::test]
async fn live_prune_clears_sweep_counts_when_a_later_pass_skips_the_disk() -> Result<()> {
    use crate::storage::spool::Spooled;
    let backup = Backup::new(&[false, false])?;
    backup.history_with_mixed_pack().await?;
    backup.stopped(None, 2, Point::AfterHeads).await?;
    cancelled_gap(&backup, 1).await?;
    let catalog = backup.catalog()?;
    let disk = dest(&catalog)?;
    let namespace = Namespace::format1(&catalog.backup_id()?);
    let store = Store::open(disk.kind, &disk.target, &namespace)?.context("disk")?;
    let loose = Spooled::of(b"young, unpinned piece".to_vec());
    store
        .create_spooled(&ObjectKey::CatalogPiece(loose.digest()), &loose)
        .await?;
    let marker = namespace_dir(backup.disk()?)?.join("destination");
    let passes = Arc::new(AtomicUsize::new(0));
    let seen = passes.clone();
    let (result, summary) = HOOK
        .scope(
            Box::new(move |point| {
                if point == Point::AfterHeads && seen.fetch_add(1, Relaxed) == 0 {
                    // The other disk's head in the gap needs another pass. The first
                    // sweep of this one succeeded, and the next pass must refuse its
                    // new marker.
                    fs::write(&marker, b"foreign marker")?;
                }
                Ok(())
            }),
            backup.prune(None, 0),
        )
        .await;
    assert!(result.is_err());
    assert_eq!(passes.load(Relaxed), 2);
    let summary = summary.context("prune summary")?;
    let disk = summary.destinations.first().context("disk summary")?;
    assert_eq!(
        (disk.witnesses, disk.pinned, disk.young),
        (2, 0, 0),
        "{disk:?}"
    );
    Ok(())
}

#[tokio::test]
async fn live_prune_rechecks_closure_presence_after_reading_pack_survivors() -> Result<()> {
    let backup = Backup::new(&[true])?;
    let original = backup.history_with_mixed_pack().await?;
    let admin = backup.admin()?;
    backup.stopped(Some(&admin), 2, Point::AfterHeads).await?;
    let catalog = backup.catalog()?;
    let id = dest(&catalog)?.id;
    let witness = *crate::engine::prune::testing::witnesses(&catalog, id)?
        .last()
        .context("older witness")?;
    let hash = hex::encode(witness.manifest.hash);
    let shard = hash.get(..2).context("manifest shard")?;
    let manifest = backup.remote_object(0, &format!("catalog-manifests/{shard}/{hash}"))?;
    let survivor = backup.remote_pack(0, counted_survivor(&backup, original)?)?;
    let saw_survivor = Arc::new(AtomicBool::new(false));
    let read = saw_survivor.clone();
    mock::shared().0.add_hook(move |req, state| {
        if req.method == "GET" && req.key == survivor {
            read.store(state.objects.remove(&manifest).is_some(), Relaxed);
        }
        None
    });
    let (result, summary) = backup.prune(Some(&admin), 0).await;
    assert!(result.is_err());
    assert!(saw_survivor.load(Relaxed));
    let summary = summary.context("prune summary")?;
    assert!(
        summary
            .destinations
            .first()
            .context("S3")?
            .reasons
            .iter()
            .any(|reason| reason.contains("retained closure object is lost"))
    );
    assert!(pack_exists(&backup, true, original)?);
    assert!(crate::engine::prune::testing::fresh(&catalog, id)?);
    Ok(())
}

#[tokio::test]
async fn live_prune_refuses_authenticated_misbound_heads() -> Result<()> {
    for remote in [false, true] {
        let backup = Backup::new(&[remote, false])?;
        let original = backup.history_with_mixed_pack().await?;
        let admin = remote.then(|| backup.admin()).transpose()?;
        let catalog = backup.catalog()?;
        let destinations = catalog.destinations()?;
        let first = destinations.first().context("first destination")?;
        let second = destinations.get(1).context("second destination")?;
        let own = testing::witnesses(&catalog, first.id)?
            .pop()
            .context("own witness")?;
        let high = crate::format1::tree::Generation::new(own.generation + 50)?;
        let local = Store::open(
            first.kind,
            &first.target,
            &Namespace::format1(&catalog.backup_id()?),
        )?
        .context("store")?;
        let peer = Store::open(
            second.kind,
            &second.target,
            &Namespace::format1(&catalog.backup_id()?),
        )?
        .context("peer")?;
        let key = ObjectKey::Format1Head(own.name.into());
        let len = crate::format1::head::HEAD_LEN as u64;
        for bytes in [
            local.get_whole(&key, len).await?,
            peer.get_whole(&key, len).await?,
        ] {
            place_head(&backup, remote, high.get(), &bytes)?;
            let (result, _) = backup.prune(admin.as_deref(), 2).await;
            let error = result.err().context("prune admitted a misbound head")?;
            assert!(
                format!("{error:#}").contains("does not authenticate"),
                "{error:#}"
            );
            assert!(pack_exists(&backup, remote, original)?);
        }
    }
    Ok(())
}

fn place_head(backup: &Backup, remote: bool, generation: u64, bytes: &[u8]) -> Result<()> {
    if remote {
        let name = backup.remote_object(0, &format!("heads/{generation}"))?;
        mock::shared()
            .0
            .state()
            .objects
            .insert(name, bytes.to_vec());
    } else {
        fs::write(
            namespace_dir(backup.disk()?)?
                .join(testing::name(&backup.catalog()?, generation)?.to_string()),
            bytes,
        )?;
    }
    Ok(())
}

#[tokio::test]
async fn live_prune_refuses_a_head_name_that_changes_after_highest() -> Result<()> {
    let backup = Backup::new(&[false])?;
    let original = backup.history_with_mixed_pack().await?;
    let high = newest_pair(&backup)?.into_iter().max().context("tip")? + 2;
    place_head(&backup, false, high, b"foreign")?;
    let changed = namespace_dir(backup.disk()?)?
        .join(testing::name(&backup.catalog()?, high - 1)?.to_string());
    let (result, _) = HOOK
        .scope(
            // The listing after the search for the highest head.
            Box::new(move |at| {
                if at == Point::BeforeHeadNames && !changed.exists() {
                    fs::create_dir(&changed)?;
                }
                Ok(())
            }),
            backup.prune(None, 2),
        )
        .await;
    let error = result.err().context("prune admitted the changed listing")?;
    assert!(
        format!("{error:#}").contains("Cannot judge heads/"),
        "{error:#}"
    );
    assert!(backup.path(original)?.exists());
    Ok(())
}

#[tokio::test]
async fn live_prune_refuses_a_head_that_appears_above_the_highest() -> Result<()> {
    let backup = Backup::new(&[false])?;
    let original = backup.history_with_mixed_pack().await?;
    // The newest head of the line comes back between the two listings.
    let tip = newest_pair(&backup)?.into_iter().max().context("tip")?;
    let head =
        namespace_dir(backup.disk()?)?.join(testing::name(&backup.catalog()?, tip)?.to_string());
    let away = backup.root.path().join("away");
    fs::rename(&head, &away)?;
    let (result, _) = HOOK
        .scope(
            Box::new(move |at| {
                if at == Point::BeforeHeadNames && away.exists() {
                    fs::rename(&away, &head)?;
                }
                Ok(())
            }),
            backup.prune(None, 2),
        )
        .await;
    let error = result.err().context("prune passed a head it never read")?;
    assert!(
        format!("{error:#}").contains("Head changed after selecting the highest head"),
        "{error:#}"
    );
    assert!(backup.path(original)?.exists());
    Ok(())
}

#[tokio::test]
async fn live_prune_bounds_the_number_of_invalid_heads_it_can_pass() -> Result<()> {
    let backup = Backup::new(&[false])?;
    let original = backup.history_with_mixed_pack().await?;
    let tip = newest_pair(&backup)?.into_iter().max().context("tip")?;
    for generation in tip + 50..tip + 1074 {
        place_head(&backup, false, generation, b"foreign")?;
    }
    let (result, _) = backup.prune(None, 2).await;
    let error = result
        .err()
        .context("prune passed too many invalid heads")?;
    assert!(
        format!("{error:#}").contains("Too many refused head candidates"),
        "{error:#}"
    );
    assert!(backup.path(original)?.exists());
    drop(error);
    fs::remove_file(
        namespace_dir(backup.disk()?)?
            .join(testing::name(&backup.catalog()?, tip + 1073)?.to_string()),
    )?;
    let (result, summary) = backup.prune(None, 2).await;
    assert_eq!(
        summary
            .with_context(|| format!("prune did not admit 1023 foreign heads: {result:?}"))?
            .versions,
        1
    );
    assert!(!backup.path(original)?.exists());
    Ok(())
}

#[tokio::test]
async fn live_prune_uses_the_mark_it_planned_when_nothing_was_committed() -> Result<()> {
    let backup = Backup::new(&[false])?;
    let original = backup.history_with_mixed_pack().await?;
    // The first prune expires a version and leaves the mixed pack, so the
    // next one expires nothing and finds its work only by planning a mark.
    live(&backup, 2, RepackLimits::default()).await?;
    assert!(backup.path(original)?.is_file());
    let planned = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let seen = planned.clone();
    let (result, summary) = HOOK
        .scope(
            Box::new(move |at| match at {
                Point::AfterPlan => {
                    seen.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    Ok(())
                }
                Point::MarkRebuilt => anyhow::bail!("the planned mark was built again"),
                _ => Ok(()),
            }),
            backup.prune(None, 2),
        )
        .await;
    let summary = summary.context("summary")?;
    assert!(
        summary.retention_pending.is_none(),
        "{:?} {:?}",
        summary.retention_pending,
        result.err()
    );
    assert_eq!(planned.load(std::sync::atomic::Ordering::Relaxed), 1);
    assert!(!backup.path(original)?.exists());
    Ok(())
}

#[tokio::test]
async fn live_prune_rebuilds_a_prepared_mark_after_a_catalog_commit() -> Result<()> {
    for after_plan in [false, true] {
        let backup = Backup::new(&[false])?;
        let original = backup.history_with_mixed_pack().await?;
        live(&backup, 2, RepackLimits::default()).await?;
        assert!(backup.path(original)?.is_file());
        let db = backup.catalog()?.db_path().to_path_buf();
        let commit = move || -> Result<()> {
            Connection::open(&db)?.execute(
                "INSERT INTO Versions (version_id, scanned_at, completed_at, system, created_gen, needs_gen)
                 SELECT 4, scanned_at, completed_at, system, created_gen, needs_gen FROM Versions WHERE version_id = 3",
                [],
            )?;
            Ok(())
        };
        let (result, summary) = if after_plan {
            HOOK.scope(
                Box::new(move |at| {
                    if at == Point::AfterPlan {
                        commit()?;
                    }
                    Ok(())
                }),
                backup.prune(None, 2),
            )
            .await
        } else {
            commit()?;
            backup.prune(None, 2).await
        };
        result.with_context(|| format!("after the plan: {after_plan}; {summary:?}"))?;
        assert_eq!(summary.context("retention summary")?.versions, 1);
        assert!(!backup.path(original)?.exists());
        assert!(select(&backup.cfg, "t", None, Some(2)).is_err());
        backup
            .assert_version(&backup.cfg, 4, &[("kept", KEPT), ("changed", b"three")])
            .await?;
    }
    Ok(())
}

#[tokio::test]
async fn live_prune_checks_retained_presence_at_a_peer_without_pack_work() -> Result<()> {
    let backup = Backup::new(&[false, true])?;
    let original = backup.history_with_mixed_pack().await?;
    backup.seed(&[KEPT]).await?;
    let admin = backup.admin()?;
    let catalog = backup.catalog()?;
    let remote = catalog.destinations()?.get(1).context("S3")?.clone();
    let remote_pack = backup.remote_pack(1, original)?;
    mock::shared()
        .0
        .state()
        .objects
        .remove(&remote_pack)
        .context("original S3 copy")?;
    catalog.record_pack_lost(original, remote.id)?;
    backup.stopped(Some(&admin), 2, Point::AfterHeads).await?;
    let ident = remote.ident.context("marker")?;
    catalog.clear_pack_barrier(remote.id, ident)?;
    assert!(!catalog.pack_cleanup_pending(remote.id, ident)?);
    let retiring: i64 = backup.db()?.query_row(
        "SELECT count(*) FROM PackCopies WHERE dest_id = ?1 AND state = 'retiring'",
        [remote.id],
        |r| r.get(0),
    )?;
    assert_eq!(retiring, 0);
    let witness = *crate::engine::prune::testing::witnesses(&catalog, remote.id)?
        .last()
        .context("older witness")?;
    let hash = hex::encode(witness.manifest.hash);
    let shard = hash.get(..2).context("shard")?;
    let manifest = backup.remote_object(1, &format!("catalog-manifests/{shard}/{hash}"))?;
    let disk = dest(&catalog)?.id;
    let (result, summary) = HOOK
        .scope(
            Box::new(move |at| {
                if at == Point::SurvivorRead(disk) {
                    mock::shared()
                        .0
                        .state()
                        .objects
                        .remove(&manifest)
                        .context("retained S3 manifest")?;
                }
                Ok(())
            }),
            backup.prune(Some(&admin), 0),
        )
        .await;
    assert!(
        backup.path(original)?.is_file(),
        "disk pack was deleted after its peer lost a closure"
    );
    assert!(result.is_err());
    assert!(
        summary
            .context("summary")?
            .destinations
            .get(1)
            .context("S3 summary")?
            .reasons
            .iter()
            .any(|reason| reason.contains("retained closure object is lost"))
    );
    assert!(crate::engine::prune::testing::fresh(&catalog, remote.id)?);
    Ok(())
}

#[tokio::test]
async fn prune_head_report_keeps_the_blocked_reason_if_retained_evidence_fails() -> Result<()> {
    let backup = Backup::new(&[false])?;
    backup.history_with_mixed_pack().await?;
    let pass = Pass::new(&backup).await?;
    let outlets = pass.outlets()?;
    let id = pass.first()?.id;
    backup
        .db()?
        .execute_batch("DROP TABLE Format1PublicationHeads")?;
    assert!(crate::engine::prune::testing::witnesses(&pass.catalog, id).is_err());
    let reports = crate::engine::prune::heads::remove_old_heads(
        &pass.publisher(),
        &outlets,
        &[(id, "publication stopped".into())],
    )
    .await;
    assert_eq!(
        reports.first().context("head report")?.reason.as_deref(),
        Some("publication stopped")
    );
    Ok(())
}

mod listed;
mod orphans;
mod refused;
mod stops;

#[tokio::test]
async fn live_prune_rechecks_all_kept_content_before_resuming_pack_deletes() -> Result<()> {
    let backup = Backup::new(&[false])?;
    let original = backup.history_with_mixed_pack().await?;
    let stopped = backup.stopped(None, 2, Point::AfterMark).await?;
    assert_eq!(stopped.versions, 1);
    // This pack holds only version 3's changed file. No chunk in the old
    // mixed pack depends on it, so the existing per-delete check won't see it.
    let changed = counted_survivor_at(&backup, original, 0, b"three")?;
    let path = backup.path(changed)?;
    let healthy = fs::read(&path)?;
    damage(&backup, false, changed, false)?;
    let db = backup.cfg.join("t.db");
    let before = (fs::read(&db)?, tree(backup.disk()?)?);
    let error = live(&backup, 0, LIMITS)
        .await
        .err()
        .context("resumed with damaged kept data")?;
    let message = format!("{error:#}");
    assert!(
        message.contains("Version 3:") && message.contains("verify --deep --repair"),
        "{message}"
    );
    assert_eq!((fs::read(db)?, tree(backup.disk()?)?), before);
    fs::write(path, healthy)?;
    live(&backup, 0, LIMITS).await?;
    assert!(!backup.path(original)?.exists());
    backup.assert_kept(&backup.cfg).await
}
