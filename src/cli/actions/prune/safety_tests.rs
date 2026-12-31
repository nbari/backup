use super::tests::run_backup;
use super::*;
use crate::{
    cli::{commands, dispatch, exit},
    engine::{
        create::{CreateBackupRequest, created, make_config_dir},
        restore::{RestoreOptions, restore, select},
        testing::{TempRoot, namespace_dir, tree},
    },
};
use anyhow::Context;
use serde_json::Value;
use std::{
    fs,
    path::{Path, PathBuf},
};

struct Backup {
    root: TempRoot,
    cfg: PathBuf,
    source: PathBuf,
    disks: [PathBuf; 2],
    phrase: String,
}

impl Backup {
    async fn new(versions: u8) -> Result<Self> {
        let root = TempRoot::new()?;
        let cfg = root.path().join("cfg");
        let source = root.path().join("file");
        let disks = [root.path().join("left"), root.path().join("right")];
        make_config_dir(&cfg)?;
        fs::write(&source, [1])?;
        let backup = created(CreateBackupRequest {
            retention: Vec::new(),
            name: "t".into(),
            config_dir: cfg.clone(),
            directories: Vec::new(),
            files: vec![source.clone()],
            destinations: disks
                .iter()
                .map(|disk| disk.to_str().context("disk path").map(str::to_owned))
                .collect::<Result<_>>()?,
        })?;
        for value in 1..=versions {
            fs::write(&source, vec![value; usize::from(value)])?;
            run_backup(&GlobalArgs::new(&cfg, true)).await?;
        }
        Ok(Self {
            root,
            cfg,
            source,
            disks,
            phrase: backup.recovery_phrase,
        })
    }

    async fn with_events(
        &self,
        last: u64,
        deep: bool,
        emit: impl FnMut(Event<'_>) -> Result<()>,
    ) -> Result<()> {
        use crate::engine::lock::CatalogLock;

        let lock = Arc::new(CatalogLock::try_acquire(&self.cfg, "t")?);
        prune::run(
            &Request {
                config: &self.cfg,
                name: "t",
                admin: None,
                policy: &prune::Retention {
                    last,
                    ..Default::default()
                },
                limits: RepackLimits::default(),
                deep,
                allow_large: None,
            },
            lock,
            || Ok(zeroize::Zeroizing::new(self.phrase.clone())),
            emit,
        )
        .await
    }

    fn pack(&self, disk: &Path, version: i64) -> Result<PathBuf> {
        let conn = rusqlite::Connection::open(self.cfg.join("t.db"))?;
        let hash: String = conn.query_row(
            "SELECT lower(hex(hash)) FROM Packs WHERE pack_id = ?1",
            [version],
            |r| r.get(0),
        )?;
        Ok(namespace_dir(disk)?
            .join("packs")
            .join(hash.get(..2).context("pack shard")?)
            .join(hash))
    }

    fn damage(&self, disk: &Path, version: i64) -> Result<()> {
        let path = self.pack(disk, version)?;
        let mut bytes = fs::read(&path)?;
        *bytes.last_mut().context("empty pack")? ^= 1;
        Ok(fs::write(path, bytes)?)
    }

    fn snapshot(&self) -> Result<impl PartialEq + std::fmt::Debug + use<>> {
        Ok((
            fs::read(self.cfg.join("t.db"))?,
            tree(&self.disks[0])?,
            tree(&self.disks[1])?,
        ))
    }

    async fn prune(&self, args: &[&str]) -> Result<(Result<()>, String)> {
        let (result, output, _) = self.prune_with_warnings(false, args).await?;
        Ok((result, output))
    }

    async fn prune_with_warnings(
        &self,
        quiet: bool,
        args: &[&str],
    ) -> Result<(Result<()>, String, String)> {
        let words = ["backup", "prune", "t"]
            .into_iter()
            .chain(
                (!args.contains(&"--dry-run") && !args.contains(&"--abandon-delete"))
                    .then_some("--yes"),
            )
            .chain(args.iter().copied());
        let action =
            dispatch::handler(&commands::new(self.cfg.clone()).try_get_matches_from(words)?)?;
        let mut output = Vec::new();
        let mut warnings = Vec::new();
        let result = live_with_warnings(
            action,
            &GlobalArgs::new(&self.cfg, quiet),
            &mut output,
            &mut warnings,
        )
        .await;
        Ok((
            result,
            String::from_utf8(output)?,
            String::from_utf8(warnings)?,
        ))
    }

    async fn restore_from_damaged_disk(&self) -> Result<()> {
        fs::rename(&self.disks[1], self.root.path().join("offline"))?;
        fs::remove_file(&self.source)?;
        let into = self.root.path().join("restored");
        fs::create_dir(&into)?;
        let report = restore(
            select(&self.cfg, "t", None, Some(2))?.context("kept version")?,
            crate::engine::recipients::parse_phrase(&self.phrase)?,
            &RestoreOptions {
                temp_dir: None,
                into: into.clone(),
                overwrite: false,
                wider_modes: false,
            },
        )
        .await?;
        assert!(report.is_complete(), "{report:?}");
        assert_eq!(fs::read(into.join(self.source.strip_prefix("/")?))?, [2, 2]);
        Ok(())
    }
}

#[tokio::test]
async fn prune_estimates_new_and_earlier_cleanup_per_destination() -> Result<()> {
    let backup = Backup::new(2).await?;
    let len = fs::metadata(backup.pack(&backup.disks[0], 1)?)?.len();
    let readable = indicatif::BinaryBytes(len);
    let (result, preview) = backup.prune(&["--keep-last", "1", "--dry-run"]).await?;
    result?;
    assert_eq!(
        preview
            .matches(&format!(
                "estimated pack space freed by this selection: {readable}"
            ))
            .count(),
        2,
        "{preview}"
    );
    assert!(!preview.contains("Earlier cleanup pending"), "{preview}");

    let stopped = backup
        .with_events(1, true, |event| {
            match event {
                Event::Plan {
                    selection,
                    confirm: true,
                } => {
                    let plan = serde_json::to_value(selection)?;
                    assert_eq!(
                        plan.pointer("/estimated_pack_bytes_freed_sum"),
                        Some(&Value::from(2 * len))
                    );
                    for (index, disk) in backup.disks.iter().enumerate() {
                        assert_eq!(
                            plan.pointer(&format!("/destinations/{index}/label")),
                            Some(&serde_json::to_value(disk)?)
                        );
                        assert_eq!(
                            plan.pointer(&format!(
                                "/destinations/{index}/estimated_pack_bytes_freed"
                            )),
                            Some(&Value::from(len))
                        );
                        assert_eq!(
                            plan.pointer(&format!("/destinations/{index}/pending_cleanup_bytes")),
                            Some(&Value::from(0))
                        );
                    }
                }
                Event::Phase("Publishing retention barriers and reclaiming objects") => {
                    anyhow::bail!("test stop after marking")
                }
                _ => {}
            }
            Ok(())
        })
        .await
        .err()
        .context("expected stop")?;
    assert!(
        stopped.to_string().contains("test stop after marking"),
        "{stopped:#}"
    );

    let (result, preview) = backup.prune(&["--dry-run"]).await?;
    result?;
    let pending = format!("Earlier cleanup pending: {readable}");
    assert_eq!(preview.matches(&pending).count(), 2, "{preview}");

    let mut prompt_plan = Vec::new();
    backup
        .with_events(0, true, |event| {
            if let Event::Plan {
                selection,
                confirm: true,
            } = event
            {
                print_selection(&mut prompt_plan, selection)?;
            }
            Ok(())
        })
        .await?;
    let prompt_plan = String::from_utf8(prompt_plan)?;
    assert!(
        prompt_plan.contains("Would remove 0 version(s)"),
        "{prompt_plan}"
    );
    assert_eq!(prompt_plan.matches(&pending).count(), 2, "{prompt_plan}");
    Ok(())
}

#[tokio::test]
async fn prune_checks_same_size_damage_before_removal_and_preserves_local_coverage() -> Result<()> {
    for (both, sizes) in [(false, false), (true, false), (false, true), (true, true)] {
        let backup = Backup::new(2).await?;
        let [left, right] = &backup.disks;
        backup.damage(left, 2)?;
        if both {
            backup.damage(right, 2)?;
        }
        let before = backup.snapshot()?;
        let mut args = vec!["--keep-last", "1", "--json"];
        if sizes {
            args.push("--sizes-only");
        }
        let (status, report, warnings) = backup.prune_with_warnings(true, &args).await?;
        let report: Value = serde_json::from_str(&report)?;
        let content = report
            .pointer("/summary/content")
            .context("content report")?;
        assert_eq!(
            content.get("mode").and_then(Value::as_str),
            Some(if sizes { "sizes-only" } else { "full" })
        );
        if both && !sizes {
            let error = status.err().context("prune accepted two damaged copies")?;
            assert_eq!(exit::status(&error), 1);
            let text = format!("{error:#}");
            assert!(
                text.contains("Version 2:") && text.contains("verify --deep --repair"),
                "{text}"
            );
            assert!(
                text.contains(&crate::utils::format::escaped_path(&backup.source)),
                "{text}"
            );
            assert_eq!(backup.snapshot()?, before);
            assert_eq!(
                report.pointer("/summary/versions").and_then(Value::as_u64),
                Some(0)
            );
            assert_eq!(
                content
                    .get("kept_content_verified")
                    .and_then(Value::as_bool),
                Some(false)
            );
        } else {
            status?;
            assert_eq!(
                report.pointer("/summary/versions").and_then(Value::as_u64),
                Some(1)
            );
            assert_eq!(
                content
                    .get("kept_content_verified")
                    .and_then(Value::as_bool),
                Some(!sizes)
            );
            if !sizes {
                assert_eq!(
                    content
                        .pointer("/planned_reads/0/packs")
                        .and_then(Value::as_u64),
                    Some(1)
                );
                assert!(
                    content
                        .pointer("/issues/0")
                        .and_then(Value::as_str)
                        .is_some_and(|issue| issue.contains("damaged")),
                    "{content}"
                );
                assert!(
                    warnings.contains("Warning:") && warnings.contains("damaged"),
                    "{warnings}"
                );
                assert_eq!(content.get("more_issues").and_then(Value::as_u64), Some(0));
                let before_retry = backup.snapshot()?;
                backup.prune(&["--keep-last", "1"]).await?.0?;
                assert_eq!(backup.snapshot()?, before_retry);
                backup.restore_from_damaged_disk().await?;
            }
        }
    }
    Ok(())
}

#[tokio::test]
async fn prune_guard_reports_dates_and_requires_the_exact_number() -> Result<()> {
    let backup = Backup::new(6).await?;
    let before = backup.snapshot()?;
    let (status, text) = backup.prune(&["--keep-last", "1", "--dry-run"]).await?;
    status?;
    for expected in [
        "Would remove 5 of 6",
        "Oldest removal",
        "Newest removal",
        "Clock ",
        "Check the clock and inspect the selection with --dry-run",
        "--allow-large",
        "1 pack(s)",
    ] {
        assert!(text.contains(expected), "{text}");
    }
    assert!(!text.contains("--allow-large 5"), "{text}");
    assert!(
        text.find("--dry-run") < text.find("--allow-large"),
        "{text}"
    );
    for approval in [None, Some("4")] {
        let mut args = vec!["--keep-last", "1", "--json"];
        if let Some(approval) = approval {
            args.extend(["--allow-large", approval]);
        }
        let (status, report) = backup.prune(&args).await?;
        assert_eq!(
            exit::status(&status.err().context("guard accepted selection")?),
            1
        );
        let value: Value = serde_json::from_str(&report)?;
        assert!(
            value
                .pointer("/summary/retention_warning")
                .and_then(Value::as_str)
                .context("warning")?
                .contains("Would remove 5 of 6")
        );
        assert_eq!(backup.snapshot()?, before);
    }
    backup
        .prune(&["--keep-last", "1", "--allow-large", "5"])
        .await?
        .0?;
    for disk in &backup.disks {
        backup.damage(disk, 6)?;
    }
    let before = backup.snapshot()?;
    let (status, json) = backup.prune(&["--keep-last", "1", "--json"]).await?;
    status?;
    let json: Value = serde_json::from_str(&json)?;
    let content = json.pointer("/summary/content").context("content report")?;
    assert_eq!(
        content
            .get("kept_content_verified")
            .and_then(Value::as_bool),
        Some(false)
    );
    assert!(
        content
            .get("planned_reads")
            .and_then(Value::as_array)
            .context("plan")?
            .iter()
            .all(|read| read.get("packs").and_then(Value::as_u64) == Some(0)
                && read.get("bytes").and_then(Value::as_u64) == Some(0))
    );
    assert_eq!(backup.snapshot()?, before);
    let (status, text) = backup.prune(&["--keep-last", "1", "--sizes-only"]).await?;
    status?;
    assert!(
        text.contains("0 pack(s), 0 bytes") && text.contains("content was not read"),
        "{text}"
    );
    Ok(())
}

#[tokio::test]
async fn prune_guard_stops_for_clocks_far_ahead_and_behind() -> Result<()> {
    for (time, reason, policy, removed) in [
        (1_000, "outside --keep-within", ["--keep-within", "1d"], "1"),
        (
            4_102_444_800_i64,
            "clock is before",
            ["--keep-within", "1d"],
            "0",
        ),
    ] {
        let backup = Backup::new(2).await?;
        rusqlite::Connection::open(backup.cfg.join("t.db"))?
            .execute("UPDATE Versions SET completed_at = ?1 + version_id", [time])?;
        let before = backup.snapshot()?;
        let (status, dry) = backup.prune(&[policy[0], policy[1], "--dry-run"]).await?;
        status?;
        assert!(dry.contains(reason), "{dry}");
        let (status, _) = backup.prune(&policy).await?;
        assert_eq!(
            exit::status(&status.err().context("clock guard accepted selection")?),
            1
        );
        assert_eq!(backup.snapshot()?, before);
        // The synthetic catalog timestamps no longer match the publications. The
        // dry run exercises the guard's override without changing that fixture.
        let (status, dry) = backup
            .prune(&[policy[0], policy[1], "--dry-run", "--allow-large", removed])
            .await?;
        status?;
        assert!(dry.contains("Approved with --allow-large."), "{dry}");
    }
    Ok(())
}

#[tokio::test]
async fn prune_rejects_checked_packs_missing_from_the_fresh_inventory() -> Result<()> {
    for (resuming, deep, truncate) in [
        (false, true, false),
        (false, true, true),
        (false, false, false),
        (true, true, false),
        (true, true, true),
    ] {
        let backup = Backup::new(3).await?;
        if resuming {
            let stopped = backup
                .with_events(2, true, |event| {
                    if matches!(
                        event,
                        Event::Phase("Publishing retention barriers and reclaiming objects")
                    ) {
                        anyhow::bail!("test stop after mark");
                    }
                    Ok(())
                })
                .await
                .err()
                .context("mark did not stop")?;
            assert!(
                stopped.to_string().contains("test stop after mark"),
                "{stopped:#}"
            );
        }
        let paths = backup
            .disks
            .iter()
            .map(|disk| backup.pack(disk, 3))
            .collect::<Result<Vec<_>>>()?;
        let mut after_loss = None;
        let result = backup
            .with_events(1, deep, |event| {
                if matches!(
                    event,
                    Event::Phase("Settling stopped writes and publications")
                ) {
                    for path in &paths {
                        if truncate {
                            fs::OpenOptions::new().write(true).open(path)?.set_len(1)?;
                        } else {
                            fs::remove_file(path)?;
                        }
                    }
                    after_loss = Some(backup.snapshot()?);
                }
                Ok(())
            })
            .await;
        assert!(
            result.is_err(),
            "accepted checked packs after inventory changed (resume={resuming})"
        );
        if resuming || deep {
            assert_eq!(
                backup.snapshot()?,
                after_loss.context("loss hook was not called")?
            );
        }
        let kept: i64 = rusqlite::Connection::open(backup.cfg.join("t.db"))?.query_row(
            "SELECT count(*) FROM Versions WHERE completed_at IS NOT NULL",
            [],
            |row| row.get(0),
        )?;
        assert_eq!(kept, if resuming { 2 } else { 3 });
    }
    Ok(())
}

#[tokio::test]
async fn prune_stops_before_writes_if_a_kept_pack_is_unreadable() -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    if rustix::process::geteuid().is_root() {
        return Ok(());
    }
    let backup = Backup::new(2).await?;
    let path = backup.pack(&backup.disks[0], 2)?;
    let permissions = fs::metadata(&path)?.permissions();
    let before = backup.snapshot()?;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o000))?;
    let result = backup.prune(&["--keep-last", "1", "--json"]).await;
    fs::set_permissions(path, permissions)?;
    let (status, report) = result?;
    let error = format!(
        "{:#}",
        status.err().context("prune accepted an unreadable pack")?
    );
    assert!(
        error.contains("stopped at the first unreadable pack"),
        "{error}"
    );
    assert!(
        error.contains(&crate::utils::format::escaped_path(&backup.disks[0])),
        "{error}"
    );
    assert!(
        error.contains("Permission denied") && !error.contains("--repair"),
        "{error}"
    );
    let report: Value = serde_json::from_str(&report)?;
    assert_eq!(
        report.pointer("/summary/versions").and_then(Value::as_u64),
        Some(0)
    );
    assert_eq!(backup.snapshot()?, before);
    Ok(())
}

#[tokio::test]
async fn prune_explains_when_unfinished_deletes_need_a_version_the_new_rule_drops() -> Result<()> {
    let backup = Backup::new(3).await?;
    let stopped = backup
        .with_events(2, true, |event| {
            if matches!(
                event,
                Event::Phase("Publishing retention barriers and reclaiming objects")
            ) {
                anyhow::bail!("test stop after mark");
            }
            Ok(())
        })
        .await
        .err()
        .context("mark did not stop")?;
    assert!(
        stopped.to_string().contains("test stop after mark"),
        "{stopped:#}"
    );
    for disk in &backup.disks {
        backup.damage(disk, 2)?;
    }
    let before = backup.snapshot()?;
    let error = backup
        .prune(&["--keep-last", "1"])
        .await?
        .0
        .err()
        .context("prune skipped unfinished deletes")?;
    let text = format!("{error:#}");
    for expected in [
        "Unfinished deletes from an earlier prune must be settled first",
        "Version 2:",
        &crate::utils::format::escaped_path(&backup.source),
        "only while a destination or the source still has the content",
        "prune without retention options",
    ] {
        assert!(text.contains(expected), "{text}");
    }
    assert_eq!(backup.snapshot()?, before);
    Ok(())
}
