//! Interrupt a DELETE-journal transaction or the first switch to WAL.
//! These commands must roll back the original catalog in place.
#[path = "rollback_commands/crash.rs"]
mod crash;
#[path = "rollback_commands/loss.rs"]
mod loss;
#[path = "rollback_commands/terminal.rs"]
mod terminal;

use anyhow::{Context as _, Result};
use rusqlite::{Connection, OpenFlags};
use std::{
    fs,
    os::unix::fs::symlink,
    path::{Path, PathBuf},
    process::Command,
};

struct Backup {
    _home: tempfile::TempDir,
    root: PathBuf,
    cfg: PathBuf,
    source: PathBuf,
    phrase: String,
}

fn command(cfg: &Path, args: &[&str]) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_backup"));
    cmd.arg("-c").arg(cfg).args(args);
    cmd
}

fn success(cmd: &mut Command) -> Result<String> {
    let out = cmd.output()?;
    anyhow::ensure!(
        out.status.success(),
        "{cmd:?}: {}\n{}\n{}",
        out.status,
        String::from_utf8_lossy(&out.stderr),
        String::from_utf8_lossy(&out.stdout)
    );
    Ok(String::from_utf8(out.stdout)?)
}

impl Backup {
    fn new() -> Result<Self> {
        // Leave room for the private trial path within the Unix VFS limit.
        let base = std::env::temp_dir().canonicalize()?;
        let base = if base.as_os_str().len() < 300 {
            &base
        } else {
            Path::new("/tmp")
        };
        let home = tempfile::tempdir_in(base)?;
        let root = home.path().canonicalize()?;
        let cfg = root.join("real/cfg");
        let source = root.join("story");
        fs::write(&source, b"first version")?;
        let out = success(
            command(&cfg, &["new", "t", "-f"])
                .arg(&source)
                .arg("--to")
                .arg(root.join("disk")),
        )?;
        let phrase = out
            .lines()
            .find_map(|line| line.strip_prefix("[ ")?.strip_suffix(" ]"))
            .context("Missing 24 recovery words")?
            .to_owned();
        Ok(Self {
            _home: home,
            root,
            cfg,
            source,
            phrase,
        })
    }

    async fn run_after_crash(&self, kind: &str, supplied: &Path) -> Result<()> {
        crash::interrupt(&self.cfg, kind)?;
        if kind == "spill" {
            self.check_readers(false).await?;
        }
        let expected = crash::reference(&self.cfg, &self.root)?;
        fs::remove_file(self.cfg.join("t.writer"))?;
        // Unlock reads only, after named admission and before the run opens
        // the writable pool. While this very run waits at its prompt, compare
        // the entire recovered file (all rows, including SQLite's own).
        terminal::answer(
            command(supplied, &["run", "t"]),
            b"to unlock: ",
            &self.phrase,
            async {
                for name in ["t.db-journal", "t.db-wal", "t.db-shm"] {
                    anyhow::ensure!(
                        !tokio::fs::try_exists(self.cfg.join(name)).await?,
                        "Unexpected {name} after rollback"
                    );
                }
                anyhow::ensure!(
                    tokio::fs::read(self.cfg.join("t.db")).await? == expected,
                    "Live and independent rollback differ"
                );
                if kind == "spill" {
                    self.check_readers(true).await?;
                }
                Ok(())
            },
        )
        .await?;
        let db =
            Connection::open_with_flags(self.cfg.join("t.db"), OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        let mode: String = db.query_row("PRAGMA main.journal_mode", [], |r| r.get(0))?;
        assert_eq!(mode, "wal");
        Ok(())
    }

    // A still-hot first probe fails before taking the gate. Once the writer
    // has finished playback, the same readers encounter its exclusive gate.
    async fn check_readers(&self, after_rollback: bool) -> Result<()> {
        let export = self.root.join("history");
        for args in [&["show"][..], &["status", "t"], &["export", "t"]] {
            let mut cmd = command(&self.cfg, args);
            if args.first() == Some(&"export") {
                cmd.arg(&export);
            }
            let out = tokio::time::timeout(
                std::time::Duration::from_secs(30),
                tokio::process::Command::from(cmd)
                    .stdin(std::process::Stdio::null())
                    .kill_on_drop(true)
                    .output(),
            )
            .await
            .with_context(|| format!("Timed out probing {args:?}"))??;
            let listing = args == ["show"];
            let expected = match (after_rollback, listing) {
                (false, _) => 1,
                (true, true) => 0,
                (true, false) => 75,
            };
            anyhow::ensure!(out.status.code() == Some(expected), "{args:?}: {out:?}");
            if after_rollback && listing {
                let shown = String::from_utf8(out.stdout)?;
                anyhow::ensure!(
                    shown.contains("Another command") && !shown.contains("format"),
                    "{shown}"
                );
            }
        }
        anyhow::ensure!(!export.try_exists()?, "Blocked export made output");
        Ok(())
    }

    async fn verify_version(&self, number: &str, contents: &[u8]) -> Result<()> {
        let listing = success(&mut command(
            &self.cfg,
            &["view", "t", "--version", number, "--depth", "0"],
        ))?;
        anyhow::ensure!(
            listing.contains(&format!("Version: {number}")) && listing.contains("story"),
            "{listing}"
        );
        let into = self.root.join(format!("restored-{number}"));
        let mut restore = command(&self.cfg, &["restore", "t", "--version", number, "--into"]);
        restore.arg(&into);
        terminal::answer(restore, b"to restore: ", &self.phrase, async { Ok(()) }).await?;
        assert_eq!(
            fs::read(into.join(self.source.strip_prefix("/")?))?,
            contents
        );
        Ok(())
    }
}

#[tokio::test]
async fn run_recovers_spilled_catalog_and_restores_both_versions() -> Result<()> {
    let backup = Backup::new()?;
    success(&mut command(&backup.cfg, &["run", "t"]))?;
    fs::write(&backup.source, b"second and longer version")?;
    backup.run_after_crash("spill", &backup.cfg).await?;
    success(&mut command(&backup.cfg, &["verify", "t", "--deep"]))?;
    backup.verify_version("1", b"first version").await?;
    backup
        .verify_version("2", b"second and longer version")
        .await
}

#[tokio::test]
async fn run_recovers_interrupted_first_wal_switch_through_linked_parent() -> Result<()> {
    let backup = Backup::new()?;
    let via = backup.root.join("via");
    symlink(backup.root.join("real"), &via)?;
    backup.run_after_crash("switch", &via.join("cfg")).await?;
    backup.verify_version("1", b"first version").await
}

#[tokio::test]
async fn run_recovers_first_wal_switch_of_recovered_catalog() -> Result<()> {
    let mut backup = Backup::new()?;
    success(&mut command(&backup.cfg, &["run", "t"]))?;
    backup.cfg = backup.root.join("recovered");
    let mut recover = command(&backup.cfg, &["recover", "t", "--at-least", "1", "--from"]);
    recover.arg(backup.root.join("disk"));
    terminal::answer(recover, b"for \"t\": ", &backup.phrase, async { Ok(()) }).await?;
    backup.run_after_crash("switch", &backup.cfg).await?;
    backup.verify_version("1", b"first version").await
}

#[test]
fn destination_enrollment_checks_the_matching_reader_gate() -> Result<()> {
    let b = Backup::new()?;
    let gate = b.cfg.join("t.read");
    let target = b.root.join("added");
    let enroll = |path: &Path| command(&b.cfg, &["edit", "t", "--to"]).arg(path).output();
    let held = fs::File::open(&gate)?;
    held.try_lock()?;
    let busy = enroll(&target)?;
    assert_eq!(busy.status.code(), Some(75), "{busy:?}");
    assert!(!target.try_exists()?);
    drop(held);

    fs::remove_file(&gate)?;
    fs::create_dir(&gate)?;
    let malformed = enroll(&target)?;
    assert_eq!(malformed.status.code(), Some(1), "{malformed:?}");
    assert!(!target.try_exists()?);
    fs::remove_dir(&gate)?;
    let fresh = enroll(&target)?;
    assert!(fresh.status.success(), "{fresh:?}");
    assert!(gate.is_file() && target.is_dir());

    crash::interrupt(&b.cfg, "spill")?;
    let target = b.root.join("after-spill");
    let hot = enroll(&target)?;
    assert!(hot.status.success(), "{hot:?}");
    assert!(target.is_dir());
    let listing = success(&mut command(&b.cfg, &["edit", "t"]))?;
    assert!(
        listing.contains(&backup::utils::format::escaped_path(&target)),
        "{listing}"
    );
    Ok(())
}

#[test]
fn show_lists_other_backups_beside_an_unmarked_catalog_in_either_mode() -> Result<()> {
    let backup = Backup::new()?;
    let unmarked = backup.cfg.join("unmarked.db");
    Connection::open(&unmarked)?.execute_batch("CREATE TABLE unrelated (id INTEGER)")?;
    for mode in ["delete", "wal"] {
        Connection::open(&unmarked)?.pragma_update(None, "journal_mode", mode)?;
        let before = fs::read(&unmarked)?;
        let out = command(&backup.cfg, &["show"]).output()?;
        assert_eq!(out.status.code(), Some(1), "{out:?}");
        assert!(String::from_utf8(out.stdout)?.contains("Backup: t"));
        let error = String::from_utf8(out.stderr)?;
        assert!(
            error.contains("unmarked.db") && error.contains("Not a backup catalog."),
            "{error}"
        );
        assert_eq!(fs::read(&unmarked)?, before);
        for sidecar in [
            "unmarked.db-wal",
            "unmarked.db-shm",
            "unmarked.db-journal",
            "unmarked.read",
        ] {
            assert!(!backup.cfg.join(sidecar).try_exists()?, "{mode}, {sidecar}");
        }
    }
    Ok(())
}

#[test]
fn show_reports_each_unreadable_catalog_before_the_summary() -> Result<()> {
    let backup = Backup::new()?;
    let original = backup.root.join("unmarked.db");
    let conn = Connection::open(&original)?;
    conn.execute_batch("CREATE TABLE t(x)")?;
    let unmarked = backup.cfg.join("unmarked.db");
    fs::copy(&original, &unmarked)?;
    conn.execute_batch(
        "PRAGMA journal_mode = WAL; PRAGMA wal_autocheckpoint = 0; INSERT INTO t VALUES (1);",
    )?;
    let wal = fs::read(original.with_file_name("unmarked.db-wal"))?;
    assert!(wal.len() > 32, "Fixture WAL has no frames");
    fs::write(backup.cfg.join("unmarked.db-wal"), &wal)?;
    fs::write(backup.cfg.join("empty.db"), [])?;
    fs::write(backup.cfg.join("empty.db-wal"), &wal)?;

    let out = command(&backup.cfg, &["show"])
        .env_remove("RUST_BACKTRACE")
        .env_remove("RUST_LIB_BACKTRACE")
        .output()?;
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    assert!(String::from_utf8(out.stdout)?.contains("Backup: t"));
    let errors = String::from_utf8(out.stderr)?;
    let lines: Vec<_> = errors.lines().collect();
    let [first, second, summary] = lines.as_slice() else {
        anyhow::bail!("Expected two refusals and one summary: {errors}");
    };
    for (name, message) in [
        ("unmarked.db", "Not a backup catalog."),
        ("empty.db", "empty beside a non-empty write-ahead log"),
    ] {
        assert!(
            [first, second].into_iter().any(|line| {
                line.starts_with("Error: Cannot read")
                    && line.contains(name)
                    && line.contains(message)
            }),
            "{errors}"
        );
        assert_eq!(fs::read(backup.cfg.join(format!("{name}-wal")))?, wal);
        assert!(!backup.cfg.join(format!("{name}-shm")).try_exists()?);
    }
    assert_eq!(
        *summary,
        "Error: Could not read all backup catalogs (2 failed)."
    );
    Ok(())
}

#[tokio::test]
async fn prune_holds_the_writer_lock_at_its_confirmation_prompt() -> Result<()> {
    let b = Backup::new()?;
    success(&mut command(&b.cfg, &["run", "t"]))?;
    fs::write(&b.source, b"second version")?;
    success(&mut command(&b.cfg, &["run", "t"]))?;

    terminal::answer(
        command(&b.cfg, &["prune", "t", "--keep-last", "1"]),
        b"Type yes to continue: ",
        "yes",
        async {
            let out = command(&b.cfg, &["run", "t"]).output()?;
            assert_eq!(out.status.code(), Some(75), "{out:?}");
            Ok(())
        },
    )
    .await?;
    let report: serde_json::Value =
        serde_json::from_str(&success(&mut command(&b.cfg, &["status", "t", "--json"]))?)?;
    assert_eq!(
        report.pointer("/versions/pruned"),
        Some(&serde_json::Value::from(1))
    );
    Ok(())
}

fn first(path: &Path) -> Result<PathBuf> {
    Ok(fs::read_dir(path)?
        .next()
        .context("Missing stored object")??
        .path())
}

#[test]
fn repair_prune_and_changing_edit_continue_past_live_rollback() -> Result<()> {
    let b = Backup::new()?;
    success(&mut command(&b.cfg, &["run", "t"]))?;
    let packs = first(&b.root.join("disk"))?.join("packs");
    fs::remove_file(first(&first(&packs)?)?)?;
    crash::interrupt(&b.cfg, "spill")?;
    success(&mut command(&b.cfg, &["verify", "t", "--repair"]))?;
    success(&mut command(&b.cfg, &["verify", "t", "--deep"]))?;

    fs::write(&b.source, b"second version")?;
    success(&mut command(&b.cfg, &["run", "t"]))?;
    crash::interrupt(&b.cfg, "spill")?;
    let result = success(&mut command(
        &b.cfg,
        &["prune", "t", "--yes", "--keep-last", "1"],
    ))?;
    anyhow::ensure!(result.contains("Removed 1 version(s)"), "{result}");

    let extra = b.root.join("extra");
    fs::create_dir(&extra)?;
    crash::interrupt(&b.cfg, "spill")?;
    success(command(&b.cfg, &["edit", "t", "-d"]).arg(&extra))?;
    let result = success(&mut command(&b.cfg, &["show"]))?;
    anyhow::ensure!(
        result.contains(&backup::utils::format::escaped_path(&extra)),
        "{result}"
    );
    Ok(())
}
