//! Move one live binding after a successful private trial, or fail after playback.
//! Each case has its own process: SQLite's Unix VFS open counter is process-wide.
use super::{STEP, WRITER, admission::opens, interrupt_test};
use crate::{
    db::sqlite::{
        CatalogFormat,
        migrate::{bring_forward, test_formats, tests::refusal},
    },
    engine::{lock::CatalogLock, testing},
};
use anyhow::{Context, Result, ensure};
use std::{
    cell::RefCell,
    collections::BTreeMap,
    fs,
    os::unix::fs::{DirBuilderExt as _, PermissionsExt as _, symlink},
    path::{Path, PathBuf},
};

const ROOT: &str = "BACKUP_TEST_LIVE_BOUNDARY_ROOT";
const CASE: &str = "BACKUP_TEST_LIVE_BOUNDARY_CASE";
const CHILD: &str = "db::sqlite::migrate::restart::boundary::live_boundary_process";
const FILES: [&str; 2] = ["t.db", "t.db-journal"];
type Trees = Vec<BTreeMap<PathBuf, Vec<u8>>>;
thread_local! {
    static AT_CHECK: RefCell<Option<Trees>> = const { RefCell::new(None) };
}

fn trees(root: &Path) -> Result<Trees> {
    ["real", "other", "held"]
        .map(|name| root.join(name))
        .iter()
        .filter(|path| path.exists())
        .map(|path| testing::tree(path))
        .collect()
}

pub(in crate::db::sqlite::migrate) fn before_live(parent: &Path, resolved: &Path) -> Result<()> {
    let Some(root) = std::env::var_os(ROOT) else {
        return Ok(());
    };
    let root = Path::new(&root);
    let via = root.join("via");
    assert_eq!(parent, via.join("cfg"));
    assert_eq!(resolved, root.join("real/cfg"));
    let case = std::env::var(CASE)?;
    match case.as_str() {
        "supplied" | "resolved" => {
            // Change exactly one spelling; both paths still name populated catalogs.
            let target = if case == "resolved" {
                fs::rename(root.join("real"), root.join("held"))?;
                fs::rename(root.join("other"), root.join("real"))?;
                "held"
            } else {
                "other"
            };
            fs::remove_file(&via)?;
            symlink(root.join(target), via)?;
        }
        "main-name" | "journal-name" => {
            let name = if case == "main-name" {
                FILES[0]
            } else {
                FILES[1]
            };
            fs::rename(resolved.join(name), resolved.join("saved"))?;
            fs::rename(root.join("other/cfg").join(name), resolved.join(name))?;
        }
        "main-stat" | "journal-stat" => {
            let name = if case == "main-stat" {
                FILES[0]
            } else {
                FILES[1]
            };
            let path = resolved.join(name);
            let mode = path.metadata()?.permissions().mode() ^ 0o040;
            fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
        }
        "wal" | "shm" => fs::write(resolved.join(format!("t.db-{case}")), b"late sidecar")?,
        _ => {}
    }
    AT_CHECK.set(Some(trees(root)?));
    Ok(())
}

pub(in crate::db::sqlite::migrate) fn live_closed() -> Result<()> {
    match std::env::var(CASE).as_deref() {
        Ok("close") => anyhow::bail!("Injected live close failure"),
        Ok("newer" | "newer-hint" | "newer-invalid") => {
            let root = PathBuf::from(std::env::var_os(ROOT).context("Missing root")?);
            fs::rename(root.join("t.db"), root.join("real/cfg/t.db"))?;
        }
        Ok("classify-error") => {
            // A real SQLite error on the next read-only connection, not an
            // error from the close hook. Keep the recovered inode observable.
            let dir =
                PathBuf::from(std::env::var_os(ROOT).context("Missing root")?).join("real/cfg");
            fs::rename(dir.join("t.db"), dir.join("recovered"))?;
            fs::write(dir.join("t.db"), [0xff; 512])?;
        }
        _ => {}
    }
    Ok(())
}

pub(in crate::db::sqlite::migrate) fn live_classification(found: CatalogFormat) -> CatalogFormat {
    if std::env::var(CASE).as_deref() == Ok("disagree") {
        CatalogFormat::Supported(STEP.oldest)
    } else {
        found
    }
}

#[test]
fn live_boundary_process() -> Result<()> {
    let Some(root) = std::env::var_os(ROOT) else {
        return Ok(());
    };
    let root = Path::new(&root);
    let dir = root.join("via/cfg");
    let main = dir.join("t.db");
    let case = std::env::var(CASE)?;
    opens::install(&main)?;
    #[cfg(target_os = "linux")]
    let watches = ["real/cfg", "other/cfg"]
        .into_iter()
        .flat_map(|directory| FILES.map(|name| root.join(directory).join(name)))
        .map(|path| testing::writable_close(&path))
        .collect::<Result<Vec<_>>>()?;
    let _formats = test_formats(STEP);
    let lock = CatalogLock::try_acquire_existing(&dir, "t")?;
    let result = bring_forward(&main, &lock);
    let count = opens::take();
    let checked = AT_CHECK.take().context("Live check was never reached")?;
    match case.as_str() {
        "success" => {
            assert!(result.is_ok(), "live playback did not finish: {result:?}");
            result?;
            assert_eq!(
                count,
                (3, 1),
                "expected fresh classification after one writable open"
            );
            assert!(
                !dir.join("t.db-journal").try_exists()?,
                "page one was not read"
            );
            assert!(!fs::read(main)?.windows(8).any(|part| part == b":applied"));
        }
        "close" | "classify-error" | "disagree" | "newer" | "newer-hint" | "newer-invalid" => {
            let reads = if case == "close" { 2 } else { 3 };
            assert_eq!(
                count,
                (reads, 1),
                "{case}: live rollback retried or wrong classification count"
            );
            assert!(result.is_err(), "{case}: post-write fault was accepted");
            let err = refusal(result)?;
            let message = format!("{err:#}");
            if case.starts_with("newer") {
                newer::check(&main, &err, &case)?;
            }
            let reason = match case.as_str() {
                "close" => "Injected live close failure",
                "classify-error" => "Cannot classify catalog after live rollback",
                _ => "differs from private trial",
            };
            assert!(message.contains(reason), "{case}: {message}");
            assert!(
                [
                    "Post-write failure",
                    "may have been rolled back",
                    "sidecars together",
                    "Nothing is retried"
                ]
                .iter()
                .all(|part| message.contains(part))
                    && !message.to_lowercase().contains("nothing was changed"),
                "{case}: {message}"
            );
        }
        _ => {
            assert_eq!(
                count,
                (2, 0),
                "{case}: opened live catalog after failed revalidation"
            );
            let message = format!("{:#}", refusal(result)?);
            let reason = match case.as_str() {
                "supplied" | "resolved" => "directory changed before live rollback",
                "main-name" => "t.db changed at its name",
                "journal-name" => "t.db-journal changed at its name",
                "main-stat" => "t.db changed during rollback checks",
                "journal-stat" => "t.db-journal changed during rollback checks",
                "wal" => "Unexpected -wal",
                "shm" => "Unexpected -shm",
                other => anyhow::bail!("Unknown boundary case {other}"),
            };
            assert!(message.contains(reason), "{case}: {message}");
            ensure!(
                trees(root)? == checked,
                "{case}: live files changed after the hook"
            );
        }
    }
    #[cfg(target_os = "linux")]
    for (i, watch) in watches.into_iter().enumerate() {
        assert_eq!(watch()?, i < 2 && count.1 == 1, "{case}: inode watch {i}");
    }
    Ok(())
}

mod newer;

#[tokio::test]
async fn live_rollback_boundary() -> Result<()> {
    for case in [
        "success",
        "supplied",
        "resolved",
        "main-name",
        "journal-name",
        "main-stat",
        "journal-stat",
        "wal",
        "shm",
        "disagree",
        "newer",
        "newer-hint",
        "newer-invalid",
        "classify-error",
        "close",
    ] {
        let home = testing::TempRoot::new()?;
        let root = home.path();
        let real = root.join("real/cfg");
        let other = root.join("other/cfg");
        for dir in [&real, &other] {
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(dir)?;
        }
        symlink(root.join("real"), root.join("via"))?;
        if case.starts_with("newer") {
            newer::prepare(root, case)?;
        }
        interrupt_test(WRITER, &real, "delete", "spill", Some("current")).await?;
        for name in FILES {
            fs::copy(real.join(name), other.join(name))?;
        }
        let output = std::process::Command::new(std::env::current_exe()?)
            .args(["--exact", CHILD, "--nocapture"])
            .env(ROOT, root)
            .env(CASE, case)
            .output()?;
        let stdout = String::from_utf8_lossy(&output.stdout);
        ensure!(
            output.status.success() && stdout.contains("1 passed"),
            "{case}: {} {stdout}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    Ok(())
}
