use super::{
    Fixture, backed_up,
    stop::{Point, STOP, Stop},
};
use crate::{
    cli::{
        actions::{self, Action},
        commands, dispatch, exit,
        globals::GlobalArgs,
    },
    engine::{ownership::Refused, testing::Unwritable, wkey},
    utils::{format::escaped_path, recipient::recipient_string},
};
use anyhow::{Context, Result, anyhow, ensure};
use rustix::fs::{Gid, Uid, chown};
use std::{
    collections::BTreeMap,
    fs,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
};
use zeroize::Zeroizing;

const OWNER: u32 = 65534;

async fn command(cfg: &Path, args: &[&str]) -> Result<()> {
    let matches = commands::new(cfg.to_path_buf())
        .try_get_matches_from(std::iter::once("backup").chain(args.iter().copied()))?;
    let action = dispatch::handler(&matches)?;
    let globals = GlobalArgs::new(cfg, true);
    match action {
        Action::New { .. } => actions::new::handle(action, &globals),
        Action::Run { .. } => actions::run::handle(action, globals).await,
        Action::Verify { .. } => actions::verify::handle(action, &globals).await,
        Action::Prune { .. } => actions::prune::handle(action, &globals).await,
        Action::Edit { .. } => actions::edit::handle(action, &globals),
        Action::Recover { .. } => actions::recover::handle(action, &globals).await,
        Action::Status { .. } => actions::status::handle(action, &globals),
        Action::Show { name } => actions::show::handle(&globals, name.as_deref()),
        Action::View { .. } => actions::view::handle(action, &globals).await,
        Action::Export { .. } => actions::export::handle(action, &globals),
        _ => Err(anyhow!("unexpected command {args:?}")),
    }
}

fn tree(root: &Path) -> Result<Vec<PathBuf>> {
    let mut paths = vec![root.to_path_buf()];
    if root.is_dir() {
        for entry in fs::read_dir(root)? {
            paths.extend(tree(&entry?.path())?);
        }
    }
    Ok(paths)
}

async fn foreign() -> Result<Fixture> {
    let fx = backed_up(&[("data", b"saved")], 1).await?;
    drop(Unwritable::new(&fx.cfg)?);
    for name in ["t.read", "t.lock"] {
        fs::remove_file(fx.cfg.join(name))?;
    }
    for root in std::iter::once(&fx.cfg).chain(&fx.dests) {
        for path in tree(root)? {
            chown(
                &path,
                Some(Uid::from_raw(OWNER)),
                Some(Gid::from_raw(OWNER)),
            )?;
        }
    }
    Ok(fx)
}

#[derive(Debug, PartialEq)]
struct Entry {
    uid: u32,
    gid: u32,
    mode: u32,
    digest: Option<blake3::Hash>,
}

fn snapshot(fx: &Fixture) -> Result<BTreeMap<PathBuf, Entry>> {
    let mut entries = BTreeMap::new();
    for root in std::iter::once(&fx.cfg).chain(&fx.dests) {
        for path in tree(root)? {
            let meta = path.symlink_metadata()?;
            let digest = if meta.is_file() {
                Some(blake3::hash(&fs::read(&path)?))
            } else {
                None
            };
            entries.insert(
                path,
                Entry {
                    uid: meta.uid(),
                    gid: meta.gid(),
                    mode: meta.mode(),
                    digest,
                },
            );
        }
    }
    Ok(entries)
}

#[tokio::test]
async fn root_writers_leave_both_trees_untouched() -> Result<()> {
    if !rustix::process::geteuid().is_root() {
        return Ok(());
    }
    let fx = foreign().await?;
    let before = snapshot(&fx)?;
    let recipient = recipient_string(&x25519_dalek::PublicKey::from([8; 32]));
    let disk = fx
        .dests
        .first()
        .and_then(|p| p.to_str())
        .context("no disk")?;
    for args in [
        &["run", "t"][..],
        &["run", "t", "--dry-run"],
        &["verify", "t", "--repair"],
        &["prune", "t", "--yes", "--keep-last", "1"],
        &["edit", "t", "--to", disk],
        &["edit", "t", "--add-recipient", &recipient],
        &["edit", "t", "--rm-recipient", &recipient],
        &["new", "fresh", "-t", disk],
        &["recover", "fresh", "--from", disk],
    ] {
        let result = command(&fx.cfg, args).await;
        assert_eq!(snapshot(&fx)?, before, "{args:?}");
        let err = result.err().context("wrote another user's backup")?;
        assert!(
            err.is::<Refused>() && exit::status(&err) == 1,
            "{args:?}: {err:#}"
        );
        let message = err.to_string();
        assert!(
            message.contains("uid 65534")
                && message.contains("Run this command as")
                && message.contains("root's default")
                && message.contains("own destination"),
            "{message}"
        );
    }
    Ok(())
}

fn only_owner(cfg: &Path) -> Result<()> {
    for path in tree(cfg)? {
        assert_eq!(fs::metadata(&path)?.uid(), OWNER, "{}", escaped_path(&path));
    }
    Ok(())
}

#[tokio::test]
async fn root_readers_leave_only_the_owners_files() -> Result<()> {
    if !rustix::process::geteuid().is_root() {
        return Ok(());
    }
    let fx = foreign().await?;
    let export = fx.out("browse.sqlite");
    for args in [
        &["status", "t"][..],
        &["verify", "t"],
        &["verify", "t", "--protection"],
        &["view", "t"],
        &[
            "export",
            "t",
            export.to_str().context("export path")?,
            "--plain",
        ],
        &["prune", "t", "--dry-run", "--keep-last", "1"],
        &["show"],
    ] {
        command(&fx.cfg, args)
            .await
            .with_context(|| format!("{args:?}"))?;
        only_owner(&fx.cfg)?;
    }
    fs::remove_file(fx.cfg.join("t.wkey"))?;
    wkey::unlock(&fx.cfg, "t", || Ok(Zeroizing::new(fx.mnemonic.to_string())))?;
    let out = fx.out("restored");
    let report = fx.restore_all(&out).await?;
    assert!(report.is_complete(), "{report:?}");
    assert_eq!(fs::read(fx.restored(&out, "data"))?, b"saved");
    assert!(!fx.cfg.join("t.wkey").try_exists()?);
    only_owner(&fx.cfg)
}

#[tokio::test]
async fn mixed_ownership_keeps_export_and_key_outside() -> Result<()> {
    if !rustix::process::geteuid().is_root() {
        return Ok(());
    }
    for root_catalog in [true, false] {
        let fx = mixed(root_catalog).await?;
        let inside = fx.cfg.join("inside");
        let outside = fx.out("browse");
        let inside = inside.to_str().context("inside path")?;
        let outside = outside.to_str().context("outside path")?;
        for args in [
            &["export", "t", inside, "--plain"][..],
            &["export", "t", outside, "--key-file", inside],
        ] {
            let err = command(&fx.cfg, args)
                .await
                .err()
                .context("allowed export")?;
            assert!(
                format!("{err:#}").contains("outside the backup owner"),
                "{args:?}: {err:#}"
            );
        }
    }
    Ok(())
}

async fn mixed(root_catalog: bool) -> Result<Fixture> {
    if root_catalog {
        let fx = backed_up(&[("data", b"saved")], 1).await?;
        chown(&fx.cfg, Some(Uid::from_raw(OWNER)), None)?;
        Ok(fx)
    } else {
        let fx = foreign().await?;
        chown(&fx.cfg, Some(Uid::from_raw(0)), None)?;
        Ok(fx)
    }
}

#[tokio::test]
async fn foreign_restore_plan_is_private_while_reading_packs() -> Result<()> {
    const CHILD: &str = "BACKUP_TEST_FOREIGN_SCRATCH";
    if !rustix::process::geteuid().is_root() {
        return Ok(());
    }
    let Ok(layout) = std::env::var(CHILD) else {
        for layout in ["foreign", "root-catalog", "root-directory"] {
            let base = tempfile::tempdir()?;
            let child = std::process::Command::new(std::env::current_exe()?)
                .args([
                    "--exact",
                    std::thread::current().name().context("test name")?,
                ])
                .env(CHILD, layout)
                .env("TMPDIR", base.path())
                .output()?;
            ensure!(
                child.status.success()
                    && String::from_utf8_lossy(&child.stdout).contains("1 passed"),
                "{layout}: {child:?}"
            );
        }
        return Ok(());
    };
    let uniform = layout == "foreign";
    let fx = if uniform {
        foreign().await?
    } else {
        mixed(layout == "root-catalog").await?
    };

    let out = fx.out("interrupted");
    let stop = Stop::at(Point::Pack(0));
    let mut restoring = Box::pin(STOP.scope(stop.clone(), fx.restore_all(&out)));
    tokio::select! {
        () = stop.reached.notified() => {}
        done = &mut restoring => return Err(anyhow!("no pack read: {done:?}")),
    }
    if uniform {
        only_owner(&fx.cfg)?;
    }
    let plans = crate::engine::scratch::existing_scratch(&std::env::temp_dir(), |_| {});
    let [plan] = plans.as_slice() else {
        return Err(anyhow!("expected one private plan: {plans:?}"));
    };
    assert_eq!(plan.metadata()?.mode() & 0o777, 0o700);
    assert!(plan.join("plan.sqlite").is_file());
    Ok(())
}
