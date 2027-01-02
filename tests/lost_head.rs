//! The ways out when the newest catalog head is gone from a destination: the
//! ones the guides give work, and the destination is never taken back as it is.

use anyhow::{Context, Result, ensure};
use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, Output},
};

#[path = "common/secret.rs"]
mod secret;

struct Backup {
    tmp: tempfile::TempDir,
    disk: PathBuf,
    /// Where the newest head was, and where the test keeps it.
    head: (PathBuf, PathBuf),
}

impl Backup {
    /// Two versions on one disk. The content of the first is nowhere else, and
    /// the newest head is gone and found gone by a repair.
    fn without_its_head() -> Result<Self> {
        let tmp = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR"))?;
        let root = tmp.path().canonicalize()?;
        let (source, disk) = (root.join("file"), root.join("disk"));
        let mut backup = Self {
            tmp,
            disk: disk.clone(),
            head: (PathBuf::new(), root.join("head")),
        };
        fs::write(&source, "first")?;
        backup.run(0, &["new", "t", "-f", text(&source)?, "--to", text(&disk)?])?;
        backup.run(0, &["run", "t"])?;
        fs::write(&source, "second, longer")?;
        backup.run(0, &["run", "t"])?;
        backup.head.0 = newest_head(&disk)?;
        fs::rename(&backup.head.0, &backup.head.1)?;
        backup.run(1, &["verify", "t", "--repair"])?;
        backup.run(1, &["status", "t"])?;
        Ok(backup)
    }

    fn run(&self, code: i32, args: &[&str]) -> Result<Output> {
        let output = Command::new(env!("CARGO_BIN_EXE_backup"))
            .arg("-c")
            .arg(self.tmp.path().join("config"))
            .env_remove("RUST_LOG")
            .env_remove("RUST_BACKTRACE")
            .env_remove("RUST_LIB_BACKTRACE")
            .args(args)
            .output()?;
        ensure!(
            output.status.code() == Some(code),
            "{args:?}: {}",
            secret::shown(&output)
        );
        Ok(output)
    }
}

fn text(path: &Path) -> Result<&str> {
    path.to_str().context("a test path is text")
}

fn newest_head(disk: &Path) -> Result<PathBuf> {
    let mut at = disk.to_path_buf();
    for below in [None, Some("heads"), None] {
        at = match below {
            Some(name) => at.join(name),
            None => fs::read_dir(&at)?.next().context("one entry")??.path(),
        };
    }
    let mut heads = fs::read_dir(&at)?
        .map(|entry| Ok(entry?.path()))
        .collect::<Result<Vec<_>>>()?;
    heads.sort();
    heads.pop().context("a head")
}

#[test]
fn putting_the_head_back_settles_it() -> Result<()> {
    let backup = Backup::without_its_head()?;
    fs::rename(&backup.head.1, &backup.head.0)?;
    backup.run(0, &["run", "t"])?;
    backup.run(0, &["status", "t"])?;
    backup.run(0, &["verify", "t", "--deep"])?;
    Ok(())
}

/// The old place is only read then, and every version is at the new one
/// before the old one is removed.
#[test]
fn a_new_place_takes_over_every_version() -> Result<()> {
    let backup = Backup::without_its_head()?;
    let new = backup.tmp.path().canonicalize()?.join("new");
    // The old one still refuses: the command says so, and adds the new one.
    backup.run(1, &["edit", "t", "--to", text(&new)?])?;
    backup.run(1, &["verify", "t", "--repair"])?;
    backup.run(0, &["edit", "t", "--rm-to", text(&backup.disk)?])?;
    // Nothing below may come from the old place.
    fs::rename(&backup.disk, backup.tmp.path().join("unplugged"))?;
    backup.run(0, &["run", "t"])?;
    backup.run(0, &["verify", "t", "--deep"])?;
    backup.run(0, &["status", "t"])?;
    Ok(())
}

/// The marker stays, and with it the floor: nothing is published there.
#[test]
fn the_same_place_is_not_taken_back() -> Result<()> {
    let backup = Backup::without_its_head()?;
    let disk = text(&backup.disk)?;
    backup.run(0, &["edit", "t", "--rm-to", disk])?;
    backup.run(1, &["edit", "t", "--to", disk])?;
    let refused = backup.run(1, &["run", "t"])?;
    ensure!(String::from_utf8(refused.stderr)?.contains("behind its recorded floor"));
    Ok(())
}

/// An older copy of the whole disk came back, and the newest head alone was
/// put back into it: the next catalog there takes over nothing that is gone.
#[test]
fn a_head_put_back_alone_is_not_taken_for_a_whole_destination() -> Result<()> {
    let tmp = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR"))?;
    let root = tmp.path().canonicalize()?;
    let (source, disk, old) = (root.join("file"), root.join("disk"), root.join("old"));
    let backup = Backup {
        tmp,
        disk: disk.clone(),
        head: (PathBuf::new(), root.join("whole")),
    };
    fs::write(&source, "first")?;
    backup.run(0, &["new", "t", "-f", text(&source)?, "--to", text(&disk)?])?;
    backup.run(0, &["run", "t"])?;
    copy(&disk, &old)?;
    fs::write(&source, "second, longer")?;
    backup.run(0, &["run", "t"])?;
    let head = newest_head(&disk)?;
    fs::rename(&disk, &backup.head.1)?;
    fs::rename(&old, &disk)?;
    backup.run(1, &["run", "t"])?;
    fs::copy(newest_head(&backup.head.1)?, &head)?;

    // A run alone publishes a catalog with every piece of it.
    backup.run(0, &["run", "t"])?;
    let checked = backup.run(1, &["verify", "t"])?;
    let checked = String::from_utf8(checked.stdout)?;
    ensure!(!checked.contains("catalog piece"), "{checked}");
    // The repair finds what else is gone, and supplies it from the source.
    let told = backup.run(0, &["verify", "t", "--repair"])?;
    ensure!(String::from_utf8(told.stdout)?.contains("gone"));
    backup.run(0, &["verify", "t", "--deep"])?;
    backup.run(0, &["status", "t"])?;
    Ok(())
}

fn copy(from: &Path, to: &Path) -> Result<()> {
    fs::create_dir(to)?;
    for entry in fs::read_dir(from)? {
        let entry = entry?;
        let new = to.join(entry.file_name());
        if entry.file_type()?.is_dir() {
            copy(&entry.path(), &new)?;
        } else {
            fs::copy(entry.path(), new)?;
        }
    }
    fs::set_permissions(to, fs::metadata(from)?.permissions())?;
    Ok(())
}
