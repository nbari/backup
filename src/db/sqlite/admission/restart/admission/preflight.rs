use super::{opens, refusal};
use crate::db::sqlite::admission::restart::hot::command;
use anyhow::{Result, ensure};
use rustix::fs::{Gid, Uid, chown};
use std::{
    fs,
    os::unix::fs::{MetadataExt as _, PermissionsExt as _, symlink},
    path::Path,
};

async fn refused(dir: &Path, args: &str, condition: &str) -> Result<()> {
    let err = refusal(Box::pin(command(dir, args)).await)?;
    assert_eq!(opens::take(), (0, 0), "{args}: {err:#}");
    let message = format!("{err:#}");
    assert!(message.contains(condition), "{args}: {message}");
    assert!(message.contains("sidecars together"), "{args}: {message}");
    Ok(())
}

pub(super) async fn check(dir: &Path, journal: &Path, original: &[u8]) -> Result<()> {
    let saved = dir.join("saved-journal");
    fs::rename(journal, &saved)?;
    for kind in ["directory", "link", "fifo"] {
        match kind {
            "directory" => fs::create_dir(journal)?,
            "link" => symlink(&saved, journal)?,
            _ => ensure!(
                std::process::Command::new("mkfifo")
                    .arg(journal)
                    .status()?
                    .success()
            ),
        }
        for args in ["status t", "run t"] {
            refused(dir, args, "not a regular file").await?;
        }
        if kind == "directory" {
            fs::remove_dir(journal)?;
        } else {
            fs::remove_file(journal)?;
        }
    }
    fs::rename(saved, journal)?;
    if rustix::process::geteuid().is_root() {
        let main = fs::symlink_metadata(dir.join("t.db"))?;
        let initial = fs::symlink_metadata(journal)?;
        for (uid, gid, mode) in [
            (65534, 65534, 0o640),
            (65534, main.gid(), 0o640),
            (main.uid(), 65534, 0o640),
            (main.uid(), main.gid(), 0o4755),
            (main.uid(), main.gid(), 0o2755),
        ] {
            chown(journal, Some(Uid::from_raw(uid)), Some(Gid::from_raw(gid)))?;
            fs::set_permissions(journal, fs::Permissions::from_mode(mode))?;
            let metadata = || -> Result<_> {
                let s = fs::symlink_metadata(journal)?;
                Ok((s.uid(), s.gid(), s.mode() & 0o7777))
            };
            assert_eq!(metadata()?, (uid, gid, mode));
            for args in ["status t", "run t"] {
                refused(dir, args, &format!("uid {uid} gid {gid} mode {mode:04o}")).await?;
                assert_eq!(metadata()?, (uid, gid, mode), "{args}");
                assert!(fs::read(journal)? == original, "{args}: journal changed");
            }
        }
        chown(
            journal,
            Some(Uid::from_raw(initial.uid())),
            Some(Gid::from_raw(initial.gid())),
        )?;
        fs::set_permissions(journal, initial.permissions())?;
    }
    Ok(())
}
