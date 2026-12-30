//! A disposable pair, never a saved recovery image. The directory and its
//! ancestors are trusted not to substitute entries while the locks are held.
use super::{Input, Inputs};
use crate::{engine, utils::format::escaped_path};
use anyhow::{Context, Result};
use rustix::{
    fd::OwnedFd,
    fs::{self, AtFlags, Mode, OFlags},
    io::Errno,
};
use std::{
    fs::File,
    io::{self, Read as _, Write as _},
    os::fd::IntoRawFd as _,
    path::{Path, PathBuf},
};

const MAIN: &str = "x.db";
const JOURNAL: &str = "x.db-journal";

impl Inputs {
    pub(super) fn on_copy<T>(
        self,
        parent: &Path,
        base: &OwnedFd,
        read: impl FnOnce(&Path) -> Result<T>,
    ) -> Result<(T, PathBuf, String)> {
        let input = i128::from(self.main.before.st_size) + i128::from(self.journal.before.st_size);
        let playback = i128::from(self.journal.before.st_size) + i128::from(self.original_bytes);
        let required = playback.max(input);
        let available = fs::fstatvfs(base).map_or_else(
            |_| "unknown".to_owned(),
            |s| (u128::from(s.f_bavail) * u128::from(s.f_frsize)).to_string(),
        );
        let space = format!(
            "Rollback trial: {input} input bytes, {} original catalog bytes; allow {required} bytes for both files before overhead; {available} bytes available before copying (filesystem overhead and quotas not included)",
            self.original_bytes
        );
        let result = (|| {
            let resolved = parent.canonicalize()?;
            let pin = fs::fstat(base)?;
            anyhow::ensure!(
                super::same_file(&pin, &fs::lstat(&resolved)?),
                "Configuration directory changed before rollback trial"
            );
            let found = self.copy_and_read(&resolved, base, read)?;
            #[cfg(test)]
            super::super::restart::boundary::before_live(parent, &resolved)?;
            anyhow::ensure!(
                super::same_file(&pin, &fs::lstat(parent)?)
                    && super::same_file(&pin, &fs::lstat(&resolved)?),
                "Configuration directory changed before live rollback"
            );
            self.main.check(base)?;
            self.journal.check(base)?;
            for suffix in ["-wal", "-shm"] {
                super::exclude(base, &format!("{}{suffix}", self.main.name), suffix)?;
            }
            Ok((found, resolved.join(&self.main.name)))
        })();
        // Last pre-write operations: do not authorize playback if an inspected
        // input fails to close. Neither pathname is resolved or reopened here.
        let main = close(self.main.file);
        #[cfg(test)]
        let main = main.and_then(|()| super::tests::fault("input-close"));
        let result = after(result, main.context("Cannot close inspected catalog"));
        let result = after(
            result,
            close(self.journal.file).context("Cannot close inspected journal"),
        );
        let (found, path) = result.map_err(|err| {
            if err.is::<super::super::super::UnsupportedFormat>() && err.chain().len() == 1 {
                err
            } else {
                err.context(space.clone())
            }
        })?;
        Ok((found, path, space))
    }

    fn copy_and_read<T>(
        &self,
        parent: &Path,
        base: &OwnedFd,
        read: impl FnOnce(&Path) -> Result<T>,
    ) -> Result<T> {
        let mut stderr = io::stderr();
        if let Some(warning) = engine::rollback_remnants(parent, |w| {
            let _ = writeln!(stderr, "{w}");
        }) {
            writeln!(stderr, "{warning}")?;
        }
        let name = format!("{}{:032x}", engine::ROLLBACK_PREFIX, rand::random::<u128>());
        let path = parent.join(&name);
        fs::mkdirat(base, &name, Mode::RWXU)?;
        let mut directory = None;
        let mut main = None;
        let mut journal = None;
        let mut pager = false;
        let result = (|| {
            let dir = directory.insert(fs::openat(
                base,
                &name,
                OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::RDONLY,
                Mode::empty(),
            )?);
            fs::fchmod(&*dir, Mode::RWXU)?;
            let stat = fs::fstat(&*dir)?;
            anyhow::ensure!(
                super::same_file(&stat, &fs::lstat(&path)?)
                    && stat.st_dev == fs::fstat(base)?.st_dev,
                "Trial directory is not on the configuration filesystem at its new name"
            );
            self.main.copy_to(dir, MAIN, &mut main)?;
            #[cfg(test)]
            super::tests::begin_journal();
            self.journal.copy_to(dir, JOURNAL, &mut journal)?;
            self.main.check(base)?;
            self.journal.check(base)?;
            #[cfg(test)]
            super::super::restart::copied(&path.join(MAIN))?;
            pager = true;
            read(&path.join(MAIN))
        })();
        let cleanup = (|| -> Result<()> {
            let dir = directory
                .as_ref()
                .context("Private directory identity not established")?;
            anyhow::ensure!(
                super::same_file(
                    &fs::fstat(dir)?,
                    &fs::statat(base, &name, AtFlags::SYMLINK_NOFOLLOW)?
                ),
                "Private directory changed"
            );
            let copies = [(MAIN, main.as_ref()), (JOURNAL, journal.as_ref())]
                .into_iter()
                .filter(|(_, owned)| owned.is_some());
            let sidecars = ["x.db-wal", "x.db-shm"]
                .into_iter()
                .filter(|_| pager)
                .map(|entry| (entry, None));
            let mut removed = Ok(());
            for (entry, owned) in copies.chain(sidecars) {
                removed = after(
                    removed,
                    remove_file(dir, entry, owned)
                        .with_context(|| format!("Cannot remove {entry}")),
                );
            }
            if let Err(err) = fs::unlinkat(base, &name, AtFlags::REMOVEDIR) {
                removed = after(removed, Err(err).context("Cannot remove private directory"));
                removed = after(removed, remnants(dir));
            }
            removed
        })();
        let result = after(
            result,
            cleanup
                .with_context(|| format!("Cannot remove rollback trial {}", escaped_path(&path))),
        );
        if let Some(dir) = directory {
            after(
                result,
                close(File::from(dir)).context("Cannot close private directory"),
            )
        } else {
            result
        }
    }
}

impl Input {
    fn copy_to(&self, directory: &OwnedFd, name: &str, owned: &mut Option<fs::Stat>) -> Result<()> {
        let mode = Mode::RUSR | Mode::WUSR;
        let mut output = File::from(fs::openat(
            directory,
            name,
            OFlags::WRONLY | OFlags::EXCL | OFlags::CREATE | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            mode,
        )?);
        let result = (|| -> Result<()> {
            *owned = Some(fs::fstat(&output)?);
            fs::fchmod(&output, mode)?;
            let len = u64::try_from(self.before.st_size)?;
            let source = &self.file;
            #[cfg(test)]
            let source = super::tests::source(source);
            let mut source = source;
            let copied = {
                let sink = &mut output;
                #[cfg(test)]
                let sink = &mut super::tests::sink(sink);
                io::copy(&mut (&mut source).take(len), sink)?
            };
            anyhow::ensure!(
                copied == len && output.metadata()?.len() == len,
                "Short copy of {name}"
            );
            anyhow::ensure!(
                source.read(&mut [0])? == 0,
                "Unexpected growth copying {name}"
            );
            #[cfg(test)]
            super::tests::fault("sync")?;
            output.sync_all()?;
            Ok(())
        })();
        let closed = close(output);
        #[cfg(test)]
        let closed = closed.and_then(|()| super::tests::fault("close"));
        after(
            result.with_context(|| format!("Cannot copy {}", self.name)),
            closed.with_context(|| format!("Cannot close private {name}")),
        )
    }
}

// Drop cannot report delayed I/O errors. Transfer sole ownership; never retry close.
pub(super) fn close(file: File) -> io::Result<()> {
    // SAFETY: into_raw_fd transfers one valid descriptor, consumed exactly once.
    if unsafe { libc::close(file.into_raw_fd()) } == -1 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn remove_file(dir: &OwnedFd, entry: &str, owned: Option<&fs::Stat>) -> Result<()> {
    match fs::statat(dir, entry, AtFlags::SYMLINK_NOFOLLOW) {
        Err(Errno::NOENT) => return Ok(()),
        Err(e) => return Err(e.into()),
        Ok(stat) => anyhow::ensure!(
            owned.is_none_or(|original| super::same_file(&stat, original))
                && fs::FileType::from_raw_mode(stat.st_mode) == fs::FileType::RegularFile
                && stat.st_uid == rustix::process::geteuid().as_raw(),
            "Unexpected private entry {entry}"
        ),
    }
    #[cfg(test)]
    if entry == MAIN {
        super::tests::fault("unlink-main")?;
    }
    fs::unlinkat(dir, entry, AtFlags::empty())?;
    Ok(())
}

fn remnants(dir: &OwnedFd) -> Result<()> {
    use std::{ffi::OsStr, os::unix::ffi::OsStrExt as _};
    let mut names = Vec::new();
    let mut result = Ok(());
    for entry in fs::Dir::read_from(dir).context("Cannot list trial remnants")? {
        match entry {
            Ok(entry) => {
                let bytes = entry.file_name().to_bytes();
                if !matches!(bytes, b"." | b"..") {
                    names.push(escaped_path(Path::new(OsStr::from_bytes(bytes))));
                }
            }
            Err(err) => {
                result = Err(err).context("Cannot finish listing trial remnants");
                break;
            }
        }
    }
    if !names.is_empty() {
        return after(
            Err(anyhow::anyhow!("Remaining entries: {}", names.join(", "))),
            result,
        );
    }
    result
}

// A secondary failure must not hide an earlier one, notably the name of a remnant.
pub(super) fn after<T>(result: Result<T>, cleanup: Result<()>) -> Result<T> {
    match (result, cleanup) {
        (result, Ok(())) => result,
        (Ok(_), Err(err)) => Err(err),
        (Err(first), Err(last)) => Err(first.context(format!("{last:#}"))),
    }
}
