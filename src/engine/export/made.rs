//! A file a command makes new (an export, an unsealed export, a key file),
//! and removes again on a failure only while its name still names it.
//!
//! The file is made through a descriptor of the directory that names it,
//! which is held, with the descriptor of the file, until the file is removed
//! or kept: removal looks at the name in that directory, compares the device
//! and file number with the file made, and unlinks the name only if they are
//! the same. A name that leads elsewhere by then is left alone, and the
//! failure says so. The file's own descriptor stays open until then, so its
//! number cannot be given to another file in between.
//!
//! What remains: a process that can write that directory can put another
//! file at the name between the comparison and the unlink, and that file is
//! then removed. No system call unlinks a name only if it still names a
//! given file.

use crate::utils::format::escaped_path;
use anyhow::{Result, anyhow, bail};
use rustix::{
    fs::{AtFlags, Mode, OFlags, Stat, fchmod, fstat, fsync, open, openat, statat, unlinkat},
    io::Errno,
};
use std::{
    ffi::OsString,
    fs::File,
    os::{fd::OwnedFd, unix::ffi::OsStrExt},
    path::{Path, PathBuf},
};

/// A file this command made, with the directory that names it.
pub(super) struct Made {
    directory: OwnedFd,
    name: OsString,
    /// As it was given: for messages.
    path: PathBuf,
    file: File,
    /// The device and file number of the file made.
    identity: (i128, i128),
}

fn identity(stat: &Stat) -> (i128, i128) {
    (i128::from(stat.st_dev), i128::from(stat.st_ino))
}

/// The final name for a relative open. `Path::file_name` alone would drop
/// a trailing slash or `/.` and open a different name than the one asked for.
pub(super) fn file_name(path: &Path) -> Result<&std::ffi::OsStr> {
    let bytes = path.as_os_str().as_bytes();
    path.file_name()
        .filter(|_| !bytes.ends_with(b"/") && !bytes.ends_with(b"/."))
        .ok_or_else(|| anyhow!("{} does not name a file", escaped_path(path)))
}

impl Made {
    /// Make `path` new, readable and writable by its owner alone, open to
    /// read and write. What exists there, a link included, is left as it is.
    /// The directories above the last name are taken as the system resolves
    /// them.
    ///
    /// # Errors
    /// Returns an error if `path` names no file, something is there, or the
    /// file cannot be made.
    pub(super) fn create(path: &Path) -> Result<Self> {
        Self::create_outside(path, None)
    }

    pub(super) fn create_outside(path: &Path, excluded: Option<&Path>) -> Result<Self> {
        let cannot = |err: Errno| {
            anyhow::Error::from(std::io::Error::from(err))
                .context(format!("Cannot make {}", escaped_path(path)))
        };
        let name = file_name(path)?.to_os_string();
        let parent = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let directory = open(
            parent,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(cannot)?;
        if let Some(config) = excluded {
            crate::engine::ownership::outside_config(config, parent, &directory)?;
        }
        let flags =
            OFlags::RDWR | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let file = match openat(&directory, &name, flags, Mode::RUSR | Mode::WUSR) {
            Ok(file) => File::from(file),
            Err(Errno::EXIST) => bail!("{} exists: it is never replaced", escaped_path(path)),
            Err(err) => return Err(cannot(err)),
        };
        let identity = identity(&fstat(&file)?);
        let made = Self {
            directory,
            name,
            path: path.to_path_buf(),
            file,
            identity,
        };
        // Whatever the umask took from it: the owner reads and writes it.
        match fchmod(&made.file, Mode::RUSR | Mode::WUSR) {
            Ok(()) => Ok(made),
            Err(err) => Err(made.discard(cannot(err))),
        }
    }

    pub(super) fn file(&self) -> &File {
        &self.file
    }

    /// Sync the file, then the directory that names it.
    ///
    /// # Errors
    /// Returns an error if either cannot be synced.
    pub(super) fn sync(&self) -> Result<()> {
        self.file.sync_all()?;
        fsync(&self.directory)?;
        Ok(())
    }

    /// Remove the file, if its name still names it.
    fn remove(self) -> Result<()> {
        let named = statat(&self.directory, &self.name, AtFlags::SYMLINK_NOFOLLOW)?;
        if identity(&named) != self.identity {
            bail!("its name no longer names the file this command made");
        }
        // The window this module's comment describes is here.
        unlinkat(&self.directory, &self.name, AtFlags::empty())?;
        drop(self.file);
        Ok(())
    }

    /// `err`, once the file is removed; with what was left and why when it
    /// is not.
    pub(super) fn discard(self, err: anyhow::Error) -> anyhow::Error {
        let path = escaped_path(&self.path);
        match self.remove() {
            Ok(()) => err,
            Err(left) => err.context(anyhow!(
                "{path} was left in place ({left:#}) after this failure"
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, os::unix::fs::PermissionsExt};

    /// A file made is new and owner-only; it is removed while its name names
    /// it, and what took its name is left; what exists is never replaced.
    #[test]
    fn only_the_file_made_is_removed() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("made");
        let made = Made::create(&path)?;
        assert_eq!(fs::metadata(&path)?.permissions().mode() & 0o777, 0o600);
        assert!(Made::create(&path).is_err());
        let err = made.discard(anyhow!("failed"));
        assert_eq!(format!("{err:#}"), "failed");
        assert!(!path.exists());

        let made = Made::create(&path)?;
        let other = dir.path().join("other");
        fs::write(&other, b"someone else's")?;
        fs::rename(&other, &path)?;
        let err = made.discard(anyhow!("failed"));
        assert!(format!("{err:#}").contains("was left in place"), "{err:#}");
        assert_eq!(fs::read(&path)?, b"someone else's");

        assert!(Made::create(&dir.path().join("dir/")).is_err());
        // Nothing is made under another spelling than the one asked for.
        for spelled in ["trimmed/.", "trimmed/..", "."] {
            let mut asked = dir.path().as_os_str().to_os_string();
            asked.push("/");
            asked.push(spelled);
            let err = Made::create(Path::new(&asked)).err();
            assert!(
                err.is_some_and(|err| format!("{err:#}").contains("does not name a file")),
                "{spelled}"
            );
        }
        assert!(!dir.path().join("trimmed").exists());
        Ok(())
    }
}
