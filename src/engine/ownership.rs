use crate::utils::{format::escaped_path, stat::account};
use anyhow::{Context, Result, anyhow};
use rustix::{
    fd::OwnedFd,
    fs::{AtFlags, FileType, Mode, OFlags, Stat, fstat, open, openat, statat},
    io::Errno,
    process::geteuid,
};
use std::{
    fmt,
    path::{Path, PathBuf},
};

#[cfg(test)]
pub(crate) mod tests;

pub(crate) fn owns(db: &Path) -> Result<bool> {
    let config = db.parent().context("Catalog has no directory")?;
    let uid = geteuid().as_raw();
    Ok(rustix::fs::stat(db)?.st_uid == uid && rustix::fs::stat(config)?.st_uid == uid)
}

#[cfg(test)]
fn catalog_uid(config: &Path, name: &str) -> Result<u32> {
    match rustix::fs::stat(config.join(format!("{name}.db"))) {
        Ok(stat) => Ok(stat.st_uid),
        Err(Errno::NOENT) => Ok(geteuid().as_raw()),
        Err(err) => Err(err.into()),
    }
}

pub(super) use crate::utils::stat::check_owner;

/// Compare the open base and its ancestors with the configuration directory
/// by device and file number. This catches a second mount of that directory,
/// not a separate bind mount of a child. Trust the base and its ancestors.
pub(super) fn outside_config(config: &Path, directory: &Path, base: &OwnedFd) -> Result<()> {
    use super::walk::directory_identity;
    let forbidden = directory_identity(&rustix::fs::stat(config)?);
    outside_directory(base, forbidden).and_then(|outside| {
        anyhow::ensure!(
            outside,
            "Choose a directory outside the backup owner's configuration directory: {}",
            escaped_path(directory)
        );
        Ok(())
    })
}

pub(super) fn outside_directory(base: &OwnedFd, forbidden: (u64, u64)) -> Result<bool> {
    use super::walk::directory_identity;
    let root = directory_identity(&rustix::fs::stat("/")?);
    let flags = super::walk::search_only() | OFlags::DIRECTORY | OFlags::CLOEXEC;
    let mut here = base.try_clone()?;
    loop {
        let id = directory_identity(&fstat(&here)?);
        if id == forbidden {
            return Ok(false);
        }
        if id == root {
            return Ok(true);
        }
        here = openat(&here, "..", flags, Mode::empty())?;
    }
}

pub(super) struct ReaderBase {
    pub path: PathBuf,
    pub external: Option<OwnedFd>,
}

impl ReaderBase {
    /// Hold the directory checked by `outside_config` for a relative open.
    pub(super) fn checked_directory(config: &Path, path: &Path) -> Result<OwnedFd> {
        let base = Self::open_directory(path)?;
        outside_config(config, path, &base)?;
        Ok(base)
    }

    pub(super) fn open_directory(path: &Path) -> Result<OwnedFd> {
        let flags = super::walk::search_only() | OFlags::DIRECTORY | OFlags::CLOEXEC;
        Ok(open(path, flags, Mode::empty())?)
    }

    pub(super) fn external(config: &Path, path: PathBuf) -> Result<Self> {
        let base = Self::checked_directory(config, &path)?;
        Ok(Self {
            path,
            external: Some(base),
        })
    }
}

pub(super) fn reader_base(db: &Path, requested: Option<&Path>) -> Result<ReaderBase> {
    let config = db.parent().context("Catalog has no directory")?;
    if owns(db)? {
        return Ok(ReaderBase {
            path: requested.unwrap_or(config).to_path_buf(),
            external: None,
        });
    }
    let base = requested.map_or_else(std::env::temp_dir, Path::to_path_buf);
    ReaderBase::external(config, base)
}

#[derive(Debug)]
pub(crate) struct Refused {
    path: PathBuf,
    reason: Reason,
}

#[derive(Debug, PartialEq, Eq)]
enum Reason {
    ForeignDirectory { owner: u32, caller: u32 },
    ForeignCatalog { catalog: u32, directory: u32 },
    Shared,
    NotDirectory,
    NotRegular,
}

impl Reason {
    fn at(self, config: &Path, name: &str) -> Refused {
        let path = match self {
            Self::NotRegular | Self::ForeignCatalog { .. } => config.join(format!("{name}.db")),
            Self::NotDirectory | Self::Shared | Self::ForeignDirectory { .. } => config.to_owned(),
        };
        Refused { path, reason: self }
    }
}

impl fmt::Display for Refused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let path = escaped_path(&self.path);
        f.write_str("Cannot write this backup: ")?;
        match self.reason {
            Reason::ForeignDirectory { owner, caller } => {
                let owner = account(owner);
                write!(
                    f,
                    "its configuration directory belongs to {owner}. Run this command as {owner} \
                     only if any existing catalog also belongs to that user:\n{path}"
                )?;
                if caller == 0 {
                    f.write_str("\nTo back up files only root can read, create a separate backup in root's default configuration directory with its own destination.")?;
                }
                Ok(())
            }
            Reason::ForeignCatalog { catalog, directory } => write!(
                f,
                "the catalog belongs to {}, but the configuration directory belongs to {}. \
                Both must belong to the user running this command. Stop backup commands and \
                have the administrator check which account should own \
                both before changing ownership. Catalog:\n{path}",
                account(catalog),
                account(directory)
            ),
            Reason::Shared => write!(
                f,
                "the configuration directory allows group or other users to write. \
                Remove group and other write permission from this directory, then retry:\n{path}"
            ),
            Reason::NotDirectory => write!(
                f,
                "the configuration path is not a directory or is a symbolic link. \
                Specify the directory itself:\n{path}"
            ),
            Reason::NotRegular => write!(
                f,
                "the catalog is not a regular file or is a symbolic link. \
                Check this entry before retrying; backup will not follow or replace it:\n{path}"
            ),
        }
    }
}

impl std::error::Error for Refused {}

#[derive(Clone, Copy)]
struct Entry {
    uid: u32,
    kind: FileType,
    mode: Mode,
}

impl From<Stat> for Entry {
    fn from(stat: Stat) -> Self {
        Self {
            uid: stat.st_uid,
            kind: FileType::from_raw_mode(stat.st_mode),
            mode: Mode::from_raw_mode(stat.st_mode),
        }
    }
}

fn allow(euid: u32, directory: Entry, catalog: Option<Entry>) -> Result<(), Reason> {
    let reason = if directory.kind != FileType::Directory {
        Reason::NotDirectory
    } else if directory.uid != euid {
        Reason::ForeignDirectory {
            owner: directory.uid,
            caller: euid,
        }
    } else if directory.mode.intersects(Mode::WGRP | Mode::WOTH) {
        Reason::Shared
    } else if let Some(file) = catalog {
        if file.kind != FileType::RegularFile {
            Reason::NotRegular
        } else if file.uid != euid {
            Reason::ForeignCatalog {
                catalog: file.uid,
                directory: directory.uid,
            }
        } else {
            return Ok(());
        }
    } else {
        return Ok(());
    };
    Err(reason)
}

pub(crate) fn writer(config: &Path, name: &str) -> Result<OwnedFd> {
    super::create::check_name(name).map_err(|err| anyhow!(err))?;
    let path = config.components().collect::<std::path::PathBuf>();
    let flags = super::walk::search_only() | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let directory = open(&path, flags, Mode::empty()).map_err(|err| {
        match rustix::fs::lstat(&path) {
            Ok(stat) => {
                if let Err(reason) = allow(geteuid().as_raw(), stat.into(), None) {
                    return anyhow::Error::new(reason.at(&path, name));
                }
            }
            Err(Errno::NOENT) if err == Errno::NOENT => {
                return anyhow!("No backup named \"{name}\" found. Create a new backup first.");
            }
            Err(_) => {}
        }
        anyhow!(
            "Cannot open configuration directory {}: {err}",
            escaped_path(&path)
        )
    })?;
    let owner = fstat(&directory)?.into();
    let uid = geteuid().as_raw();
    let file = format!("{name}.db");
    if let Err(reason) = allow(uid, owner, None) {
        // Already refused. A no-follow look can improve the advice, never
        // grant access or mask this refusal if the lookup fails.
        if matches!(reason, Reason::ForeignDirectory { .. })
            && let Ok(stat) = statat(&directory, file.as_str(), AtFlags::SYMLINK_NOFOLLOW)
            && FileType::from_raw_mode(stat.st_mode) == FileType::RegularFile
            && stat.st_uid != owner.uid
        {
            return Err(Reason::ForeignCatalog {
                catalog: stat.st_uid,
                directory: owner.uid,
            }
            .at(&path, name)
            .into());
        }
        return Err(reason.at(&path, name).into());
    }
    let catalog = match statat(&directory, file.as_str(), AtFlags::SYMLINK_NOFOLLOW) {
        Ok(stat) => Some(stat.into()),
        Err(Errno::NOENT) => None,
        Err(err) => {
            return Err(err)
                .with_context(|| format!("Cannot inspect {}", escaped_path(&path.join(file))));
        }
    };
    allow(uid, owner, catalog).map_err(|reason| reason.at(&path, name))?;
    for (entry, kind) in [
        (
            format!("{}{file}", super::format1::stage::PREFIX),
            FileType::Directory,
        ),
        (format!("{name}.images"), FileType::Directory),
        (format!("{name}.writer"), FileType::RegularFile),
        (format!(".{name}.tmp.writer"), FileType::RegularFile),
    ] {
        match statat(&directory, entry.as_str(), AtFlags::SYMLINK_NOFOLLOW) {
            Ok(stat) if FileType::from_raw_mode(stat.st_mode) == kind => {
                let at = path.join(&entry);
                check_owner(&at, stat.st_uid, uid)?;
                if kind == FileType::Directory {
                    publication_contents(&directory, &entry, &at)?;
                }
            }
            Ok(_) | Err(Errno::NOENT) => {}
            Err(err) => return Err(err.into()),
        }
    }
    Ok(directory)
}

fn publication_contents(config: &OwnedFd, name: &str, path: &Path) -> Result<()> {
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let dir = openat(config, name, flags, Mode::empty())
        .with_context(|| format!("Cannot open {}", escaped_path(path)))?;
    for entry in rustix::fs::Dir::read_from(&dir)? {
        let entry = entry?;
        let file = entry.file_name();
        if matches!(file.to_bytes(), b"." | b"..") {
            continue;
        }
        match statat(&dir, file, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(stat) if stat.st_uid != geteuid().as_raw() => {
                use std::os::unix::ffi::OsStrExt;
                let path = path.join(std::ffi::OsStr::from_bytes(file.to_bytes()));
                check_owner(&path, stat.st_uid, geteuid().as_raw())?;
            }
            Ok(_) | Err(Errno::NOENT) => {}
            Err(err) => return Err(err.into()),
        }
    }
    Ok(())
}
