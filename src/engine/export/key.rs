//! A recipient made for an export. Only its 24 words leave the program.

use super::made::Made;
use crate::{
    engine::ownership::ReaderBase,
    format1::{text::SecretText, tree::Root, words::Words},
    utils::format::escaped_path,
};
use anyhow::{Context, Result, anyhow, bail};
use rustix::{
    fd::OwnedFd,
    fs::{FileType, Mode, OFlags, fstat, open, openat},
    io::Errno,
};
use std::{
    fs::File,
    io::{self, Read, Write},
    path::Path,
};
use zeroize::Zeroizing;

/// Bound the key-file read (including whitespace and the final newline).
const FILE_LIMIT: usize = 4096;

/// A key that opens sealed exports.
pub struct ViewKey {
    text: SecretText,
    pub(super) root: Root,
}

impl std::fmt::Debug for ViewKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ViewKey(..)")
    }
}

impl ViewKey {
    /// A fresh key from the operating system's random source.
    ///
    /// # Errors
    /// Returns an error if a phrase cannot be generated.
    pub fn random() -> Result<Self> {
        Self::from_words(Words::generate()?)
    }

    fn from_words(words: Words) -> Result<Self> {
        Ok(Self {
            text: words.to_text()?,
            root: Root::from_words(words)?,
        })
    }

    /// The canonical export phrase.
    #[must_use]
    pub fn text(&self) -> &str {
        self.text.expose()
    }

    /// The recipient of these words, normalized as any other format-1 phrase.
    ///
    /// # Errors
    /// Returns an error if `text` is not the text of a key.
    pub fn parse(text: &[u8]) -> Result<Self> {
        Self::from_words(Words::parse(SecretText::new(
            std::str::from_utf8(text)?.to_owned(),
        ))?)
    }

    /// The key in the key file `path`, and whether it was made now: a file
    /// that does not exist is created, readable and writable by its owner
    /// alone, with a fresh key. One that exists is taken only if it is a
    /// regular file, not a link, that neither group nor others can reach.
    ///
    /// # Errors
    /// Returns an error if the file is refused, cannot be read or made, or
    /// does not hold a key.
    pub fn from_file(path: &Path) -> Result<(Self, bool)> {
        Self::from_file_outside(path, None)
    }

    pub(super) fn from_file_outside(path: &Path, excluded: Option<&Path>) -> Result<(Self, bool)> {
        let directory = if let Some(config) = excluded {
            // Even an existing key must be outside. Creation checks its own fd.
            let parent = path
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."));
            Some(ReaderBase::checked_directory(config, parent)?)
        } else {
            None
        };
        match Self::read(path, directory.as_ref())? {
            Some(key) => Ok((key, false)),
            None => Ok((Self::create_with(path, excluded, write_key)?, true)),
        }
    }

    /// The key in the key file `path`, which has to exist; it is taken as
    /// [`ViewKey::from_file`] takes one.
    ///
    /// # Errors
    /// Returns an error if there is no such file, it is refused or cannot be
    /// read, or does not hold a key.
    pub fn in_file(path: &Path) -> Result<Self> {
        Self::read(path, None)?
            .ok_or_else(|| anyhow!("There is no key file {}", escaped_path(path)))
    }

    /// The key in the key file `path`; `None` when there is no file there.
    fn read(path: &Path, directory: Option<&OwnedFd>) -> Result<Option<Self>> {
        let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
        let opened = match directory {
            Some(dir) => openat(dir, super::made::file_name(path)?, flags, Mode::empty()),
            None => open(path, flags, Mode::empty()),
        };
        let file = match opened {
            Ok(file) => File::from(file),
            Err(Errno::NOENT) => return Ok(None),
            // A link at the end of the path: ELOOP, or EMLINK on FreeBSD.
            Err(Errno::LOOP | Errno::MLINK) => {
                bail!(
                    "The key file {} is a link: name the file itself",
                    escaped_path(path)
                )
            }
            Err(err) => {
                return Err(anyhow::Error::from(err))
                    .with_context(|| format!("Cannot open the key file {}", escaped_path(path)));
            }
        };
        let stat = fstat(&file)?;
        if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile {
            bail!("The key file {} is not a regular file", escaped_path(path));
        }
        if Mode::from_raw_mode(stat.st_mode).intersects(Mode::RWXG | Mode::RWXO) {
            bail!(
                "The key file {} can be reached by group or others: make it readable by its \
                 owner alone (chmod 600)",
                escaped_path(path)
            );
        }
        let mut text = Zeroizing::new(Vec::new());
        file.take(u64::try_from(FILE_LIMIT)? + 1)
            .read_to_end(&mut text)
            .with_context(|| format!("Cannot read the key file {}", escaped_path(path)))?;
        anyhow::ensure!(text.len() <= FILE_LIMIT, "The key file is too long");
        let key = Self::parse(&text)
            .with_context(|| format!("The key file {} holds no view key", escaped_path(path)))?;
        Ok(Some(key))
    }

    /// A fresh key in a new file at `path`, owner-only; a file that cannot be
    /// written whole is removed (as [`Made`] removes a file).
    fn create_with(
        path: &Path,
        excluded: Option<&Path>,
        write: impl FnOnce(&File, &Self) -> io::Result<()>,
    ) -> Result<Self> {
        let trouble = || format!("Cannot make the key file {}", escaped_path(path));
        let key = Self::random()?;
        let made = Made::create_outside(path, excluded).with_context(trouble)?;
        let written = write(made.file(), &key)
            .map_err(anyhow::Error::from)
            .and_then(|()| made.sync());
        match written {
            Ok(()) => Ok(key),
            Err(err) => Err(made.discard(err.context(trouble()))),
        }
    }
}

/// The text of `key` and a newline.
fn write_key(mut file: &File, key: &ViewKey) -> io::Result<()> {
    file.write_all(key.text().as_bytes())?;
    file.write_all(b"\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, os::unix::fs::PermissionsExt};

    #[test]
    fn a_key_is_its_text() -> Result<()> {
        let key = ViewKey::random()?;
        let text = key.text();
        assert_eq!(text.split_ascii_whitespace().count(), 24);
        assert_eq!(ViewKey::parse(text.as_bytes())?.text(), text);
        assert_eq!(ViewKey::parse(format!("{text}\n").as_bytes())?.text(), text);
        for wrong in [
            format!("{text} one"),
            format!("{text}="),
            text.split_once(' ').unwrap_or_default().1.to_owned(),
            String::new(),
        ] {
            assert!(ViewKey::parse(wrong.as_bytes()).is_err());
        }
        Ok(())
    }

    /// A missing key file is made owner-only with a key that it then gives
    /// again; one that others can reach, a link to one, or something other
    /// than a file is refused.
    #[test]
    fn a_key_file_is_made_once_and_kept_private() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("view.key");
        let (made, created) = ViewKey::from_file(&path)?;
        assert!(created);
        assert_eq!(fs::metadata(&path)?.permissions().mode() & 0o777, 0o600);
        let (again, created) = ViewKey::from_file(&path)?;
        assert!(!created);
        assert_eq!(again.text(), made.text());

        let link = dir.path().join("link.key");
        std::os::unix::fs::symlink(&path, &link)?;
        assert!(ViewKey::from_file(&link).is_err());
        let dangling = dir.path().join("dangling.key");
        std::os::unix::fs::symlink(dir.path().join("none"), &dangling)?;
        assert!(ViewKey::from_file(&dangling).is_err());
        assert!(!dir.path().join("none").exists());

        for mode in [0o640, 0o604, 0o620] {
            fs::set_permissions(&path, fs::Permissions::from_mode(mode))?;
            assert!(ViewKey::from_file(&path).is_err(), "{mode:o}");
        }
        assert!(ViewKey::from_file(dir.path()).is_err());
        assert!(ViewKey::in_file(&dir.path().join("absent.key")).is_err());
        assert!(!dir.path().join("absent.key").exists());
        Ok(())
    }

    #[test]
    fn existing_key_is_read_from_the_checked_parent() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let config = tmp.path().join("config");
        let outside = tmp.path().join("outside");
        fs::create_dir(&config)?;
        fs::create_dir(&outside)?;
        let path = outside.join("view.key");
        let (key, _) = ViewKey::from_file(&path)?;
        ViewKey::from_file(&config.join("view.key"))?;
        let held = ReaderBase::checked_directory(&config, &outside)?;
        fs::rename(&outside, tmp.path().join("moved"))?;
        std::os::unix::fs::symlink(&config, &outside)?;
        let found = ViewKey::read(&path, Some(&held))?.context("lost the key")?;
        assert_eq!(found.text(), key.text());
        Ok(())
    }

    /// A key file that cannot be written is removed, but what took its name
    /// meanwhile is not.
    #[test]
    fn a_failed_key_file_leaves_what_took_its_name() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("view.key");
        let failed = |_: &File, _: &ViewKey| Err(io::Error::other("the disk is full"));
        assert!(ViewKey::create_with(&path, None, failed).is_err());
        assert!(!path.exists());

        let other = dir.path().join("other");
        fs::write(&other, b"someone else's")?;
        let replaced = |_: &File, _: &ViewKey| {
            fs::rename(&other, &path)?;
            Err(io::Error::other("the disk is full"))
        };
        let err = ViewKey::create_with(&path, None, replaced)
            .err()
            .ok_or_else(|| anyhow!("a key file was made"))?;
        assert!(format!("{err:#}").contains("was left in place"), "{err:#}");
        assert_eq!(fs::read(&path)?, b"someone else's");
        Ok(())
    }
}
