//! Shared clap value parsers for backup command arguments.

use clap::builder::ValueParser;
use std::{fs, path::PathBuf};

/// Accept a backup name of ASCII alphanumerics and underscores (but not a lone underscore).
#[must_use]
pub fn is_alphanumeric() -> ValueParser {
    ValueParser::from(move |s: &str| -> std::result::Result<String, String> {
        if s == "_" {
            return Err("The name cannot be just an underscore".to_string());
        }

        if s.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
            return Ok(s.to_string());
        }

        Err("Only alphanumeric characters and underscore are allowed".to_string())
    })
}

/// The canonical form of a source path: absolute, with symlinks, `.` and `..`
/// resolved, so it names the same file however it was typed and wherever `run` is
/// started from. `None` if the path does not exist.
///
/// A canonical path that is not valid UTF-8 is refused: the catalog stores paths
/// as text, so it would be recorded under a different name.
fn canonical_source(s: &str) -> std::result::Result<Option<PathBuf>, String> {
    let Ok(path) = fs::canonicalize(s) else {
        return Ok(None);
    };
    if path.to_str().is_none() {
        return Err(format!(
            "Path resolves to a name that is not valid UTF-8: '{s}'"
        ));
    }
    Ok(Some(path))
}

/// Accept a path that exists and is a file, and return its canonical form (see
/// [`canonical_source`]).
#[must_use]
pub fn is_file() -> ValueParser {
    ValueParser::from(move |s: &str| -> std::result::Result<PathBuf, String> {
        match canonical_source(s)? {
            Some(path) if path.is_file() => Ok(path),
            _ => Err(format!("Invalid file path or file does not exist: '{s}'")),
        }
    })
}

/// Accept a path that exists and is a directory, and return its canonical form
/// (see [`canonical_source`]).
#[must_use]
pub fn is_dir() -> ValueParser {
    ValueParser::from(move |s: &str| -> std::result::Result<PathBuf, String> {
        match canonical_source(s)? {
            Some(path) if path.is_dir() => Ok(path),
            _ => Err(format!(
                "Invalid directory path or directory does not exist: '{s}'"
            )),
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use anyhow::{Result, anyhow};
    use clap::{Arg, Command};
    use std::path::Path;

    fn parse(parser: ValueParser, value: &Path) -> Result<PathBuf> {
        let value = value
            .to_str()
            .ok_or_else(|| anyhow!("test path is not UTF-8"))?;
        let matches = Command::new("t")
            .arg(Arg::new("path").value_parser(parser))
            .try_get_matches_from(["t", value])?;
        matches
            .get_one::<PathBuf>("path")
            .cloned()
            .ok_or_else(|| anyhow!("no path parsed"))
    }

    #[test]
    fn sources_are_stored_in_canonical_form() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let root = fs::canonicalize(tmp.path())?;
        let dir = root.join("dir");
        let file = dir.join("file.txt");
        fs::create_dir(&dir)?;
        fs::write(&file, b"x")?;

        // `.`, `..` and a trailing slash name the same directory or file.
        let spelled_dir = root.join("dir").join("..").join(".").join("dir/");
        assert_eq!(parse(is_dir(), &spelled_dir)?, dir);
        let spelled_file = root.join("dir").join(".").join("file.txt");
        assert_eq!(parse(is_file(), &spelled_file)?, file);

        Ok(())
    }

    #[test]
    fn relative_sources_become_absolute() -> Result<()> {
        // "." exists in any working directory.
        let parsed = parse(is_dir(), Path::new("."))?;
        assert!(parsed.is_absolute());
        assert_eq!(parsed, fs::canonicalize(".")?);
        Ok(())
    }

    #[test]
    fn wrong_kind_and_missing_paths_are_rejected() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let file = tmp.path().join("file.txt");
        fs::write(&file, b"x")?;

        assert!(parse(is_dir(), &file).is_err());
        assert!(parse(is_file(), tmp.path()).is_err());
        assert!(parse(is_file(), &tmp.path().join("absent")).is_err());
        // A regular file is never reachable through a trailing slash.
        assert!(parse(is_file(), &tmp.path().join("file.txt/")).is_err());
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn a_symlink_is_stored_as_its_target() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let root = fs::canonicalize(tmp.path())?;
        let target = root.join("target.txt");
        fs::write(&target, b"x")?;
        std::os::unix::fs::symlink(&target, root.join("link.txt"))?;

        assert_eq!(parse(is_file(), &root.join("link.txt"))?, target);
        Ok(())
    }

    // Other platforms' filesystems refuse to create such a name.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_target_that_is_not_utf8_is_rejected() -> Result<()> {
        use std::{ffi::OsStr, os::unix::ffi::OsStrExt};

        let tmp = tempfile::tempdir()?;
        let target = tmp.path().join(OsStr::from_bytes(b"caf\xe9.txt"));
        fs::write(&target, b"x")?;
        let link = tmp.path().join("link.txt");
        std::os::unix::fs::symlink(&target, &link)?;

        // The link's own name is valid UTF-8; what it resolves to is not.
        let error = parse(is_file(), &link)
            .err()
            .ok_or_else(|| anyhow!("a non-UTF-8 target was accepted"))?;
        assert!(error.to_string().contains("not valid UTF-8"));
        Ok(())
    }
}
