//! Shared clap value parsers for backup command arguments.

use crate::storage::{retention::Retention, s3::protection::RetentionMode};
use crate::{storage::DestinationKind, utils::format::escaped_path};
use clap::{
    Arg, Command,
    builder::{TypedValueParser, ValueParser},
    error::ErrorKind,
};
use std::{
    ffi::OsStr,
    fs,
    path::{Path, PathBuf},
    time::Duration,
};

/// Accept a positive whole number of seconds, minutes, hours, days or weeks
/// (`90m`, `36h`, `2d`), as `prune --keep-within` and `status --max-age` take it.
///
/// # Errors
/// Returns a message when the value is not such a duration or overflows.
pub fn duration(value: &str) -> Result<Duration, &'static str> {
    const INVALID: &str = "use a positive integer followed by s, m, h, d, or w";
    let Some((&unit, digits)) = value.as_bytes().split_last() else {
        return Err(INVALID);
    };
    let scale = match unit {
        b's' => 1,
        b'm' => 60,
        b'h' => 3_600,
        b'd' => 86_400,
        b'w' => 604_800,
        _ => return Err(INVALID),
    };
    value
        .get(..digits.len())
        .and_then(positive_number)
        .and_then(|n| n.checked_mul(scale))
        .map(Duration::from_secs)
        .ok_or(INVALID)
}

/// Accept a backup name (see [`crate::engine::create::check_name`]).
#[must_use]
pub fn is_alphanumeric() -> ValueParser {
    ValueParser::from(move |s: &str| -> std::result::Result<String, String> {
        crate::engine::create::check_name(s).map(|()| s.to_string())
    })
}

/// Parses a source path into its canonical form: absolute, with symlinks, `.` and
/// `..` resolved, so it names the same file however it was typed and wherever
/// `run` is started from.
///
/// The path is taken and kept as bytes: neither what was typed nor what it
/// resolves to has to be valid UTF-8. A path that does not exist, or is not of
/// the expected kind, is refused with a message that spells it out on one line
/// (see [`escaped_path`]) instead of echoing it as typed.
#[derive(Clone)]
struct Source {
    kind: &'static str,
    is_kind: fn(&fs::Metadata) -> bool,
}

impl TypedValueParser for Source {
    type Value = PathBuf;

    fn parse_ref(
        &self,
        cmd: &Command,
        _arg: Option<&Arg>,
        value: &OsStr,
    ) -> std::result::Result<PathBuf, clap::Error> {
        let kind = self.kind;
        let invalid = |why: &str| {
            clap::Error::raw(
                ErrorKind::ValueValidation,
                format!("{why}\nSource: '{}'\n", escaped_path(Path::new(value))),
            )
            .with_cmd(cmd)
        };
        let lookup_failed = |err: std::io::Error| {
            if err.kind() == std::io::ErrorKind::NotFound {
                invalid(&format!(
                    "Source {kind} does not exist. Pass an existing {kind} and rerun the command."
                ))
            } else {
                invalid(&format!(
                    "Cannot look up the source {kind}: {err}. Check the source path and \
                     access, then rerun the command."
                ))
            }
        };
        let path = fs::canonicalize(value).map_err(lookup_failed)?;
        let metadata = fs::metadata(&path).map_err(lookup_failed)?;
        if !(self.is_kind)(&metadata) {
            return Err(invalid(&format!(
                "Source exists but is not a {kind}. Pass a {kind} and rerun the command."
            )));
        }
        Ok(path)
    }
}

/// Accept a destination: an `s3://` target as it is, or a directory path, which
/// is made absolute so it names the same place wherever `run` is started from.
/// The directory need not exist yet. A destination is text, so a path that is
/// not valid UTF-8 once it is absolute is refused, and so is the target of a
/// detached destination (`detached:` and 32 hex digits), which names no
/// directory: one of that name is `./detached:…`.
#[must_use]
pub fn destination() -> ValueParser {
    ValueParser::from(|target: &str| -> std::result::Result<String, String> {
        if DestinationKind::of_target(target) == DestinationKind::Detached {
            return Err(format!(
                "{target} is the name of a detached destination, not a directory (a \
                 directory of that name is ./{target})"
            ));
        }
        destination_of(target)
    })
}

/// A destination as [`destination`] takes it.
fn destination_of(target: &str) -> std::result::Result<String, String> {
    if target.is_empty() {
        return Err("A destination cannot be empty".to_string());
    }
    if DestinationKind::of_target(target) == DestinationKind::S3 {
        return Ok(target.to_string());
    }

    // Through its components, so one directory has one spelling: no trailing
    // or doubled separators.
    std::path::absolute(target)
        .map_err(|err| format!("Invalid destination path: {err}"))?
        .components()
        .collect::<PathBuf>()
        .into_os_string()
        .into_string()
        .map_err(|_| "The destination path is not valid UTF-8".to_string())
}

/// Accept a destination to remove: a detached one (`detached:` and the 32 hex
/// digits of its identity, as a recovery names it) as it is, or any
/// destination, as [`destination`] takes it.
#[must_use]
pub fn removed_destination() -> ValueParser {
    ValueParser::from(move |target: &str| -> std::result::Result<String, String> {
        if DestinationKind::of_target(target) == DestinationKind::Detached {
            return Ok(target.to_string());
        }
        destination_of(target)
    })
}

/// Accept a path that exists and is a file, and return its canonical form (see
/// [`Source`]).
#[must_use]
pub fn is_file() -> ValueParser {
    ValueParser::new(Source {
        kind: "file",
        is_kind: fs::Metadata::is_file,
    })
}

/// Accept a path that exists and is a directory, and return its canonical form
/// (see [`Source`]).
#[must_use]
pub fn is_dir() -> ValueParser {
    ValueParser::new(Source {
        kind: "directory",
        is_kind: fs::Metadata::is_dir,
    })
}

/// `--s3-retention TARGET MODE DAYS`: an explicit Object Lock retention at an
/// S3 destination, repeatable.
pub fn s3_retention() -> clap::Arg {
    clap::Arg::new("s3-retention")
        .long("s3-retention")
        .num_args(3)
        .value_names(["TARGET", "MODE", "DAYS"])
        .action(clap::ArgAction::Append)
        .help(
            "Keep what is created at an S3 destination under Object Lock: MODE is `compliance` \
             (recommended) or `governance`, DAYS is 1 to 365; the bucket must have Object Lock \
             on, and a default needs the same mode and no more days than this (repeatable, once \
             per destination)",
        )
}

/// `--clear-s3-retention TARGET`: back to the bucket default, repeatable.
pub fn clear_s3_retention() -> clap::Arg {
    clap::Arg::new("clear-s3-retention")
        .action(clap::ArgAction::Append)
        .long("clear-s3-retention")
        .value_name("TARGET")
        .help(
            "Go back to the bucket default for what is created at an S3 destination from now \
             on (repeatable); it changes no setting of the bucket",
        )
        .value_parser(destination())
}

/// The retentions `--s3-retention` gives, by target.
///
/// # Errors
/// Returns an error for a target that is not a destination, a mode that is
/// not `compliance` or `governance`, or days that are not 1 to 365.
pub fn s3_retention_requests(
    matches: &clap::ArgMatches,
) -> anyhow::Result<Vec<(String, Retention)>> {
    let Some(occurrences) = matches.get_occurrences::<String>("s3-retention") else {
        return Ok(Vec::new());
    };
    occurrences
        .map(|values| {
            let [target, mode, days] = values.collect::<Vec<_>>()[..] else {
                anyhow::bail!("--s3-retention takes a target, a mode and a number of days");
            };
            let target = destination_of(target).map_err(|err| anyhow::anyhow!("{err}"))?;
            let mode = match mode.to_ascii_lowercase().as_str() {
                "compliance" => RetentionMode::Compliance,
                "governance" => RetentionMode::Governance,
                _ => anyhow::bail!("The retention mode is `compliance` or `governance`"),
            };
            let days: u32 = days
                .parse()
                .map_err(|_| anyhow::anyhow!("The retention days are a whole number"))?;
            Ok((target, Retention::new(mode, days)?))
        })
        .collect()
}

pub(super) fn s3_limit() -> clap::Arg {
    clap::Arg::new("s3-limit")
        .long("s3-limit")
        .value_names(["DESTINATION", "BYTES"])
        .num_args(2)
        .action(clap::ArgAction::Append)
        .help("Warn at 80% and 100% of this S3 limit (bytes or K, M, G, T; repeatable)")
}

pub(crate) fn positive_number(value: &str) -> Option<u64> {
    value
        .bytes()
        .all(|byte| byte.is_ascii_digit())
        .then(|| value.parse::<u64>().ok().filter(|&n| n > 0))
        .flatten()
}

pub(crate) fn byte_limit(value: &str) -> Option<u64> {
    let (digits, scale) = match value.as_bytes().last().copied() {
        Some(b'K' | b'k') => (value.get(..value.len() - 1)?, 1 << 10),
        Some(b'M' | b'm') => (value.get(..value.len() - 1)?, 1 << 20),
        Some(b'G' | b'g') => (value.get(..value.len() - 1)?, 1 << 30),
        Some(b'T' | b't') => (value.get(..value.len() - 1)?, 1 << 40),
        _ => (value, 1),
    };
    positive_number(digits)?.checked_mul(scale)
}

#[cfg(test)]
mod tests {
    use super::*;
    use anyhow::{Result, anyhow};

    #[test]
    fn byte_limits_accept_exact_binary_units_and_refuse_overflow() {
        for (value, bytes) in [
            ("9", 9),
            ("2K", 2 << 10),
            ("3M", 3 << 20),
            ("4G", 4 << 30),
            ("5T", 5 << 40),
        ] {
            assert_eq!(byte_limit(value), Some(bytes));
        }
        for value in ["0", "0K", "2KB", "1.5G", "K", "+1", "16777216T"] {
            assert_eq!(byte_limit(value), None, "{value}");
        }
    }

    #[test]
    fn a_destination_path_becomes_absolute_and_a_bucket_stays_as_it_is() -> Result<()> {
        let parse = |value: &str| -> Result<String> {
            let matches = Command::new("t")
                .arg(Arg::new("to").value_parser(destination()))
                .try_get_matches_from(["t", value])?;
            matches
                .get_one::<String>("to")
                .cloned()
                .ok_or_else(|| anyhow!("no value"))
        };

        let here = std::env::current_dir()?;
        assert_eq!(
            parse("store/a")?,
            here.join("store/a").to_string_lossy().into_owned()
        );
        assert_eq!(parse("/mnt//a/")?, "/mnt/a");
        assert_eq!(parse("s3://bucket/prefix")?, "s3://bucket/prefix");
        assert!(parse("").is_err());
        // A detached destination is not one to add: a directory of its name is
        // given as a path.
        let detached = DestinationKind::detached_target(&[0x0f; 16]);
        assert!(parse(&detached).is_err());
        assert_eq!(
            parse(&format!("./{detached}"))?,
            here.join(&detached).to_string_lossy().into_owned()
        );

        Ok(())
    }

    /// A detached destination is removed by the target a recovery gave it;
    /// any other is taken as a destination is.
    #[test]
    fn a_detached_destination_is_removed_by_its_target() -> Result<()> {
        let parse = |value: &str| -> Result<String> {
            let matches = Command::new("t")
                .arg(Arg::new("rm-to").value_parser(removed_destination()))
                .try_get_matches_from(["t", value])?;
            matches
                .get_one::<String>("rm-to")
                .cloned()
                .ok_or_else(|| anyhow!("no value"))
        };
        let detached = DestinationKind::detached_target(&[0x0f; 16]);
        assert_eq!(parse(&detached)?, detached);
        assert_eq!(parse("/mnt//a/")?, "/mnt/a");
        // Anything else is a path, which may begin as one does.
        let here = std::env::current_dir()?;
        assert_eq!(
            parse("detached:photos")?,
            here.join("detached:photos").to_string_lossy().into_owned()
        );
        assert!(parse("").is_err());
        Ok(())
    }

    fn parse(parser: ValueParser, value: &Path) -> Result<PathBuf> {
        let matches = Command::new("t")
            .arg(Arg::new("path").value_parser(parser))
            .try_get_matches_from([OsStr::new("t"), value.as_os_str()])?;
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
        // Whether a regular file can be named with a trailing slash depends on
        // the platform (Linux refuses it, macOS resolves it). Either way nothing
        // but the file's canonical path is ever accepted.
        if let Ok(parsed) = parse(is_file(), &tmp.path().join("file.txt/")) {
            assert_eq!(parsed, fs::canonicalize(&file)?);
        }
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
    fn a_source_that_is_not_utf8_is_kept_byte_for_byte() -> Result<()> {
        use std::os::unix::ffi::OsStrExt;

        let tmp = tempfile::tempdir()?;
        let root = fs::canonicalize(tmp.path())?;
        let dir = root.join(OsStr::from_bytes(b"d\xff"));
        let file = dir.join(OsStr::from_bytes(b"caf\xe9.txt"));
        fs::create_dir(&dir)?;
        fs::write(&file, b"x")?;
        let link = root.join("link.txt");
        std::os::unix::fs::symlink(&file, &link)?;

        // Typed with its raw bytes, or reached through a link with a valid name.
        assert_eq!(parse(is_dir(), &dir)?, dir);
        assert_eq!(parse(is_file(), &file)?, file);
        assert_eq!(parse(is_file(), &link)?, file);

        // An error spells the path out, on one line, and nothing else of it.
        let missing = root.join(OsStr::from_bytes(b"two\nlines\xff"));
        let error = parse(is_file(), &missing)
            .err()
            .ok_or_else(|| anyhow!("a missing file was accepted"))?
            .to_string();
        assert!(
            error.lines().next().is_some_and(|line| {
                line.contains("Source file does not exist")
                    && line.contains("Pass an existing file and rerun")
            }),
            "{error}"
        );
        assert!(error.contains("two\\x0Alines\\xFF'"), "{error}");
        assert!(!error.contains("two\n"), "{error}");
        assert!(!error.contains('\u{FFFD}'), "{error}");
        Ok(())
    }
}
