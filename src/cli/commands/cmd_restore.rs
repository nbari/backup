use crate::cli::commands::validators;
use clap::{Arg, ArgAction, Command, value_parser};
use std::{ffi::OsString, path::PathBuf};

pub fn command() -> Command {
    Command::new("restore")
        .about("Restore files from a backup into a directory")
        .long_about(
            "Restore files from a backup into a directory.\n\n\
             Each file is written below the directory at its whole original path, with the \
             content it had in the version. Nothing that exists is replaced unless \
             --overwrite is given. Modes, owners and times are not restored yet: a restore \
             requests mode 0600 for files and 0700 for directories.\n\n\
             The recovery mnemonic is asked for.",
        )
        .arg(
            Arg::new("name")
                .help("Name of the backup. Use \"show\" to see current configurations")
                .required(true)
                .value_parser(validators::is_alphanumeric()),
        )
        .arg(
            Arg::new("target")
                .help(
                    "A file id (e.g. 7 or #7), or the absolute path of a file or of a \
                     directory; omit to restore everything",
                )
                // A path is taken as typed: a name need not be valid UTF-8.
                .value_parser(value_parser!(OsString)),
        )
        .arg(
            Arg::new("version")
                .long("version")
                .help("Snapshot version to restore from (defaults to the latest)")
                .value_parser(value_parser!(i64)),
        )
        .arg(
            Arg::new("into")
                .short('C')
                .long("into")
                .help("Directory to restore into (created if missing)")
                .required(true)
                .value_parser(value_parser!(PathBuf)),
        )
        .arg(
            Arg::new("literal")
                .long("literal")
                .help(
                    "Take the path as its bytes alone, never as a listing spells one \
                     (\\xNN, \\\\)",
                )
                .action(ArgAction::SetTrue),
        )
        .arg(
            Arg::new("overwrite")
                .long("overwrite")
                .help("Replace files that exist where a file is restored")
                .action(ArgAction::SetTrue),
        )
}

#[cfg(test)]
mod tests {
    use super::*;
    use anyhow::Result;
    use std::os::unix::ffi::OsStringExt;

    #[test]
    fn name_is_required() {
        assert!(command().try_get_matches_from(vec!["restore"]).is_err());
    }

    /// Where to restore to is always said: a restore never goes to the
    /// original paths by default.
    #[test]
    fn into_is_required() {
        assert!(
            command()
                .try_get_matches_from(vec!["restore", "demo"])
                .is_err()
        );
    }

    #[test]
    fn parses_target_version_into_and_overwrite() -> Result<()> {
        let matches = command().try_get_matches_from(vec![
            "restore",
            "demo",
            "7",
            "--version",
            "3",
            "--into",
            "/tmp/out",
        ])?;
        assert_eq!(
            matches.get_one::<OsString>("target"),
            Some(&OsString::from("7"))
        );
        assert_eq!(matches.get_one::<i64>("version").copied(), Some(3));
        assert_eq!(
            matches.get_one::<PathBuf>("into"),
            Some(&PathBuf::from("/tmp/out"))
        );
        assert!(!matches.get_flag("overwrite"));

        let matches = command().try_get_matches_from(vec![
            "restore",
            "demo",
            "-C",
            "/tmp/out",
            "--overwrite",
        ])?;
        assert_eq!(matches.get_one::<OsString>("target"), None);
        assert!(matches.get_flag("overwrite"));

        Ok(())
    }

    /// A target and a directory are taken with the bytes they were typed with.
    #[test]
    fn a_path_need_not_be_text() -> Result<()> {
        let target = OsString::from_vec(b"/src/caf\xe9".to_vec());
        let into = OsString::from_vec(b"/tmp/o\xfft".to_vec());
        let matches = command().try_get_matches_from(vec![
            OsString::from("restore"),
            OsString::from("demo"),
            target.clone(),
            OsString::from("--into"),
            into.clone(),
        ])?;
        assert_eq!(matches.get_one::<OsString>("target"), Some(&target));
        assert_eq!(
            matches.get_one::<PathBuf>("into"),
            Some(&PathBuf::from(into))
        );

        Ok(())
    }
}
