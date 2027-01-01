use crate::cli::commands::validators;
use clap::{Arg, ArgAction, ArgGroup, Command, value_parser};
use std::{ffi::OsString, path::PathBuf};

pub fn command() -> Command {
    super::cmd_recover::read_from(Command::new("restore")
        .about("Restore files from a backup into a directory")
        .long_about(
            "Restore files from a backup into a directory.\n\n\
             Each entry is written below the directory at its whole original path: files \
             with the content they had in the version, directories (empty ones too), links \
             and pipes, each with its mode and modification time. Owners and groups are \
             given back when root restores; otherwise an entry is the restorer's, with the \
             recorded group where the restorer is one of it. A set-id bit stays only with the \
             owner or group it was recorded for, and the mode is narrowed so that nobody gains \
             access by the change of owner or group. Sockets and devices \
             are left out, and pipes on macOS. Nothing that exists is replaced unless \
             --overwrite is given: then a file, a link or a pipe is replaced, and a \
             directory that exists takes the mode, owner and time on record. A directory \
             made on the way that is not restored itself is mode 0700.\n\n\
             The 24 recovery words of an active recipient are asked for. With --from, the \
             published catalog is fetched into private scratch and checked like `recover`. \
             A complete restore from a catalog that was admitted by its tag while a signature \
             of its head failed ends with exit status 5. Only the chosen destination \
             supplies file bytes. This takes longer for many individual files because each \
             command fetches the catalog. For longer work, use `recover` into a separate \
             configuration directory.\n\n\
             Use --stdout with one regular file and redirect or pipe the verified bytes. \
             If a later chunk fails, the stream is incomplete and the command fails. \
             Use --stdout for one regular file if --into cannot check a recorded backup path.",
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
                .help("Version number to restore from (defaults to the latest)")
                .value_parser(value_parser!(i64)),
        )
        .arg(super::version_label())
        .arg(
            Arg::new("into")
                .short('C')
                .long("into")
                .help("Directory to restore into (created if missing)")
                .value_parser(value_parser!(PathBuf)),
        )
        .arg(Arg::new("stdout").long("stdout")
            .help("Write one regular file to standard output. Requires TARGET and redirected or piped output")
            .action(ArgAction::SetTrue).requires("target")
            .conflicts_with_all(["overwrite", "wider-modes"]))
        .group(ArgGroup::new("output").args(["into", "stdout"]).required(true))
        .group(ArgGroup::new("scratch-output").args(["into", "from"]).multiple(true))
        .arg(
            Arg::new("temp-dir")
                .long("temp-dir")
                .value_name("DIR")
                .help("Where private scratch holds the restore plan, directory sync queue and large pack reads, or the fetched catalog with --from. Requires --into or --from. A killed restore can leave scratch behind. Choose a directory outside the backup sources. Defaults to the configuration directory if you own both that directory and the catalog. Otherwise it defaults to system temp and any explicit directory must be outside the configuration directory. With --from, it defaults to system temp and must be outside the configuration directory and selected disk destination")
                .requires("scratch-output")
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
                .help("Replace what exists where an entry is restored, and give directories that exist their attributes")
                .action(ArgAction::SetTrue),
        )
        .arg(
            Arg::new("wider-modes")
                .long("wider-modes")
                .help(
                    "Restore onto a volume that keeps no modes (FAT), where entries get more \
                     access than on record; each is listed",
                )
                .action(ArgAction::SetTrue),
        )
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
    fn restore_output_and_from_requirements() -> Result<()> {
        for args in [
            vec!["restore", "demo", "--stdout"],
            vec!["restore", "demo", "7", "--stdout", "--into", "/tmp/out"],
            vec!["restore", "demo", "7", "--stdout", "--overwrite"],
            vec!["restore", "demo", "7", "--stdout", "--wider-modes"],
            vec![
                "restore",
                "demo",
                "7",
                "--stdout",
                "--temp-dir",
                "/tmp/work",
            ],
            vec!["restore", "demo", "7", "--stdout", "--generation", "1"],
            vec!["restore", "demo", "7", "--stdout", "--at-least", "1"],
            vec!["restore", "demo", "7", "--stdout", "--reference", "ref"],
        ] {
            assert!(command().try_get_matches_from(&args).is_err(), "{args:?}");
        }
        let matches = command().try_get_matches_from([
            "restore",
            "demo",
            "7",
            "--stdout",
            "--from",
            "/disk",
            "--temp-dir",
            "/tmp/work",
            "--generation",
            "2",
            "--at-least",
            "1",
            "--reference",
            "ref",
        ])?;
        assert!(matches.get_flag("stdout"));
        assert_eq!(matches.get_one::<u64>("generation"), Some(&2));
        Ok(())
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
            "--temp-dir",
            "/tmp/restore-scratch",
        ])?;
        assert_eq!(matches.get_one::<OsString>("target"), None);
        assert!(matches.get_flag("overwrite"));
        assert_eq!(
            matches.get_one::<PathBuf>("temp-dir"),
            Some(&PathBuf::from("/tmp/restore-scratch"))
        );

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
