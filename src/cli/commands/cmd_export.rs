use super::validators;
use clap::{Arg, ArgAction, Command, value_parser};
use std::path::PathBuf;

pub fn command() -> Command {
    Command::new("export")
        .about("Write a browse-only copy of a backup's history, sealed to an export phrase")
        .long_about(
            "Write a browse-only copy of a backup's history: a new SQLite file with the \
             paths, names, kinds, sizes, permissions and times of the entries of every \
             completed version, the targets of links, what a version could not read, when \
             each version was made, and which destinations (by number and kind) hold each \
             version. It holds no file content and no owners, and nothing of what the \
             catalog records of destinations' addresses, of keys and their wraps, of \
             markers and namespaces, or of chunk, content and pack identities. The names, \
             paths and link targets of your files are exported as they are: whatever they \
             spell is in the file (a link to a destination spells its path). Sizes, times \
             to the nanosecond, the shape of the tree and its changes between versions \
             tell when the machine is used and can identify known files; the times of the \
             runs and of the export are in it.\n\n\
             By default it is sealed to a fresh 24-word export phrase, printed once on standard \
             output, or kept in the file given with --key-file (made owner-only when it is \
             missing). Its header shows the public backup ID. Anyone with the phrase, and \
             any web page it is given to, can read all of it. `backup unseal` gives back the SQLite file, to look at with sqlite3 \
             before you share it. --plain writes the SQLite file as it is.\n\n\
             The file is made new, readable by its owner alone: one that exists is never \
             replaced. Write it outside the backup's sources.",
        )
        .arg(
            Arg::new("name")
                .help("Name of the backup. Use \"show\" to see current configurations")
                .required(true)
                .value_parser(validators::is_alphanumeric()),
        )
        .arg(
            Arg::new("file")
                .help("The file to write; it must not exist")
                .required(true)
                // A path is taken as typed: a name need not be valid UTF-8.
                .value_parser(value_parser!(PathBuf)),
        )
        .arg(
            Arg::new("version")
                .long("version")
                .help("Export this completed version alone (defaults to every completed one)")
                .value_parser(value_parser!(i64)),
        )
        .arg(
            Arg::new("plain")
                .long("plain")
                .help("Write the SQLite file without sealing it: whoever gets it can read it")
                .action(ArgAction::SetTrue)
                .conflicts_with("key-file"),
        )
        .arg(
            Arg::new("key-file")
                .long("key-file")
                .value_name("PATH")
                .help(
                    "Seal to the export phrase in this file, which is made with a fresh phrase when \
                     it does not exist; one that group or others can reach is refused",
                )
                .value_parser(value_parser!(PathBuf)),
        )
        .arg(
            Arg::new("temp-dir")
                .long("temp-dir")
                .value_name("DIR")
                .help("Where the private .backup-scratch-* directory holds the export while it is made. Defaults to the configuration directory if you own both that directory and the catalog. Otherwise it defaults to system temp and any explicit directory must be outside the configuration directory")
                .value_parser(value_parser!(PathBuf)),
        )
}

#[cfg(test)]
mod tests {
    use super::*;
    use anyhow::Result;

    #[test]
    fn defaults() -> Result<()> {
        let matches = command().try_get_matches_from(["export", "t", "out.bkv"])?;
        assert_eq!(
            matches.get_one::<String>("name").map(String::as_str),
            Some("t")
        );
        assert_eq!(
            matches.get_one::<PathBuf>("file"),
            Some(&PathBuf::from("out.bkv"))
        );
        assert_eq!(matches.get_one::<i64>("version"), None);
        assert!(!matches.get_flag("plain"));
        assert_eq!(matches.get_one::<PathBuf>("key-file"), None);
        Ok(())
    }

    #[test]
    fn options_parse() -> Result<()> {
        let matches = command().try_get_matches_from([
            "export",
            "t",
            "out.bkv",
            "--version",
            "3",
            "--key-file",
            "view.key",
            "--temp-dir",
            "/tmp",
        ])?;
        assert_eq!(matches.get_one::<i64>("version").copied(), Some(3));
        assert_eq!(
            matches.get_one::<PathBuf>("key-file"),
            Some(&PathBuf::from("view.key"))
        );
        assert!(
            command()
                .try_get_matches_from(["export", "t", "out.db", "--plain"])?
                .get_flag("plain")
        );
        Ok(())
    }

    /// A plain export has no key: `--plain` with `--key-file` is refused, as
    /// is a command line without a name or a file.
    #[test]
    fn what_does_not_go_together_is_refused() {
        for args in [
            vec!["export", "t", "out", "--plain", "--key-file", "k"],
            vec!["export", "t"],
            vec!["export"],
            vec!["export", "", "out"],
        ] {
            assert!(command().try_get_matches_from(&args).is_err(), "{args:?}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn file_is_taken_as_typed() -> Result<()> {
        use std::{ffi::OsStr, os::unix::ffi::OsStrExt};

        let file = OsStr::from_bytes(b"caf\xE9.bkv");
        let matches =
            command().try_get_matches_from([OsStr::new("export"), OsStr::new("t"), file])?;
        assert_eq!(
            matches
                .get_one::<PathBuf>("file")
                .map(|file| file.as_os_str()),
            Some(file)
        );
        Ok(())
    }
}
