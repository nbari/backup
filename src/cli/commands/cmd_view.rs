use super::validators;
use clap::{Arg, ArgAction, Command, value_parser};
use std::{ffi::OsString, path::PathBuf};

pub fn command() -> Command {
    super::cmd_recover::read_from(Command::new("view")
        .visible_alias("browse")
        .about("Browse the backed-up file tree of a snapshot")
        .long_about(
            "Browse the backed-up file tree of a snapshot. With --from, enter the 24 founding \
             words, your own 24 words with --reference, or a browse credential for names only. The catalog is \
             fetched into private scratch and checked like `recover`. For longer work, use \
             `recover` into a separate configuration directory to avoid fetching the catalog \
             again for each command.",
        )
        .arg(
            Arg::new("name")
                .help("Name of the backup. Use \"show\" to see current configurations")
                .value_parser(validators::is_alphanumeric())
                .required(true),
        )
        .arg(
            Arg::new("target")
                .help("A file id (e.g. 7 or #7) to resolve, or an absolute path to drill into")
                // A path is taken as typed: a name need not be valid UTF-8.
                .value_parser(value_parser!(OsString)),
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
            Arg::new("depth")
                .short('d')
                .long("depth")
                .help("Levels of the tree to show (0 = full tree)")
                .value_parser(value_parser!(usize))
                .default_value("2"),
        )
        .arg(
            Arg::new("version")
                .long("version")
                .help("Version number to view (defaults to the latest)")
                .value_parser(value_parser!(i64)),
        )
        .arg(super::version_label())
        .arg(Arg::new("temp-dir").long("temp-dir").value_name("DIR")
            .help("Where the fetched catalog is staged. Defaults to system temp. Choose a directory outside the configuration directory and selected disk destination")
            .value_parser(value_parser!(PathBuf)).requires("from"))
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use anyhow::Result;

    fn matches_for(args: &[&str]) -> Result<clap::ArgMatches> {
        Ok(command().try_get_matches_from(args)?)
    }

    #[test]
    fn defaults() -> Result<()> {
        let matches = matches_for(&["view", "test"])?;
        assert_eq!(
            matches.get_one::<String>("name").map(String::as_str),
            Some("test")
        );
        assert_eq!(matches.get_one::<usize>("depth").copied(), Some(2));
        assert_eq!(matches.get_one::<i64>("version").copied(), None);
        assert!(!matches.get_flag("literal"));
        assert!(matches_for(&["view", "test", "/a", "--literal"])?.get_flag("literal"));
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn target_is_taken_as_typed() -> Result<()> {
        use std::{ffi::OsStr, os::unix::ffi::OsStrExt};

        let target = OsStr::from_bytes(b"/data/caf\xE9");
        let matches =
            command().try_get_matches_from([OsStr::new("view"), OsStr::new("test"), target])?;
        assert_eq!(
            matches
                .get_one::<OsString>("target")
                .map(OsString::as_os_str),
            Some(target)
        );
        Ok(())
    }

    #[test]
    fn view_publication_options_require_a_destination() -> Result<()> {
        for flag in ["--generation", "--at-least", "--reference", "--temp-dir"] {
            assert!(matches_for(&["view", "t", flag, "1"]).is_err(), "{flag}");
        }
        let matches = matches_for(&["view", "t", "--from", "/disk", "--temp-dir", "/scratch"])?;
        assert_eq!(
            matches.get_one::<PathBuf>("temp-dir"),
            Some(&PathBuf::from("/scratch"))
        );
        Ok(())
    }

    #[test]
    fn depth_and_version_parse() -> Result<()> {
        let matches = matches_for(&["view", "test", "--depth", "0", "--version", "3"])?;
        assert_eq!(matches.get_one::<usize>("depth").copied(), Some(0));
        assert_eq!(matches.get_one::<i64>("version").copied(), Some(3));
        Ok(())
    }

    #[test]
    fn depth_short_flag_parses() -> Result<()> {
        let matches = matches_for(&["view", "test", "-d", "3"])?;
        assert_eq!(matches.get_one::<usize>("depth").copied(), Some(3));
        Ok(())
    }

    #[test]
    fn browse_alias_resolves() -> Result<()> {
        let matches = matches_for(&["browse", "test"])?;
        assert_eq!(
            matches.get_one::<String>("name").map(String::as_str),
            Some("test")
        );
        Ok(())
    }

    #[test]
    fn name_is_required() {
        assert!(command().try_get_matches_from(vec!["view"]).is_err());
    }

    #[test]
    fn empty_name_is_rejected() {
        assert!(command().try_get_matches_from(vec!["view", ""]).is_err());
    }
}
