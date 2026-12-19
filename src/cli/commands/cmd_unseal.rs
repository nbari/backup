use clap::{Arg, Command, value_parser};
use std::path::PathBuf;

pub fn command() -> Command {
    Command::new("unseal")
        .about("Write the SQLite file a sealed export holds")
        .long_about(
            "Write the SQLite file a sealed export (from `backup export`) holds to FILE, as \
             `backup export --plain` would have written it, to look at with sqlite3 before \
             you share the sealed one.\n\n\
             The view key is read from the file given with --key-file, or asked for on the \
             terminal (not shown as it is typed). FILE is made new, mode 0600: one that \
             exists is never replaced. It is written as the sealed file opens and removed \
             again (or the error says it could not be) when the key does not open the \
             export, the sealed file is damaged, cut short or longer than what was sealed, \
             or what it holds is not marked as an export; a command that is killed leaves \
             what it wrote. Use FILE only after exit status 0. Only the marks in its header \
             are checked: the view key seals as well as it opens, so the file is whatever a \
             holder of the key sealed. Anyone who can read FILE sees the whole file tree of \
             the export.\n\n\
             It needs no backup, no configuration directory and no lock.",
        )
        .arg(
            Arg::new("sealed")
                .help("The sealed export to read")
                .required(true)
                .value_parser(value_parser!(PathBuf)),
        )
        .arg(
            Arg::new("file")
                .help("The file to write; it must not exist")
                .required(true)
                // A path is taken as typed: a name need not be valid UTF-8.
                .value_parser(value_parser!(PathBuf)),
        )
        .arg(
            Arg::new("key-file")
                .long("key-file")
                .value_name("PATH")
                .help(
                    "Read the view key from this file (it has to exist; one that group or \
                     others can reach is refused) instead of asking for it",
                )
                .value_parser(value_parser!(PathBuf)),
        )
}

#[cfg(test)]
mod tests {
    use super::*;
    use anyhow::Result;

    #[test]
    fn arguments_parse() -> Result<()> {
        let matches = command().try_get_matches_from(["unseal", "in.bkv", "out.db"])?;
        assert_eq!(
            matches.get_one::<PathBuf>("sealed"),
            Some(&PathBuf::from("in.bkv"))
        );
        assert_eq!(
            matches.get_one::<PathBuf>("file"),
            Some(&PathBuf::from("out.db"))
        );
        assert_eq!(matches.get_one::<PathBuf>("key-file"), None);
        let matches = command().try_get_matches_from([
            "unseal",
            "in.bkv",
            "out.db",
            "--key-file",
            "view.key",
        ])?;
        assert_eq!(
            matches.get_one::<PathBuf>("key-file"),
            Some(&PathBuf::from("view.key"))
        );
        for args in [vec!["unseal", "in.bkv"], vec!["unseal"]] {
            assert!(command().try_get_matches_from(&args).is_err(), "{args:?}");
        }
        Ok(())
    }
}
